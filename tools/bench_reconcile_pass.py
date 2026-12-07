#!/usr/bin/env python3
"""How long a reconcile pass takes, by fleet size: the real main(), fake clouds.

Runs reconcile-enclave-dns.py's own main() with every process it starts, every
HTTP request and every GCS call replaced by a model of its cost measured on
the production job, on a clock sped up by --scale. Nothing leaves the
process: an unexpected command, request or socket fails the run.

The model, per call, times a jitter of 0.9 to 1.1:

  * every process (a verifier or a gcloud command) first needs its CPU time,
    shared with every other process running at that moment over --cpus
    CPUs, then waits on the network;
  * a verifier makes one fresh connection and attestation a sample, and with
    the exporter binding (the checks through the balancer) a follow-up
    attestation on the same connection. An instance it cannot reach fails
    after the verifier's connect timeout; one that hangs runs to the
    subprocess timeout attest() gives it. A region's attestations are
    counted in every 60-second window, against the 300 a minute quota every
    client of that region shares;
  * a gcloud command's network time depends on what it reads or writes; the
    balancer's health listing grows with the fleet. The balancer's reads and
    handshakes are calls of this model, and the reconciler's own check
    (evaluate_balancer) judges what they answer: every instance HEALTHY, as
    the gateway's readiness answer stays once it has served an attestation,
    but one that has stopped. A DNS change made
    through the API (the membership records, the canonical names) gets its
    token from gcloud, re-reads the drains, then sends the change;
  * the single-flight lease is taken and released through GCS;
  * every subprocess timeout and deadline the reconciler sets cuts the call
    at it, and every wait of the reconciler (its retries' backoffs) runs on
    the bench's clock, in the same unit as the deadline it is checked
    against (clock_settings).

--spread p90 multiplies every cost by the production job's ratio of its
90th percentile to its median, phase by phase, at 8 instances: 1.5 for a
probe, 1.6 for a gcloud read, 1.35 for a write. Slow passes in
production are slow everywhere at once, so this is a pass at about the
90th percentile, not one slow call.

    python3 tools/bench_reconcile_pass.py --cpus 4
    python3 tools/bench_reconcile_pass.py --cpus 4 --spread p90 --per-region 2 8
    python3 tools/bench_reconcile_pass.py --cpus 4 --fault list-timeouts
    git show origin/main:tools/reconcile-enclave-dns.py > "$TMPDIR/before.py"
    python3 tools/bench_reconcile_pass.py --script "$TMPDIR/before.py" --cpus 1

Every pass is an execution of the scheduled Cloud Run job, the only one with
deadlines for its phases (job_started). Times are seconds from the start of
main(). The job's 180-second timeout also counts the container's start-up
before main(): what is left of it when the pass ends is the column "start-up".
For each size an untimed pass first writes every record; then "steady" is the
same fleet again and "changing" the fleet with one instance of each region
replaced. With the balancer setting `only` (the default here) the canonical
names, the mirror and the plain NYTE name hold the balancer's address alone,
so "changing" writes the policy, membership and regional names but not
those; `--mode mixed` or `off` writes them too.

--fault injects one failure into every timed pass, after discovery:
  list-timeouts  every later listing of the running instances hangs to its
                 timeout (the reads a derived name makes before it writes)
  hung-vm        one instance stops answering after the first round, and each
                 of its later probes hangs to its timeout
  stopped-vm     one instance stops after the first round: it is listed no
                 more, and each of its later probes fails at the connect
                 timeout
A pass named "again" (--passes changing again again) runs the fleet of the
pass before it once more, with the fault there from its start, as the next
scheduled passes find it: the hung instance hangs its first-round probe too,
the stopped one is not listed. The records carry over from pass to pass.

A pass is ok when it meets everything the job holds it to: the membership
step has ended by 120 seconds, the pass, its lease released, by 165
(cleanup_deadline), nothing unexpected was asked, and no
name the pass wrote holds the address of an instance that could not be verified
(with a fault: the faulty instance, in a derived or regional name, and in the
canonical names too once it has stopped or when it failed the first round).
With list-timeouts every name written from a read of who is running (the
derived, plain NYTE and regional names) keeps what it held. Without a fault
it must also exit 0 with no [FAIL] line; with one it may fail the pass (exit
1), as a name that keeps what it holds does, with the [FAIL] lines of the
derived and canonical phases' deadlines. The bench exits 1 if any pass is not
ok.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import random
import re
import socket
import subprocess
import sys
import threading
import time
import types
import urllib.request
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
SCRIPT = TOOLS / "reconcile-enclave-dns.py"
REGIONS = ("us-central1", "europe-west4", "us-east4", "us-west1")
BALANCER_ADDRESS = "198.51.100.7"  # documentation range
# The region a check through the balancer's address lands in: the job's.
BALANCER_REGION = "us-east4"

# Measured on the job (us-east4, one CPU), medians, in seconds.
# A verifier run: its CPU, then one sample (a fresh connection and an
# attestation) all in, of which the connection and handshake take
# HANDSHAKE (a follow-up on the same connection skips it). Fitted to the
# job's own tiers: at one CPU a probe of each of h instances side by side
# took 1.46 s at h=4, 2.12 at h=6 and 2.45 at h=8 (confidential and trusted
# tiers, medians), about 0.25 s of CPU each and 0.45 s of
# network.
PROBE_CPU = 0.25
PROBE_SAMPLE = {"us-central1": 0.65, "us-east4": 0.65, "us-west1": 0.65, "europe-west4": 0.85}
HANDSHAKE = {"us-central1": 0.08, "us-east4": 0.08, "us-west1": 0.08, "europe-west4": 0.25}
CONNECT_TIMEOUT = 10.0  # verify-attestation.py's socket.create_connection
# A gcloud command: its CPU, then the network, by what it does.
GCLOUD_CPU = 0.45
GCLOUD_NET = {
    ("dns", "record-sets", "list"): 0.2,
    ("dns", "managed-zones", "describe"): 0.2,
    ("compute", "instances", "list"): 2.55,
    ("compute", "instance-groups", "managed"): 0.55,
    ("compute", "addresses", "describe"): 0.35,
    ("compute", "target-tcp-proxies", "describe"): 0.35,
    ("compute", "target-tcp-proxies", "list"): 0.35,
    ("compute", "backend-services", "describe"): 0.35,
    ("compute", "health-checks", "describe"): 0.35,
    ("auth", "print-access-token"): 0.15,
    ("dns", "record-sets", "write"): 1.05,
    # Recent release digests (recent_release_digests), read only after an
    # instance fails the first round: like the capability tag listing.
    ("artifacts", "docker", "images"): 0.8,
}
# What that listing answers: one earlier release, as production always has.
EARLIER_RELEASE = "sha256:" + "b" * 64
# get-health asks each backend in turn; its answer grows with the instances.
HEALTH_PER_BACKEND, HEALTH_PER_INSTANCE = 1.2, 0.05
DNS_CHANGE_POST = 0.35  # changes.create, after its token and drain read
TRUST_READ = 0.65
CAPABILITY_LISTING = 0.8  # the Artifact Registry tag listing, after its token
BALANCER_HANDSHAKE = 0.3  # each of the two plain-TLS checks through the address
GCS_CALL, METADATA_TOKEN = 0.12, 0.02
SPREADS = {
    "median": {"probe": 1.0, "read": 1.0, "write": 1.0},
    "p90": {"probe": 1.5, "read": 1.6, "write": 1.35},
}
JOB_SECONDS, MEMBERSHIP_ENDS_BY, PASS_ENDS_BY = 180.0, 120.0, 165.0
# The [FAIL] lines a pass with a fault may end with: a phase's deadline cut
# short what the fault held up.
PHASE_CUT_LINES = ("[FAIL] the derived names (NYTE, confidential, Trusted) were not all reconciled: "
                   "the derived phase reached its deadline",
                   "[FAIL] the canonical phase reached its deadline")
FAULTS = ("none", "list-timeouts", "hung-vm", "stopped-vm")
REAL_SLEEP = time.sleep


class Clock:
    def __init__(self, scale: float) -> None:
        self.scale = scale
        self.zero = time.monotonic()

    def now(self) -> float:
        return (time.monotonic() - self.zero) / self.scale

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            REAL_SLEEP(seconds * self.scale)


class Cpus:
    """Processor sharing over `count` CPUs between the processes running now."""

    def __init__(self, count: int, clock: Clock) -> None:
        self.count = count
        self.clock = clock
        self.running = 0
        self.lock = threading.Lock()

    def work(self, seconds: float, limit: float) -> float:
        """Spend `seconds` of CPU, or stop at `limit` bench seconds of waiting; the time taken."""
        with self.lock:
            self.running += 1
        start = last = self.clock.now()
        try:
            done = 0.0
            while done < seconds and last - start < limit:
                self.clock.sleep(0.02)
                now = self.clock.now()
                with self.lock:
                    share = min(1.0, self.count / self.running)
                done += (now - last) * share
                last = now
        finally:
            with self.lock:
                self.running -= 1
        return last - start


def instances(per_region: int, *, replaced: bool = False) -> list[dict]:
    """`per_region` instances in each region; `replaced`: the same fleet with
    one instance of each region replaced by a new one (a new address)."""
    rows = []
    for r, region in enumerate(REGIONS):
        for n in range(per_region):
            number = r * per_region + n + 1
            if replaced and n == 0:
                number = 4 * per_region + r + 1
            rows.append({
                "name": f"gateway-{region}-{number}",
                "zone": f"projects/p/zones/{region}-a",
                "status": "RUNNING",
                "networkInterfaces": [{"accessConfigs": [{"natIP": f"203.0.113.{number}"}]}],
            })
    return rows


def load(source: Path) -> types.ModuleType:
    """A fresh copy of the reconciler from `source`, as if it were the script
    itself (its inventories are found beside the script)."""
    module = types.ModuleType(f"reconcile_bench_{time.monotonic_ns()}")
    module.__file__ = str(SCRIPT)
    exec(compile(source.read_text(encoding="utf-8"), str(source), "exec"), module.__dict__)
    return module


# What the reconciler sleeps: each retry's backoff, and the drain's settle.
WAITS = ("GCLOUD_RETRY_SECONDS", "MEMBERSHIP_MARKER_RETRY_SECONDS", "MEMBERSHIP_RECORD_RETRY_SECONDS",
         "BALANCER_DRAIN_SETTLE_SECONDS")


def clock_settings(reconciler: types.ModuleType, scale: float,
                   deadlines: float) -> tuple[dict, dict, bool]:
    """What puts `reconciler` (a copy from load()) and its balancer module on
    the bench's clock: (the reconciler's settings, the balancer module's,
    whether time.sleep must be scaled instead).

    Every duration they count in, in real seconds at `scale`: timeouts,
    deadlines and their reserves, and every wait they sleep. A wait and the
    deadline it is checked against (`_monotonic() + wait >= deadline`) are
    then in one unit, the one the clock reads, and time.sleep runs as it is.
    An older reconciler sleeps waits of literal seconds: its time.sleep is
    scaled instead, and a retry of its near a deadline is checked in mixed
    units (one can be refused that had the time). The job's deadlines are
    times `deadlines`.
    """
    balancer = reconciler.balancer
    waits_named = hasattr(reconciler, "GCLOUD_RETRY_SECONDS")
    settings = {
        "GCLOUD_TIMEOUT_SECONDS": reconciler.GCLOUD_TIMEOUT_SECONDS * scale,
        "ATTESTATION_TIMEOUT_SECONDS": reconciler.ATTESTATION_TIMEOUT_SECONDS * scale,
        "MEMBERSHIP_PHASE_SECONDS": reconciler.MEMBERSHIP_PHASE_SECONDS * scale * deadlines,
        "MEMBERSHIP_RESERVED_SECONDS": reconciler.MEMBERSHIP_RESERVED_SECONDS * scale,
        "RECONCILE_JOB_SECONDS": reconciler.RECONCILE_JOB_SECONDS * scale * deadlines,
    }
    # Absent from an older reconciler, each of them.
    for name in ("DERIVED_RESERVED_SECONDS", "CANONICAL_RESERVED_SECONDS", "CANONICAL_WRITES_SECONDS",
                 "CLEANUP_RESERVED_SECONDS", "CLEANUP_MINIMUM_SECONDS", "DERIVED_RECHECK_SECONDS",
                 "REDACTION_READ_SECONDS"):
        if hasattr(reconciler, name):
            settings[name] = getattr(reconciler, name) * scale
    if hasattr(reconciler, "ProbeLimiter"):
        settings["PROBE_REGION_PER_MINUTE"] = reconciler.PROBE_REGION_PER_MINUTE / scale
    balancer_settings = {"READ_TIMEOUT_SECONDS": balancer.READ_TIMEOUT_SECONDS * scale,
                         "PROBE_TIMEOUT_SECONDS": balancer.PROBE_TIMEOUT_SECONDS * scale}
    if waits_named:
        for name in WAITS:
            settings[name] = getattr(reconciler, name) * scale
        balancer_settings["RETRY_SECONDS"] = balancer.RETRY_SECONDS * scale
    return settings, balancer_settings, not waits_named


@contextlib.contextmanager
def bench_clock(reconciler: types.ModuleType, scale: float, deadlines: float):
    """`reconciler` and its balancer module on the bench's clock (clock_settings) until the block ends."""
    settings, balancer_settings, scale_sleeps = clock_settings(reconciler, scale, deadlines)
    for name, value in settings.items():
        setattr(reconciler, name, value)
    balancer = reconciler.balancer
    real = {name: getattr(balancer, name) for name in balancer_settings}
    real_sleep = time.sleep
    try:
        for name, value in balancer_settings.items():
            setattr(balancer, name, value)
        if scale_sleeps:
            time.sleep = lambda seconds: REAL_SLEEP(max(0.0, seconds) * scale)
        yield
    finally:
        time.sleep = real_sleep
        for name, value in real.items():
            setattr(balancer, name, value)


class Timeout(Exception):
    """A call cut at its timeout or deadline."""


def one_pass(source: Path, *, rows: list[dict], cpus: int, scale: float, store: dict,
             seed: int, mode: str, spread: str = "median", fault: str = "none",
             deadlines: float = 1.0, fault_from_start: bool = False) -> dict:
    """One run of main() over `rows`, with the DNS records in `store`, as an
    execution of the scheduled job. Its deadlines are the job's, times
    `deadlines`. With `fault_from_start` the fault is there before the first
    round (a pass named "again")."""
    os.environ.update({"QUILL_PUBLISH_REGIONAL": "1", "QUILL_CANONICAL_GEO": "0",
                       "CLOUD_RUN_EXECUTION": "enclave-dns-reconciler-bench"})
    reconciler = load(source)
    balancer = reconciler.balancer
    clock = Clock(scale)
    cpu = Cpus(cpus, clock)
    factor = SPREADS[spread]
    rng = random.Random(seed)
    rng_lock = threading.Lock()
    region_of = {row["networkInterfaces"][0]["accessConfigs"][0]["natIP"]: row["zone"].split("/")[-1][:-2]
                 for row in rows}
    # An instance of us-east4 that is in every fleet, the replaced one's neighbour.
    faulty = rows[len(rows) // 2 + 1]["networkInterfaces"][0]["accessConfigs"][0]["natIP"] \
        if fault in {"hung-vm", "stopped-vm"} else None
    # Set once the first attestation round is over: the faults start then.
    discovered = threading.Event()
    if fault_from_start:
        discovered.set()
    # When each listing of the running instances that answered began, and
    # each A record's last change: (when, seconds since the latest began).
    listings: list[float] = []
    changed: dict[str, tuple[float, float | None]] = {}
    starts: dict[str, list[float]] = {}
    probes: list[str] = []
    record_lock = threading.Lock()
    phases: dict[str, float] = {}
    unexpected: list[str] = []
    lease = {"generation": 1, "payload": {"owner": "earlier", "state": "cooldown",
                                          "acquired_at": 0, "expires_at": 1}}
    lease_calls: list[str] = []
    store.setdefault((reconciler.DRAIN_RECORD, "TXT"), {
        "name": reconciler.DRAIN_RECORD, "type": "TXT", "ttl": 30,
        "rrdatas": reconciler.encode_drain_rrdatas({}, mode)})
    before = {key: list(value.get("rrdatas", [])) for key, value in store.items()}

    def jitter() -> float:
        with rng_lock:
            return rng.uniform(0.9, 1.1)

    def cost(kind: str, cpu_seconds: float, network: float, timeout: float | None) -> None:
        """A process: CPU, then network, both stretched by the spread; raises
        Timeout at `timeout` bench seconds."""
        limit = float("inf") if timeout is None else timeout
        stretch = factor[kind] * jitter()
        spent = cpu.work(cpu_seconds * stretch, limit) if cpu_seconds else 0.0
        wait = network * stretch
        if spent + wait > limit:
            clock.sleep(max(0.0, limit - spent))
            raise Timeout()
        clock.sleep(wait)

    def bench_timeout(timeout) -> float | None:
        return None if timeout is None else timeout / scale

    def note_change(name: str) -> None:
        now = clock.now()
        with record_lock:
            began = [at for at in listings if at <= now]
            changed[name] = (now, now - max(began) if began else None)

    def gcloud_answer(args: list[str]) -> object:
        """What a read answers, from `rows` and `store`."""
        if args[:3] == ["compute", "instances", "list"]:
            listed = rows
            if fault == "stopped-vm" and discovered.is_set():
                listed = [row for row in rows if row["networkInterfaces"][0]["accessConfigs"][0]["natIP"] != faulty]
            return listed
        if args[:3] == ["compute", "instance-groups", "managed"]:
            region = args[args.index("--region") + 1]
            return [{"instance": f"https://compute/zones/{region}-a/instances/{row['name']}",
                     "currentAction": "NONE"} for row in rows if row["zone"].split("/")[-1][:-2] == region]
        if args[:3] == ["dns", "managed-zones", "describe"]:
            return {"visibility": "public", "dnssecConfig": {"state": "off"}}
        if args[:3] != ["dns", "record-sets", "list"]:
            unexpected.append(" ".join(args[:3]))
            return []
        name = args[args.index("--name") + 1] if "--name" in args else None
        kind = args[args.index("--type") + 1] if "--type" in args else None
        with record_lock:
            return [dict(record) for (n, k), record in list(store.items())
                    if (name is None or n == name) and (kind is None or k == kind)]

    def run(argv, *args, **kwargs):
        argv = [str(part) for part in argv]
        timeout = bench_timeout(kwargs.get("timeout"))
        if any(part.endswith("verify-attestation.py") for part in argv):
            ip = argv[argv.index("--connect-ip") + 1]
            region = region_of.get(ip, BALANCER_REGION)
            samples = int(argv[argv.index("--samples") + 1])
            follow_up = "--no-require-exporter-binding" not in argv
            with record_lock:
                starts.setdefault(region, []).extend([clock.now()] * (samples * (2 if follow_up else 1)))
                if ip in region_of:
                    probes.append(ip)
            net = samples * (PROBE_SAMPLE[region] - PROBE_CPU)
            if follow_up:
                # One follow-up on each sample's connection.
                net += samples * (PROBE_SAMPLE[region] - PROBE_CPU - HANDSHAKE[region])
            failed = False
            if ip == faulty and discovered.is_set():
                if fault == "hung-vm":
                    net = float("inf")
                else:
                    net, failed = CONNECT_TIMEOUT, True
            try:
                cost("probe", PROBE_CPU, net, timeout)
            except Timeout:
                raise subprocess.TimeoutExpired(argv, kwargs.get("timeout")) from None
            return subprocess.CompletedProcess(argv, 1 if failed else 0, "", "")
        if argv[:1] != ["gcloud"]:
            raise AssertionError(f"the bench runs no other command: {argv[:4]}")
        words = [word for word in argv[1:] if not word.startswith("--")]
        if words[:2] == ["auth", "print-access-token"]:
            network = GCLOUD_NET[("auth", "print-access-token")]
            kind, answer = "read", "bench-token"
        elif words[:3] == ["dns", "record-sets", words[2]] and words[2] in {"create", "update", "delete"}:
            network, kind = GCLOUD_NET[("dns", "record-sets", "write")], "write"
            answer = None
        elif words[:3] == ["compute", "backend-services", "get-health"]:
            network = HEALTH_PER_BACKEND * len(REGIONS) + HEALTH_PER_INSTANCE * len(rows)
            kind, answer = "read", []
        elif words[:4] == ["artifacts", "docker", "images", "list"]:
            network = GCLOUD_NET[("artifacts", "docker", "images")]
            kind, answer = "read", EARLIER_RELEASE
        else:
            key = tuple(words[:3])
            if key not in GCLOUD_NET:
                unexpected.append(" ".join(words[:3]))
            network, kind, answer = GCLOUD_NET.get(key, 0.2), "read", None
            if key[0] == "compute" and key[2] == "describe":
                answer = {}  # the balancer's reads, which the model answers itself
            if key == ("compute", "target-tcp-proxies", "list"):
                answer = []
            if fault == "list-timeouts" and key == ("compute", "instances", "list") and discovered.is_set():
                network = float("inf")
        began = clock.now()
        try:
            cost(kind, GCLOUD_CPU, network, timeout)
        except Timeout:
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout")) from None
        if tuple(words[:3]) == ("compute", "instances", "list"):
            # A listing that answered: when it began.
            with record_lock:
                listings.append(began)
        if answer is None and words[:2] == ["dns", "record-sets"] and words[2] in {"create", "update", "delete"}:
            name, record_type = words[3], argv[argv.index("--type") + 1]
            if record_type == "A":
                note_change(name)
            with record_lock:
                if words[2] == "delete":
                    store.pop((name, record_type), None)
                else:
                    store[(name, record_type)] = {"name": name, "type": record_type, "ttl": 60,
                                                  "rrdatas": argv[argv.index("--rrdatas") + 1].split(",")}
            return subprocess.CompletedProcess(argv, 0, "", "")
        if answer is None:
            args_ = argv[1:argv.index("--project")] if "--project" in argv else argv[1:]
            answer = gcloud_answer(args_)
        if isinstance(answer, str):
            return subprocess.CompletedProcess(argv, 0, answer + "\n", "")
        return subprocess.CompletedProcess(argv, 0, json.dumps(answer), "")

    class Answer(io.BytesIO):
        length = 0

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def urlopen(request, timeout=None, **kwargs):
        url = request.full_url if isinstance(request, urllib.request.Request) else str(request)
        if not url.startswith("https://dns.googleapis.com/") or request.get_method() != "POST":
            unexpected.append(url.split("?")[0])
            raise AssertionError(f"the bench answers no other request: {url}")
        try:
            cost("write", 0.0, DNS_CHANGE_POST, bench_timeout(timeout))
        except Timeout:
            raise TimeoutError("timed out") from None
        change = json.loads(request.data)
        for new in change.get("additions", []):
            if new["type"] == "A":
                note_change(new["name"])
        with record_lock:
            for old in change.get("deletions", []):
                store.pop((old["name"], old["type"]), None)
            for new in change.get("additions", []):
                store[(new["name"], new["type"])] = dict(new)
        return Answer(json.dumps({"id": "1", "status": "pending"}).encode())

    def storage_token() -> str:
        clock.sleep(METADATA_TOKEN * jitter())
        return "bench-token"

    def storage_request(url: str, *, token: str, method: str = "GET", body: bytes | None = None):
        clock.sleep(GCS_CALL * factor["read"] * jitter())
        lease_calls.append(method)
        if method == "GET":
            if "alt=media" in url:
                return 200, json.dumps(lease["payload"]).encode()
            return 200, json.dumps({"generation": str(lease["generation"])}).encode()
        if method == "DELETE":
            return 204, b""
        lease["generation"] += 1
        lease["payload"] = json.loads(body or b"{}")
        return 200, json.dumps({"generation": str(lease["generation"])}).encode()

    # The balancer's reads and its two handshakes, each a call of the model
    # above (the health listing grows with the fleet); the reconciler's own
    # check (evaluate_balancer) judges what they answer.
    groups = reconciler.gcp_enclave_groups()
    service = {
        "name": balancer.BACKEND_SERVICE,
        "description": balancer.CAPACITY_OWNER_MARKER,
        "backends": [{"group": f"https://compute/projects/p/regions/{region}/instanceGroups/{groups[region]}",
                      "capacityScaler": 1.0} for region in REGIONS],
        "healthChecks": ["https://compute/projects/p/global/healthChecks/tr-gateway-ready"],
    }

    def balancer_read(*args: str) -> None:
        run(["gcloud", *args, "--project", "p"], timeout=balancer.READ_TIMEOUT_SECONDS)

    def balancer_address(*_args, **_kwargs) -> str:
        # Every run's first read (read_balancer_address) passes attempts and
        # a deadline; a publishing pass reuses it.
        balancer_read("compute", "addresses", "describe", balancer.ADDRESS, "--global")
        return BALANCER_ADDRESS

    def handshake(completes: bool):
        def through(*_args, **_kwargs) -> bool:
            clock.sleep(BALANCER_HANDSHAKE * factor["probe"] * jitter())
            return completes
        return through

    def proxies_write_the_line() -> None:
        # The proxy header gate's listing, then our proxy.
        balancer_read("compute", "target-tcp-proxies", "list")
        balancer_read("compute", "target-tcp-proxies", "describe", balancer.TARGET_PROXY, "--global")

    def backend_service() -> dict:
        balancer_read("compute", "backend-services", "describe", balancer.BACKEND_SERVICE, "--global")
        return service

    def health() -> dict[str, list[tuple[str, str]]]:
        """What get-health answers: every instance of the fleet HEALTHY but
        one that has stopped. The gateway's readiness answer stays healthy
        once it has served an attestation, so an instance whose later
        attestations hang is still HEALTHY, and still sent connections."""
        balancer_read("compute", "backend-services", "get-health", balancer.BACKEND_SERVICE, "--global")
        members: dict[str, list[tuple[str, str]]] = {}
        for row in rows:
            ip = row["networkInterfaces"][0]["accessConfigs"][0]["natIP"]
            stopped = fault == "stopped-vm" and ip == faulty and discovered.is_set()
            members.setdefault(region_of[ip], []).append((row["name"], "UNHEALTHY" if stopped else "HEALTHY"))
        return members

    def readiness_check(_service: dict) -> bool:
        balancer_read("compute", "health-checks", "describe", "tr-gateway-ready", "--global")
        return True

    def capable_digests() -> set[str]:
        balancer_read("auth", "print-access-token")
        clock.sleep(CAPABILITY_LISTING * factor["read"] * jitter())
        return {"sha256:" + "a" * 64, EARLIER_RELEASE}

    def first_round(*args, **kwargs):
        try:
            return real_first_round(*args, **kwargs)
        finally:
            discovered.set()

    def timed(name: str, real):
        def wrapper(*args, **kwargs):
            # The first call is the step (reconcile_trusted calls
            # reconcile_confidential again for its own names).
            phases.setdefault(f"{name} start", clock.now())
            try:
                return real(*args, **kwargs)
            finally:
                phases.setdefault(f"{name} end", clock.now())
        return wrapper

    def trust_read():
        clock.sleep(TRUST_READ * factor["read"] * jitter())
        return ["sha256:" + "a" * 64]

    real_first_round = reconciler.attest_fleet_with_release_fallback
    patches = {
        "trust_digests": trust_read,
        "_storage_access_token": storage_token,
        "_storage_request": storage_request,
        "evaluate_balancer": timed("balancer check", reconciler.evaluate_balancer),
        "attest_fleet_with_release_fallback": timed("canonical probes", first_round),
        "reconcile_nyte": timed("NYTE", reconciler.reconcile_nyte),
        "reconcile_confidential": timed("confidential", reconciler.reconcile_confidential),
        "reconcile_trusted": timed("trusted", reconciler.reconcile_trusted),
        "reconcile_membership": timed("membership", reconciler.reconcile_membership),
        "reconcile_regional": timed("regional writes", reconciler.reconcile_regional),
        "GCP_ENCLAVE_REGIONS": frozenset(REGIONS),
        "GCP_ENCLAVE_PENDING_REGIONS": frozenset(),
        "RECONCILE_LOCK_BUCKET": "bench-lock",
        "CANONICAL_GEO": False,
        "PUBLISH_REGIONAL": True,
    }
    # Older reconcilers probe and log the regional names in one function.
    regional = "probe_regional_instances" if hasattr(reconciler, "probe_regional_instances") \
        else "attest_regional_instances"
    patches[regional] = timed("regional probes", getattr(reconciler, regional))
    if hasattr(reconciler, "_run_verifier"):
        # Newer reconcilers start the verifier in a process group of its own;
        # the model above is the verifier.
        patches["_run_verifier"] = lambda argv, *, timeout: run(argv, timeout=timeout)
    if hasattr(reconciler, "ProbeLimiter"):
        patches["PROBE_IN_FLIGHT"] = max(4, min(32, 8 * cpus))
    for name, value in patches.items():
        if not hasattr(reconciler, name):
            raise SystemExit(f"{source} has no {name}; the bench needs a newer reconciler")
        setattr(reconciler, name, value)
    balancer_patches = {
        "address": balancer_address,
        "spoof_handshake": handshake(False),
        "control_handshake": handshake(True),
        "require_proxies_write_the_line": proxies_write_the_line,
        "backend_service": backend_service,
        "health": health,
        "health_check_requires_readiness": readiness_check,
        "capable_digests": capable_digests,
    }
    real_balancer = {name: getattr(balancer, name) for name in balancer_patches}

    log = io.StringIO()
    real = (subprocess.run, socket.socket.connect, sys.argv, urllib.request.urlopen)
    subprocess.run = run
    socket.socket.connect = lambda *args: (_ for _ in ()).throw(AssertionError("the bench opens no socket"))
    sys.argv = [str(SCRIPT), "--apply"]
    urllib.request.urlopen = urlopen
    for name, value in balancer_patches.items():
        setattr(balancer, name, value)
    clock.zero = time.monotonic()
    try:
        # Every time the reconciler counts, on the bench's clock.
        with bench_clock(reconciler, scale, deadlines), contextlib.redirect_stderr(log), \
                contextlib.redirect_stdout(log):
            try:
                code = reconciler.main()
            except SystemExit as exc:
                code = exc.code
    finally:
        subprocess.run, socket.socket.connect, sys.argv, urllib.request.urlopen = real
        for name, value in real_balancer.items():
            setattr(balancer, name, value)
    end = clock.now()

    def busiest_minute(times: list[float]) -> int:
        times = sorted(times)
        most, first = 0, 0
        for last, at in enumerate(times):
            while at - times[first] >= 60.0:
                first += 1
            most = max(most, last - first + 1)
        return most

    # No name the pass wrote holds the faulty instance where nothing verified
    # it: a derived or regional name, whose probes of it all fail or hang
    # after the first round, nor a canonical name once it has stopped, or
    # when it failed the first round too (a pass named "again"). The
    # membership records come before any read could find it gone.
    unverified = []
    if faulty is not None:
        checked = (".confidential.", ".trusted.", "nytokenexchange", "api-")
        if fault == "stopped-vm" or fault_from_start:
            checked += (reconciler.RECORD, *(record for _zone, record in reconciler.CANONICAL_MIRRORS))
        for key, record in store.items():
            if (key[1] == "A" and any(part in key[0] for part in checked)
                    and not key[0].startswith(reconciler.MEMBERSHIP_PREFIX)
                    and faulty in record.get("rrdatas", [])
                    and sorted(record.get("rrdatas", [])) != sorted(before.get(key, []))):
                unverified.append(key[0])
    derived_kept = None
    if fault == "list-timeouts":
        # Every name written from a read of who is still running: the
        # derived names, the plain NYTE name and the regional names.
        kept = (".confidential.", ".trusted.", "nytokenexchange", "api-")
        derived_kept = all(list(store.get(key, {}).get("rrdatas", [])) == before.get(key, [])
                           for key in before if key[1] == "A" and any(part in key[0] for part in kept)
                           and not key[0].startswith(reconciler.MEMBERSHIP_PREFIX))
    # A regional name the pass did not reconcile, its probes out of time,
    # keeps what it held.
    late = re.findall(r"regional (\S+): not reconciled", log.getvalue())
    # The model answers every read of the balancer's address, the run's
    # first one included: a pass that could not read it timed less than
    # the job does.
    if "address could not be read" in log.getvalue():
        unexpected.append("the balancer's address could not be read")
    regional_kept = all(list(store.get((name, "A"), {}).get("rrdatas", [])) == before.get((name, "A"), [])
                        for name in late)
    return {
        "code": code,
        # What the reconciler's alert reads: a line that starts with the
        # marker (an instance's own indented "[FAIL]" result is not one).
        "fail_lines": [line for line in log.getvalue().splitlines() if line.startswith("[FAIL] ")],
        "membership_start": phases.get("membership start"),
        "membership_end": phases.get("membership end"),
        "end": end,
        "probes": len(probes),
        "busiest_minute": max((busiest_minute(v) for v in starts.values()), default=0),
        "unexpected": sorted(set(unexpected)),
        "lease_calls": len(lease_calls),
        "lease_state": lease["payload"].get("state"),
        "unverified": unverified,
        "derived_kept": derived_kept,
        "late_regional": late,
        "regional_kept": regional_kept,
        "faulty": faulty,
        # Each A record the pass changed: (when, seconds since the latest
        # listing of the running instances began, the last word on who runs).
        "changed": changed,
        # Every A record, before the pass and after it.
        "records_before": {key[0]: sorted(value) for key, value in before.items() if key[1] == "A"},
        "records_after": {key[0]: sorted(value.get("rrdatas", [])) for key, value in store.items()
                          if key[1] == "A"},
        "fault": fault,
        "phases": phases,
        "log": log.getvalue(),
    }


def passed(result: dict) -> bool:
    """Whether a pass met everything the job holds it to (module docstring)."""
    end = result["membership_end"]
    clean = result["code"] in (0, None) and not result["fail_lines"]
    if result["fault"] != "none":
        clean = result["code"] in (0, 1, None) and all(line.startswith(PHASE_CUT_LINES)
                                                       for line in result["fail_lines"])
    return (clean and not result["unexpected"] and not result["unverified"]
            and result["derived_kept"] is not False and result["regional_kept"]
            and result["lease_calls"] >= 2
            and result["lease_state"] in {"cooldown", "failed"}
            and end is not None and end <= MEMBERSHIP_ENDS_BY
            and result["end"] <= PASS_ENDS_BY)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--script", type=Path, default=SCRIPT, help="the reconciler source to time")
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--per-region", type=int, nargs="+", default=[2, 8, 16],
                        help="instances in each of the four regions")
    parser.add_argument("--scale", type=float, default=0.2, help="real seconds per bench second")
    parser.add_argument("--mode", default="only", choices=("off", "mixed", "only"))
    parser.add_argument("--spread", default="median", choices=sorted(SPREADS))
    parser.add_argument("--fault", default="none", choices=FAULTS)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--passes", nargs="+", default=["steady", "changing"],
                        choices=("steady", "changing", "again"))
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--json", action="store_true",
                        help="one JSON object a pass instead of the table (the tests read it)")
    args = parser.parse_args()

    if not args.json:
        print(f"{args.script.name}  cpus={args.cpus}  balancer={args.mode}  spread={args.spread}  "
              f"fault={args.fault}  (membership must end by {MEMBERSHIP_ENDS_BY:.0f}, the pass by "
              f"{PASS_ENDS_BY:.0f}; job timeout {JOB_SECONDS:.0f} incl. start-up)")
        print(f"{'VMs':>4} {'pass':<9} {'memb start':>10} {'memb end':>9} {'to 120':>7} {'end':>6} "
              f"{'to 165':>7} {'start-up':>8} {'probes':>6} {'attest/min':>10}  result")
    failed = False
    for per_region in args.per_region:
        store: dict = {}
        # An untimed pass with time to spare writes every record. Then the
        # same fleet again, which finds nothing to change, and the fleet with
        # an instance of each region replaced, which changes every name.
        one_pass(args.script, rows=instances(per_region), cpus=args.cpus, scale=args.scale,
                 store=store, seed=args.seed, mode=args.mode, deadlines=10.0)
        fleets = {"steady": instances(per_region), "changing": instances(per_region, replaced=True)}
        rows = fleets["steady"]
        # In the order asked; "again" is the fleet of the pass before it.
        for label in args.passes:
            if label != "again":
                rows = fleets[label]
            result = one_pass(args.script, rows=rows, cpus=args.cpus, scale=args.scale,
                              store=store, seed=args.seed, mode=args.mode, spread=args.spread,
                              fault=args.fault, fault_from_start=label == "again")
            start, end = result["membership_start"], result["membership_end"]
            ok = passed(result)
            failed |= not ok
            if args.json:
                print(json.dumps({"vms": 4 * per_region, "pass": label, "ok": ok,
                                  **{key: value for key, value in result.items() if key != "log"}}))
                continue
            nan = float("nan")
            print(f"{4 * per_region:>4} {label:<9} "
                  f"{start if start is not None else nan:>10.1f} "
                  f"{end if end is not None else nan:>9.1f} "
                  f"{MEMBERSHIP_ENDS_BY - end if end is not None else nan:>7.1f} {result['end']:>6.1f} "
                  f"{PASS_ENDS_BY - result['end']:>7.1f} {JOB_SECONDS - result['end']:>8.1f} "
                  f"{result['probes']:>6} {result['busiest_minute']:>10}  "
                  f"{'ok' if ok else 'FAIL'} (exit {result['code'] if isinstance(result['code'], int) else 'msg'})"
                  + "".join(f"  {line[:60]}" for line in result["fail_lines"]))
            if result["unexpected"]:
                print(f"     unexpected: {result['unexpected']}")
            if result["unverified"]:
                print(f"     an unverified address was published under: {result['unverified']}")
            if result["derived_kept"] is False:
                print("     a policy name changed although its read of the running instances failed")
            if args.verbose:
                print("     " + "  ".join(f"{name} {at:.1f}" for name, at in
                                         sorted(result["phases"].items(), key=lambda item: item[1])))
                if result["changed"]:
                    print("     changed at (seconds since a listing began): " + "  ".join(
                        f"{name} {at:.1f} ({'-' if gap is None else f'{gap:.1f}'})"
                        for name, (at, gap) in sorted(result["changed"].items(), key=lambda item: item[1][0])))
                for line in result["log"].splitlines():
                    if any(word in line for word in ("failed", "could not", "leaving", "not reconciled", "[FAIL]")):
                        print(f"       | {line[:160]}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
