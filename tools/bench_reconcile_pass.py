#!/usr/bin/env python3
"""How long a reconcile pass takes, by fleet size: the real main(), fake clouds.

Runs reconcile-enclave-dns.py's own main() with every gcloud read, DNS write
and attestation probe replaced by a sleep of the length measured on the
production job, on a clock sped up by --scale. Nothing leaves the process: an
unexpected command or socket fails the run.

A probe is a verifier process: a quarter CPU-second of start-up shared with
every other probe running at that moment over --cpus CPUs, then the network
round trips (the region's measured latency less that CPU time). A region's
attestations are counted in every 60-second window, against the 300 a minute
quota every client of that region shares: one a sample, and a second for a
check through the balancer (the exporter's same-socket follow-up), which is
counted against us-east4, the job's own region. Every read and write the
reconciler bounds by a deadline is cut at it here too.

    python3 tools/bench_reconcile_pass.py --cpus 4
    git show origin/main:tools/reconcile-enclave-dns.py > "$TMPDIR/before.py"
    python3 tools/bench_reconcile_pass.py --script "$TMPDIR/before.py" --cpus 1

Times are seconds from the start of main(). The job's 180-second timeout also
counts the container's start-up before main() (measured p50 7.5, p99 27.7).
For each size an untimed pass first writes every record; then "steady" is the
same fleet again and "changing" the fleet with one instance of each region
replaced. With the balancer setting `only` (the default here) the canonical
names, the mirror and the plain NYTE name hold the balancer's address alone,
so "changing" writes the policy, membership and regional names but not
those; `--mode mixed` or `off` writes them too. A run of the three sizes
takes a few minutes; a smaller --scale is faster and adds a few seconds of
thread wake-up to every pass.

A pass is ok when main() exits 0 with no [FAIL] line and no unexpected read,
the membership step has ended by 120 seconds, and the pass ends within the
job's timeout less the p99 start-up. The bench exits 1 if any pass is not ok.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import os
import random
import socket
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
SCRIPT = TOOLS / "reconcile-enclave-dns.py"
REGIONS = ("us-central1", "europe-west4", "us-east4", "us-west1")
BALANCER_ADDRESS = "198.51.100.7"  # documentation range

# Measured on the job (us-east4, one CPU), medians, in seconds.
PROBE_LATENCY = {"us-central1": 1.45, "us-east4": 1.45, "us-west1": 1.45, "europe-west4": 2.4}
PROBE_CPU_SECONDS = 0.26
GCLOUD_READ = 0.65
INSTANCE_LIST = 3.0
DNS_WRITE = 2.3
TRUST_READ = 0.65
# The balancer's reads and handshakes; its probe through the address is a probe.
BALANCER_CHECK = 15.0
# The region a check through the balancer's address lands in: the job's.
BALANCER_REGION = "us-east4"
STARTUP_P50, STARTUP_P99 = 7.5, 27.7
JOB_SECONDS, MEMBERSHIP_ENDS_BY = 180.0, 120.0


class Clock:
    def __init__(self, scale: float) -> None:
        self.scale = scale
        self.zero = time.monotonic()

    def now(self) -> float:
        return (time.monotonic() - self.zero) / self.scale

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            time.sleep(seconds * self.scale)


class Cpus:
    """Processor sharing over `count` CPUs between the probes running now."""

    def __init__(self, count: int, clock: Clock) -> None:
        self.count = count
        self.clock = clock
        self.running = 0
        self.lock = threading.Lock()

    def probe(self, latency: float) -> None:
        with self.lock:
            self.running += 1
        try:
            work = 0.0
            last = self.clock.now()
            while work < PROBE_CPU_SECONDS:
                self.clock.sleep(0.02)
                now = self.clock.now()
                with self.lock:
                    share = min(1.0, self.count / self.running)
                work += (now - last) * share
                last = now
        finally:
            with self.lock:
                self.running -= 1
        self.clock.sleep(latency - PROBE_CPU_SECONDS)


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
                "name": f"gateway-{region}-{n}",
                "zone": f"projects/p/zones/{region}-a",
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


def one_pass(source: Path, *, rows: list[dict], cpus: int, scale: float, store: dict,
             seed: int, mode: str, deadlines: float = 1.0) -> dict:
    """One run of main() over `rows`, with the DNS records in `store`. Its
    deadlines are the job's, times `deadlines`."""
    os.environ.update({"QUILL_PUBLISH_REGIONAL": "1", "QUILL_CANONICAL_GEO": "0",
                       "QUILL_RECONCILE_LOCK_BUCKET": ""})
    reconciler = load(source)
    clock = Clock(scale)
    cpu = Cpus(cpus, clock)
    rng = random.Random(seed)
    rng_lock = threading.Lock()
    region_of = {row["networkInterfaces"][0]["accessConfigs"][0]["natIP"]: row["zone"].split("/")[-1][:-2]
                 for row in rows}
    # When each attestation was asked for, by region; and each probe of an instance.
    starts: dict[str, list[float]] = {}
    probes: list[str] = []
    starts_lock = threading.Lock()
    phases: dict[str, float] = {}
    unexpected: list[str] = []

    def deadline_left(deadline: float | None) -> float:
        """Bench seconds before `deadline` (balancer._monotonic), or forever."""
        if deadline is None:
            return float("inf")
        return (deadline - reconciler.balancer._monotonic()) / scale

    def gcloud(seconds: float) -> None:
        bounded = getattr(reconciler, "_bounded", None)
        left = bounded(10.0 * scale) / scale if bounded else 10.0
        clock.sleep(min(seconds, left))
        if seconds > left:
            raise subprocess.TimeoutExpired("gcloud", left)

    def gcloud_json(args: list[str]):
        if args[:3] == ["compute", "instances", "list"]:
            gcloud(INSTANCE_LIST)
            return rows
        gcloud(GCLOUD_READ)
        if args[:3] == ["dns", "managed-zones", "describe"]:
            return {"visibility": "public", "dnssecConfig": {"state": "off"}}
        if args[:3] != ["dns", "record-sets", "list"]:
            unexpected.append(" ".join(args[:3]))
            return []
        name = args[args.index("--name") + 1] if "--name" in args else None
        kind = args[args.index("--type") + 1] if "--type" in args else None
        return [dict(record) for (n, k), record in list(store.items())
                if (name is None or n == name) and (kind is None or k == kind)]

    def submit_dns_change(zone: str, change: dict) -> None:
        gcloud(DNS_WRITE)
        for old in change.get("deletions", []):
            store.pop((old["name"], old["type"]), None)
        for new in change.get("additions", []):
            store[(new["name"], new["type"])] = dict(new)

    def run(argv, *args, **kwargs):
        argv = list(argv)
        if any(str(part).endswith("verify-attestation.py") for part in argv):
            ip = argv[argv.index("--connect-ip") + 1]
            region = region_of.get(ip, BALANCER_REGION)
            # One attestation a sample, and the pin follow-up with the binding.
            samples = int(argv[argv.index("--samples") + 1])
            each = samples * (1 if "--no-require-exporter-binding" in argv else 2)
            with starts_lock:
                starts.setdefault(region, []).extend([clock.now()] * each)
                if ip in region_of:
                    probes.append(ip)
            with rng_lock:
                jitter = rng.uniform(0.9, 1.1)
            cpu.probe(PROBE_LATENCY[region] * jitter)
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:3] == ["gcloud", "dns", "record-sets"] and argv[3] in {"create", "update", "delete"}:
            gcloud(DNS_WRITE)
            name, kind = argv[4], argv[argv.index("--type") + 1]
            if argv[3] == "delete":
                store.pop((name, kind), None)
            else:
                store[(name, kind)] = {"name": name, "type": kind, "ttl": 60,
                                       "rrdatas": argv[argv.index("--rrdatas") + 1].split(",")}
            return subprocess.CompletedProcess(argv, 0, "", "")
        raise AssertionError(f"the bench runs no other command: {argv[:4]}")

    def evaluate_balancer(results, allowed, excludes, leaving):
        clock.sleep(BALANCER_CHECK)
        targets = tuple(inst for inst, ok in results if ok and inst["region"] not in excludes
                        and inst["name"] not in leaving)
        return reconciler.BalancerVerdict(True, (), False, False, BALANCER_ADDRESS, targets,
                                          ",".join(allowed))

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

    def read(seconds: float, value):
        def fake(*args, **kwargs):
            clock.sleep(seconds)
            return value() if callable(value) else value
        return fake

    def instances_leaving(groups: dict, *, deadline: float | None = None) -> set:
        """One read per group, each cut at `deadline` as balancer.gcloud_json cuts it."""
        for _group in groups:
            left = deadline_left(deadline)
            if left <= 0 or GCLOUD_READ > left:
                clock.sleep(max(0.0, left))
                raise reconciler.balancer.DeadlineReached("a group read reached its deadline")
            clock.sleep(GCLOUD_READ)
        return set()

    def persistent_drains() -> dict:
        gcloud(GCLOUD_READ)
        return {}

    patches = {
        "gcloud_json": gcloud_json,
        "submit_dns_change": submit_dns_change,
        "trust_digests": read(TRUST_READ, lambda: ["sha256:release"]),
        "recent_release_digests": lambda: [],
        "persistent_drains": persistent_drains,
        "observed_balancer_mode": lambda: mode,
        "evaluate_balancer": timed("balancer check", evaluate_balancer),
        "attest_fleet_with_release_fallback": timed("canonical probes", reconciler.attest_fleet_with_release_fallback),
        "reconcile_nyte": timed("NYTE", reconciler.reconcile_nyte),
        "reconcile_confidential": timed("confidential", reconciler.reconcile_confidential),
        "reconcile_trusted": timed("trusted", reconciler.reconcile_trusted),
        "reconcile_membership": timed("membership", reconciler.reconcile_membership),
        "attest_regional_instances": timed("regional probes", reconciler.attest_regional_instances),
        "GCP_ENCLAVE_REGIONS": frozenset(REGIONS),
        "GCP_ENCLAVE_PENDING_REGIONS": frozenset(),
        "RECONCILE_LOCK_BUCKET": "",
        "CANONICAL_GEO": False,
        "PUBLISH_REGIONAL": True,
        "MEMBERSHIP_PHASE_SECONDS": reconciler.MEMBERSHIP_PHASE_SECONDS * scale * deadlines,
        "MEMBERSHIP_RESERVED_SECONDS": reconciler.MEMBERSHIP_RESERVED_SECONDS * scale,
        "RECONCILE_JOB_SECONDS": reconciler.RECONCILE_JOB_SECONDS * scale * deadlines,
    }
    if hasattr(reconciler, "ProbeLimiter"):
        patches["PROBE_REGION_PER_MINUTE"] = reconciler.PROBE_REGION_PER_MINUTE / scale
        patches["PROBE_IN_FLIGHT"] = max(4, min(32, 8 * cpus))
    for name, value in patches.items():
        if not hasattr(reconciler, name):
            raise SystemExit(f"{source} has no {name}; the bench needs a newer reconciler")
        setattr(reconciler, name, value)

    log = io.StringIO()
    real_run, real_connect, real_argv = subprocess.run, socket.socket.connect, sys.argv
    # The groups' reads, the pass's and the membership's alike (the real
    # leaving_instances and membership_leaving call it).
    real_leaving = reconciler.balancer.instances_leaving
    subprocess.run = run
    socket.socket.connect = lambda *args: (_ for _ in ()).throw(AssertionError("the bench opens no socket"))
    sys.argv = [str(SCRIPT), "--apply"]
    reconciler.balancer.instances_leaving = instances_leaving
    clock.zero = time.monotonic()
    try:
        with contextlib.redirect_stderr(log), contextlib.redirect_stdout(log):
            try:
                code = reconciler.main()
            except SystemExit as exc:
                code = exc.code
    finally:
        subprocess.run, socket.socket.connect, sys.argv = real_run, real_connect, real_argv
        reconciler.balancer.instances_leaving = real_leaving
    end = clock.now()

    def busiest_minute(times: list[float]) -> int:
        times = sorted(times)
        most, first = 0, 0
        for last, at in enumerate(times):
            while at - times[first] >= 60.0:
                first += 1
            most = max(most, last - first + 1)
        return most

    return {
        "code": code,
        "fail_lines": [line for line in log.getvalue().splitlines() if "[FAIL]" in line],
        "membership_start": phases.get("membership start"),
        "membership_end": phases.get("membership end"),
        "end": end,
        "probes": len(probes),
        "busiest_minute": max((busiest_minute(v) for v in starts.values()), default=0),
        "unexpected": sorted(set(unexpected)),
        "phases": phases,
        "log": log.getvalue(),
    }


def passed(result: dict) -> bool:
    """Whether a pass met everything the job holds it to (module docstring)."""
    end = result["membership_end"]
    return (result["code"] in (0, None) and not result["fail_lines"] and not result["unexpected"]
            and end is not None and end <= MEMBERSHIP_ENDS_BY
            and result["end"] + STARTUP_P99 <= JOB_SECONDS)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--script", type=Path, default=SCRIPT, help="the reconciler source to time")
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--per-region", type=int, nargs="+", default=[2, 8, 16],
                        help="instances in each of the four regions")
    parser.add_argument("--scale", type=float, default=0.2, help="real seconds per bench second")
    parser.add_argument("--mode", default="only", choices=("off", "mixed", "only"))
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    print(f"{args.script.name}  cpus={args.cpus}  balancer={args.mode}  "
          f"(membership must end by {MEMBERSHIP_ENDS_BY:.0f}; job timeout {JOB_SECONDS:.0f} incl. start-up)")
    print(f"{'VMs':>4} {'pass':<9} {'memb start':>10} {'memb end':>9} {'end':>6} "
          f"{'+p50 start':>10} {'+p99 start':>10} {'probes':>6} {'attest/min':>10}  result")
    failed = False
    for per_region in args.per_region:
        store: dict = {}
        # An untimed pass with time to spare writes every record. Then the
        # same fleet again, which finds nothing to change, and the fleet with
        # an instance of each region replaced, which changes every name.
        one_pass(args.script, rows=instances(per_region), cpus=args.cpus, scale=args.scale,
                 store=store, seed=args.seed, mode=args.mode, deadlines=10.0)
        for label, rows in (("steady", instances(per_region)),
                            ("changing", instances(per_region, replaced=True))):
            result = one_pass(args.script, rows=rows, cpus=args.cpus, scale=args.scale,
                              store=store, seed=args.seed, mode=args.mode)
            start, end = result["membership_start"], result["membership_end"]
            ok = passed(result)
            failed |= not ok
            print(f"{4 * per_region:>4} {label:<9} "
                  f"{start if start is not None else float('nan'):>10.1f} "
                  f"{end if end is not None else float('nan'):>9.1f} {result['end']:>6.1f} "
                  f"{result['end'] + STARTUP_P50:>10.1f} {result['end'] + STARTUP_P99:>10.1f} "
                  f"{result['probes']:>6} {result['busiest_minute']:>10}  "
                  f"{'ok' if ok else 'FAIL'}"
                  + (f"  {result['fail_lines'][0][:90]}" if result["fail_lines"] else ""))
            if result["unexpected"]:
                print(f"     unexpected reads: {result['unexpected']}")
            if args.verbose:
                print("     " + "  ".join(f"{name} {at:.1f}" for name, at in
                                         sorted(result["phases"].items(), key=lambda item: item[1])))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
