#!/usr/bin/env python3
"""Control-plane health + DNS reconciler for the attested enclave fleet.

Why this exists
---------------
The enclave terminates TLS *inside* the Confidential VM so the attestation
document binds to the live cert. Nothing that ends TLS may stand in front of
it, and no cloud health check can say what an instance IS: only attestation
can. Confidential-VM capacity is also chronically scarce, so a design that
assumes instant instance replacement is wrong.

So the control plane decides membership: this reconciler probes every enclave
instance with the REAL signal (a full attestation verification over its
serving TLS socket) and publishes only the healthy instances into a low-TTL
DNS record. Clients hit `api.quillrouter.com`, get healthy IPs, and connect
directly to an enclave (TLS terminates in-enclave, attestation intact). A
dead/unhealthy instance is dropped from DNS within a reconcile cycle + TTL;
the MIG recreates dead VMs; other regions keep serving.

The gateway load balancer
-------------------------
A Google Cloud proxy Network Load Balancer also stands in front of the four
gateway groups (quill-router infra/gateway_lb.tf and
docs/design/gateway-load-balancer.md). It relays TCP and holds no key: TLS
still ends in the workload. Whether its address is published is this
reconciler's setting, carried in the persistent drain record:

  off    (the default, and what a missing record means) this reconciler takes
         no balancer branch at all: no probe, the records of the paragraphs
         above, save the reads that finish the way back (next paragraph). It
         reads two things beside them: the balancer's address, at the start
         of the run and only so that nothing it prints names it
         (read_balancer_address: a record can still hold it after the way
         back), and which instances the members' groups are deleting or
         abandoning, for the membership records alone (reconcile_membership).
  mixed  the balancer's address beside the attested instance addresses.
  only   the balancer's address alone.

`mixed` and `only` apply to the canonical name and the names derived from it;
per-region names and policy names (confidential, trusted, NYTE confidential)
always keep instance addresses, and so do the Route 53 backup names
(tools/sync-route53-api-aliases.py). Each pass hands the copy after it what
it published, under the drains it published it under, and with the setting
on the attested membership that takes the place of a record that is the
balancer's address alone (_hand_over, balancer.write_membership). Below the floor, `mixed`
and `off` take the balancer's address out of a last-good canonical record
that holds instances beside it; a record that is the balancer's address
alone is kept under `only`, kept as an error under `mixed`, and under `off`
replaced by the instances that attest in the pass, even one, or kept as an
error if there are none (canonical_below_the_floor). Until no canonical
record holds the address, `off` still keeps the drains in the balancer
(balancer_engaged). The balancer's address is published under a
name only in a pass that verified it (evaluate_balancer and BalancerPublisher
below); any failure publishes instance addresses, exactly as `off` would,
less what the next sentence leaves out. With the setting on, an instance its
group is deleting or abandoning is left out of every name, and an instance
the balancer reports not healthy is judged only if it attested
(evaluate_balancer, P4). Setting, drains and the way back:
docs/runbooks/gateway-balancer.md.

It is intentionally NOT in the serving path: if this reconciler stops, DNS
freezes membership at the last-good set. In GEO mode Cloud DNS independently
checks TCP liveness and fails over between the admitted locations.

DEFERRED (review 2026-06-21): the v5 source tidy-ups live here, but the
DEPLOYED reconciler image is still v4 — behavior is unchanged by the tidy-ups,
so the image rebuild was skipped. Source thus runs ahead of the running image
until the next *functional* reconciler change triggers a rebuild.

Run
---
  # read-only: show what DNS *would* become
  uv run --script tools/reconcile-enclave-dns.py --dry-run
  # actually reconcile the record
  uv run --script tools/reconcile-enclave-dns.py --apply

Health signal = tools/verify-attestation.py --connect-ip <IP> against the
canonical hostname, requiring the trust-page image digest, cert-binding, and
dbgstat disabled. An instance is healthy only if it passes.
"""
# /// script
# requires-python = ">=3.11"
# ///
from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import functools
import hashlib
import http.client
import json
import math
import os
import queue
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Callable, Iterable, Iterator, NamedTuple, NoReturn, TypeVar

import gcp_gateway_balancer as balancer
from cloud_dns_records import identity, listed_record, members, record_ips, unique
from dns_geo_health import verify_health_check

GCP_ENCLAVE_INVENTORY = Path(__file__).with_name("gcp-enclave-migs.txt")
# Regions that are being bootstrapped (docs/runbooks/README.md, "Adding a
# gateway region"). The first-time-region design needs this reconciler to know
# such a region from its first rollout: it holds the cold CNAME while the
# rollout drain is set, promotes it only when the workflow says the direct
# canary passed, and afterwards keeps api-<region> equal to the attested VMs.
# Left out, the regional name would sit on the one bootstrap IP for ever, and a
# re-roll would leave it on a deleted VM.
GCP_ENCLAVE_PENDING_INVENTORY = Path(__file__).with_name(
    "gcp-enclave-migs-pending.txt"
)


def _inventory_entries(path: Path) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        region, separator, mig = line.partition(":")
        if not separator or not region or not mig:
            raise ValueError(f"invalid GCP enclave inventory entry: {line!r}")
        entries.append((region, mig))
    return entries


def _inventory_regions(path: Path) -> list[str]:
    return [region for region, _mig in _inventory_entries(path)]


def gcp_enclave_groups() -> dict[str, str]:
    """region -> managed instance group, for every region either inventory lists."""
    entries = _inventory_entries(GCP_ENCLAVE_INVENTORY)
    if GCP_ENCLAVE_PENDING_INVENTORY.exists():
        entries += _inventory_entries(GCP_ENCLAVE_PENDING_INVENTORY)
    return dict(entries)


def gcp_enclave_regions() -> frozenset[str]:
    """Return regions allowed to contribute to canonical or regional DNS."""
    regions = _inventory_regions(GCP_ENCLAVE_INVENTORY)
    if not regions or len(regions) != len(set(regions)):
        raise ValueError("GCP enclave inventory must contain unique regions")
    return frozenset(regions)


def gcp_enclave_pending_regions(serving: frozenset[str]) -> frozenset[str]:
    """Return regions that get a regional record but never canonical traffic."""
    # No file means no pending regions: an image or checkout from before the
    # file existed must behave exactly as it did then.
    if not GCP_ENCLAVE_PENDING_INVENTORY.exists():
        return frozenset()
    regions = _inventory_regions(GCP_ENCLAVE_PENDING_INVENTORY)
    if len(regions) != len(set(regions)):
        raise ValueError("pending GCP enclave inventory must contain unique regions")
    # "Serves canonical traffic" and "must never serve it" cannot both hold, and
    # guessing which one was meant is how an unverified region gets traffic.
    both = sorted(serving.intersection(regions))
    if both:
        raise ValueError(
            f"GCP enclave region(s) listed as both serving and pending: {both}"
        )
    return frozenset(regions)


GCP_ENCLAVE_REGIONS = gcp_enclave_regions()
GCP_ENCLAVE_PENDING_REGIONS = gcp_enclave_pending_regions(GCP_ENCLAVE_REGIONS)


def known_enclave_regions() -> frozenset[str]:
    """Regions whose instances are attested and whose regional name is published."""
    return GCP_ENCLAVE_REGIONS | GCP_ENCLAVE_PENDING_REGIONS


def canonical_excluded_regions() -> set[str]:
    """Regions kept out of the canonical answer whatever their health.

    A pending region joins QUILL_EXCLUDE_CANONICAL_REGIONS here, at the one
    place the canonical set is filtered, so it cannot be re-admitted by leaving
    that variable unset. Promotion into the main inventory is the only way in.
    """
    return EXCLUDE_CANONICAL_REGIONS | GCP_ENCLAVE_PENDING_REGIONS


_Number = TypeVar("_Number", int, float)


def _setting(name: str, default: str, kind: type[_Number]) -> _Number:
    """The environment's `name` as `kind`, int or float, or `default`.

    Refused naming the setting alone: the value could be anything, an
    address included, and this runs at import, before main() redacts what is
    raised. The refusal is raised out of the handler, so nothing is chained
    to it either.
    """
    text = os.environ.get(name, default)
    try:
        return kind(text)
    except ValueError:
        pass
    raise ValueError(f"{name} must be {'an integer' if kind is int else 'a number'}")


PROJECT = os.environ.get("QUILL_PROJECT", "quill-cloud-proxy")
DNS_ZONE = os.environ.get("QUILL_DNS_ZONE", "quillrouter-com")
API_HOST = os.environ.get("QUILL_API_HOST", "api.quillrouter.com")
RECORD = API_HOST.rstrip(".") + "."
TTL = _setting("QUILL_DNS_TTL", "60", int)
# Independent of the enclave/billing rollout. All writers must use the same
# value; unset/0 preserves the existing flat canonical answer.
CANONICAL_GEO = os.environ.get("QUILL_CANONICAL_GEO", "0") == "1"
GEO_HEALTH_CHECK = os.environ.get("QUILL_GEO_HEALTH_CHECK", "").strip()
GCLOUD_ATTEMPTS = _setting("QUILL_GCLOUD_ATTEMPTS", "3", int)
GCLOUD_TIMEOUT_SECONDS = _setting("QUILL_GCLOUD_TIMEOUT_SECONDS", "10", float)
# The wait before a gcloud read's first retry; it doubles at each retry after.
GCLOUD_RETRY_SECONDS = 0.5
# One budget across trust list opens, including both waits.
TRUST_OPEN_SECONDS = 10.0
TRUST_RETRY_SECONDS = 1.0
# How many attestations a probe asks for. Raising it needs
# PROBE_REGION_PER_MINUTE, below, lowered to match: what that leaves of the
# quota is worked out at one.
ATTESTATION_SAMPLES = _setting("QUILL_ATTESTATION_SAMPLES", "1", int)
ATTESTATION_TIMEOUT_SECONDS = _setting("QUILL_ATTESTATION_TIMEOUT_SECONDS", "30", float)
# How fast one pass may ask one region's instances for attestations
# (ProbeLimiter). Every attestation makes the instance mint a token, which
# costs its region one CreateChallenge and one VerifyConfidentialSpace call,
# against a quota of 300 a minute per region that every client's attestation
# shares. The figures here hold at the default of one sample, where a probe
# is one attestation. Two passes can overlap (this job and the five-minute
# workflow, or a rollout's), and two at 90 leave 120 a minute to everything
# else, less the checks through the balancer, which are not paced here: at
# most two a pass, each two attestations a sample (the same-socket
# follow-up), in the region the balancer sends the job to. More samples
# (ATTESTATION_SAMPLES) need this lowered to match: what is paced here stays
# at the rate, and those checks multiply. A pass makes 13 probes per instance
# (canonical, NYTE 2, confidential 4, trusted 5, regional 1), so at 8
# instances a region one pass needs 104 starts there, which this spreads
# over about 70 seconds. A rate, not a count of probes in flight: a region's
# probes get faster and slower, and a cap on how many are in flight lets the
# rate climb with them. Raise it with the quota.
PROBE_REGION_PER_MINUTE = _setting("QUILL_PROBE_REGION_PER_MINUTE", "90", float)


def _default_probes_in_flight() -> int:
    """Eight verifier processes per CPU, at most 32: what CPU and memory allow.

    Each probe is a Python process of its own, about a quarter of a CPU-second
    and some 30 MB, most of its two seconds spent waiting on the network.
    """
    try:
        cpus = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        cpus = os.cpu_count() or 1
    return max(4, min(32, 8 * cpus))


PROBE_IN_FLIGHT = _setting("QUILL_PROBE_IN_FLIGHT", "0", int) or _default_probes_in_flight()


class ProbesClosed(Exception):
    """The run that owned these probes is over; a probe not yet started never starts."""


class ProbesHalted(Exception):
    """An instance's probes started ahead were stopped before this one began."""


class ProbeLimiter:
    """When an attestation probe may start: every verifier attest() runs passes here.

    Three rules, all of them only delays:
      * one probe at a time per address. The instance's launcher mints one
        token at a time behind a short queue that clients share; this is what
        the pools did per tier, now held across tiers and the balancer's checks.
      * `per_minute` attestations a minute per region, spaced evenly
        (PROBE_REGION_PER_MINUTE): the region's attestation quota. A probe
        that asks for `cost` attestations (the verifier's samples) holds the
        region's next start back `cost` spacings, so any 60 s hold at most
        one probe more than `per_minute / cost`. A region starts its probes
        in the order they were asked, so that a probe asked as another ends
        cannot go ahead of one already waiting, and no instance is left with
        a run of its probes after the others.
      * at most `in_flight` probes at once in all (PROBE_IN_FLIGHT): CPU and memory.
    An address whose region is not registered (the balancer's own, or any
    call outside a pass) has the first rule only: a pass checks through the
    balancer at most twice (the canonical name, and the plain NYTE name),
    and the steps after them wait on them. At the default of one sample each
    check is two attestations (the verifier's same-socket follow-up), four a
    pass; more samples multiply them, and need PROBE_REGION_PER_MINUTE
    lowered to match. What a probe checks, and its timeout, which starts
    once it does, are the verifier's.
    """

    def __init__(self, per_minute: float | None = None, in_flight: int | None = None) -> None:
        per_minute = PROBE_REGION_PER_MINUTE if per_minute is None else per_minute
        in_flight = PROBE_IN_FLIGHT if in_flight is None else in_flight
        if not math.isfinite(per_minute) or per_minute <= 0 or in_flight < 1:
            raise ValueError("probe limits must be positive and finite")
        self.spacing = 60.0 / per_minute
        self.in_flight = in_flight
        self._condition = threading.Condition()
        self._regions: dict[str, str] = {}
        self._busy: set[str] = set()
        self._running = 0
        self._next_start: dict[str, float] = {}
        # Probes still waiting, by ticket, in the order they were asked.
        self._waiting: dict[int, str] = {}
        self._tickets = 0
        self._closed = False
        # Addresses whose probe ran to the verifier's own timeout this run (attest).
        self._timed_out: set[str] = set()

    def register(self, instances: list[dict]) -> None:
        """Know each instance's region by its address (discover_instances)."""
        with self._condition:
            self._regions = {inst["ip"]: inst["region"] for inst in instances
                             if inst.get("ip") and inst.get("region")}

    def close(self) -> None:
        """Start nothing more: a probe still waiting raises ProbesClosed."""
        with self._condition:
            self._closed = True
            self._condition.notify_all()

    @property
    def closed(self) -> bool:
        with self._condition:
            return self._closed

    def wake(self) -> None:
        """Have every waiting probe ask again whether it may start: one whose
        `halted` now says so leaves the queue (slot)."""
        with self._condition:
            self._condition.notify_all()

    def timed_out(self, ip: str) -> None:
        """Note that a probe of `ip` ran to the verifier's own timeout."""
        with self._condition:
            self._timed_out.add(ip)

    def ran_to_timeout(self) -> frozenset[str]:
        """The addresses timed_out() has noted this run."""
        with self._condition:
            return frozenset(self._timed_out)

    def _behind(self, ticket: int, region: str) -> bool:
        """Whether a probe of `region` asked before `ticket` could start; it goes first."""
        for earlier, ip in self._waiting.items():
            if earlier >= ticket:
                return False
            if ip not in self._busy and self._regions.get(ip) == region:
                return True
        return False

    @contextlib.contextmanager
    def slot(self, ip: str, cost: int = 1, deadline: float | None = None,
             halted: Callable[[], bool] | None = None) -> Iterator[None]:
        """Hold a start for `ip`; raises DeadlineExceeded if none comes by
        `deadline` (balancer._monotonic), when one is given, and
        ProbesHalted once `halted` says so (asked whenever the probe could
        start, and again right before it does: the caller wakes it, wake())."""
        if cost < 1:
            raise ValueError("a probe costs at least one attestation")
        with self._condition:
            region = self._regions.get(ip)
            self._tickets += 1
            ticket = self._tickets
            self._waiting[ticket] = ip
            try:
                while True:
                    if self._closed:
                        raise ProbesClosed(ip)
                    if halted is not None and halted():
                        # Those behind it in its region may go now.
                        self._condition.notify_all()
                        raise ProbesHalted(ip)
                    left = None if deadline is None else deadline - balancer._monotonic()
                    if left is not None and left <= 0:
                        # Those behind it in its region may go now.
                        self._condition.notify_all()
                        raise _deadline_reached()
                    now = time.monotonic()
                    wait: float | None = None
                    if ip in self._busy or (region is not None and (
                            self._running >= self.in_flight or self._behind(ticket, region))):
                        wait = None
                    elif region is not None and now < self._next_start.get(region, now):
                        wait = self._next_start[region] - now
                    else:
                        break
                    if left is not None:
                        wait = left if wait is None else min(wait, left)
                    self._condition.wait(wait)
            finally:
                del self._waiting[ticket]
            self._busy.add(ip)
            self._running += 1
            if region is not None:
                self._next_start[region] = now + self.spacing * cost
                # The region's next probe in line no longer waits behind this one.
                self._condition.notify_all()
        try:
            yield
        finally:
            with self._condition:
                self._busy.discard(ip)
                self._running -= 1
                self._condition.notify_all()


# The limiter attest() asks. main() gives each run its own and closes it on
# the way out, so that no probe a run left queued starts after it.
_PROBES = ProbeLimiter()
# What a run started in the background (the certificate delegations, the
# probes started ahead and the balancer's check), each with whether its work
# is finished if it has not begun; main() cancels the rest of what has not
# begun and waits for what has on the way out (_end_run), which takes them
# off this list first.
_RUN_EXECUTORS: list[tuple[concurrent.futures.ThreadPoolExecutor, bool]] = []


def _background(name: str, workers: int = 1, *, finish: bool = False) -> concurrent.futures.ThreadPoolExecutor:
    """Workers for what a run starts in the background, until main() ends the
    run. `finish`: what they were given is finished then, begun or not."""
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix=name)
    _RUN_EXECUTORS.append((executor, finish))
    return executor


def _probe_threads(count: int) -> int:
    """Threads for a pool of `count` probe tasks; ProbeLimiter decides how many run."""
    return max(1, min(count, 128))


RECONCILE_LOCK_BUCKET = os.environ.get("QUILL_RECONCILE_LOCK_BUCKET", "").strip()
RECONCILE_LOCK_OBJECT = os.environ.get(
    "QUILL_RECONCILE_LOCK_OBJECT",
    "enclave-dns-reconciler/singleflight.json",
).strip()
RECONCILE_LOCK_LEASE_SECONDS = _setting("QUILL_RECONCILE_LOCK_LEASE_SECONDS", "240", float)
RECONCILE_MIN_INTERVAL_SECONDS = _setting("QUILL_RECONCILE_MIN_INTERVAL_SECONDS", "90", float)
RECONCILE_FAILURE_COOLDOWN_SECONDS = _setting("QUILL_RECONCILE_FAILURE_COOLDOWN_SECONDS", "30", float)
_METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/"
    "service-accounts/default/token"
)
_STORAGE_API = "https://storage.googleapis.com/storage/v1"
_STORAGE_UPLOAD_API = "https://storage.googleapis.com/upload/storage/v1"


class ReconcileLease(NamedTuple):
    owner: str
    generation: int
    acquired_at: float


def parse_canonical_mirrors(value: str) -> list[tuple[str, str]]:
    """Parse `zone:record` mirrors that must match canonical membership."""
    mirrors: list[tuple[str, str]] = []
    for raw_entry in value.split(","):
        entry = raw_entry.strip()
        if not entry:
            continue
        zone, separator, record = entry.partition(":")
        zone = zone.strip()
        record = record.strip().rstrip(".") + "."
        if not separator or not zone or record == ".":
            raise ValueError(
                "QUILL_CANONICAL_DNS_MIRRORS entries must be zone:record"
            )
        mirrors.append((zone, record))
    return mirrors


def default_canonical_mirrors(api_host: str) -> str:
    """Keep the canonical and permanent compatibility names symmetric."""
    if api_host == "api.trustedrouter.com":
        return "quillrouter-com:api.quillrouter.com."
    if api_host == "api.quillrouter.com":
        return "trustedrouter-com:api.trustedrouter.com."
    return ""


# api.quillrouter.com is a published permanent compatibility hostname. Every
# attested membership update, including rollout drains, must update it from the
# exact same healthy set as api.trustedrouter.com. The mapping is symmetric so
# either historical reconciler configuration self-heals both names. Regional or
# non-canonical invocations do not gain side effects.
CANONICAL_MIRRORS = parse_canonical_mirrors(
    os.environ.get(
        "QUILL_CANONICAL_DNS_MIRRORS",
        default_canonical_mirrors(API_HOST),
    )
)
TRUST_DIGEST_URL = os.environ.get(
    "QUILL_TRUST_DIGEST_URL",
    "https://trust.trustedrouter.com/accepted-image-digests-gcp.txt",
)
# Network tag every enclave instance carries (MIG + standalone). Discovery is
# attestation-gated, so a tagged-but-wrong instance is simply excluded.
ENCLAVE_TAG = os.environ.get("QUILL_ENCLAVE_TAG", "quill-enclave")
# Never let DNS drop below this many healthy backends. If a reconcile finds
# fewer (e.g. a probe-side network blip), it refuses to shrink the record —
# stale-but-serving beats blanking the API.
MIN_HEALTHY = _setting("QUILL_MIN_HEALTHY", "2", int)
# Per-REGION floor for the region-pinned retry hostnames. Each region has only 2
# VMs, so the canonical floor of 2 is wrong here (a region at 1 healthy should
# publish that 1, not freeze on a dead pair). Default 1 = publish whatever is
# healthy, never blank (0 healthy is skipped). Raise it to refuse shrinking a
# regional record below N.
MIN_HEALTHY_REGIONAL = _setting("QUILL_MIN_HEALTHY_REGIONAL", "1", int)
VERIFIER = Path(__file__).parent / "verify-attestation.py"
# Artifact Registry repo holding the enclave image. The reconciler also accepts
# a short window of recent gcp-release-* digests from here. That covers both
# normal rolling deploy overlap and the recovery case where trust artifacts were
# published for a release whose rollout later failed, leaving the fleet on the
# prior still-good digest.
AR_IMAGE = os.environ.get(
    "QUILL_AR_IMAGE",
    "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi",
)
ACCEPT_RECENT_RELEASE_DIGESTS = _setting("QUILL_ACCEPT_RECENT_RELEASE_DIGESTS", "4", int)
# Per-region retry hostnames. Each enclave only whitelists its OWN region's
# regional SNI (a us VM rejects api-us-east4.* with a TLS alert), so these MUST
# resolve to ONLY that region's VMs — not the canonical all-region set. When
# enabled, the reconciler also publishes api-<gcp-region>.<suffix> A = that
# region's healthy IPs. Suffix is quillrouter.com because that is the name baked
# into each enclave's autocert HostWhitelist (QUILL_API_HOST); trustedrouter
# regional names would need an enclave whitelist change first.
PUBLISH_REGIONAL = os.environ.get("QUILL_PUBLISH_REGIONAL", "0") == "1"
REGIONAL_ZONE = os.environ.get("QUILL_REGIONAL_ZONE", "quillrouter-com")
REGIONAL_SUFFIX = os.environ.get("QUILL_REGIONAL_SUFFIX", "quillrouter.com")
EXCLUDE_CANONICAL_REGIONS = {
    r.strip()
    for r in os.environ.get("QUILL_EXCLUDE_CANONICAL_REGIONS", "").split(",")
    if r.strip()
}
# A newly promoted region can begin life as a cold-region CNAME to the
# canonical API. During that region's first rollout, keep the CNAME in place
# while the canonical rollout drain is set. The deploy workflow performs a
# direct, per-instance attestation + inference canary first, then explicitly
# allows the atomic CNAME -> A promotion while the region remains excluded
# from canonical traffic.
ALLOW_DRAINED_REGIONAL_PROMOTION_REGIONS = {
    r.strip()
    for r in os.environ.get(
        "QUILL_ALLOW_DRAINED_REGIONAL_PROMOTION_REGIONS", ""
    ).split(",")
    if r.strip()
}
# A persistent canonical drain is shared by the deploy workflow and scheduled
# Cloud Run reconciler. Without it, a scheduler tick can re-add a region that a
# canary rollout deliberately removed from canonical DNS. The TXT record lives
# in the same managed zone and uses the same DNS-admin permission as A-record
# reconciliation, avoiding another state service in this trust-critical path.
DRAIN_RECORD = os.environ.get(
    "QUILL_DRAIN_RECORD",
    f"_rollout-drain.{API_HOST.rstrip('.')}.",
)
DRAIN_TTL = _setting("QUILL_DRAIN_TTL", "30", int)
# The drain record's grammar is the balancer module's (state_drains), so
# that every tool reads the record by one rule.
_REGION_RE = balancer.REGION_RE
_DRAIN_VERSION = "v2"
_LEGACY_DRAIN_VERSION = balancer.LEGACY_DRAIN_VERSION
_DRAIN_ORIGIN_RE = balancer.DRAIN_ORIGIN_RE
# The drain record also carries the balancer setting (module docstring). `off`
# is the payload above, byte for byte; `mixed` and `only` are written as
# `v3;balancer=<mode>;<region>=<origin>;...` (gcp_gateway_balancer.py
# split_state_payload). Code from before `v3` refuses such a record, so a
# writer that does not know the balancer writes nothing, and tooling that does
# not know capacity drains rolls nothing, while the balancer is published.
BALANCER_MODES = balancer.MODES
# After a drain takes a region's backend to capacity 0, how long before the
# drain is recorded and the roll may go on: time for the balancer to stop
# handing that region new connections. Measured on 2026-12-04: new
# connections stopped within 69 s of the write beginning, the write itself
# taking 38 s (docs/runbooks/gateway-balancer.md).
BALANCER_DRAIN_SETTLE_SECONDS = _setting("QUILL_BALANCER_DRAIN_SETTLE_SECONDS", "90", float)
# Exit status of a pass that found the balancer taking a caller's own PROXY
# line for its own. Distinct so a job log and a rollout step show it apart.
BALANCER_EMERGENCY_STATUS = 3
# Exit status of a pass whose one failure is the gateway membership records
# (reconcile_membership): every name customers resolve was reconciled, so a
# caller copies the records to the backup domains as after a pass that
# succeeded, and then goes on with a warning: a rollout, a recovery, the
# five-minute workflow, an operator's change. The mode workflow entering
# `only` alone fails with it (tools/enclave-rollout-drain-lib.sh,
# RECONCILE_MEMBERSHIP_FAILED_STATUS, and its --fail-on-membership); the
# scheduled job's run fails with it, beside its `[FAIL]` line.
MEMBERSHIP_FAILED_STATUS = 4
# The balancer's address, read at the start of every run in every setting
# (read_balancer_address); log() and the top-level error path replace it in
# everything they print. With `off` too: the first pass after the way back
# replaces, and prints, records that a pass under `mixed` or `only` left
# holding it.
_BALANCER_ADDRESS: str | None = None
# The time to live that marks a canonical record (or a mirror) the floor
# fallback of the setting `off` published: the instances that attested then,
# in place of a record that was the balancer's address alone
# (canonical_below_the_floor). A later pass below the floor under `off`
# replaces it with the instances that attest then; the first pass above the
# floor republishes it at TTL, and with that it is an ordinary record again
# (reconcile_dns_record). Carried by the record itself, in the same write, so
# no other record has to agree with it.
FLOOR_FALLBACK_TTL = TTL - 1 if TTL > 1 else 2
# What this pass published, or found already published, in each record it
# reconciled: (zone, record) -> addresses, under the drains it pinned. Handed
# to the Route 53 copy (_hand_over), which copies from a source record only
# what this pass published in it.
_PUBLISHED: dict[tuple[str, str], list[str]] = {}


def _published(zone: str, record: str, ips: list[str]) -> None:
    _PUBLISHED[(zone, record)] = sorted(set(ips))


def _hand_over(addresses: list[str] | None, drained: dict[str, str], *, mode: str, drains_moved: bool) -> None:
    """Hand the Route 53 copy what this pass published (balancer.write_membership),
    and the setting it ran under.

    Nothing after the drains changed under the pass: what it published was
    computed under drains that are no longer the drains. A write that fails
    is an error and fails nothing: DNS is reconciled, and the copy then
    finds nothing and copies nothing.
    """
    try:
        if drains_moved:
            balancer.clear_membership()
        else:
            balancer.write_membership(addresses, drained, mode=mode, published=_PUBLISHED)
    except OSError as exc:
        _error(f"reconcile: nothing was handed to the Route 53 copy ({type(exc).__name__}); every "
               "backup name keeps what it has")
# Set until this run has read it, and when it could not. Any address could
# then be the balancer's, so none is printed (_redacted), and a record's
# addresses are printed as a count (_shown). Unknown is the state a run starts
# in (main), and the state during the read: what is printed before the read
# (the lease) or raised while it is under way (a cancellation between two
# attempts, raised while a failed one that quotes the address is handled) is
# redacted as if it could not be read.
_BALANCER_ADDRESS_UNREAD = True
# Every dotted IPv4 address, whatever digits or dots it is glued to.
_IPV4_RUN = re.compile(r"[0-9]+(?:\.[0-9]+){3,}")


def _redacted(text: str) -> str:
    if _BALANCER_ADDRESS:
        return balancer.redact(text, _BALANCER_ADDRESS)
    if _BALANCER_ADDRESS_UNREAD:
        return _IPV4_RUN.sub("<address>", text)
    return text


def _shown(ips: list[str]) -> str:
    """A record's addresses as they may be printed: their count while the
    balancer's address is unknown, since any of them could be it."""
    if _BALANCER_ADDRESS is None and _BALANCER_ADDRESS_UNREAD:
        return f"<{len(ips)} address(es)>"
    return str(ips)


# The start of the run's read: one attempt, bounded, since nothing waits on
# it but what the run prints. A pass that may publish the address reads it
# again, with the full retries, only if this read failed (evaluate_balancer).
REDACTION_READ_SECONDS = 10.0


def _text(exc: BaseException) -> str:
    """str(exc), or the name of its kind if its own __str__ fails."""
    try:
        return str(exc)
    except Exception:  # noqa: BLE001 - any failure of a __str__ no one wrote here
        return type(exc).__name__


def read_balancer_address() -> None:
    """Read the balancer's address, for redaction only, before a run prints anything.

    Never refuses: an address that cannot be read, for any reason, keeps no
    run from going on, the way back (`off`) least of all; it only makes what
    the run prints say less (_redacted, _shown). One attempt, within
    REDACTION_READ_SECONDS: an emergency `off` does not wait out the retries.
    """
    global _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD
    # Unknown while it is read: a failure raised during the read is redacted
    # as if it could not be read.
    _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD = None, True
    try:
        address = balancer.address(
            attempts=1, deadline=balancer._monotonic() + REDACTION_READ_SECONDS,
        )
    except Exception as exc:  # noqa: BLE001 - never refuses a run
        log(f"reconcile: the balancer's address could not be read ({_text(exc)}); "
            "no address is printed while it is unknown")
        return
    _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD = address, False


def log(msg: str) -> None:
    # In one write: print() makes a second one for the newline, and another
    # thread's line could come between the two.
    sys.stderr.write(_redacted(msg) + "\n")
    sys.stderr.flush()


def _storage_access_token() -> str:
    request = urllib.request.Request(
        _METADATA_TOKEN_URL,
        headers={"Metadata-Flavor": "Google"},
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        payload = json.loads(response.read())
    token = payload.get("access_token")
    if not isinstance(token, str) or not token:
        raise RuntimeError("metadata server returned no storage access token")
    return token


def _storage_request(
    url: str,
    *,
    token: str,
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[int, bytes]:
    headers = {"Authorization": f"Bearer {token}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        url,
        data=body,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return int(response.status), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _lock_object_url(*, media: bool = False, generation: int | None = None) -> str:
    bucket = urllib.parse.quote(RECONCILE_LOCK_BUCKET, safe="")
    name = urllib.parse.quote(RECONCILE_LOCK_OBJECT, safe="")
    query: dict[str, str] = {}
    if media:
        query["alt"] = "media"
    if generation is not None:
        query["generation"] = str(generation)
    suffix = "?" + urllib.parse.urlencode(query) if query else ""
    return f"{_STORAGE_API}/b/{bucket}/o/{name}{suffix}"


def _read_reconcile_lock(token: str) -> tuple[dict[str, object], int] | None:
    status, raw_metadata = _storage_request(_lock_object_url(), token=token)
    if status == 404:
        return None
    if status != 200:
        raise RuntimeError(f"lock metadata read failed with HTTP {status}")
    metadata = json.loads(raw_metadata)
    generation = int(metadata["generation"])
    status, raw_payload = _storage_request(
        _lock_object_url(media=True, generation=generation),
        token=token,
    )
    if status in {404, 412}:
        return None
    if status != 200:
        raise RuntimeError(f"lock payload read failed with HTTP {status}")
    payload = json.loads(raw_payload)
    if not isinstance(payload, dict):
        raise RuntimeError("reconcile lock payload must be a JSON object")
    owner = payload.get("owner")
    expires_at = payload.get("expires_at")
    if not isinstance(owner, str) or not owner:
        raise RuntimeError("reconcile lock payload has no owner")
    if not isinstance(expires_at, (int, float)):
        raise RuntimeError("reconcile lock payload has no numeric expiry")
    return payload, generation


def _write_reconcile_lock(
    token: str,
    payload: dict[str, object],
    *,
    if_generation_match: int,
) -> int | None:
    bucket = urllib.parse.quote(RECONCILE_LOCK_BUCKET, safe="")
    query = urllib.parse.urlencode(
        {
            "uploadType": "media",
            "name": RECONCILE_LOCK_OBJECT,
            "ifGenerationMatch": str(if_generation_match),
        }
    )
    status, raw = _storage_request(
        f"{_STORAGE_UPLOAD_API}/b/{bucket}/o?{query}",
        token=token,
        method="POST",
        body=json.dumps(payload, sort_keys=True).encode(),
    )
    if status == 412:
        return None
    if status not in {200, 201}:
        raise RuntimeError(f"lock write failed with HTTP {status}")
    metadata = json.loads(raw)
    return int(metadata["generation"])


def _delete_reconcile_lock(token: str, generation: int) -> bool:
    url = _lock_object_url() + "?" + urllib.parse.urlencode(
        {"ifGenerationMatch": str(generation)}
    )
    status, _raw = _storage_request(url, token=token, method="DELETE")
    if status in {404, 412}:
        return False
    if status not in {200, 204}:
        raise RuntimeError(f"stale lock delete failed with HTTP {status}")
    return True


def acquire_reconcile_lease(*, now: float | None = None) -> ReconcileLease | None:
    if not RECONCILE_LOCK_BUCKET:
        return ReconcileLease(owner="lock-disabled", generation=0, acquired_at=0)
    if not RECONCILE_LOCK_OBJECT:
        raise ValueError("QUILL_RECONCILE_LOCK_OBJECT must not be empty")
    if RECONCILE_LOCK_LEASE_SECONDS <= 180:
        raise ValueError("reconcile lock lease must exceed the 180-second job timeout")
    if RECONCILE_MIN_INTERVAL_SECONDS < 0:
        raise ValueError("reconcile minimum interval must not be negative")
    if RECONCILE_FAILURE_COOLDOWN_SECONDS < 0:
        raise ValueError("reconcile failure cooldown must not be negative")

    acquired_at = time.time() if now is None else now
    owner = os.environ.get("CLOUD_RUN_EXECUTION") or (
        f"manual-{os.getpid()}-{uuid.uuid4().hex}"
    )
    token = _storage_access_token()
    for _attempt in range(3):
        current = _read_reconcile_lock(token)
        if current is not None:
            payload, generation = current
            expires_at = float(payload["expires_at"])
            if expires_at > acquired_at:
                log(
                    "reconcile: single-flight skip; "
                    f"owner={payload['owner']} state={payload.get('state', 'unknown')} "
                    f"expires_in={expires_at - acquired_at:.1f}s"
                )
                return None
            if not _delete_reconcile_lock(token, generation):
                continue

        payload = {
            "owner": owner,
            "state": "running",
            "acquired_at": acquired_at,
            "expires_at": acquired_at + RECONCILE_LOCK_LEASE_SECONDS,
        }
        generation = _write_reconcile_lock(
            token,
            payload,
            if_generation_match=0,
        )
        if generation is not None:
            log(f"reconcile: single-flight acquired owner={owner}")
            return ReconcileLease(
                owner=owner,
                generation=generation,
                acquired_at=acquired_at,
            )
    log("reconcile: single-flight contention; another execution won")
    return None


def finish_reconcile_lease(lease: ReconcileLease, *, succeeded: bool) -> None:
    if not RECONCILE_LOCK_BUCKET:
        return
    now = time.time()
    expires_at = (
        max(now, lease.acquired_at + RECONCILE_MIN_INTERVAL_SECONDS)
        if succeeded
        else now + RECONCILE_FAILURE_COOLDOWN_SECONDS
    )
    payload = {
        "owner": lease.owner,
        "state": "cooldown" if succeeded else "failed",
        "acquired_at": lease.acquired_at,
        "completed_at": now,
        "expires_at": expires_at,
    }

    # In the scheduled job the token and the write together answer by
    # cleanup_deadline, or the release is abandoned: their own timeouts bound
    # each socket operation, so an answer sent a little at a time would hold
    # them past the job's timeout. The pass's own [FAIL] lines are printed by
    # now; a guard's, that of a run stopped by sys.exit, as the run ends.
    started = job_started()
    deadline = None if started is None else cleanup_deadline(started)
    cut = "the lease's release reached its deadline"

    def release() -> int | None:
        token = _storage_access_token()
        if deadline is not None and balancer._monotonic() >= deadline:
            # Nobody is waiting for it any more: no write is begun.
            raise DeadlineExceeded(cut)
        return _write_reconcile_lock(
            token,
            payload,
            if_generation_match=lease.generation,
        )

    generation = release() if deadline is None else _answer_by(deadline, release, cut, worker="lease-release")
    if generation is None:
        raise RuntimeError("reconcile lease ownership changed before completion")
    log(
        "reconcile: single-flight released into "
        f"{'cooldown' if succeeded else 'failure cooldown'} "
        f"for {max(0.0, expires_at - now):.1f}s"
    )


@contextlib.contextmanager
def reconcile_singleflight() -> Iterator[bool]:
    lease = acquire_reconcile_lease()
    if lease is None:
        yield False
        return
    try:
        yield True
    except BaseException:
        try:
            finish_reconcile_lease(lease, succeeded=False)
        except Exception as exc:
            log(f"reconcile: failed to close failed lease: {exc}")
        raise
    else:
        finish_reconcile_lease(lease, succeeded=True)


class _CallBounds(threading.local):
    """The deadline that every bounded call below honours while it is set,
    and the phase it ends, which a DeadlineExceeded names: each thread's own.

    The membership records' phase always has one (reconcile_membership,
    membership_deadline), so that no retry of theirs can keep a pass from
    reaching the canonical names. In the scheduled job (job_started) the
    derived names and the canonical phase, or below the floor the floor phase
    in its place, have one each too (derived_deadline, canonical_deadline), so
    that the pass ends, its lease released, before the job's timeout. It is
    None otherwise, and then every call is bounded by its own timeout alone,
    as it always was.

    A thread starts with none. What a run starts beside a phase is given its
    own (_call_until); what a phase spreads over threads keeps the phase's
    (_bounded_as_here).
    """

    deadline: float | None = None
    phase = "the membership phase"


_CALL = _CallBounds()


class DeadlineExceeded(RuntimeError):
    """The phase that set the calling thread's deadline (_CALL) ran out of time."""


@contextlib.contextmanager
def _calls_until(deadline: float | None, phase: str = "the membership phase") -> Iterator[None]:
    """Bound every call this thread makes inside by `deadline` (balancer._monotonic), if one is given.

    A call that the deadline cuts short raises DeadlineExceeded, which says
    that `phase` reached its deadline.
    """
    previous = _CALL.deadline, _CALL.phase
    _CALL.deadline, _CALL.phase = deadline, phase
    try:
        yield
    finally:
        _CALL.deadline, _CALL.phase = previous


_Answer = TypeVar("_Answer")


def _call_until(deadline: float | None, phase: str, call: Callable[..., _Answer], /,
                *args: object, **kwargs: object) -> _Answer:
    """call(*args, **kwargs), bounded by `deadline` (_calls_until), on whatever thread runs it."""
    with _calls_until(deadline, phase):
        return call(*args, **kwargs)


def _bounded_as_here(call: Callable[..., _Answer]) -> Callable[..., _Answer]:
    """`call`, for another thread to run, bounded as this thread is now."""
    return functools.partial(_call_until, _CALL.deadline, _CALL.phase, call)


def _deadline_reached() -> DeadlineExceeded:
    return DeadlineExceeded(f"{_CALL.phase} reached its deadline")


def _answer_by(deadline: float, call: Callable[[], _Answer], cut: str, *, worker: str) -> _Answer:
    """call()'s answer, returned, or raised, by `deadline` (balancer._monotonic).

    For HTTP: urlopen's timeout bounds each socket operation, not the
    request, so an answer sent a little at a time, its status line, its
    headers or its body, holds it as long as the server likes. So `call`
    runs on a worker thread (named `worker`), and this waits for it only
    until the deadline, then raises DeadlineExceeded(`cut`) whatever the call
    is doing. The worker is left behind, not stopped. It is a daemon thread,
    so it never keeps the process alive, and its answer is dropped; what it
    sent may still land.
    """
    left = deadline - balancer._monotonic()
    if left <= 0:
        raise DeadlineExceeded(cut)
    outcome: queue.SimpleQueue[tuple[bool, object]] = queue.SimpleQueue()

    def run() -> None:
        try:
            outcome.put((True, call()))
        except BaseException as exc:  # noqa: BLE001 - handed to the caller, which raises it
            outcome.put((False, exc))

    threading.Thread(target=run, name=worker, daemon=True).start()
    try:
        ok, value = outcome.get(timeout=left)
    except queue.Empty:
        raise DeadlineExceeded(cut) from None
    if not ok:
        assert isinstance(value, BaseException)
        raise value
    return value  # type: ignore[return-value]


def _answer_of(future: concurrent.futures.Future[_Answer]) -> _Answer:
    """`future`'s answer, returned, or raised; waited for, while _CALL.deadline
    is set, only until then (DeadlineExceeded)."""
    left = None if _CALL.deadline is None else max(0.0, _CALL.deadline - balancer._monotonic())
    if not concurrent.futures.wait([future], timeout=left).done:
        raise _deadline_reached()
    return future.result()


def _bounded(timeout: float) -> float:
    """`timeout`, cut to what is left before _CALL.deadline; raises once it has passed."""
    if _CALL.deadline is None:
        return timeout
    left = _CALL.deadline - balancer._monotonic()
    if left <= 0:
        raise _deadline_reached()
    return min(timeout, left)


def _sleep_bounded(seconds: float) -> None:
    """Sleep `seconds` before a retry; raises instead if that would pass _CALL.deadline."""
    if _CALL.deadline is not None and balancer._monotonic() + seconds >= _CALL.deadline:
        raise _deadline_reached()
    time.sleep(seconds)


def _run_by_the_deadline(
    command: list[str],
    *,
    run: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    **kwargs: object,
) -> subprocess.CompletedProcess[str]:
    """subprocess.run(command, **kwargs), bounded by _CALL.deadline while one is set.

    Outside a phase this is subprocess.run, its own `timeout` (if any)
    alone, as it always was. Inside one the run gets at most what is left
    of the phase, a run with no timeout of its own (a DNS write) included,
    and one that the deadline cuts short raises DeadlineExceeded, not
    TimeoutExpired: what it would have answered is not known, so no caller
    may take it for an answer. A probe cut short is not an instance that
    failed its probe (attest), and a name whose probes were cut short is not
    a name with no qualified instance: it keeps its last-good record.

    `run`, if given, runs the command in subprocess.run's place (_run_verifier).
    """
    run = subprocess.run if run is None else run
    if _CALL.deadline is None:
        return run(command, **kwargs)
    own = kwargs.get("timeout")
    left = _bounded(float("inf") if own is None else float(own))
    try:
        return run(command, **{**kwargs, "timeout": left})
    except subprocess.TimeoutExpired:
        if own is None or left < own:
            raise _deadline_reached() from None
        raise


def gcloud_json(args: list[str]) -> object:
    """Run a bounded read with retries; its errors never carry gcloud's output.

    The reconciler is a fail-closed control loop, but one transient metadata,
    token, or Google API timeout must not discard a complete attestation pass.
    Every attempt is bounded so retries cannot outlive the Cloud Run job, and
    by _CALL.deadline while one is set. An attempt that runs to that
    deadline raises DeadlineExceeded, whichever attempt it was.
    """
    if GCLOUD_ATTEMPTS < 1:
        raise ValueError("QUILL_GCLOUD_ATTEMPTS must be positive")
    if GCLOUD_TIMEOUT_SECONDS <= 0:
        raise ValueError("QUILL_GCLOUD_TIMEOUT_SECONDS must be positive")

    command = ["gcloud", *args, "--project", PROJECT, "--format=json"]
    last_error = "unknown gcloud failure"
    cut = False
    for attempt in range(1, GCLOUD_ATTEMPTS + 1):
        timeout = _bounded(GCLOUD_TIMEOUT_SECONDS)
        cut = False
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            # Ended by the phase's deadline, not by the read's own timeout.
            cut = isinstance(exc, subprocess.TimeoutExpired) and timeout < GCLOUD_TIMEOUT_SECONDS
        else:
            if result.returncode == 0:
                # gcloud answers an empty listing with [] and a describe
                # with an object, never with nothing. An empty answer says
                # nothing: read as [] it would be "no such record", and a
                # canonical record that still holds the balancer's address
                # would read as one that does not (balancer_engaged).
                if not (result.stdout and result.stdout.strip()):
                    last_error = "the answer was empty"
                else:
                    try:
                        return json.loads(result.stdout)
                    except json.JSONDecodeError as exc:
                        last_error = f"invalid JSON: {exc}"
            else:
                # Not what gcloud said: an error about a record can quote
                # what the record holds, the balancer's address included.
                last_error = f"exit status {result.returncode}"
        log(
            "reconcile: gcloud read failed "
            f"attempt={attempt}/{GCLOUD_ATTEMPTS} error={_redacted(last_error)[:500]}"
        )
        if attempt < GCLOUD_ATTEMPTS:
            _sleep_bounded(GCLOUD_RETRY_SECONDS * 2 ** (attempt - 1))
    if cut:
        # The last attempt was cut short: a read the deadline ended, as the
        # backoff before another attempt would have said.
        raise _deadline_reached()
    raise RuntimeError(
        f"gcloud {' '.join(args[:3])} failed after {GCLOUD_ATTEMPTS} attempts: "
        f"{last_error}"
    )


def _running_enclave_rows() -> object:
    """Every RUNNING enclave instance, as gcloud lists it."""
    return gcloud_json([
        "compute", "instances", "list",
        "--filter", f"tags.items={ENCLAVE_TAG} AND status=RUNNING",
    ])


def _access_configs(nic: object) -> list[dict]:
    """An interface's access configs: none when the API leaves them out,
    else a list that is not empty, of objects (ValueError otherwise)."""
    if not isinstance(nic, dict):
        raise ValueError("an interface that is not an object")
    configs = members(nic["accessConfigs"]) if "accessConfigs" in nic else []
    if not all(isinstance(config, dict) for config in configs):
        raise ValueError("an access config that is not an object")
    return configs


def _running_instances(ignoring: Callable[[str, str], None] = lambda _name, _region: None) -> list[dict]:
    """RUNNING enclave instances, in a serving or pending region, with an
    external IP, as gcloud lists them now; RuntimeError for a listing that
    cannot be understood. `ignoring` is called with the name and the region of
    each one in any other region.

    The pass's fleet (discover_instances), and every read of it after that
    (instances_staying): what the first would refuse, the others refuse.
    """
    rows = _running_enclave_rows()
    # gcloud lists no instance as []. Anything else that is not a list of
    # instances, each named once, in a zone, with its interfaces, says
    # nothing about the fleet (cloud_dns_records' value rule). The API
    # leaves out what is not there: an interface with no external address
    # lists no accessConfigs, and one whose address is not assigned no
    # natIP; neither is ever listed empty. Every interface is read, not
    # only those before the first address.
    #
    # Compute Engine names an instance once in its zone: no zone and name
    # may be listed twice. The fleet is keyed by name (its addresses, its
    # groups' members), so no name may be in it twice either; two instances
    # of one name in zones the inventory leaves out are ignored as any
    # instance there is.
    if not isinstance(rows, list):
        raise RuntimeError("the instance listing could not be understood")
    known_regions = known_enclave_regions()
    fleet = []
    places: list[tuple[str, str]] = []
    for r in rows:
        try:
            if not isinstance(r, dict):
                raise ValueError("an instance that is not an object")
            name = identity(r.get("name"))
            # A zone is listed as its URL; its last part is its name.
            zone_url = r.get("zone")
            if not isinstance(zone_url, str):
                raise ValueError("a zone that is not text")
            zone = identity(zone_url.rsplit("/", 1)[-1])
            places.append((zone, name))
            addresses = [identity(config["natIP"]) for nic in members(r.get("networkInterfaces"))
                         for config in _access_configs(nic) if "natIP" in config]
        except ValueError:
            raise RuntimeError("the instance listing could not be understood") from None
        # The first external address wins: deterministic on multi-NIC.
        ip = addresses[0] if addresses else None
        region = zone.rsplit("-", 1)[0]
        if region not in known_regions:
            ignoring(name, region)
            continue
        if ip:
            fleet.append({"name": name, "zone": zone,
                          "region": region, "ip": ip})
    try:
        unique(places)
        unique(instance["name"] for instance in fleet)
    except ValueError:
        raise RuntimeError("the instance listing could not be understood") from None
    return fleet


def discover_instances() -> list[dict]:
    """The pass's fleet (_running_instances), which the probes are paced by (ProbeLimiter.register)."""
    fleet = _running_instances(lambda name, region: log(f"reconcile: ignoring {name} in non-inventory region {region}"))
    _PROBES.register(fleet)
    return fleet


def trust_digests() -> list[str]:
    # Retry only an unavailable trust list. Keep the same URL, the caller's
    # phase deadline and one ten-second budget for scheduling the opens.
    def _retry_after_ok(headers: object, max_wait: float) -> bool:
        if headers is None:
            return True
        if hasattr(headers, "get_all"):
            values = headers.get_all("Retry-After")
        elif hasattr(headers, "items"):
            values = [v for k, v in headers.items() if isinstance(k, str) and k.lower() == "retry-after"]
        else:
            return False
        if not values:
            return True
        if len(values) != 1 or not isinstance(values[0], str):
            return False
        value = values[0].strip(" \t")
        if not re.fullmatch(r"[0-9]+", value):
            return False
        digits = value.lstrip("0") or "0"
        return len(digits) == 1 and int(digits) <= max_wait

    delays = (TRUST_RETRY_SECONDS, 2 * TRUST_RETRY_SECONDS)
    deadline = time.monotonic() + TRUST_OPEN_SECONDS
    timeout = _bounded(TRUST_OPEN_SECONDS)
    attempt = 0
    while True:
        try:
            response = urllib.request.urlopen(TRUST_DIGEST_URL, timeout=timeout)
            break
        except urllib.error.HTTPError as err:
            if err.code != 503 or attempt >= len(delays):
                raise
            delay = delays[attempt]
            if not _retry_after_ok(err.headers, delay):
                raise
            if deadline - time.monotonic() <= delay:
                raise
            err.close()
            _sleep_bounded(delay)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            timeout = min(_bounded(TRUST_OPEN_SECONDS), remaining)
            attempt += 1

    with response as resp:
        raw = resp.read().decode().strip()
    digests = [value.strip().lower() for value in raw.split(",") if value.strip()]
    if not digests or any(not re.fullmatch(r"sha256:[0-9a-f]{64}", d) for d in digests):
        sys.exit(f"[FAIL] trust digest set looks wrong: {raw!r}")
    return list(dict.fromkeys(digests))


def recent_release_digests() -> list[str]:
    """Recent gcp-release-* image digests in Artifact Registry.

    Accepted IN ADDITION to the live trust digest. A rolling deploy legitimately
    spans two digests at once (old draining, new booting); a failed deploy can
    also publish trust artifacts for an image that never became the fleet's
    serving digest. Gating DNS on only the published trust digest then rejects
    the still-good fleet and blocks the next rollout. Keeping this window short
    preserves a bounded release set while letting operators recover. Best-effort:
    [] (→ trust digest only) if AR can't be read."""
    command = [
        "gcloud", "artifacts", "docker", "images", "list", AR_IMAGE,
        "--include-tags",
        "--filter", "tags~gcp-release",
        "--sort-by=~UPDATE_TIME",
        "--limit", str(ACCEPT_RECENT_RELEASE_DIGESTS),
        "--format=value(version)",
        "--project", PROJECT,
    ]
    for attempt in range(3):
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            log(
                "reconcile: recent release tag lookup failed "
                f"attempt={attempt + 1}/3 error={type(exc).__name__}"
            )
        else:
            if result.returncode == 0:
                return [
                    line
                    for line in result.stdout.strip().splitlines()
                    if line.startswith("sha256:")
                ]
            log(
                "reconcile: recent release tag lookup failed "
                f"attempt={attempt + 1}/3 exit={result.returncode}"
            )
        if attempt < 2:
            time.sleep(GCLOUD_RETRY_SECONDS * 2**attempt)
    return []


def verifier_command(
    ip: str,
    digest: str,
    api_host: str = API_HOST,
    *,
    confidential_host: str | None = None,
    require_exporter: bool = False,
) -> list[str]:
    """The verifier command attest() runs, argument for argument.

    The verifier runs the confidential policy probe only in its liveness
    mode, and refuses `--require-confidential-host` together with the
    exporter binding before it connects. So `confidential_host` with
    `require_exporter` is never asked for: the policy probes run by instance
    address in liveness mode, and the check through the balancer asks for
    the binding alone, for names without a policy probe (BalancerPublisher).
    tools/test_reconcile_verifier_contract.py feeds every command a pass
    builds through the verifier's own parser and checks, up to its first
    connection.
    """
    return ["uv", "run", "--script", str(VERIFIER),
            "--api-host", api_host, "--connect-ip", ip,
            "--expect-digest", digest, "--samples", str(ATTESTATION_SAMPLES),
            *([] if require_exporter else ["--no-require-exporter-binding"]),
            *(["--require-confidential-host", confidential_host] if confidential_host else [])]


def attestations_per_probe(*, require_exporter: bool) -> int:
    """How many attestations one verifier run asks its instance for.

    One a sample (ATTESTATION_SAMPLES, each on a fresh connection), and with
    the exporter binding a second on the same connection, the pin follow-up
    (verify-attestation.py). ProbeLimiter charges the region for each.
    """
    return max(1, ATTESTATION_SAMPLES) * (2 if require_exporter else 1)


# How long a killed verifier's process group has to close its output.
VERIFIER_DRAIN_SECONDS = 2.0
# How long after its probe's timeout a verifier ends by itself, whatever has
# become of the reconciler (_VERIFIER_LIMIT).
VERIFIER_LIMIT_GRACE_SECONDS = 5.0

# What _run_verifier starts, as the leader of the verifier's process group:
# it runs the verifier command in that group, and kills the whole group,
# itself included, its first argument's seconds after it started. The
# reconciler kills the group at the probe's timeout; this is for when it
# cannot: a second Ctrl-C that cuts that kill short, one that lands before
# Popen() has returned, or a reconciler that is gone (SIGKILL). Its exit
# status is the command's, 128 + n for one a signal n ended; one that cannot
# be started is reported on its standard error after _CANNOT_START, as the
# OSError's arguments.
_CANNOT_START = "verifier: cannot start: "
_VERIFIER_LIMIT = f"""\
import json, os, signal, subprocess, sys
signal.signal(signal.SIGALRM, lambda *_: os.killpg(0, signal.SIGKILL))
signal.setitimer(signal.ITIMER_REAL, float(sys.argv[1]))
try:
    code = subprocess.call(sys.argv[2:])
except OSError as exc:
    sys.exit({_CANNOT_START!r} + json.dumps([exc.errno, exc.strerror, exc.filename]))
sys.exit(code if code >= 0 else 128 - code)
"""


def _run_verifier(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess:
    """subprocess.run(argv, capture_output=True, text=True, timeout=timeout),
    with the command in a process group of its own that is killed whole if
    the run times out or is interrupted, before this raises, and that ends
    by itself VERIFIER_LIMIT_GRACE_SECONDS after the timeout if it is not.

    `uv run` starts the verifier as a child of its own and cannot pass on a
    SIGKILL, which is what subprocess.run sends at its timeout. Killing `uv`
    alone left the verifier running: still probing its instance after
    attest() had given that address and its start to the next probe, and
    after the run had ended and released its lease. Every process in the
    group gets SIGKILL, which none can catch, and the group's leader is
    reaped (_end_verifier), so attest() gives back its slot once nothing of
    the probe can run, unless that kill is cut short or refused:

    A Ctrl-C is raised where it lands. One that lands before Popen() has
    returned, a second one that cuts _end_verifier short, or a kill that is
    refused leaves the group to its leader (_VERIFIER_LIMIT), which kills it at
    `timeout` + VERIFIER_LIMIT_GRACE_SECONDS from its start, as it does if
    the reconciler is gone. A terminal's Ctrl-C does not reach the group:
    it has a session of its own. Output is decoded with errors="replace": a
    character the kill cut in half is no reason to lose the timeout.
    """
    process = None
    try:
        process = subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", _VERIFIER_LIMIT,
             str(timeout + VERIFIER_LIMIT_GRACE_SECONDS), *argv],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace", start_new_session=True)
        stdout, stderr = process.communicate(timeout=timeout)
    except BaseException:
        if process is not None:
            _end_verifier(process)
        raise
    if process.returncode == 1 and stderr.startswith(_CANNOT_START):
        # What Popen() would have raised with the command run directly
        # (OSError picks the subclass its errno names).
        raise OSError(*json.loads(stderr.removeprefix(_CANNOT_START)))
    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def _end_verifier(process: subprocess.Popen) -> None:
    """Kill `process`'s group, read its output for a moment, close it, reap `process`.

    `process` is the group's leader (_VERIFIER_LIMIT). The group is signalled
    only while that leader is unreaped: until it is reaped its pid, the
    group's id, cannot be another process's, and nothing but this call
    reaps it. communicate() reaps it itself if it ends while a Ctrl-C is
    raised (it waits a moment for it): then nothing is sent, as the leader
    has ended, and `uv` and the verifier before it.

    The leader is waited for only once the kill was sent (or the group was
    found gone): a Ctrl-C that lands before it, or a kill that is refused,
    leaves the group to its leader's limit and returns, or raises, without
    waiting for it. A Ctrl-C can cut this short anywhere; the group then
    ends at its leader's limit.
    """
    killed = False
    try:
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
                killed = True
            except ProcessLookupError:
                killed = True
            except PermissionError:
                # Refused (macOS refuses a group whose leader has ended and
                # is not reaped yet): waited for only if it has ended.
                killed = process.poll() is not None
            if killed:
                # Reaps the leader, and reads what the group wrote until it has all exited.
                process.communicate(timeout=VERIFIER_DRAIN_SECONDS)
    except (subprocess.TimeoutExpired, OSError):
        # Something that left the group holds the output open, or it could
        # not be read: stop reading.
        pass
    finally:
        for pipe in (process.stdout, process.stderr):
            if pipe is not None:
                # One that cannot be closed keeps neither the other open nor the leader unreaped.
                with contextlib.suppress(OSError):
                    pipe.close()
        if killed and process.returncode is None:
            process.wait()


def attest(
    ip: str,
    digest: str,
    api_host: str = API_HOST,
    *,
    confidential_host: str | None = None,
    require_exporter: bool = False,
    halted: Callable[[], bool] | None = None,
) -> bool:
    """True iff the instance at `ip` passes full attestation for `api_host`.

    `require_exporter` keeps the verifier's exporter channel binding, which
    instance probes waive (below). The balancer path sets it: there the
    question is whether TLS ends in the workload or in something in front of
    it, and a failure only returns the name to instance addresses.

    Inside a phase the probe is bounded by its deadline as well, its wait for
    a start included, and one the deadline cuts short raises
    DeadlineExceeded rather than returning False (_run_by_the_deadline): it
    says nothing of the instance, and a False here takes the instance out of
    a name, or empties a policy name. `halted`, asked until the probe starts
    (ProbeLimiter.slot), raises ProbesHalted instead of starting it. A probe
    that runs to the verifier's own timeout is unhealthy, and noted
    (ProbeLimiter.timed_out).
    """
    try:
        # DNS membership gates on image-digest attestation identity + liveness:
        # a relay cannot forge a Google-signed token carrying an accepted digest
        # and the live cert/fresh nonce. RFC 9266 exporter binding is the
        # client-connect confidentiality proof; requiring it here fails closed
        # against not-yet-upgraded instances before the MIG can roll, recreating
        # the G6 deploy deadlock. Strict binding remains covered by client
        # --samples / --binding-stress and the standalone trust check.
        probes = _PROBES
        with probes.slot(ip, attestations_per_probe(require_exporter=require_exporter), _CALL.deadline, halted):
            try:
                p = _run_by_the_deadline(
                    verifier_command(ip, digest, api_host, confidential_host=confidential_host,
                                     require_exporter=require_exporter),
                    run=_run_verifier, timeout=ATTESTATION_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired:
                probes.timed_out(ip)
                raise
        return p.returncode == 0
    except ProbesClosed:
        # Its run is over and nothing reads this answer; unhealthy all the same.
        return False
    except (subprocess.TimeoutExpired, OSError) as e:
        # A probe failure (timeout, or an OSError such as a missing `uv`/verifier
        # or EMFILE under the thread pool) is a LOCALIZED unhealthy, not a crash
        # of the whole reconcile — every other instance must still be evaluated.
        log(f"  [probe-error] {ip}: {type(e).__name__}: {e}")
        return False


def _attest_instances(
    fleet: list[dict],
    digest: str,
) -> list[tuple[dict, bool]]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=_probe_threads(len(fleet))) as ex:
        return list(ex.map(_bounded_as_here(lambda instance: (instance, attest(instance["ip"], digest))), fleet))


def attest_fleet_with_release_fallback(
    fleet: list[dict],
    trusted: list[str],
) -> tuple[list[tuple[dict, bool]], list[str]]:
    """Attest against signed trust first; consult Artifact Registry only on failure.

    An instance whose probe ran to the verifier's own timeout is not
    attested again: it never answered, and a wider digest set cannot change
    that. Each retry of one would cost the pass that timeout again, before
    any name is reached. It is probed again next pass, from the start.
    """
    allowed = list(dict.fromkeys(trusted))
    results = _attest_instances(fleet, ",".join(allowed))
    hung = _PROBES.ran_to_timeout()
    failed_indices = [index for index, (instance, ok) in enumerate(results)
                      if not ok and instance["ip"] not in hung]
    timed_out = sorted(instance["name"] for instance, ok in results if not ok and instance["ip"] in hung)
    if timed_out:
        log(f"reconcile: not attesting {timed_out} again against recent releases: "
            "their probe ran to its timeout")
    if not failed_indices:
        return results, allowed

    expanded = list(dict.fromkeys([*allowed, *recent_release_digests()]))
    if expanded == allowed:
        return results, allowed

    failed_instances = [fleet[index] for index in failed_indices]
    retries = _attest_instances(failed_instances, ",".join(expanded))
    for index, (_instance, ok) in zip(failed_indices, retries, strict=True):
        results[index] = (fleet[index], ok)
    return results, expanded


def current_dns_record(
    zone: str,
    record: str,
    record_type: str,
) -> dict | None:
    """The record set `record` of `record_type`; None only if gcloud lists none.

    Read by the one rule every tool here reads a record set by
    (cloud_dns_records.listed_record): an answer that is empty, not a list
    of record sets, names the record twice, or gives it no values raises
    RuntimeError, never "absent". What the answer held is not said, since
    it can be the balancer's address.
    """
    rows = gcloud_json([
        "dns", "record-sets", "list", "--zone", zone,
        "--name", record, "--type", record_type,
    ])
    try:
        return listed_record(rows, record, record_type)
    except ValueError as exc:
        raise RuntimeError(f"the {record_type} record {record} could not be read: {exc}") from None


def current_dns_ips(zone: str, record: str) -> list[str]:
    row = current_dns_record(zone, record, "A")
    if row is not None:
        return record_ips(row)
    return []


def current_dns_txt(zone: str, record: str) -> list[str]:
    """The TXT values of `record`: [] only if gcloud lists no such record
    (current_dns_record); never [] for one it lists without values."""
    row = current_dns_record(zone, record, "TXT")
    return [] if row is None else list(row["rrdatas"])


def parse_drain_record(rrdatas: list[str]) -> tuple[str, dict[str, str]]:
    """Decode the single versioned TXT value: (balancer setting, persistent drains).

    Version 1 carried only region names. Treat every such entry as an operator
    drain so upgrading this controller can never re-enable an existing drain.
    Versions 1 and 2 mean the setting is `off`; version 3 names `mixed` or
    `only`. A missing record is `off` with no drains.
    """
    if not rrdatas:
        return "off", {}
    if len(rrdatas) != 1:
        raise RuntimeError(
            f"{DRAIN_RECORD} must contain exactly one TXT value, got {len(rrdatas)}"
        )
    payload = rrdatas[0].strip().strip('"')
    try:
        balancer.split_state_payload(payload)
    except ValueError:
        raise RuntimeError(
            f"{DRAIN_RECORD} has unsupported payload (not shown)"
        ) from None
    try:
        return balancer.state_drains(payload)
    except ValueError as exc:
        # Its message never says what the record holds (state_drains): an
        # entry, a region or an origin can be anything.
        raise RuntimeError(f"{DRAIN_RECORD} has {exc}") from None


def parse_drain_rrdatas(rrdatas: list[str]) -> dict[str, str]:
    """The persistent drains of the record, whatever setting it carries."""
    return parse_drain_record(rrdatas)[1]


def encode_drain_rrdatas(drains: dict[str, str], mode: str = "off") -> list[str]:
    """The record's one TXT value. With `off` this is the pre-balancer payload."""
    invalid = sorted(region for region in drains if not _REGION_RE.fullmatch(region))
    if invalid:
        raise ValueError(f"invalid drain region(s): {invalid}")
    invalid_origins = sorted(
        f"{region}={origin}"
        for region, origin in drains.items()
        if not _DRAIN_ORIGIN_RE.fullmatch(origin)
    )
    if invalid_origins:
        raise ValueError(f"invalid drain origin(s): {invalid_origins}")
    entries = [f"{region}={drains[region]}" for region in sorted(drains)]
    payload = ";".join([*balancer.state_version(mode), *entries])
    return [f'"{payload}"']


def set_dns_txt(zone: str, record: str, rrdatas: list[str]) -> None:
    cur = current_dns_txt(zone, record)

    def _run(verb: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                "gcloud", "dns", "record-sets", verb, record,
                "--zone", zone, "--project", PROJECT,
                "--type", "TXT", "--ttl", str(DRAIN_TTL),
                "--rrdatas", ",".join(rrdatas),
            ],
            capture_output=True,
            text=True,
        )

    verb = "update" if cur else "create"
    result = _run(verb)
    if result.returncode != 0:
        result = _run("create" if verb == "update" else "update")
        if result.returncode != 0:
            raise RuntimeError(
                f"set_dns_txt({record}) failed: "
                f"{(result.stderr or result.stdout).strip()}"
            )


# The balancer setting that arrived with the drains persistent_drains() last
# returned. One record carries both, so one read is one consistent snapshot;
# a caller reads the drains and then asks observed_balancer_mode().
_OBSERVED_BALANCER_MODE = "off"


def persistent_drains() -> dict[str, str]:
    global _OBSERVED_BALANCER_MODE
    mode, drains = parse_drain_record(current_dns_txt(DNS_ZONE, DRAIN_RECORD))
    _OBSERVED_BALANCER_MODE = mode
    return drains


def observed_balancer_mode() -> str:
    """The setting read by the latest persistent_drains() call."""
    return _OBSERVED_BALANCER_MODE


def persistent_drain_regions() -> set[str]:
    return set(persistent_drains())


class DrainsChangedError(Exception):
    """The persistent drain set changed after this pass read it.

    Deliberately not a RuntimeError: the confidential phase's except clause in
    _main_unlocked treats a RuntimeError as a failed confidential update and
    carries on to the ordinary records. A stale drain snapshot is not that;
    nothing computed from it may be written.
    """


def _describe_drains(drains: dict[str, str]) -> str:
    if not drains:
        return "<none>"
    return ", ".join(f"{region} ({drains[region]})" for region in sorted(drains))


def require_drains_unchanged(snapshot: dict[str, str], *, mode: str | None = None) -> None:
    """Re-read the persistent drains and refuse if they differ from `snapshot`.

    A pass reads the drains once and then spends tens of seconds attesting
    (23-40 s between that read and its canonical write in every two-minute
    pass, job logs 2026-09-22). A deploy or the stockout-relief workflow can
    set a drain in that time: their `--set-drain-region` never takes the
    reconcile lease, and this job runs outside the workflows' concurrency
    group, so nothing else keeps the two apart. A pass that wrote the answer
    it had computed from the old snapshot put the drained region's VMs back
    into canonical DNS just after the drain.

    So the drains are re-read immediately before each mutating gcloud call,
    every attempt of it. What is left between a re-read being answered and
    that call's change landing is the rest of the read's round trip plus the
    call itself, which is untimed for an A-record create or update and for a
    transaction's execute (the confidential delete does pass a timeout);
    Cloud DNS has no conditional write to close it. If the
    reading differs from the snapshot, in either direction, the pass writes
    nothing more: it does not know which of its inputs the change invalidated,
    and the next pass, normally the next two-minute tick, reads the new set.

    The same record carries the balancer setting, and the same reasoning
    holds for it: a pass that decided what to publish under one setting must
    not write after the setting changed (most of all after an operator set it
    back to `off`). With `mode` given, a different setting refuses as well.
    """
    current = persistent_drains()
    if current != snapshot:
        raise DrainsChangedError(
            "persistent drains changed during this pass: "
            f"{_describe_drains(snapshot)} -> {_describe_drains(current)}"
        )
    if mode is not None and observed_balancer_mode() != mode:
        raise DrainsChangedError(
            "the balancer setting changed during this pass: "
            f"{mode} -> {observed_balancer_mode()}"
        )


# The snapshot the current pass computed its membership from, while its
# writes run; None outside a pass (the drain flags, direct callers).
_PINNED_DRAINS: dict[str, str] | None = None
# The balancer setting that came with that snapshot.
_PINNED_MODE: str | None = None


@contextlib.contextmanager
def pinned_drains(snapshot: dict[str, str], *, mode: str | None = None) -> Iterator[None]:
    """Make every membership write in this block re-check `snapshot` first."""
    global _PINNED_DRAINS, _PINNED_MODE
    _PINNED_DRAINS = dict(snapshot)
    _PINNED_MODE = mode
    try:
        yield
    finally:
        _PINNED_DRAINS = None
        _PINNED_MODE = None


def _check_pinned_drains() -> None:
    if _PINNED_DRAINS is not None:
        require_drains_unchanged(_PINNED_DRAINS, mode=_PINNED_MODE)


def records_holding_the_balancer() -> list[str]:
    """The canonical record, its mirrors and the plain NYTE name (where this
    reconciler publishes it, reconcile_nyte) that hold the balancer's address
    now.

    Raises if the address or a record cannot be read: then it is not known.
    An empty answer, or one that is not a list of record sets, is a record
    that cannot be read (current_dns_record), never one that is absent.
    """
    global _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD
    # The run's read (read_balancer_address), or, if that one failed, a read
    # with the full retries, kept for the rest of the run.
    address = _BALANCER_ADDRESS or balancer.address()
    _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD = address, False
    held: list[str] = []
    records = [(DNS_ZONE, RECORD), *CANONICAL_MIRRORS]
    if NYTE_API_ALIASES_ENABLED and API_HOST in {"api.trustedrouter.com", "api.quillrouter.com"}:
        records.append((NYTE_API_ZONE, NYTE_API_HOSTS[0] + "."))
    for zone, record in records:
        current = current_dns_record(zone, record, "A")
        if current is not None and address in record_ips(current):
            held.append(record)
    return held


def balancer_engaged(mode: str) -> bool:
    """Do drains still have to follow the balancer (its backend capacities)?

    With `mixed` or `only`, always. With `off`, until no canonical record
    holds its address: `off` takes the address out at the next pass that
    has an attested instance to publish in its place (canonical_below_the_floor),
    and until then callers still reach it, so a drained region must still be
    out of it. If that cannot be read, yes. Once the records are read without
    it, `off` is what it always was.
    """
    if mode != "off":
        return True
    try:
        held = records_holding_the_balancer()
    except (balancer.Unreadable, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        _warn(
            "balancer: the setting is off, but whether a canonical record still holds the "
            f"balancer's address could not be read ({exc}); drains still follow the balancer"
        )
        return True
    if held:
        log(
            f"balancer: the setting is off, but {held} still hold the balancer's address; "
            "drains still follow the balancer until a pass takes it out"
        )
        return True
    return False


def update_persistent_drain(
    region: str,
    *,
    enabled: bool,
    origin: str = "operator",
) -> dict[str, str]:
    if not _REGION_RE.fullmatch(region):
        raise ValueError(f"invalid drain region: {region!r}")
    if not _DRAIN_ORIGIN_RE.fullmatch(origin):
        raise ValueError(f"invalid drain origin: {origin!r}")
    drains = persistent_drains()
    mode = observed_balancer_mode()
    if enabled:
        # A rollout must never overwrite an operator's intentional drain.
        # An explicit operator drain, however, takes ownership from a stale
        # rollout entry and remains until an operator clears it.
        if origin == "operator" or drains.get(region) != "operator":
            drains[region] = origin
    else:
        drains.pop(region, None)
    if mode == "off" and not balancer_engaged(mode):
        set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains))
        return drains
    # The balancer is published (or, with `off`, a canonical record still
    # holds its address: balancer_engaged), so "drained" has to mean out of
    # the balancer too. The order keeps an interruption on the safe side: a region is taken
    # out of the balancer BEFORE its drain is recorded and put back only AFTER
    # the drain is cleared, so what a crash can leave is "capacity 0, not
    # marked drained" (less capacity), never "marked drained, still a target".
    if enabled:
        drain_balancer_backend(region)
        # Taking the region out can take a minute and a half (the settle
        # wait), and the record can change in that time: an operator's way
        # back (`off`), or another drain. So what is written is made from the
        # record as it is NOW. The snapshot from before the wait would turn
        # `off` back into the setting it replaced and erase the other drain.
        drains = persistent_drains()
        mode = observed_balancer_mode()
        if origin == "operator" or drains.get(region) != "operator":
            drains[region] = origin
    set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains, mode))
    if not enabled:
        readmit_balancer_backend(region)
    return drains


def start_drain(region: str) -> float:
    """Take `region` out of the balancer and record no drain: the first half of
    update_persistent_drain(enabled=True), without its wait.

    Returns the seconds to wait before --set-drain-region records the drain,
    which then finds the region out and waits for nothing; 0 if there is
    nothing to wait for (the region was out, is no backend, or no record
    publishes the balancer). Two regions that drain together wait at the same
    time this way (tools/roll-secondary-region.sh). Raises as
    drain_balancer_backend does.
    """
    if not _REGION_RE.fullmatch(region):
        raise ValueError(f"invalid drain region: {region!r}")
    persistent_drains()
    mode = observed_balancer_mode()
    if mode == "off" and not balancer_engaged(mode):
        return 0.0
    return drain_balancer_backend(region, wait=False)


def drain_balancer_backend(region: str, *, wait: bool = True) -> float:
    """Take `region` out of the balancer: its backend at capacity 0, read back.
    Returns the settle time left to wait: none, or all of it with wait=False.

    Raises balancer.Unreadable if that cannot be done, before any drain is
    recorded: the caller's rollout step then fails with nothing rolled.
    """
    outcome = balancer.set_capacity(region, 0)
    if outcome == "absent":
        log(f"balancer: {region}'s group is not a backend; nothing to take out")
    elif outcome == "unchanged":
        log(f"balancer: {region}'s backend is already at capacity 0")
    else:
        log(
            f"balancer: {region}'s backend set to capacity 0; waiting "
            f"{BALANCER_DRAIN_SETTLE_SECONDS:.0f}s for the balancer to stop "
            "handing it new connections"
        )
        if not wait:
            return BALANCER_DRAIN_SETTLE_SECONDS
        time.sleep(BALANCER_DRAIN_SETTLE_SECONDS)
    return 0.0


def _warn(message: str) -> None:
    # A warning annotation in a workflow run; a plain line anywhere else.
    prefix = "::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "WARNING: "
    log(prefix + message)


def region_balancer_refusal(region: str) -> str | None:
    """Why `region` may not take balancer traffic now, or None if it may.

    Every instance the balancer could select there must be one this check
    reached by address, and must attest an accepted image that CI marked as
    reading the balancer's PROXY line. An image from before that floor closes
    every connection from the balancer while its liveness check stays green,
    so a region rolled back to one stays out of the balancer.
    """
    if region in canonical_excluded_regions():
        return "the region is excluded from canonical traffic"
    members = balancer.health().get(region)
    if members is None:
        return "the balancer reported no health for the region's backend"
    fleet = {inst["name"]: inst for inst in discover_instances() if inst["region"] == region}
    if not fleet:
        return "no running instance with an address was found"
    unreached = sorted(name for name, _state in members if name not in fleet)
    if unreached:
        return f"the balancer lists {unreached}, which could not be reached by address"
    capable = balancer.capable_digests()
    accepted = [
        digest
        for digest in dict.fromkeys([*trust_digests(), *recent_release_digests()])
        if digest in capable
    ]
    if not accepted:
        return "no accepted image is marked as reading the balancer's PROXY line"
    failing = sorted(
        inst["name"]
        for inst, ok in _attest_instances(list(fleet.values()), ",".join(accepted))
        if not ok
    )
    if failing:
        return (
            f"{failing} do not attest an image marked as reading the balancer's "
            "PROXY line"
        )
    return None


def readmit_balancer_backend(region: str) -> None:
    """Return `region` to the balancer after its drain was cleared, if it may go.

    Never raises: the drain is already cleared, the region is back in DNS by
    instance address, and a backend left at capacity 0 is out of the balancer,
    which is the safe side. Repeating --clear-drain-region tries again.
    """
    try:
        refusal = region_balancer_refusal(region)
        # The check above attests the region, which takes tens of seconds. A
        # drain recorded meanwhile (an operator's) must find the region still
        # out of the balancer, so the record is read again right before the
        # capacity is restored.
        if refusal is None and region in persistent_drains():
            _warn(
                f"balancer: {region} was drained again while this clear was "
                "checking it; its backend stays at capacity 0 and the new drain stands"
            )
            return
        if refusal is None:
            outcome = balancer.set_capacity(region, 1)
            if outcome == "absent":
                log(f"balancer: {region}'s group is not a backend; nothing to put back")
            else:
                log(f"balancer: {region}'s backend is at capacity 1")
            return
    except SystemExit as exc:
        refusal = f"the check could not finish ({exc})"
    except (balancer.Unreadable, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        refusal = f"the check or the change could not finish ({exc})"
    _warn(
        f"balancer: {region} stays OUT of the balancer (backend at capacity 0): "
        f"{refusal}. It is served by instance address meanwhile. "
        f"--clear-drain-region {region} tries again; see "
        "docs/runbooks/gateway-balancer.md"
    )


class BalancerVerdict(NamedTuple):
    """What one pass established about the balancer (preconditions P1 to P5)."""

    eligible: bool
    reasons: tuple[str, ...]
    # The balancer completed a handshake that followed a caller's PROXY line.
    emergency: bool
    # A region that must not get canonical traffic is still a balancer target.
    inconsistent: bool
    address: str | None
    # The instances the balancer may select, each attested by address this pass.
    targets: tuple[dict, ...]
    # The digests a balancer target may attest, comma separated.
    capable: str
    # Instances the balancer lists, reports not HEALTHY and that did not
    # attest: it sends them nothing, so they were not judged (P4), as
    # "<name> in <region>".
    unsent: tuple[str, ...] = ()


class GroupListing(NamedTuple):
    """What the gateway groups said about their instances in one pass."""

    # (region, instance name) -> current action, for every instance of every
    # group that was read.
    actions: dict[tuple[str, str], str]
    # The regions whose group was read.
    read: frozenset[str]
    # The regions of the inventory, each holding one of the instances asked
    # about, whose group could not be read.
    unread: frozenset[str] = frozenset()


def read_groups(instances: Iterable[dict], *, again: bool = False) -> GroupListing:
    """The groups of the inventory's regions that hold one of `instances`,
    each read on its own, all at once.

    Together they take as long as the slowest of them: 48 s at most, for one
    that never answers (balancer.gcloud_json: three attempts of 15 s and the
    backoffs between them). A group that cannot be read is logged and left out
    of `read`: what it says of its own instances is then unknown, and every
    other region's instances are still judged by their own group. An instance
    in a region with no group of the inventory is in none. `again` is a read
    after the pass's first (instances_staying): it leaves instances out and
    confirms none as staying, and what it logs says so.

    Where there is a deadline (_CALL: the scheduled job's floor phase, and
    every read of who is staying, instances_staying) the reads have until
    then, and one that it cuts short is no group that cannot be read: it raises
    DeadlineExceeded, so that no listing is returned without it.
    """
    groups = gcp_enclave_groups()
    regions = sorted({inst["region"] for inst in instances if inst["region"] in groups})
    deadline = _CALL.deadline
    actions: dict[tuple[str, str], str] = {}
    read: set[str] = set()
    unread: set[str] = set()
    # Each read is given the phase's deadline, and what it answered, or raised,
    # is taken on this thread, in the regions' order. The pool waits for every
    # read, however it is left.
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(regions)), thread_name_prefix="groups") as pool:
        answers = [pool.submit(balancer.group_members, region, groups[region], deadline=deadline)
                   for region in regions]
        for region, answer in zip(regions, answers):
            try:
                members = answer.result()
            except balancer.DeadlineReached as exc:
                raise DeadlineExceeded(f"{_deadline_reached()}: {exc}") from exc
            except (balancer.Unreadable, ValueError) as exc:
                log(f"reconcile: the instances of {groups[region]} could not be read ({exc}); " + (
                    f"no more of {region} is left out as leaving this pass" if again else
                    f"none of {region} is left out as leaving, or confirmed as staying, this pass"))
                unread.add(region)
                continue
            actions.update({(region, name): action for name, action in members.items()})
            read.add(region)
    return GroupListing(actions, frozenset(read), frozenset(unread))


def leaving_instances(listing: GroupListing) -> frozenset[str]:
    """The instances that their group is deleting or abandoning."""
    return frozenset(name for (_region, name), action in listing.actions.items()
                     if action in balancer.LEAVING_ACTIONS)


def staying_instances(listing: GroupListing, instances: list[dict]) -> tuple[list[dict], list[str]]:
    """(staying, unconfirmed): the instances of `instances` that their own
    region's group, read in this pass, lists under one of STAYING_ACTIONS,
    and each other one as "<name> (<why>)".

    An instance attests by its address, and it can leave its group after
    that and before the group is read: one the group no longer lists, or
    lists as leaving it, restarting or recreating it, is no member that
    stands in for the balancer or survives below the floor. Nor is one
    whose group could not be read.
    """
    staying: list[dict] = []
    unconfirmed: list[str] = []
    for inst in instances:
        action = listing.actions.get((inst["region"], inst["name"]))
        if inst["region"] not in listing.read:
            unconfirmed.append(f"{inst['name']} (its region's group was not read)")
        elif action is None:
            unconfirmed.append(f"{inst['name']} (its group does not list it)")
        elif action not in balancer.STAYING_ACTIONS:
            unconfirmed.append(f"{inst['name']} (its group is {action} it)")
        else:
            staying.append(inst)
    return staying, unconfirmed


class StayingUnknown(RuntimeError):
    """Which instances are still running and staying could not be read."""


# How long that read may take, its retries included, in a pass with no
# deadline of its own (any but the scheduled job's): such a pass goes on
# without it (_probe_results), and the steps it runs in have timeouts.
STAYING_READ_SECONDS = 10.0


def instances_staying(instances: list[dict], mode: str, unread: set[str] | None = None) -> frozenset[str]:
    """The names of `instances` still running at their address and, with the
    setting on, that no group is deleting or abandoning.

    Read for each derived name's step once its probes, started ahead
    (start_derived_probes), have answered, and just before it writes
    (DerivedProbes.read). An instance that stopped, was deleted or replaced,
    or, with the setting on, began leaving its group since its probes ran is
    left out of that name: its own probes, run when the step was reached,
    left out an instance that had stopped answering, and the pass leaves
    out one its group is deleting or abandoning. The running instances are
    listed in every setting (_running_instances, as the pass's fleet was);
    with the setting on, the groups of the instances' regions are read too,
    beside that list, by the rule of the pass's first read of them
    (read_groups): one that cannot be read leaves nothing of its own region
    out, and every other region is judged by its own group.

    `unread` holds the regions whose group the pass has already failed to
    read, and gains those this read fails on. Their groups are not read again
    here: one that never answers takes 48 s to fail (read_groups), and read
    again for each name it would use up the phases that write them.

    In the job every read is bounded by the phase's deadline (_CALL), and one
    it cuts short raises DeadlineExceeded. Outside it, reads that are not all
    in after STAYING_READ_SECONDS raise StayingUnknown: a group they cut
    short is not one that cannot be read. So does a list of running instances
    that fails, or that names none of `instances`, which this pass found
    running moments ago: an empty answer is not taken as all of them gone.
    Both reads are waited for, and a deadline that either of them reached is
    what is raised, whatever the other did.
    """
    phase_ends = _CALL.deadline
    deadline = balancer._monotonic() + STAYING_READ_SECONDS if phase_ends is None else phase_ends
    failed = set() if unread is None else unread
    asked = [inst for inst in instances if inst["region"] not in failed] if mode != "off" else []

    def leaving_now() -> frozenset[str]:
        listing = read_groups(asked, again=True)
        failed.update(listing.unread)
        return leaving_instances(listing)

    # What each read raised: neither is lost because the other failed too.
    listed: list[dict] = []
    gone: frozenset[str] = frozenset()
    errors: list[Exception] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="staying") as executor:
        leaving = executor.submit(_call_until, deadline, _CALL.phase, leaving_now) if asked else None
        try:
            with _calls_until(deadline, _CALL.phase):
                listed = _running_instances()
            if instances and not {inst["name"] for inst in instances} & {row["name"] for row in listed}:
                raise ValueError("the running instances' list names none of them")
        except _READ_ERRORS as exc:
            errors.append(exc)
        if leaving is not None:
            try:
                gone = leaving.result()
            except _READ_ERRORS as exc:
                errors.append(exc)
    for exc in errors:
        if isinstance(exc, DeadlineExceeded):
            if phase_ends is None:
                raise StayingUnknown(
                    "could not read again which instances are still running and staying "
                    f"in {STAYING_READ_SECONDS:.0f} s"
                ) from exc
            raise DeadlineExceeded(
                f"{_CALL.phase} reached its deadline while it read again which instances "
                "are still running and staying"
            ) from exc
    if errors:
        raise StayingUnknown(
            "could not read again which instances are still running and staying "
            f"({'; '.join(map(str, errors))})"
        ) from errors[0]
    running = {(row["name"], row["ip"]) for row in listed}
    return frozenset(inst["name"] for inst in instances
                     if (inst["name"], inst["ip"]) in running and inst["name"] not in gone)


def staying_addresses(instances: list[dict], mode: str, unread: set[str] | None = None) -> frozenset[str]:
    """The addresses of those of `instances` still running and staying
    (instances_staying, and what it raises); none if there are none."""
    if not instances:
        return frozenset()
    names = instances_staying(instances, mode, unread)
    return frozenset(inst["ip"] for inst in instances if inst["name"] in names)


def evaluate_balancer(
    results: list[tuple[dict, bool]],
    allowed: list[str],
    excluded: set[str],
    leaving: frozenset[str] = frozenset(),
) -> BalancerVerdict:
    """Decide whether this pass may publish the balancer's address at all.

    `results` is the fleet's attestation by address, `allowed` the digests it
    was accepted against, `excluded` the regions that must get no canonical
    traffic (drained, pending, excluded by configuration), `leaving` the
    instances their group is deleting or abandoning. Everything must hold;
    any reason at all means instance addresses are published instead.

      P1  GEO routing is off (the combination is refused, not designed).
      P2  The address reads back; every target TCP proxy writes the PROXY
          line and ours fronts our backend service; the backend service is
          marked as one whose capacity the rollout owns, and its health check
          is the gateway's readiness answer (so that HEALTHY, below, means
          an instance that can attest).
      P3  Every backend is a gateway group of the inventory, and a region in
          `excluded` is at capacity 0.
      P4  Every instance the balancer sends to, behind a backend with
          capacity above 0, was reached by address and attests an image
          marked as reading the PROXY line, and at least MIN_HEALTHY of them
          do. "Sends to" is what the balancer's own list (`get-health`)
          reports HEALTHY: an instance it reports otherwise gets no new
          connection, so if it did not attest it is not judged, and it never
          counts toward MIN_HEALTHY. That is what lets a new instance, which
          answers its health check before it can attest, come up beside the
          others without withdrawing the balancer. Once the balancer's check
          is the gateway's readiness answer (`/ready`, which turns healthy
          only after the instance has served an attestation), HEALTHY means
          an instance that can attest. An instance in `leaving` that the
          balancer reports not HEALTHY is not judged either (its group is
          deleting or abandoning it); one it still reports HEALTHY must have
          attested, and is neither a target nor counted. A listed instance that attested is a target whatever
          its health, so every name it does not qualify for keeps instance
          addresses (Q1). A backend with no health answer, or a health list
          that cannot be read, withdraws. Because P2 requires the readiness
          check, HEALTHY here means an instance that has served an
          attestation; under the liveness check it would only mean one that
          is up.
      P5  A plain handshake through the address completes, and one that
          follows a PROXY line of our own does not.
    """
    global _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD
    reasons: list[str] = []
    emergency = inconsistent = False
    address: str | None = None
    targets: list[dict] = []
    capable_list: list[str] = []
    unsent: list[str] = []

    def verdict() -> BalancerVerdict:
        return BalancerVerdict(
            eligible=not reasons,
            reasons=tuple(reasons),
            emergency=emergency,
            inconsistent=inconsistent,
            address=address,
            targets=tuple(targets),
            capable=",".join(capable_list),
            unsent=tuple(unsent),
        )

    if CANONICAL_GEO:
        reasons.append("GEO routing is on; the balancer is not published together with it")
    try:
        # The one read at the start of the run (read_balancer_address); read
        # again here, with the full retries, only if that short read failed.
        address = _BALANCER_ADDRESS or balancer.address()
        _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD = address, False
    except balancer.Unreadable as exc:
        reasons.append(str(exc))
    # The alarm first, so that no other read can keep it from being raised,
    # and said here: nothing reads the verdict of a pass that is stopped, or
    # of a check that its deadline cuts short, before the verdict is in.
    if address is not None:
        if balancer.spoof_handshake(address, API_HOST.rstrip(".")):
            emergency = True
            reasons.append("the gateway path check failed (B7)")
            # Terse on purpose: a rollout's and the five-minute workflow's logs
            # are public. The runbook says what B7 is.
            log(
                "reconcile: EMERGENCY gateway path check failed (B7); see "
                "docs/runbooks/gateway-balancer.md"
            )
        elif not balancer.control_handshake(address, API_HOST.rstrip(".")):
            reasons.append("a plain TLS handshake through the balancer did not complete")
    try:
        balancer.require_proxies_write_the_line()
    except (balancer.Refused, balancer.Unreadable) as exc:
        reasons.append(str(exc))
    try:
        service = balancer.backend_service()
        backends = balancer.backends(service)
        members = balancer.health()
        capable = balancer.capable_digests()
    except balancer.Unreadable as exc:
        reasons.append(str(exc))
        return verdict()
    if not balancer.capacity_is_owned_by_the_rollout(service):
        reasons.append(
            "the backend service is not marked as one whose backends Terraform "
            f"leaves alone ({balancer.CAPACITY_OWNER_MARKER} in its description)"
        )
    try:
        if not balancer.health_check_requires_readiness(service):
            reasons.append(READINESS_REFUSAL)
    except balancer.Unreadable as exc:
        reasons.append(str(exc))

    groups = gcp_enclave_groups()
    known = known_enclave_regions()
    serving: list[balancer.Backend] = []
    for backend in backends:
        if backend.region not in known or groups.get(backend.region) != backend.group:
            reasons.append(
                f"backend {backend.group} in {backend.region} is not a gateway group "
                "of the inventory"
            )
        elif backend.capacity is None:
            reasons.append(f"{backend.region}'s backend has no readable capacity")
        elif backend.region in excluded:
            if backend.capacity != 0:
                inconsistent = True
                reasons.append(
                    f"{backend.region} must get no canonical traffic (drained, pending "
                    f"or excluded) but its backend is at capacity {backend.capacity:g}"
                )
        elif backend.capacity > 0:
            serving.append(backend)
        elif backend.capacity == 0:
            log(
                f"reconcile: balancer: {backend.region} is not drained but its backend "
                f"is at capacity 0, so it is out of the balancer; --clear-drain-region "
                f"{backend.region} re-admits it"
            )
        else:
            # Neither above 0 nor 0 (balancer.backends reads no such capacity):
            # not a region out of the balancer.
            reasons.append(f"{backend.region}'s backend has no readable capacity")

    attested = {inst["name"]: (inst, ok) for inst, ok in results}
    healthy = 0
    for backend in serving:
        if backend.region not in members:
            reasons.append(f"the balancer reported no health for {backend.region}'s backend")
            continue
        for name, state in members[backend.region]:
            found = attested.get(name)
            if name in leaving:
                # Its group is deleting or abandoning it, and no name keeps
                # it. Not judged while the balancer reports it not HEALTHY;
                # while it reports it HEALTHY it may still be sent connections,
                # so it must have attested, and it is still no target and
                # never counts toward MIN_HEALTHY.
                if state == "HEALTHY" and not (found is not None and found[1]):
                    reasons.append(
                        f"balancer target {name} in {backend.region} is leaving its group, "
                        "the balancer still reports it HEALTHY, and it did not attest"
                    )
                else:
                    log(
                        f"reconcile: balancer: {name} in {backend.region} is leaving its "
                        f"group (deleting or abandoning; {state}); it is not a target"
                    )
                continue
            if found is not None and found[1]:
                targets.append(found[0])
                healthy += state == "HEALTHY"
            elif state != "HEALTHY":
                # Not sent to, so not judged: a new instance before it can
                # attest, or one the balancer has already taken out.
                unsent.append(f"{name} in {backend.region}")
                log(
                    f"reconcile: balancer: {name} in {backend.region} did not attest, "
                    f"and the balancer reports it {state} and sends it nothing; "
                    "it is not judged this pass"
                )
            elif found is None:
                reasons.append(
                    f"balancer target {name} in {backend.region} was not reached by "
                    "address (not running, no external address, or not a gateway instance)"
                )
            else:
                reasons.append(f"balancer target {name} in {backend.region} does not attest")

    capable_list = [digest for digest in allowed if digest in capable]
    if not capable_list:
        reasons.append("no accepted image is marked as reading the balancer's PROXY line")
    elif targets and capable_list != list(allowed):
        # An accepted image predates the floor. Each target has to prove it
        # runs one that does not.
        for inst, ok in _attest_instances(targets, ",".join(capable_list)):
            if not ok:
                reasons.append(
                    f"balancer target {inst['name']} in {inst['region']} runs an image "
                    "from before the gateway read the balancer's PROXY line"
                )
    if healthy < MIN_HEALTHY:
        reasons.append(
            f"only {healthy} attested, healthy instance(s) stand behind the balancer "
            f"(< MIN_HEALTHY={MIN_HEALTHY})"
        )
    return verdict()


class BalancerPublisher:
    """What a pass publishes of the balancer, name by name.

    A policy name never takes the balancer's address, in any setting: the
    confidential and trusted names, and NYTE's confidential name, the names
    whose instances must pass a policy probe (`policy=True`). They keep the
    instances that passed their tier's probe in this pass. The balancer can
    send a connection to an instance that probe has not covered: a region
    that --clear-drain-region puts back gets its capacity after only the
    canonical attestation (region_balancer_refusal), and an instance its
    group is deleting, while the balancer still reports it HEALTHY, is left
    out of this pass's probes (main) but can still be sent connections. A
    check of the balancer's own path cannot see either, so these names stay
    on instance addresses.

    For any other name the balancer's address goes under it only if the
    pass-wide verdict holds and, for that name:

      Q1  every balancer target is in the name's own qualified instance set
          (the probe each name already has), and
      Q2  attestation THROUGH the balancer's address passes for every server
          name the verdict covers: the image is one marked as reading the
          PROXY line, the certificate and nonce are bound, debug is off, and
          the exporter channel binding holds (TLS ends in the workload).

    Anything else returns the name's instance set unchanged, which is what
    `off` publishes.
    """

    def __init__(self, mode: str, verdict: BalancerVerdict) -> None:
        self.mode = mode
        self.verdict = verdict
        self.withdrawn: list[str] = list(verdict.reasons)
        self.published: list[str] = []
        self._through: dict[str, bool] = {}

    @property
    def eligible(self) -> bool:
        return not self.withdrawn

    def _attests_through(self, host: str) -> bool:
        """Q2 for the server name `host`, asked at most once a pass."""
        if host not in self._through:
            assert self.verdict.address is not None
            self._through[host] = attest(
                self.verdict.address,
                self.verdict.capable,
                api_host=host,
                require_exporter=True,
            )
        return self._through[host]

    def require_canonical(self, host: str) -> None:
        """The canonical name's own check through the balancer decides for every name."""
        if self.eligible and not self._attests_through(host):
            self.withdrawn.append(f"attestation through the balancer failed for {host}")

    def addresses(
        self,
        label: str,
        hosts: list[str],
        qualified_ips: list[str],
        *,
        policy: bool = False,
    ) -> list[str]:
        """What to publish for a name whose attested instance set is `qualified_ips`.

        A policy name gets `qualified_ips` in every setting (class docstring).
        """
        if policy:
            return qualified_ips
        if not self.eligible:
            return qualified_ips
        outside = sorted({inst["name"] for inst in self.verdict.targets
                          if inst["ip"] not in qualified_ips})
        if outside:
            log(
                f"reconcile: balancer: not published under {label}: balancer "
                f"target(s) {outside} did not qualify for it; publishing instance addresses"
            )
            return qualified_ips
        for host in hosts:
            if not self._attests_through(host):
                log(
                    f"reconcile: balancer: not published under {label}: attestation "
                    f"through the balancer failed for {host}; publishing instance addresses"
                )
                return qualified_ips
        self.published.append(label)
        assert self.verdict.address is not None
        if self.mode == "only":
            return [self.verdict.address]
        return sorted({*qualified_ips, self.verdict.address})


def _error(message: str) -> None:
    # An error annotation in a workflow run; a plain line anywhere else.
    prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "ERROR: "
    log(prefix + message)


def canonical_below_the_floor(
    mode: str,
    verdict: BalancerVerdict | None,
    *,
    apply: bool,
    survivors: Callable[[], tuple[list[str], str | None]] = lambda: ([], "nothing was asked"),
) -> bool:
    """Below the floor nothing is reconciled, so the balancer's address is handled here.

    The floor leaves the last-good canonical records in place when fewer than
    MIN_HEALTHY instances attest. Such a record can hold the balancer's
    address from an earlier pass, and this pass verified nothing that stands
    behind it: fewer than MIN_HEALTHY attested instances cannot satisfy P4,
    and the caller's-line finding (B7) ends here too.

      only   The records are left as they are, the balancer's address
             included: it is what the setting publishes, and the balancer
             itself sends connections only to instances its readiness check
             reports ready. The way back is `off`. Except in the B7
             emergency (the balancer takes a caller's PROXY line for its
             own): then as `mixed`, below.
      mixed  The balancer's address goes from a record that holds instance
             addresses beside it; they stay, as the floor has always left
             them. A record that is the balancer's address alone is left as
             it is, and that is logged as an error.
      off    The operator's way away from the balancer, which may be what is
             broken, so its address goes in every case where something can
             take its place. From a record that holds instance addresses
             beside it, as with `mixed`. A record that is the balancer's
             address alone gets `survivors()`: the instances that attest in
             this pass, outside drained, pending and excluded regions, that
             their own group lists as staying. One is enough: one attested
             instance serves callers, a balancer the operator turned away
             from may not. It is written at FLOOR_FALLBACK_TTL, and every
             later pass below the floor under `off` gives a record that
             carries it the survivors of that pass in turn, until a pass
             above the floor republishes it: an instance that stops
             attesting does not stay the one address callers get. With no
             survivors the record is left and that is logged as an error.
             The address is the one the run read at its start
             (read_balancer_address): if that read failed it is not read
             again, so no record is known to hold it and none is changed for
             it (that is logged as an error), while a floor fallback still
             follows the survivors.

    No older list of addresses (the per-region records, say) ever takes the
    balancer's place: it can hold instances that no longer attest or are
    being deleted.

    True if a record is the floor fallback after this pass (written now, or
    left as it was because it already held the survivors). A failed read or
    write is an error and is not raised: the caller exits non-zero either
    way. A drain set or a setting that changed meanwhile still stops the
    pass (DrainsChangedError, from the write's own re-check). So does the
    deadline this runs under in the scheduled job (canonical_deadline): a
    read, a group's read or a write that it cuts short is none of those
    failures, says nothing of what a record or a group holds, and raises
    DeadlineExceeded; nothing more is read or written.
    """
    if mode == "only" and not (verdict is not None and verdict.emergency):
        log(
            "reconcile: floor: setting only: the canonical records are left as they "
            "are, the balancer's address included; `--set-balancer-mode off` is the "
            "way back (docs/runbooks/gateway-balancer.md, \"Below the floor\")"
        )
        return False
    records = [(DNS_ZONE, RECORD, "canonical")]
    records += [(zone, record, "compatibility mirror") for zone, record in CANONICAL_MIRRORS]
    # The plain NYTE name is not here: reconcile_nyte qualifies its own
    # instances in every pass, below the floor included, and never keeps the
    # balancer's address there (it needs a publishable balancer).
    published: list[tuple[str, str, str, list[str], bool]] = []
    for zone, record, label in records:
        try:
            current = current_dns_record(zone, record, "A")
            # A GEO policy is built from instances only and never holds it.
            if current is None or "routingPolicy" in current:
                continue
            ips = record_ips(current)
        except DeadlineExceeded:
            raise
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            _error(f"reconcile: floor: {label} {record} could not be read: {exc}")
            continue
        if ips:
            published.append((zone, record, label, ips, current.get("ttl") == FLOOR_FALLBACK_TTL))
    if not published:
        return False
    if verdict is not None:
        # Read once a run: evaluate_balancer, which this pass ran, read it or
        # failed to with the full retries; that failure is not waited out again.
        address, unread = verdict.address, "it could not be read in this run"
    else:
        # `off` ran no evaluate_balancer: the run's own read, at its start
        # (read_balancer_address: one attempt, within REDACTION_READ_SECONDS),
        # and no other. If that one failed, no read with the retries follows:
        # the way back does not wait on it. A record that holds the address
        # then keeps it (said below), and the floor fallback still follows
        # the survivors, since it holds only instances a pass published.
        address, unread = _BALANCER_ADDRESS, "it could not be read at the start of this run"
    if address is None:
        _error(
            "reconcile: floor: the last-good records were not checked for the "
            f"balancer's address, so one that holds it keeps it: {unread}"
        )
        if mode != "off":
            return False
        # The floor fallback holds only instances a pass published, never
        # the balancer's address: it still follows the survivors (below,
        # `marked`). No other record is touched: none is `alone`.
    standing: tuple[list[str], str | None] | None = None
    fallback = False
    for zone, record, label, ips, marked in published:
        alone = address is not None and set(ips) == {address}
        ttl: int | None = None
        if address is not None and address in ips and not alone:
            kept = sorted(ip for ip in ips if ip != address)
            change = (f"withdrawing the balancer's address from {label} {record}; the "
                      f"last-good instance addresses {kept} stay")
        elif mode == "off" and (alone or marked):
            what = "the balancer's address alone" if alone else "the floor fallback"
            if standing is None:
                standing = survivors()
            kept, unconfirmed = standing
            if not kept:
                why = unconfirmed or "no instance attests outside drained, pending and excluded regions"
                _error(
                    f"reconcile: floor: {label} {record} is {what} and the setting is off, but "
                    f"nothing can take its place ({why}); left in place"
                    + (", so callers still reach the balancer" if alone else "")
                    + ". See docs/runbooks/gateway-balancer.md, \"Below the floor\""
                )
                continue
            if marked and sorted(ips) == kept:
                fallback = True
                log(f"reconcile: floor: {label} {record} is the floor fallback and holds the "
                    f"{len(kept)} instance(s) that attest in this pass; left as it is")
                continue
            ttl = FLOOR_FALLBACK_TTL
            change = (f"{label} {record} is {what} and the setting is off: publishing the "
                      f"{len(kept)} instance(s) that attest in this pass {kept} in its place, "
                      f"below the floor of {MIN_HEALTHY} (the floor fallback, TTL {ttl})")
        elif alone:
            _error(
                f"reconcile: floor: {label} {record} is the balancer's address alone "
                f"(setting {mode}), and fewer than {MIN_HEALTHY} instances attest, so "
                "nothing current can take its place; left in place. See "
                "docs/runbooks/gateway-balancer.md, \"Below the floor\""
            )
            continue
        else:
            continue
        try:
            log(f"reconcile: floor: {change}")
            if apply:
                set_dns_ips(zone, record, kept, **({} if ttl is None else {"ttl": ttl}))
                fallback = fallback or ttl is not None
                log(f"reconcile: floor: APPLIED {label} {record}")
            else:
                log(f"reconcile: floor: DRY-RUN {label} {record} (pass --apply to change DNS)")
        except DeadlineExceeded:
            raise
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            what = ("publish the floor fallback in" if ttl is not None
                    else "withdraw the balancer's address from")
            _error(f"reconcile: floor: could not {what} {label} {record}: {exc}")
    return fallback


def replace_cname_with_ips(
    zone: str,
    record: str,
    cname: dict,
    ips: list[str],
    *,
    ttl: int | None = None,
) -> None:
    """Atomically replace an existing CNAME with an attested A record.

    `cname` is the record set as current_dns_record read it. What the
    transaction removes must be exactly what the record holds, so both are
    read here by the value rule: its rrdatas a non-empty list of names that
    are not blank, none twice, and its TTL, if listed, a whole number of
    seconds (0 included; absent is TTL). Anything else raises RuntimeError,
    which does not say what it held, before any transaction starts."""
    try:
        cname_values = unique(identity(value) for value in members(cname.get("rrdatas")))
    except ValueError:
        raise RuntimeError(f"the CNAME {record} could not be read: it has no list of values") from None
    cname_ttl = cname.get("ttl", TTL)
    if isinstance(cname_ttl, bool) or not isinstance(cname_ttl, int) or cname_ttl < 0:
        raise RuntimeError(f"the CNAME {record} could not be read: its TTL is not a number of seconds")

    with tempfile.TemporaryDirectory(prefix="quill-dns-transaction-") as temp_dir:
        transaction_file = str(Path(temp_dir) / "transaction.yaml")

        def _run(args: list[str]) -> None:
            result = _run_by_the_deadline(
                [
                    "gcloud", "dns", "record-sets", "transaction", *args,
                    "--zone", zone,
                    "--project", PROJECT,
                    "--transaction-file", transaction_file,
                ],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                raise RuntimeError(
                    f"DNS transaction for {record} failed: "
                    f"{(result.stderr or result.stdout).strip()}"
                )

        _run(["start"])
        _run([
            "remove", *cname_values,
            "--name", record,
            "--type", "CNAME",
            "--ttl", str(cname_ttl),
        ])
        _run([
            "add", *ips,
            "--name", record,
            "--type", "A",
            "--ttl", str(TTL if ttl is None else ttl),
        ])
        # The transaction file is local until this call; nothing has changed
        # in the zone yet, so this is the last moment the drains can be checked.
        _check_pinned_drains()
        _run(["execute"])


def set_dns_ips(zone: str, record: str, ips: list[str], *, ttl: int | None = None) -> None:
    """Atomically set the A record to `ips` (replace; no transaction race).

    `record-sets update` overwrites the record's rrdatas + ttl regardless of the
    current value, so we never read-then-`remove` the old IPs. The old
    transactional path raced: it `remove`d the exact ttl+rrdatas it had read a
    moment earlier, and if the record drifted in between — a concurrent reconcile
    tick, or simply a pre-existing different TTL — the `remove` failed on an exact
    mismatch and aborted the whole reconcile. That is what failed the 2026-06-19
    deploy at the "Reconcile DNS before us-east4 canary" step."""
    # Cloud DNS forbids a CNAME and any other record type at the same name.
    # Cold regional endpoints are CNAMEs, so their first attested deployment
    # must replace CNAME -> A in ONE authoritative transaction. A separate
    # delete/create would introduce an avoidable NXDOMAIN window.
    cname = current_dns_record(zone, record, "CNAME")
    if cname is not None:
        try:
            replace_cname_with_ips(zone, record, cname, ips, **({} if ttl is None else {"ttl": ttl}))
            return
        except DeadlineExceeded:
            # Cut short by the phase's deadline: not a promotion that lost a
            # race, and no time is left to read the record again.
            raise
        except RuntimeError:
            # A concurrent reconciler may have completed the promotion. Re-read
            # once; if the CNAME still exists, surface the original failure.
            refreshed = current_dns_record(zone, record, "CNAME")
            if refreshed is not None:
                raise

    cur = current_dns_ips(zone, record)

    def _run(verb: str):
        # Inside the runner, so the retry below is checked as well: it is a
        # second attempt to change the record, seconds later, and the reason it
        # exists — the record changed under us — is exactly when a drain may
        # have been set too.
        _check_pinned_drains()
        return _run_by_the_deadline(
            ["gcloud", "dns", "record-sets", verb, record,
             "--zone", zone, "--project", PROJECT,
             "--type", "A", "--ttl", str(TTL if ttl is None else ttl), "--rrdatas", ",".join(ips)],
            capture_output=True, text=True)

    verb = "update" if cur else "create"
    p = _run(verb)
    if p.returncode != 0:
        # Record existence flipped under us (a concurrent writer created/deleted
        # it between our read and write): try the other verb once.
        p = _run("create" if verb == "update" else "update")
        if p.returncode != 0:
            raise RuntimeError(
                f"set_dns_ips({record}) failed: {(p.stderr or p.stdout).strip()}")


def reconcile_dns_record(
    zone: str,
    record: str,
    healthy_ips: list[str],
    *,
    apply: bool,
    label: str,
    current_ips: list[str] | None = None,
    floor_fallback: bool = False,
) -> None:
    """Reconcile one canonical or compatibility record to one healthy set.

    `floor_fallback`: the record carries FLOOR_FALLBACK_TTL, and is written
    again, at TTL, even if it holds `healthy_ips` already, so that a later
    pass below the floor does not take it for the fallback. Applied, what
    the record holds is handed to the Route 53 copy (_published)."""
    current = sorted(current_dns_ips(zone, record) if current_ips is None else current_ips)
    if current == healthy_ips and not floor_fallback:
        log(f"reconcile: {label} {record} already correct ({len(healthy_ips)} A)")
        if apply:
            _published(zone, record, healthy_ips)
        return

    log(f"reconcile: {label} {record} {_shown(current)} -> {_shown(healthy_ips)}"
        + (f" (the floor fallback, at TTL {TTL} again)" if floor_fallback else ""))
    if apply:
        set_dns_ips(zone, record, healthy_ips)
        _published(zone, record, healthy_ips)
        log(f"reconcile: APPLIED {label} {record}")
    else:
        log(f"reconcile: DRY-RUN {label} {record} (pass --apply to change DNS)")


def canonical_geo_record(record: str, healthy: list[dict]) -> dict:
    """Group the already attested, drain/exclusion-filtered canonical fleet."""
    by_region: dict[str, set[str]] = {}
    for instance in healthy:
        by_region.setdefault(instance["region"], set()).add(instance["ip"])
    items = [{"location": region, "healthCheckedTargets": {"externalEndpoints": sorted(ips)}}
             for region, ips in sorted(by_region.items()) if ips]
    if not items:
        raise ValueError("refusing to publish an empty GEO policy")
    # Attestation controls admission; native TCP liveness survives a stopped
    # reconciler. Never fence clients into a failed region.
    return {"name": record, "type": "A", "ttl": TTL,
            "routingPolicy": {"healthCheck": GEO_HEALTH_CHECK,
                              "geo": {"enableFencing": False, "items": items}}}


def verify_geo_zones(healthy: list[dict]) -> None:
    """External endpoint checks require public DNS; enforce DNSSEC item limit."""
    counts: dict[str, set[str]] = {}
    for instance in healthy:
        counts.setdefault(instance["region"], set()).add(instance["ip"])
    for zone in sorted({DNS_ZONE} | {zone for zone, _ in CANONICAL_MIRRORS}):
        config = gcloud_json(["dns", "managed-zones", "describe", zone])
        if not isinstance(config, dict) or config.get("visibility") != "public":
            raise ValueError("GEO external health checks require a public managed zone")
        dnssec_config = config.get("dnssecConfig")
        dnssec = dnssec_config.get("state") if isinstance(dnssec_config, dict) else None
        if dnssec not in {"off", "on"}:
            raise ValueError("GEO requires a known managed-zone DNSSEC state")
        if dnssec == "on" and any(len(ips) > 1 for ips in counts.values()):
            raise ValueError("DNSSEC allows at most one health-checked IP per GEO item")


def _dns_record_data(value):
    """Strip output-only DNS metadata, preserving the exact old data for CAS."""
    if isinstance(value, dict):
        return {key: _dns_record_data(item) for key, item in value.items()
                if key not in {"kind", "signatureRrdatas"}}
    if isinstance(value, list):
        return [_dns_record_data(item) for item in value]
    return value


def _same_dns_record(current: dict | None, desired: dict) -> bool:
    if current is None:
        return False
    current = _dns_record_data(current)
    if "routingPolicy" in current:
        current.pop("rrdatas", None)  # API may serialize an empty repeated field
        geo = current["routingPolicy"].get("geo")
        if geo is not None:
            geo.setdefault("enableFencing", False)
            for item in geo.get("items", []):
                if "rrdatas" in item:
                    if item["rrdatas"]:
                        item["rrdatas"] = sorted(item["rrdatas"])
                    else:
                        item.pop("rrdatas")
                targets = item.get("healthCheckedTargets")
                if targets and "externalEndpoints" in targets:
                    targets["externalEndpoints"] = sorted(targets["externalEndpoints"])
            geo["items"] = sorted(geo.get("items", []), key=lambda item: item["location"])
    else:
        current["rrdatas"] = sorted(current.get("rrdatas", []))
    return current == desired


def submit_dns_change(zone: str, change: dict) -> None:
    """One atomic Cloud DNS changes.create, authenticated like the CLI reads.

    gcloud's transaction YAML reader (including SDK 575) discards routingPolicy.
    Send the native API shape instead. Never issue a standalone delete. On an
    ambiguous transport failure the next pass re-reads the authoritative set.
    While a phase's deadline is set (_calls_until), the request
    answers or raises by it, the reading of its answer included
    (_dns_change_by_the_deadline); otherwise urlopen's timeout bounds each
    socket operation, as it always did.
    """
    token = _run_by_the_deadline(
        ["gcloud", "auth", "print-access-token", "--project", PROJECT],
        check=True, capture_output=True, text=True, timeout=GCLOUD_TIMEOUT_SECONDS,
    ).stdout.strip()
    if not token:
        raise RuntimeError("gcloud returned no DNS access token")
    url = ("https://dns.googleapis.com/dns/v1/projects/"
           + urllib.parse.quote(PROJECT, safe="") + "/managedZones/"
           + urllib.parse.quote(zone, safe="") + "/changes")
    request = urllib.request.Request(
        url, data=json.dumps(change).encode(), method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    # Token acquisition can take time; check immediately before the mutation.
    _check_pinned_drains()
    if _CALL.deadline is None:
        with urllib.request.urlopen(request, timeout=_bounded(GCLOUD_TIMEOUT_SECONDS)) as response:
            result = json.load(response)
    else:
        result = json.loads(_dns_change_by_the_deadline(request, _CALL.deadline))
    try:
        identity(result.get("id") if isinstance(result, dict) else None)
    except ValueError:
        raise RuntimeError("Cloud DNS returned no change ID; re-read before retrying") from None


# The most one receive of a change request's answer asks for
# (_dns_change_answer). The answer echoes the change, a few kilobytes at
# most: this sizes a receive; it does not cap the answer.
_DNS_CHANGE_READ_BYTES = 65536


def _dns_change_answer(request: urllib.request.Request, timeout: float, deadline: float, phase: str) -> bytes:
    """Send one change request and read its answer: the worker thread of
    _dns_change_by_the_deadline, for the caller's `phase` (this thread has
    no _CALL of its own).

    `timeout` bounds each socket operation, as urlopen's always did. The
    body is read one receive at a time (read1), and the deadline is checked
    before each: once it has passed, the worker stops at its next receive.
    A body cut short of its Content-Length is an IncompleteRead, as read()
    would have raised.
    """
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = bytearray()
        while True:
            if balancer._monotonic() >= deadline:
                raise DeadlineExceeded(f"{phase} reached its deadline")
            chunk = response.read1(_DNS_CHANGE_READ_BYTES)
            if not chunk:
                break
            body += chunk
        # read1, unlike read, ends quietly where a body stops short of its
        # Content-Length; what is still owed says it did.
        if response.length:
            raise http.client.IncompleteRead(bytes(body), response.length)
    return bytes(body)


def _dns_change_by_the_deadline(request: urllib.request.Request, deadline: float) -> bytes:
    """A change request's answer, returned, or raised, by `deadline` (_CALL.deadline).

    The request runs on a worker thread (_dns_change_answer), which this
    waits for only until the deadline (_answer_by), whatever the request is
    doing then: connecting, sending, or reading the status line, the headers
    or the body. The change it sent may still land, as after any timeout: the
    next pass reads the record again. (gcp_gateway_balancer._get_json bounds
    the capability tag listing the same way.)

    Near the deadline the worker's socket timeout is what is left of the
    phase, so it ends with the wait, and either may be first. Its timeout is
    the deadline too, then, and is raised as that.
    """
    timeout = _bounded(GCLOUD_TIMEOUT_SECONDS)
    phase = _CALL.phase
    cut = f"{phase} reached its deadline before the change request answered"
    try:
        return _answer_by(deadline, lambda: _dns_change_answer(request, timeout, deadline, phase),
                          cut, worker="dns-change-request")
    except (TimeoutError, urllib.error.URLError) as exc:
        # urlopen wraps a timeout before the answer's headers; one while the
        # headers or the body are read is raised bare.
        reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        if timeout < GCLOUD_TIMEOUT_SECONDS and isinstance(reason, TimeoutError):
            raise DeadlineExceeded(cut) from None
        raise


def replace_dns_record(zone: str, desired: dict, *, conflict_rereads: int = 1) -> None:
    """Replace either A shape in one atomic change, with `conflict_rereads` conflict re-reads.

    One by default. A caller that retries a conflict itself, after a backoff
    (reconcile_membership_record), passes 0, so that each of its attempts is
    one change request.
    """
    try:
        record_ips(desired)
    except ValueError as exc:
        # record_ips raises for a policy that holds no address.
        raise ValueError(f"refusing to publish an empty canonical record ({exc})") from None
    for attempt in range(conflict_rereads + 1):
        current = current_dns_record(zone, desired["name"], "A")
        if _same_dns_record(current, desired):
            return
        if current is None:
            current = current_dns_record(zone, desired["name"], "CNAME")
        change = {"additions": [desired],
                  "deletions": [_dns_record_data(current)] if current is not None else []}
        _check_pinned_drains()
        try:
            submit_dns_change(zone, change)
            return
        except urllib.error.HTTPError as exc:
            # An exact deletion mismatch/concurrent change is safe: Cloud DNS
            # rejects the ENTIRE change. Re-read, never delete separately.
            if attempt >= conflict_rereads or exc.code not in {409, 412}:
                raise


def reconcile_canonical_record(
    zone: str, record: str, healthy_ips: list[str], healthy: list[dict],
    *, apply: bool, label: str, force_flat: bool = False,
) -> None:
    current = current_dns_record(zone, record, "A")
    # Also maintain previously degraded flat records on subsequent passes;
    # no persistent marker is needed. Missing records wait for a valid check.
    if force_flat and current is None:
        log(f"reconcile: REFUSED new canonical {record}: GEO health check invalid")
        return
    if not CANONICAL_GEO and not (current and "routingPolicy" in current):
        # Preserve the default flat writer and logs, including its race retry.
        reconcile_dns_record(zone, record, healthy_ips, apply=apply, label=label,
                             current_ips=record_ips(current) if current else [],
                             floor_fallback=bool(current) and current.get("ttl") == FLOOR_FALLBACK_TTL)
        return
    desired = (canonical_geo_record(record, healthy) if CANONICAL_GEO and not force_flat else
               {"name": record, "type": "A", "ttl": TTL, "rrdatas": healthy_ips})
    if _same_dns_record(current, desired):
        log(f"reconcile: {label} {record} already correct")
        if apply:
            _published(zone, record, record_ips(desired))
        return
    log(f"reconcile: {label} {record} -> {json.dumps(desired, sort_keys=True)}")
    if apply:
        replace_dns_record(zone, desired)
        _published(zone, record, record_ips(desired))
        log(f"reconcile: APPLIED {label} {record}")
    else:
        log(f"reconcile: DRY-RUN {label} {record} (pass --apply to change DNS)")


# The attested membership, published as a record of its own beside the
# canonical name and each of its mirrors: _gateway-vms.api.trustedrouter.com
# and _gateway-vms.api.quillrouter.com. It holds the instances this pass would
# publish under the canonical name with the balancer `off` (attested, of a
# region that gets canonical traffic), less any instance its group is
# deleting or abandoning, in every setting, so it never holds the balancer's
# address. quill-router's receipt-key collector reads it to reach every
# instance once: under `only` the canonical name is the balancer's address
# alone, and the per-region names neither list every member nor only members.
MEMBERSHIP_PREFIX = "_gateway-vms."
# Beside each A record, one TXT value `v2 at=<unix seconds> set=<digest>`:
# when a pass last verified the record (wrote it, or read it back as right),
# and which addresses it verified. The digest is the first 16 hex digits of
# the SHA-256 of those addresses, each as its dotted quad, without
# duplicates, sorted as strings and joined by newlines, with no newline at
# the end (membership_set_digest). A reader refuses a membership whose marker
# is missing, not of this form, old (quill-router: older than 15 minutes) or
# ahead of its clock, or names another set of addresses than the A record
# beside it, so a record that stopped being reconciled, or that anything but
# a verifying pass changed, is refused rather than trusted. The marker is
# written only after the A record is verified, and names the addresses
# verified. Rewritten at most every MEMBERSHIP_MARKER_REFRESH_SECONDS, and
# whenever the set changes: with passes two minutes apart, about one Cloud
# DNS write per name every six minutes, and a marker at most about seven
# minutes old while passes succeed. (There was a `v1 at=<seconds>`, with no
# digest, before any reader: no reader accepts it, and a pass rewrites it.)
MEMBERSHIP_MARKER_REFRESH_SECONDS = 300
# A membership record that a pass could not reconcile because a read failed
# (the groups', or the record's own before any write), or whose marker alone
# could not be rewritten, is a warning while its marker is younger than this
# and, unless the groups could not be read, names the set the pass would
# publish: the next pass tries again, and the reader still has at least
# seven minutes, three passes, before its 15-minute limit, trusting a set
# that is still right. The first pass to see a marker this old is
# under ten minutes from its last refresh, at least five before the limit.
# From this age on, with no marker that can be read, and for every other
# failure (_membership_not_reconciled), the pass fails, with the line the
# reconciler's alert reads.
MEMBERSHIP_MARKER_ALERT_SECONDS = 480
# How far ahead of this clock a marker may be and still count as written
# now: another pass's clock, a little ahead of this one's. Further ahead,
# it is not trusted, and is rewritten.
MEMBERSHIP_MARKER_SKEW_SECONDS = 30
# One marker write is tried this many times in all, after a backoff that
# doubles from MEMBERSHIP_MARKER_RETRY_SECONDS (set_membership_marker).
MEMBERSHIP_MARKER_WRITE_ATTEMPTS = 3
MEMBERSHIP_MARKER_RETRY_SECONDS = 2.0
# The same for one membership A record's write (reconcile_membership_record):
# each attempt reads the record again, re-checks the drains and sends one
# change request (replace_dns_record, with no conflict retry of its own).
# One that still fails fails the pass at once.
MEMBERSHIP_RECORD_WRITE_ATTEMPTS = 3
MEMBERSHIP_RECORD_RETRY_SECONDS = 2.0
# The membership phase's deadline (membership_deadline), in every pass: at
# most this long, and over no later than MEMBERSHIP_RESERVED_SECONDS before
# RECONCILE_JOB_SECONDS, the scheduled job's timeout, counted from when the
# run began, so that the names after it keep the time they had before the
# membership existed.
#
# The rest bind only an execution of the scheduled job (job_started), which
# has that timeout and a lease to release before it. With flat records it
# writes the membership first, before the derived names, whose probes and
# writes took 80 s on 2026-12-06 and left a membership after them no time. A
# pass that a workflow, a recovery or an operator runs keeps the order it
# always had, the membership just before the canonical name, and the time:
# one that fails, or outlasts its step's own timeout, can stop a rollout or a
# recovery halfway. In the job, counted from when the run began:
#
#   The derived names, NYTE, confidential and Trusted (derived_deadline), end
#   DERIVED_RESERVED_SECONDS before the timeout. With the membership first,
#   2026-12-06's slowest pass would have finished them 133 s after taking its
#   lease (40.5 s to the first write, 12.1 s of membership writes, then their
#   80.4 s), and the run began a little before the lease.
#
#   The canonical phase, the canonical name, its mirrors and the regional
#   names (canonical_deadline), ends CANONICAL_RESERVED_SECONDS before it. So
#   does the floor phase, which takes its place below the floor
#   (canonical_below_the_floor).
#
#   The lease's release (cleanup_deadline), after the [FAIL] lines, ends
#   CLEANUP_RESERVED_SECONDS before it. What is left is for the task's
#   start-up, which the timeout counts and the run does not: almost always
#   under 10 s. A release that starts too late for that still gets
#   CLEANUP_MINIMUM_SECONDS.
#
# Every probe, read, write and backoff of a phase, a change request's answer
# included, is bounded by its deadline (_calls_until, _run_by_the_deadline),
# and so is what runs beside the phases: the derived names' probes, started
# ahead, and the certificate delegations by derived_deadline, the regional
# names' probes and the balancer's check by canonical_deadline (_call_until,
# _answer_by). All of it has ended before the lease is released (_end_run).
# A name that a deadline cuts short keeps its last-good record, and the pass
# fails, with a `[FAIL]` line after every other name.
MEMBERSHIP_PHASE_SECONDS = 45.0
MEMBERSHIP_RESERVED_SECONDS = 60.0
DERIVED_RESERVED_SECONDS = 40.0
CANONICAL_RESERVED_SECONDS = 25.0
CLEANUP_RESERVED_SECONDS = 15.0
CLEANUP_MINIMUM_SECONDS = 2.0
RECONCILE_JOB_SECONDS = 180.0
_MEMBERSHIP_MARKER = re.compile(r"v2 at=([0-9]{1,12}) set=([0-9a-f]{16})")


class MembershipRecordNotWritten(RuntimeError):
    """A membership A record's write failed, after its retries if it was transient."""


class MembershipMarkerNotWritten(RuntimeError):
    """A membership record's freshness marker could not be written."""


def membership_record(record: str) -> str:
    """The membership record of the canonical or mirror record `record`."""
    return MEMBERSHIP_PREFIX + record.rstrip(".") + "."


def membership_now() -> int:
    """The time a freshness marker records, in Unix seconds."""
    return int(time.time())


def membership_set_digest(ips: list[str]) -> str:
    """The digest of a set of addresses that a freshness marker names."""
    joined = "\n".join(sorted(set(ips)))
    return hashlib.sha256(joined.encode("ascii")).hexdigest()[:16]


def membership_marker_value(at: int, ips: list[str]) -> str:
    """The TXT value of a freshness marker, quoted as Cloud DNS takes it."""
    return f'"v2 at={at} set={membership_set_digest(ips)}"'


def membership_marker(rrdatas: list[str]) -> tuple[int, str] | None:
    """(time, digest) of a freshness marker's one TXT value; None if it has none.

    One pair of outer quotes is taken off, as Cloud DNS lists a TXT value;
    nothing else is.
    """
    if len(rrdatas) != 1:
        return None
    value = rrdatas[0].strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    match = _MEMBERSHIP_MARKER.fullmatch(value)
    return (int(match.group(1)), match.group(2)) if match else None


def _marker_age(at: int, now: int) -> int | None:
    """Seconds since `at`; 0 up to MEMBERSHIP_MARKER_SKEW_SECONDS ahead, None further."""
    age = now - at
    if age < -MEMBERSHIP_MARKER_SKEW_SECONDS:
        return None
    return max(age, 0)


def set_membership_marker(zone: str, record: str, value: str, *, exists: bool) -> None:
    """Write `value` as `record`'s one TXT value, re-checking the drains first.

    `exists` says whether the record has a TXT value now: an update if so, a
    create if not. A write that fails is tried again, up to
    MEMBERSHIP_MARKER_WRITE_ATTEMPTS in all, after a backoff that doubles from
    MEMBERSHIP_MARKER_RETRY_SECONDS. Before each retry the record is read
    again, and the verb changes only if the record appeared or disappeared
    meanwhile (another writer); otherwise the failure was transient, and the
    same verb is tried again. Raises MembershipMarkerNotWritten if every
    attempt fails, and DeadlineExceeded at the phase's deadline, an attempt
    it cuts short included.
    """

    def _run(verb: str) -> tuple[int, str]:
        # As in set_dns_ips: every attempt to change a record re-checks the
        # drains and the setting this pass read, the retries included.
        _check_pinned_drains()
        try:
            p = _run_by_the_deadline(
                ["gcloud", "dns", "record-sets", verb, record,
                 "--zone", zone, "--project", PROJECT,
                 "--type", "TXT", "--ttl", str(TTL), "--rrdatas", value],
                capture_output=True, text=True, timeout=GCLOUD_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as exc:
            # The write may still have landed: the read before the retry says.
            return 1, f"TimeoutExpired: {exc}"
        return p.returncode, (p.stderr or p.stdout).strip()

    failure = ""
    for attempt in range(1, MEMBERSHIP_MARKER_WRITE_ATTEMPTS + 1):
        if attempt > 1:
            _sleep_bounded(MEMBERSHIP_MARKER_RETRY_SECONDS * 2 ** (attempt - 2))
            exists = bool(current_dns_txt(zone, record))
        code, failure = _run("update" if exists else "create")
        if code == 0:
            return
        log(f"reconcile: membership marker {record} not written "
            f"attempt={attempt}/{MEMBERSHIP_MARKER_WRITE_ATTEMPTS} error={_redacted(failure)[:500]}")
    raise MembershipMarkerNotWritten(
        f"set_membership_marker({record}) failed after "
        f"{MEMBERSHIP_MARKER_WRITE_ATTEMPTS} attempts: {failure}")


def refresh_membership_marker(zone: str, record: str, ips: list[str], *, apply: bool) -> None:
    """Rewrite `record`'s freshness marker for the verified set `ips`, unless it is recent.

    Called once the record is verified to hold `ips`. A marker that is
    missing, malformed, more than MEMBERSHIP_MARKER_SKEW_SECONDS ahead of this
    clock, MEMBERSHIP_MARKER_REFRESH_SECONDS old, or for another set, is
    rewritten with the time now and the digest of `ips`; a recent one for
    `ips` is left as it is. On a dry run the marker is read and what would be
    written is said, and nothing is written. A read or a rewrite that fails
    is raised: whether it fails the pass is reconcile_membership's call
    (_membership_not_reconciled).
    """
    current = current_dns_txt(zone, record)
    now = membership_now()
    marker = membership_marker(current)
    if marker is not None and marker[1] == membership_set_digest(ips):
        age = _marker_age(marker[0], now)
        if age is not None and age < MEMBERSHIP_MARKER_REFRESH_SECONDS:
            if not apply:
                log(f"reconcile: membership marker {record} is current ({age} s old)")
            return
    value = membership_marker_value(now, ips)
    if not apply:
        log(f"reconcile: DRY-RUN membership marker {record} -> {value} (pass --apply to change DNS)")
        return
    set_membership_marker(zone, record, value, exists=bool(current))
    log(f"reconcile: APPLIED membership marker {record} at={now} set={membership_set_digest(ips)}")


# What reading a record or a marker can raise: a gcloud failure, the
# deadline (a RuntimeError), an answer that cannot be parsed, or the
# transport.
_READ_ERRORS = (OSError, RuntimeError, ValueError, subprocess.SubprocessError, http.client.HTTPException)


def membership_marker_age(zone: str, record: str, ips: list[str] | None = None) -> int | None:
    """How many seconds ago `record`'s freshness marker was written.

    None if no reader would trust it: missing, unreadable, not one value of
    the form `v2 at=<seconds> set=<digest>`, or more than
    MEMBERSHIP_MARKER_SKEW_SECONDS ahead of this clock; or, given `ips`, for
    another set than `ips`.
    """
    try:
        marker = membership_marker(current_dns_txt(zone, record))
    except _READ_ERRORS as exc:
        log(f"reconcile: membership marker {record} could not be read ({exc})")
        return None
    if marker is None:
        return None
    if ips is not None and marker[1] != membership_set_digest(ips):
        log(f"reconcile: membership marker {record} names another set than {sorted(set(ips))}")
        return None
    return _marker_age(marker[0], membership_now())


def _membership_not_reconciled(
    names: list[tuple[str, str]],
    why: str,
    *,
    failed: list[str],
    may_wait: bool,
    ips: list[str] | None = None,
) -> None:
    """Log that the membership records `names` were not reconciled, adding to
    `failed` each that is more than a warning.

    `may_wait` says whether the failure may wait for the next pass: a read
    that failed, or a marker alone not written, on a pass that applies and
    is not strict (reconcile_membership). Then a record whose freshness
    marker is younger than MEMBERSHIP_MARKER_ALERT_SECONDS is a warning: its
    reader still trusts it for at least seven minutes, and the next pass
    tries again. Given `ips`, the set the pass would publish (verified, for
    a marker write; for a failed read of the record, the set it would have
    written), the marker must also name that set: one for another set is
    refused by its reader now, or names a record that holds a set this pass
    would not publish.
    Any other record is an error, and fails the pass, with the `[FAIL]` line
    the reconciler's alert reads: a marker that old, missing, unreadable,
    too far ahead of this clock, or for another set, and every failure that
    may not wait (an A record not written after its retries, no instance
    left, the phase's deadline, a strict pass, a dry run).
    """
    for zone, name in names:
        age = membership_marker_age(zone, name, ips) if may_wait else None
        if age is not None and age < MEMBERSHIP_MARKER_ALERT_SECONDS:
            log(f"reconcile: WARNING: membership {name} not reconciled ({why}); "
                f"its marker is {age} s old, and the next pass tries again")
        else:
            failed.append(name)
            log(f"reconcile: ERROR: membership {name} not reconciled: {why}")


def membership_leaving(members: list[dict], *, deadline: float | None = None) -> frozenset[str] | None:
    """Which of `members` their groups are deleting or abandoning; None if unknown.

    Only the groups of the members' regions are read, so a group the
    membership cannot draw from (a drained, pending or excluded region's)
    never keeps it from being written. Read only above the floor, for the
    membership records alone: with `off`, so that every other name is what it
    always was and nothing else reads the groups; with the setting on, when
    the pass's own read of every group (leaving_instances) failed. Every read
    is bounded by `deadline` (balancer.instances_leaving). A read that the
    deadline cuts short is not a read that failed: it raises
    DeadlineExceeded, which fails the pass whatever the markers say.
    """
    try:
        groups = gcp_enclave_groups()
        read = {inst["region"]: groups[inst["region"]] for inst in members if inst["region"] in groups}
        return frozenset(balancer.instances_leaving(read, deadline=deadline))
    except DeadlineExceeded:
        raise
    except balancer.DeadlineReached as exc:
        raise DeadlineExceeded(f"the membership phase reached its deadline: {exc}") from exc
    except (balancer.Unreadable, *_READ_ERRORS) as exc:
        log(f"reconcile: could not read which instances their groups are deleting ({exc})")
        return None


def _transient_write_failure(exc: BaseException) -> bool:
    """Whether a membership A record's write that raised `exc` is worth another attempt.

    A server error, a conflict or a rate limit, the transport (a refused or
    reset connection, a timeout, a truncated answer), the access token, a
    read before the write, or an answer with no change ID: yes. Another HTTP
    status (a 400 or a 403 is the same next time), or the deadline: no.
    """
    if isinstance(exc, DeadlineExceeded):
        return False
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in {409, 412, 429} or exc.code >= 500
    return isinstance(exc, (OSError, http.client.HTTPException, subprocess.SubprocessError,
                            RuntimeError, json.JSONDecodeError))


def reconcile_membership_record(zone: str, record: str, ips: list[str], *, apply: bool) -> None:
    """Reconcile one membership record to a flat A record of `ips` with TTL TTL.

    Compared whole, where the canonical names' flat writer
    (reconcile_dns_record) compares addresses only: a record with the right
    addresses but another TTL, a routing policy, or a CNAME in its place is
    replaced, in one atomic change (replace_dns_record), so that no resolver
    keeps an instance that left for longer than TTL seconds. A write that
    fails transiently (_transient_write_failure) is tried again, up to
    MEMBERSHIP_RECORD_WRITE_ATTEMPTS in all, after a backoff that doubles from
    MEMBERSHIP_RECORD_RETRY_SECONDS, each attempt reading the record again,
    re-checking the drains and sending one change request: a conflict is
    retried here alone, not also inside replace_dns_record. A write that
    still fails, or fails otherwise, raises MembershipRecordNotWritten; the
    first read raises as it is.
    """
    desired = {"name": record, "type": "A", "ttl": TTL, "rrdatas": ips}
    current = current_dns_record(zone, record, "A")
    if _same_dns_record(current, desired):
        log(f"reconcile: membership {record} already correct ({len(ips)} A)")
        return
    shown: object = []
    replacing: list[str] = []
    if current is not None:
        try:
            shown = sorted(record_ips(current))
        except ValueError:
            shown = "<a record it cannot read>"
        if current.get("ttl") != TTL:
            replacing.append(f"TTL {current.get('ttl')}")
        if "routingPolicy" in current:
            replacing.append("a routing policy")
    drift = f" (replacing {' and '.join(replacing)})" if replacing else ""
    log(f"reconcile: membership {record} {shown} -> {ips}{drift}")
    if not apply:
        log(f"reconcile: DRY-RUN membership {record} (pass --apply to change DNS)")
        return
    failure: BaseException | None = None
    for attempt in range(1, MEMBERSHIP_RECORD_WRITE_ATTEMPTS + 1):
        if attempt > 1:
            _sleep_bounded(MEMBERSHIP_RECORD_RETRY_SECONDS * 2 ** (attempt - 2))
        try:
            replace_dns_record(zone, desired, conflict_rereads=0)
        except _READ_ERRORS as exc:
            if isinstance(exc, DeadlineExceeded):
                raise
            if not _transient_write_failure(exc):
                raise MembershipRecordNotWritten(f"membership {record} not written: {exc}") from exc
            failure = exc
            log(f"reconcile: membership {record} not written "
                f"attempt={attempt}/{MEMBERSHIP_RECORD_WRITE_ATTEMPTS} error={_redacted(str(exc))[:500]}")
            continue
        log(f"reconcile: APPLIED membership {record}")
        return
    raise MembershipRecordNotWritten(
        f"membership {record} not written after {MEMBERSHIP_RECORD_WRITE_ATTEMPTS} attempts: {failure}"
    ) from failure


def job_started() -> float | None:
    """When this run began (balancer._monotonic), if it is an execution of the
    scheduled Cloud Run job; None if it is not.

    Cloud Run sets CLOUD_RUN_EXECUTION in every task of a job, and nothing
    else sets it, so there is no setting to deploy with the job and none that
    could reach a workflow's pass.
    """
    if not os.environ.get("CLOUD_RUN_EXECUTION"):
        return None
    return _RUN_STARTED if _RUN_STARTED is not None else balancer._monotonic()


def membership_deadline(run_started: float) -> float:
    """When the membership phase must be over (balancer._monotonic).

    MEMBERSHIP_PHASE_SECONDS from now, and no later than
    MEMBERSHIP_RESERVED_SECONDS before the job's timeout, which counts from
    `run_started`, about when the run began.
    """
    return min(balancer._monotonic() + MEMBERSHIP_PHASE_SECONDS,
               run_started + RECONCILE_JOB_SECONDS - MEMBERSHIP_RESERVED_SECONDS)


# How long a derived name's step waits for its tier's probes before it reads
# again who is running and staying (DerivedProbes.read), so that it stops
# waiting for an instance that stopped while its probes were out.
DERIVED_RECHECK_SECONDS = 15.0


def derived_deadline(started: float | None) -> float | None:
    """When the derived names' phase must be over (balancer._monotonic):
    DERIVED_RESERVED_SECONDS before the timeout of the scheduled job, which
    `started` (job_started). None in any other pass, which has no timeout."""
    return None if started is None else started + RECONCILE_JOB_SECONDS - DERIVED_RESERVED_SECONDS


def canonical_deadline(started: float | None) -> float | None:
    """When the canonical phase (the canonical name, its mirrors and the
    regional names), or below the floor the floor phase in its place
    (canonical_below_the_floor), must be over (balancer._monotonic):
    CANONICAL_RESERVED_SECONDS before the timeout of the scheduled job, which
    `started` (job_started). None in any other pass, which has no timeout."""
    return None if started is None else started + RECONCILE_JOB_SECONDS - CANONICAL_RESERVED_SECONDS


def cleanup_deadline(started: float) -> float:
    """When the release of the scheduled job's lease must be over
    (balancer._monotonic): CLEANUP_RESERVED_SECONDS before the timeout of the
    job, which `started` (job_started). A run that gets here later than that
    still tries, for CLEANUP_MINIMUM_SECONDS: a lease left held makes the next
    executions skip until it expires."""
    return max(started + RECONCILE_JOB_SECONDS - CLEANUP_RESERVED_SECONDS,
               balancer._monotonic() + CLEANUP_MINIMUM_SECONDS)


def reconcile_membership(
    members: list[dict],
    leaving: frozenset[str] | None,
    *,
    apply: bool,
    strict: bool = False,
    deadline: float | None = None,
    failed: list[str] | None = None,
) -> bool:
    """Reconcile the membership records; False if the pass should fail on them.

    `members` is what the canonical name gets with `off`, `leaving` the
    instances their groups are deleting or abandoning, as the pass read them
    with the setting on; None if it did not read them (`off`) or could not,
    in which case the members' own groups are read here (membership_leaving).
    The records get `members` less `leaving`, in every setting; with
    `leaving` unknown, or nothing left, they are not written. Each record is
    then verified whole, TTL and shape included (reconcile_membership_record),
    and only then its freshness marker refreshed for the set verified
    (refresh_membership_marker); a dry run reads the marker and says what it
    would write. Only a production API host has them: an ad hoc run under
    another host writes none, as reconcile_confidential and the others do.

    Called only above the floor, so below it the records keep their
    last-good value, as the canonical name does, and their markers age.
    Called before the canonical record, so an instance joins the membership
    no later than the name and leaves it no later either: just before it, or,
    in the scheduled job with flat records, before the NYTE, confidential and
    Trusted names too, whose probes and writes would otherwise use up its
    deadline. Every call is bounded by `deadline` (membership_deadline), at
    most MEMBERSHIP_PHASE_SECONDS; one it cuts short fails the pass. A
    record that is not reconciled is a warning only if the failure
    may wait for the next pass and its marker is young
    (_membership_not_reconciled); with `strict`
    (the mode workflow entering `only`), or on a dry run, none may wait.
    Either way the caller reconciles the canonical record as usual, and on a
    failure then ends the pass with a `[FAIL]` line and
    MEMBERSHIP_FAILED_STATUS. A drain or setting that changed meanwhile still
    stops the pass (DrainsChangedError, from replace_dns_record or
    set_membership_marker). The records that fail the pass are added to
    `failed` as they do, so that the caller has them then, too.
    """
    if API_HOST not in {"api.trustedrouter.com", "api.quillrouter.com"}:
        log(f"reconcile: membership not published: {API_HOST} is not a production API host")
        return True
    names = [(zone, membership_record(record)) for zone, record in [(DNS_ZONE, RECORD), *CANONICAL_MIRRORS]]
    may_wait = apply and not strict
    failed = [] if failed is None else failed
    with _calls_until(deadline):
        if leaving is None:
            try:
                leaving = membership_leaving(members, deadline=deadline)
            except DeadlineExceeded as exc:
                _membership_not_reconciled(names, str(exc), failed=failed, may_wait=False)
                return not failed
        if leaving is None:
            _membership_not_reconciled(
                names, "which instances their groups are deleting or abandoning could not be read",
                failed=failed, may_wait=may_wait)
            return not failed
        gone = sorted(inst["name"] for inst in members if inst["name"] in leaving)
        if gone:
            log(f"reconcile: membership leaves out {gone}: their group is deleting or abandoning them")
        ips = sorted({inst["ip"] for inst in members if inst["name"] not in leaving})
        if not ips:
            _membership_not_reconciled(names, "no instance is left to publish", failed=failed, may_wait=False)
            return not failed
        for zone, name in names:
            try:
                reconcile_membership_record(zone, name, ips, apply=apply)
            except (DeadlineExceeded, MembershipRecordNotWritten) as exc:
                _membership_not_reconciled([(zone, name)], str(exc), failed=failed, may_wait=False)
                continue
            except _READ_ERRORS as exc:
                # The record could not be read, so whether it holds `ips` is
                # not known; its marker says which set a pass last verified
                # there. One for another set means the record was verified
                # holding a set this pass would not publish, which its reader
                # trusts until the marker is old: that may not wait.
                _membership_not_reconciled([(zone, name)], str(exc), failed=failed, may_wait=may_wait, ips=ips)
                continue
            try:
                refresh_membership_marker(zone, name, ips, apply=apply)
            except DeadlineExceeded as exc:
                _membership_not_reconciled([(zone, name)], str(exc), failed=failed, may_wait=False)
            except _READ_ERRORS as exc:
                _membership_not_reconciled([(zone, name)], str(exc), failed=failed, may_wait=may_wait, ips=ips)
        return not failed


CONFIDENTIAL_HOSTS = tuple(
    f"api.confidential.{domain}.com"
    for domain in ("trustedrouter", "quillrouter", "allyrouter", "uptimerouter")
)

NYTE_API_ZONE = "exchange-nytokenexchange-com"
NYTE_API_HOSTS = ("api.nytokenexchange.com", "api.confidential.nytokenexchange.com")
NYTE_API_ALIASES_ENABLED = os.environ.get("QUILL_NYTE_API_ALIASES_ENABLED", "1") == "1"
TRUSTED_HOSTS = tuple(host.replace(".confidential.", ".trusted.") for host in (*CONFIDENTIAL_HOSTS, NYTE_API_HOSTS[1]))
TRUSTED_GCP_ZONES = (("trustedrouter-com", TRUSTED_HOSTS[0]), ("quillrouter-com", TRUSTED_HOSTS[1]), (NYTE_API_ZONE, TRUSTED_HOSTS[-1]))


def provision_nyte_challenge_delegation(*, apply: bool) -> None:
    if not NYTE_API_ALIASES_ENABLED or API_HOST not in {"api.trustedrouter.com", "api.quillrouter.com"}:
        return
    provision_challenge_delegations([(NYTE_API_ZONE, host) for host in NYTE_API_HOSTS], apply=apply)


def provision_challenge_delegations(zone_hosts, *, apply: bool) -> None:
    for zone, host in zone_hosts:
        record = f"_acme-challenge.{host}."
        target = f"_acme-challenge.{host.removesuffix('.com').replace('.', '-')}.trustedrouter.com."
        current = current_dns_record(zone, record, "CNAME")
        if current and current.get("rrdatas") == [target]:
            continue
        if current:
            raise RuntimeError(f"refusing to overwrite unrelated certificate delegation: {record}")
        log(f"reconcile: certificate delegation {record} -> {target}")
        if apply:
            _run_by_the_deadline(
                ["gcloud", "dns", "record-sets", "create", record, "--zone", zone,
                 "--project", PROJECT, "--type", "CNAME", "--ttl", str(TTL), "--rrdatas", target],
                check=True, capture_output=True, text=True, timeout=GCLOUD_TIMEOUT_SECONDS,
            )


class Probed(NamedTuple):
    """One tier's probes, started before the step that reads them
    (start_derived_probes), with what they were started for: `probes`
    holds the answers, `tier` names this one's."""

    ips: tuple[str, ...]
    digest: str
    hosts: tuple[str, ...]
    probes: "DerivedProbes"
    tier: str


def _probed_ips(healthy: list[dict]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(instance["ip"] for instance in healthy))


def _probe_results(probed: Probed | None, healthy: list[dict], digest: str,
                   hosts: tuple[str, ...], probe, ip_of: Callable[[tuple], str]):
    """`probed`'s answers for those of these instances still running and
    staying (DerivedProbes.read), if it was started for them, this digest
    and these names; otherwise the same probes, run now. `ip_of` is the
    address a result is for.

    When who is still running and staying cannot be read, the answers are
    not used. The job's step then fails (StayingUnknown) and its names keep
    what they hold until the next pass, minutes later. Any other pass, which
    a rollout or a recovery may be waiting for, probes now, as every pass
    did before probes were started ahead: whoever the pass began with, less
    those that a read which answered has found gone (DerivedProbes.drop).
    """
    if probed is not None:
        ips = set(_probed_ips(healthy))
        if (probed.digest, probed.hosts) != (digest, hosts) or not ips <= set(probed.ips):
            log("reconcile: probes started ahead were for other instances, digests or names; probing now")
        else:
            try:
                return [result for result in probed.probes.read(probed.tier, healthy) if ip_of(result) in ips]
            except StayingUnknown as exc:
                if probed.probes.deadline is not None:  # the job, which alone gives them one
                    raise
                log(f"reconcile: {exc}; not using the {probed.tier} probes started ahead, probing now")
            probed.probes.stop()
            gone = probed.probes.dropped()
            healthy = [inst for inst in healthy if inst["ip"] not in gone]
    return probe(healthy, digest)


def nyte_published() -> bool:
    return NYTE_API_ALIASES_ENABLED and API_HOST in {"api.trustedrouter.com", "api.quillrouter.com"}


def _halt(halted: Callable[[], bool] | None) -> None:
    """Raise ProbesHalted if `halted` says the probes started ahead were stopped."""
    if halted is not None and halted():
        raise ProbesHalted()


def _ahead(halted: Callable[[], bool] | None) -> dict:
    """attest()'s argument for a probe started ahead: `halted` stops it until
    it starts. None for a probe run where its step is."""
    return {} if halted is None else {"halted": halted}


def _nyte_instance(ip: str, digest: str,
                   halted: Callable[[], bool] | None = None) -> list[tuple[str, str, bool]]:
    """(host, ip, passed) for each NYTE name on one instance, one after another.

    `halted`, asked before each probe and until it starts, stops the rest
    (ProbesHalted)."""
    results = []
    for host in NYTE_API_HOSTS:
        _halt(halted)
        results.append((host, ip, attest(ip, digest, api_host=host, **(
            {"confidential_host": host} if host == NYTE_API_HOSTS[1] else {}
        ), **_ahead(halted))))
    return results


def nyte_probes(healthy: list[dict], digest: str) -> list[tuple[str, str, bool]]:
    """(host, ip, passed) for each NYTE name on each instance, instances side by side."""
    ips = _probed_ips(healthy)
    with concurrent.futures.ThreadPoolExecutor(max_workers=_probe_threads(len(ips))) as executor:
        probe = _bounded_as_here(lambda ip: _nyte_instance(ip, digest))
        return [item for batch in executor.map(probe, ips) for item in batch]


def reconcile_nyte(
    healthy: list[dict],
    digest: str,
    *,
    apply: bool,
    publisher: BalancerPublisher | None = None,
    probed: Probed | None = None,
) -> None:
    """Qualify NYTE independently so its rollout cannot remove existing TR hosts.

    Each alias needs its own public certificate and channel-bound attestation;
    the confidential alias additionally proves fail-closed privacy enforcement.
    The input already excludes drained/pending regions. Every DNS write uses
    the enclosing pinned-drain snapshot just like the canonical records.
    `probed` is these probes started earlier in the pass (start_derived_probes).
    """
    if not nyte_published():
        return

    results = _probe_results(probed, healthy, digest, NYTE_API_HOSTS, nyte_probes,
                             lambda result: result[1])
    for host in NYTE_API_HOSTS:
        ips = sorted({ip for name, ip, ok in results if name == host and ok})
        record = host + "."
        if ips:
            publish = ips
            if publisher is not None:
                publish = publisher.addresses(
                    f"NYTE {host}", [host], ips, policy=host == NYTE_API_HOSTS[1],
                )
            reconcile_dns_record(NYTE_API_ZONE, record, publish, apply=apply, label="NYTE API")
        elif current_dns_ips(NYTE_API_ZONE, record):
            log(f"reconcile: NYTE {record} has no qualified instances; removing A record")
            if apply:
                _check_pinned_drains()
                _run_by_the_deadline(
                    ["gcloud", "dns", "record-sets", "delete", record, "--zone", NYTE_API_ZONE,
                     "--project", PROJECT, "--type", "A", "--quiet"],
                    check=True, capture_output=True, text=True, timeout=GCLOUD_TIMEOUT_SECONDS,
                )
        else:
            log(f"reconcile: NYTE {record} awaiting certificate and attestation; not published")


def provision_confidential_challenge_delegation(*, apply: bool) -> None:
    # Bootstrap certificates via DNS-01 BEFORE publishing any API A record.
    # The other two mirror zones are managed by sync-route53-api-aliases.py.
    if API_HOST not in {"api.trustedrouter.com", "api.quillrouter.com"}:
        return
    record = "_acme-challenge.api.confidential.quillrouter.com."
    target = "_acme-challenge.api-confidential-quillrouter.trustedrouter.com."
    current = current_dns_record("quillrouter-com", record, "CNAME")
    if current and current.get("rrdatas") == [target]:
        return
    log(f"reconcile: confidential certificate delegation {record} -> {target}")
    if apply:
        _run_by_the_deadline(
            ["gcloud", "dns", "record-sets", "update" if current else "create", record,
             "--zone", "quillrouter-com", "--project", PROJECT, "--type", "CNAME",
             "--ttl", str(TTL), "--rrdatas", target],
            check=True, capture_output=True, text=True, timeout=GCLOUD_TIMEOUT_SECONDS,
        )


def policy_names_published() -> bool:
    return API_HOST in {"api.trustedrouter.com", "api.quillrouter.com"}


def _policy_instance(ip: str, digest: str, hosts: tuple[str, ...],
                     halted: Callable[[], bool] | None = None) -> list[tuple[str, bool]]:
    """(ip, passed) for each policy name of a tier on one instance.

    `halted`, asked before each probe and until it starts, stops the rest
    (ProbesHalted)."""
    # One launcher serializes issuance for every SNI on this gateway.
    # Keep fresh, independent proofs without flooding its bounded queue.
    results = []
    for name in hosts:
        _halt(halted)
        results.append((ip, attest(ip, digest, api_host=name, confidential_host=name, **_ahead(halted))))
    return results


def policy_probes(healthy: list[dict], digest: str, hosts: tuple[str, ...]) -> list[tuple[str, bool]]:
    """(ip, passed) for each policy name of a tier on each instance, instances side by side."""
    ips = _probed_ips(healthy)
    with concurrent.futures.ThreadPoolExecutor(max_workers=_probe_threads(len(ips))) as executor:
        probe = _bounded_as_here(lambda ip: _policy_instance(ip, digest, hosts))
        return [result for results in executor.map(probe, ips) for result in results]


def reconcile_confidential(
    healthy: list[dict],
    digest: str,
    *,
    apply: bool,
    trusted_only: bool = False,
    publisher: BalancerPublisher | None = None,
    probed: Probed | None = None,
) -> None:
    """Never mirror old attested binaries that lack confidential-host enforcement.

    Rollout drains also apply here. Unlike the general liveness records, an
    empty policy-qualified set removes the record rather than retaining an
    unsafe last-good set. A failed probe cannot relax the privacy guarantee.
    `probed` is these probes started earlier in the pass (start_derived_probes).
    """
    if not policy_names_published():
        return
    hosts = TRUSTED_HOSTS if trusted_only else CONFIDENTIAL_HOSTS
    zones = TRUSTED_GCP_ZONES if trusted_only else (("trustedrouter-com", hosts[0]), ("quillrouter-com", hosts[1]))
    tier = "trusted" if trusted_only else "confidential"

    eligible = _probe_results(probed, healthy, digest, hosts,
                              lambda instances, digests: policy_probes(instances, digests, hosts),
                              lambda result: result[0])
    failed = {ip for ip, ok in eligible if not ok}
    ips = sorted({ip for ip, ok in eligible if ok} - failed)
    log(f"reconcile: {tier} readiness qualified={len(ips)}/{len(healthy)}")
    publish = ips
    if publisher is not None and ips:
        # A gateway qualifies only if it passes every host of the tier. These
        # are policy names, so the balancer's address never joins them.
        publish = publisher.addresses(f"{tier} names", list(hosts), ips, policy=True)
    for zone, name in zones:
        record = name + "."
        if ips:
            reconcile_dns_record(zone, record, publish, apply=apply, label=f"{tier}-only")
        elif current_dns_ips(zone, record):
            log(f"reconcile: {tier}-only {record} has no qualified instances; removing A record")
            if apply:
                _check_pinned_drains()
                _run_by_the_deadline(
                    ["gcloud", "dns", "record-sets", "delete", record, "--zone", zone,
                     "--project", PROJECT, "--type", "A", "--quiet"],
                    check=True, capture_output=True, text=True, timeout=GCLOUD_TIMEOUT_SECONDS,
                )
                _published(zone, record, [])
        elif apply:
            _published(zone, record, [])
    if not ips:
        log(f"reconcile: ERROR: no policy-qualified {tier} gateway; {tier} DNS remains fail-closed")


def reconcile_trusted(
    healthy: list[dict],
    signed_digests: list[str],
    *,
    apply: bool,
    publisher: BalancerPublisher | None = None,
    probed: Probed | None = None,
) -> None:
    if not policy_names_published():
        return
    if not signed_digests:
        raise RuntimeError("no approved gateway digest available for Trusted API verification")
    extra = {} if publisher is None else {"publisher": publisher}
    if probed is not None:
        extra["probed"] = probed
    reconcile_confidential(healthy, ",".join(signed_digests), apply=apply, trusted_only=True, **extra)


class DerivedProbes:
    """The NYTE, confidential and trusted probes of one pass, started ahead.

    Each instance has one chain: its NYTE names, then its confidential
    names, then its trusted names, one probe at a time, as the steps ask
    them. Each instance's answer for each tier is its own, so a tier's step
    waits only for the instances still in it, and no instance waits for the
    slowest one between tiers.

    A step reads its tier with read(), which waits for the tier's answers
    and then reads which instances are still running and staying
    (instances_staying) right before the step writes. An instance that read
    leaves out is dropped: it starts no more probes (each probe asks first,
    and keeps asking while it waits for its start, ProbeLimiter.slot), no
    later tier waits for it, and nothing it answered or raised is read.
    stop() drops every instance. Every answer is set, and cancelled, under
    one lock. Every probe, wait and read ends by `deadline`, if there is one
    (derived_deadline, in the job): a probe the deadline cuts short, or that
    could not start by it, answers nothing. wait_ended() waits for every
    chain to end, its last tier answered or its instance dropped, stopped or
    out of time.
    """

    def __init__(self, healthy: list[dict], tiers: list[tuple[str, Callable]], *,
                 mode: str, unread: set[str] | None = None, deadline: float | None) -> None:
        self.ips = _probed_ips(healthy)
        self.mode = mode
        self._unread = set() if unread is None else unread
        self.deadline = deadline
        self._tiers = tiers
        self._answers = {name: {ip: concurrent.futures.Future() for ip in self.ips} for name, _probe in tiers}
        self._dropped: set[str] = set()
        self._stopped = False
        # A read of who is staying that failed, or was cut short: no answer
        # is used after it this pass (read()).
        self._unknown: StayingUnknown | DeadlineExceeded | None = None
        self._lock = threading.Lock()
        # The chains not yet ended, and an event set once none is left.
        self._running = len(self.ips)
        self._ended = threading.Event()
        if not self._running:
            self._ended.set()

    def start(self) -> None:
        if self.ips:
            executor = _background("derived-probes", workers=_probe_threads(len(self.ips)))
            for ip in self.ips:
                executor.submit(self._chain, ip)

    def wait_ended(self, deadline: float | None) -> bool:
        """Wait, until `deadline` at most if there is one, for every chain to end; True if all have."""
        return self._ended.wait(None if deadline is None else max(0.0, deadline - balancer._monotonic()))

    def _halted(self, ip: str) -> bool:
        with self._lock:
            return self._stopped or ip in self._dropped

    def _chain(self, ip: str) -> None:
        try:
            _call_until(self.deadline, "the derived phase", self._probe_tiers, ip)
        finally:
            with self._lock:
                self._running -= 1
                if not self._running:
                    self._ended.set()

    def _probe_tiers(self, ip: str) -> None:
        for name, probe in self._tiers:
            answer = self._answers[name][ip]
            try:
                batch = probe(ip, lambda: self._halted(ip))
            except (ProbesHalted, DeadlineExceeded):
                # Dropped or stopped, its answers cancelled with it; or cut
                # short by the deadline, as every later probe would be: no
                # answer, so a step still waiting for one writes nothing
                # (read()).
                return
            except BaseException as exc:  # noqa: BLE001 - handed to the step, which raises it
                # What that step would have raised when it probed, raised
                # there; the instance's later tiers are probed all the same.
                with self._lock:
                    if not answer.done():
                        answer.set_exception(exc)
                continue
            with self._lock:
                if not answer.done():
                    answer.set_result(batch)

    def drop(self, ips: set[str]) -> None:
        """Start no more probes for `ips`, those waiting for a start
        included, and wait for none of theirs."""
        with self._lock:
            self._dropped |= ips
            for answers in self._answers.values():
                for ip in ips & answers.keys():
                    answers[ip].cancel()
        # After the lock: a waiting probe asks _halted() under the limiter's.
        _PROBES.wake()

    def stop(self) -> None:
        """Start no more probes at all, those waiting for a start included,
        and wait for none."""
        with self._lock:
            self._stopped = True
            for answers in self._answers.values():
                for answer in answers.values():
                    answer.cancel()
        _PROBES.wake()

    def _check_known(self) -> None:
        """Raise the StayingUnknown or DeadlineExceeded that a read of who is
        staying ended with, if one has."""
        with self._lock:
            unknown = self._unknown
        if unknown is not None:
            raise unknown

    def _left_in(self, instances: list[dict]) -> list[dict]:
        """Those of `instances` not dropped; raises StayingUnknown once stopped."""
        with self._lock:
            if self._stopped:
                raise StayingUnknown("the probes started ahead were stopped")
            return [inst for inst in instances if inst["ip"] not in self._dropped]

    def _keep_staying(self, tier: str, instances: list[dict]) -> None:
        """Drop those of `instances` no longer running and staying; raises
        StayingUnknown, or DeadlineExceeded at the deadline.

        A read that fails is remembered: the gcloud read behind it has
        already been retried, and each later step would spend as long
        failing again, so none of them uses its answers this pass either."""
        self._check_known()
        left = self._left_in(instances)
        if not left:
            return
        try:
            staying = instances_staying(left, self.mode, self._unread)
        except (StayingUnknown, DeadlineExceeded) as exc:
            with self._lock:
                self._unknown = exc
            raise
        gone = [inst for inst in left if inst["name"] not in staying]
        if gone:
            label = "NYTE" if tier == "nyte" else tier
            log(
                f"reconcile: leaving {sorted(inst['name'] for inst in gone)} out of the {label} names "
                "and every name after them: since their probes started, they stopped running or "
                "began leaving their group"
            )
            self.drop({inst["ip"] for inst in gone})

    def check_used(self) -> None:
        """Raise the StayingUnknown after which, outside the job, no name is
        written from probes started ahead, if a read has failed so (_probe_results)."""
        if self.deadline is None:
            self._check_known()

    def dropped(self) -> frozenset[str]:
        """The addresses of the instances dropped so far."""
        with self._lock:
            return frozenset(self._dropped)

    def read(self, tier: str, healthy: list[dict]) -> list:
        """`tier`'s answers for those of `healthy` still running and staying.

        Waits for the tier's answers from every instance not dropped. While
        some are still out after DERIVED_RECHECK_SECONDS, reads who is
        running and staying, so that one that stopped meanwhile is waited
        for no longer. Once all are in, reads it again, just before the
        step writes, and drops whoever left. Raises DeadlineExceeded if the
        answers or that last read are not in by the deadline, and
        StayingUnknown if any such read fails (this pass, for any tier): no
        answer is used then (_probe_results). An answer that raised is
        raised here, as the step's own probe would have raised it.
        """
        # What it waited for would not be read.
        self._check_known()
        wanted = [inst for inst in healthy if inst["ip"] in self._answers[tier]]
        while True:
            out = [answer for answer in (self._answers[tier][inst["ip"]] for inst in self._left_in(wanted))
                   if not answer.done()]
            if not out:
                break
            wait = DERIVED_RECHECK_SECONDS
            if self.deadline is not None:
                wait = min(wait, self.deadline - balancer._monotonic())
                if wait <= 0:
                    raise DeadlineExceeded(
                        f"the derived phase reached its deadline before the {tier} probes were all answered")
            _done, still_out = concurrent.futures.wait(out, timeout=wait)
            if still_out:
                self._keep_staying(tier, wanted)
        self._keep_staying(tier, wanted)
        results = []
        for inst in self._left_in(wanted):
            try:
                results.extend(self._answers[tier][inst["ip"]].result(timeout=0))
            except concurrent.futures.CancelledError as exc:
                raise StayingUnknown(f"the {tier} probes were stopped") from exc
        return results


def start_derived_probes(
    healthy: list[dict],
    digest: str,
    signed_digests: list[str],
    *,
    mode: str = "off",
    unread: set[str] | None = None,
    deadline: float | None = None,
) -> dict[str, Probed]:
    """Start the NYTE, confidential and trusted probes now, in the background.

    The same probes, with the same arguments, that reconcile_nyte,
    reconcile_confidential and reconcile_trusted would run when they are
    reached: each reads its own (Probed, matched by instances, digest and
    names) and writes exactly as it would have, for the instances still
    running and staying when its probes have answered (DerivedProbes.read).
    Started once the pass knows `healthy` (after the drain snapshot and the
    leaving read), they run while the pass checks the balancer and writes
    the records before them, instead of after. Only the tiers the pass will
    reach are started. `mode` is the balancer setting and `unread` the regions
    whose group could not be read this pass (which instances are staying:
    instances_staying), `deadline` when every answer must be in
    (derived_deadline; None outside the job, where each probe has its own
    timeout alone).
    """
    tiers: list[tuple[str, str, tuple[str, ...], Callable]] = []
    if nyte_published():
        tiers.append(("nyte", digest, NYTE_API_HOSTS,
                      lambda ip, halted: _nyte_instance(ip, digest, halted)))
    if policy_names_published():
        tiers.append(("confidential", digest, CONFIDENTIAL_HOSTS,
                      lambda ip, halted: _policy_instance(ip, digest, CONFIDENTIAL_HOSTS, halted)))
        if signed_digests:
            signed = ",".join(signed_digests)
            tiers.append(("trusted", signed, TRUSTED_HOSTS,
                          lambda ip, halted: _policy_instance(ip, signed, TRUSTED_HOSTS, halted)))
    if not tiers:
        return {}
    probes = DerivedProbes(healthy, [(name, probe) for name, _digest, _hosts, probe in tiers],
                           mode=mode, unread=unread, deadline=deadline)
    probes.start()
    return {name: Probed(probes.ips, tier_digest, hosts, probes, name)
            for name, tier_digest, hosts, _probe in tiers}


def stop_derived_probes(derived: dict[str, Probed]) -> None:
    """Start no more of the probes started ahead, and wait for none of them.

    A probe still waiting for its start leaves the queue without starting
    (ProbeLimiter.slot), so that nothing queued behind it, the regional
    probes included, waits for it. One already running ends at its own
    timeout, or at derived_deadline in the job (ProbeLimiter holds its
    address meanwhile); every answer not yet in is cancelled.
    """
    for probed in derived.values():
        probed.probes.stop()


def provision_trusted_delegations(*, apply: bool) -> None:
    if API_HOST in {"api.trustedrouter.com", "api.quillrouter.com"}:
        provision_challenge_delegations(TRUSTED_GCP_ZONES[1:], apply=apply)


def provision_delegations(*, apply: bool) -> bool:
    """Every certificate delegation, in order; True if any failed (logged, not raised)."""
    failed = False
    for label, provision in (
        ("NYTE", provision_nyte_challenge_delegation),
        ("confidential", provision_confidential_challenge_delegation),
        ("Trusted", provision_trusted_delegations),
    ):
        try:
            provision(apply=apply)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            failed = True
            log(f"reconcile: {label} certificate delegation failed: {exc}")
    return failed


def regional_host(region: str) -> str:
    return f"api-{region}.{REGIONAL_SUFFIX}".rstrip(".")


def attest_regional_instances(
    healthy: list[dict],
    digest: str,
) -> dict[str, list[str]]:
    """Return region->IP list proven with each region's own SNI.

    Passing canonical attestation is not enough for regional DNS. Fresh
    Confidential Space VMs can become healthy for api.trustedrouter.com before
    their regional autocert path is ready. Publishing them to
    api-<region>.quillrouter.com at that point creates regional-only
    RemoteProtocolError failures during deploys.
    """
    return regional_attested(probe_regional_instances(healthy, digest))


def probe_regional_instances(
    healthy: list[dict],
    digest: str,
) -> list[tuple[dict, str, bool]]:
    """attest_regional_instances' probes: (instance, regional name, passed), logging nothing.

    main() starts them in the background once the derived names' probes have
    ended (probe_regional_after), and logs them in their place
    (regional_attested).
    """
    known_regions = known_enclave_regions()
    regional_candidates = [
        (inst, regional_host(inst["region"]))
        for inst in healthy
        if inst["region"] in known_regions
    ]
    if not regional_candidates:
        return []

    def probe(item: tuple[dict, str]) -> tuple[dict, str, bool]:
        inst, host = item
        return inst, host, attest(inst["ip"], digest, host)

    with concurrent.futures.ThreadPoolExecutor(max_workers=_probe_threads(len(regional_candidates))) as ex:
        return list(ex.map(_bounded_as_here(probe), regional_candidates))


def probe_regional_after(
    healthy: list[dict],
    digest: str,
    ahead: DerivedProbes | None,
) -> list[tuple[dict, str, bool]]:
    """probe_regional_instances, once the probes started ahead have ended.

    main() starts this as it starts the derived names' probes, so that the
    regional probes run as soon as no derived probe is left to wait behind
    on its address (one probe per address, ProbeLimiter), and not after the
    trusted names are written: a pass whose derived writes run long still
    has its regional probes in by the canonical phase's deadline, which bounds
    them (_CALL; none outside the job). An instance those probes dropped by
    then, stopped or leaving its group, is not probed; main() leaves out
    whoever the derived reads drop later, and the regional writes read again
    who is staying (reconcile_regional). Raises StayingUnknown, and probes
    nothing, once those probes are not used (DerivedProbes.check_used).
    """
    gone: frozenset[str] = frozenset()
    if ahead is not None:
        ahead.wait_ended(_CALL.deadline)
        ahead.check_used()
        gone = ahead.dropped()
    return probe_regional_instances([inst for inst in healthy if inst["ip"] not in gone], digest)


def regional_attested(results: list[tuple[dict, str, bool]]) -> dict[str, list[str]]:
    """Region -> the addresses that passed, from probe_regional_instances; logs each."""
    by_region: dict[str, list[str]] = {}
    for inst, host, ok in results:
        mark = "ok " if ok else "FAIL"
        log(
            f"  [regional {mark}] {inst['region']:14s} "
            f"{inst['ip']:15s} {host}"
        )
        if ok:
            by_region.setdefault(inst["region"], []).append(inst["ip"])
    return by_region


def reconcile_regional(
    by_region: dict[str, list[str]],
    apply: bool,
    *,
    drained_regions: set[str] | None = None,
    staying: Callable[[], frozenset[str]] | None = None,
) -> None:
    """Publish api-<gcp-region>.<suffix> A = that region's healthy IPs.

    Region-pinned retry hostnames must resolve only to VMs that whitelist the
    regional SNI (i.e. that region's VMs). Safety floor: never SHRINK a regional
    record below MIN_HEALTHY_REGIONAL (default 1) — a region with 0 healthy IPs,
    or fewer than the floor when it currently has more, is left at last-good
    rather than blanked/shrunk. Growing a record is always allowed.

    `staying`, if given, is called once, after the probes have answered and
    beside the reads of the regions' current records, just before the writes:
    it returns the addresses still running and staying (staying_addresses),
    and a region is published with those alone. If it raises (StayingUnknown,
    or the phase's DeadlineExceeded), no region is written.

    Otherwise the regions are taken in order, each as soon as its own record
    has been read: one whose record could not be read is left as it is, each
    other is written, and a write that fails stops those after it. A read or a
    write that failed is raised at the end: one that reached the phase's
    deadline (DeadlineExceeded) before any other, StayingUnknown included, and
    else the first. Drains that changed under the pass (DrainsChangedError)
    stop it at once."""
    drained = drained_regions or set()
    # A pending region is published here like a serving one: same cold-CNAME
    # hold, same promotion override, same floor. Only canonical DNS differs.
    known_regions = known_enclave_regions()
    ignored_regions = set(by_region) - known_regions
    for region in sorted(ignored_regions):
        log(f"  regional {region}: retired/non-inventory region ignored")
    # Never publish, or blank to, an empty record.
    regions = [region for region in sorted(set(by_region) & known_regions) if by_region[region]]
    if not regions:
        # Nothing to write: who is staying is not read either.
        return

    def held(region: str) -> list[str] | None:
        """The region's record as it is: None while a rollout drain holds its
        cold CNAME. First-deploy safety: do not turn a cold alias into a live
        regional endpoint until the deploy workflow has directly attested and
        invoked every new instance. Existing A records continue normal
        reconciliation during later rollouts."""
        record = regional_host(region) + "."
        if (
            region in drained
            and region not in ALLOW_DRAINED_REGIONAL_PROMOTION_REGIONS
            and current_dns_record(REGIONAL_ZONE, record, "CNAME") is not None
        ):
            return None
        return sorted(current_dns_ips(REGIONAL_ZONE, record))

    live: frozenset[str] | None = None

    def publish(region: str, cur: list[str] | None) -> None:
        """Change the region's record, which holds `cur` (held), if it has to."""
        record = regional_host(region) + "."
        if cur is None:
            log(
                f"  regional {record}: rollout drain holds cold CNAME until "
                "the direct canary passes"
            )
            return
        ips = sorted(set(by_region[region]))
        if live is not None:
            left = sorted(set(ips) - live)
            if left:
                log(f"  regional {record}: leaving out {left}: since their probes, they "
                    "stopped running or began leaving their group")
                ips = sorted(set(ips) & live)
                if not ips:
                    return
        if len(ips) < MIN_HEALTHY_REGIONAL and len(ips) < len(cur):
            log(f"  regional {record}: {len(ips)} healthy < floor "
                f"{MIN_HEALTHY_REGIONAL} and < current {len(cur)} — leaving last-good")
            return
        if cur == ips:
            log(f"  regional {record} already correct ({len(ips)} A)")
            return
        log(f"  regional {record} {cur} -> {ips}")
        if apply:
            set_dns_ips(REGIONAL_ZONE, record, ips)
            log(f"  regional {record} APPLIED")

    # The records are read on their own threads, each bounded as this one
    # is, while this one reads who is staying. Nothing is written before that
    # has answered. Each region then is, in order, as soon as its own record
    # has been read: no read after it, however long, holds it up.
    unknown: StayingUnknown | None = None
    unwritten: list[Exception] = []
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=len(regions), thread_name_prefix="regional")
    try:
        current = {region: executor.submit(_bounded_as_here(held), region) for region in regions}
        if staying is not None:
            try:
                live = staying()
            except StayingUnknown as exc:
                unknown = exc
        for region in regions if unknown is None else []:
            record = regional_host(region) + "."
            error = current[region].exception()
            if error is not None:
                log(f"  regional {record}: left as it is, unread: {_text(error)}")
                continue
            try:
                publish(region, current[region].result())
            except DrainsChangedError:
                raise
            except Exception as exc:  # noqa: BLE001 - raised below
                log(f"  regional {record}: its write failed, and stops those after it: {_text(exc)}")
                unwritten.append(exc)
                break
    finally:
        # However this is left, a read that has not begun never does, and one
        # that has ends as it is bounded: in the job, by the phase's deadline.
        executor.shutdown(wait=True, cancel_futures=True)
    unread = [error for answer in current.values()
              if not answer.cancelled() and (error := answer.exception()) is not None]
    failed: list[BaseException] = [unknown, *unread] if unknown is not None else [*unread, *unwritten]
    if failed:
        # The phase's deadline, if one of them reached it, else the first.
        # That decides what is raised, and nothing that is written.
        raise next((exc for exc in failed if isinstance(exc, DeadlineExceeded)), failed[0])


def log_balancer_verdict(publisher: BalancerPublisher) -> None:
    """One line per pass for monitoring. Alert policies match two prefixes:
    this one's BALANCER WITHDRAWN, and the EMERGENCY that evaluate_balancer logs."""
    verdict = publisher.verdict
    if publisher.eligible:
        log(
            f"reconcile: balancer setting is {publisher.mode}; verified with "
            f"{len(verdict.targets)} attested instance(s) behind it"
            + (
                f"; {len(verdict.unsent)} listed instance(s) that the balancer sends "
                "nothing and that did not attest: " + ", ".join(verdict.unsent)
                if verdict.unsent else ""
            )
        )
    else:
        log(
            f"reconcile: BALANCER WITHDRAWN (setting {publisher.mode}): "
            + "; ".join(publisher.withdrawn)
            + ". Publishing instance addresses."
        )


def assess_balancer(mode: str) -> BalancerPublisher:
    """Attest the fleet and evaluate the balancer outside a pass. Writes nothing."""
    trusted = trust_digests()
    fleet = discover_instances()
    if not fleet:
        sys.exit("[FAIL] no running enclave instances discovered")
    results, allowed = attest_fleet_with_release_fallback(fleet, trusted)
    excluded = canonical_excluded_regions() | set(persistent_drains())
    leaving = leaving_instances(read_groups(inst for inst, _ok in results))
    publisher = BalancerPublisher(mode, evaluate_balancer(results, allowed, excluded, leaving))
    publisher.require_canonical(API_HOST.rstrip("."))
    return publisher


def report_balancer_status() -> int:
    """--balancer-status: could the balancer be published now, and if not, why."""
    persistent_drains()
    mode = observed_balancer_mode()
    publisher = assess_balancer("mixed" if mode == "off" else mode)
    print(f"balancer setting: {mode}")
    if publisher.eligible:
        print(
            "the balancer could be published under the canonical name now: "
            f"{len(publisher.verdict.targets)} attested instance(s) behind it"
        )
        return 0
    print("the balancer could not be published now:")
    for reason in publisher.withdrawn:
        print("  - " + _redacted(reason))
    return 1


# Why neither published setting stands without the readiness check. Under the
# liveness check a new instance is reported healthy, and sent connections, as
# soon as its workload starts, before it can attest (P4 judges what is
# reported healthy).
READINESS_REFUSAL = (
    "the balancer's health check is not the gateway's readiness answer "
    f"(HTTP on {balancer.HEALTH_PORT}, path {balancer.READINESS_PATH}, response "
    f"{balancer.READINESS_RESPONSE!r}): under any other check a new instance is "
    "sent connections before it can attest; see docs/runbooks/gateway-balancer.md"
)

_TEMPLATE_IMAGE_KEY = "tee-image-reference"


def _template_image_digest(template: dict) -> str | None:
    """The digest of the image `template` runs; None (a refusal) if it cannot be read.

    Its metadata items must be a list of objects, each with a key of its
    own (cloud_dns_records' value rule), one of them the image's, whose
    value is text that is not blank; an item that is not an object is not
    skipped."""
    properties = template.get("properties")
    metadata = properties.get("metadata") if isinstance(properties, dict) else None
    items = metadata.get("items") if isinstance(metadata, dict) else None
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        return None
    try:
        # Each key once, as the API keeps them, and the image's value text.
        keys = unique(identity(item.get("key")) for item in items)
        reference = identity(items[keys.index(_TEMPLATE_IMAGE_KEY)].get("value"))
    except ValueError:
        return None
    pinned = re.search(r"@(sha256:[0-9a-f]{64})$", reference)
    if pinned:
        return pinned.group(1)
    described = balancer.gcloud_json(["artifacts", "docker", "images", "describe", reference])
    summary = described.get("image_summary") if isinstance(described, dict) else None
    digest = summary.get("digest") if isinstance(summary, dict) else None
    return digest if isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest) else None


def _template_names(templates: list, prefix: str) -> list[str]:
    """The names of an instance template listing: each an object named
    `<prefix>-<n>`, none twice. ValueError, saying no name, otherwise."""
    names: list[str] = []
    for template in templates:
        if not isinstance(template, dict):
            raise ValueError("a template that is not an object")
        # Text of the region's pattern, which no blank name is.
        name = template.get("name")
        if not isinstance(name, str) or not re.fullmatch(rf"{re.escape(prefix)}-[0-9]+", name):
            raise ValueError("a template named otherwise")
        names.append(name)
    return unique(names)


def rollback_template_refusals(backends: list[balancer.Backend]) -> list[str]:
    """Regions where rolling back one release would restore an image from before the floor.

    A region's two newest instance templates are what it runs and what the
    runbooks' "previous template" rollback would restore. Both must carry an
    image CI marked as reading the balancer's PROXY line.
    """
    capable = balancer.capable_digests()
    refusals: list[str] = []
    for backend in backends:
        prefix = backend.group.replace("quill-enclave-mig-", "quill-enclave-tpl-", 1)
        if prefix == backend.group:
            refusals.append(f"{backend.region}: cannot name the templates of {backend.group}")
            continue
        templates = balancer.gcloud_json([
            "compute", "instance-templates", "list",
            "--filter", f"name~^{prefix}-[0-9]+$",
            "--sort-by=~creationTimestamp", "--limit", "2",
        ])
        if not isinstance(templates, list) or not templates:
            refusals.append(f"{backend.region}: no instance template was found")
            continue
        # Each an object named as asked for, and none twice: a name is said
        # below only once it is known to be one of these.
        try:
            _template_names(templates, prefix)
        except ValueError:
            refusals.append(f"{backend.region}: the instance template listing could not be understood")
            continue
        for template in templates:
            name = template["name"]
            digest = _template_image_digest(template)
            if digest is None or digest not in capable:
                refusals.append(
                    f"{backend.region}: template {name} carries an image that is not "
                    "marked as reading the balancer's PROXY line, and a rollback "
                    "could restore it"
                )
    return refusals


def set_balancer_mode(target: str) -> int:
    """--set-balancer-mode. `off` is never refused; `mixed` and `only` must earn it,
    each by the same checks. Neither ever puts the balancer under a policy name
    (BalancerPublisher)."""
    drains = persistent_drains()
    current = observed_balancer_mode()
    if target == "off":
        # The way back. No precondition, no lease, no capacity change: the
        # record becomes the pre-balancer payload and the next pass publishes
        # instance addresses.
        set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains))
        log(
            f"balancer setting: {current} -> off. The next pass publishes instance "
            "addresses. Backend capacities were left as they are."
        )
        return 0

    refusals: list[str] = []
    rolling = sorted(region for region, origin in drains.items() if origin != "operator")
    if rolling:
        refusals.append(
            f"a rollout drain is set for {rolling}: a rollout is running, or left "
            "a region unverified"
        )
    if CANONICAL_GEO:
        refusals.append("GEO routing is on; the balancer is not published together with it")
    backends: list[balancer.Backend] = []
    try:
        service = balancer.backend_service()
        backends = balancer.backends(service)
        if not balancer.capacity_is_owned_by_the_rollout(service):
            refusals.append(
                "the backend service is not marked as one whose backends Terraform "
                f"leaves alone ({balancer.CAPACITY_OWNER_MARKER} in its description): "
                "an apply of quill-router's infra root during a roll would put a "
                "drained region's capacity back"
            )
        if not balancer.health_check_requires_readiness(service):
            refusals.append(READINESS_REFUSAL)
        refusals += rollback_template_refusals(backends)
    except balancer.Unreadable as exc:
        refusals.append(str(exc))
    if refusals:
        log(f"balancer setting unchanged ({current}); nothing was changed:")
        for refusal in refusals:
            log(f"  - {refusal}")
        return 1

    # Capacities follow the drain set from here on. They may have drifted
    # while the setting was `off`, when drains do not touch them.
    excluded = canonical_excluded_regions() | set(drains)
    try:
        for backend in backends:
            wanted = 0 if backend.region in excluded else 1
            outcome = balancer.set_capacity(backend.region, wanted)
            log(f"balancer: {backend.region}'s backend capacity {wanted} ({outcome})")
    except balancer.Unreadable as exc:
        log(f"balancer setting unchanged ({current}): {exc}")
        return 1
    publisher = assess_balancer(target)
    log_balancer_verdict(publisher)
    if not publisher.eligible:
        log(f"balancer setting unchanged ({current}): the balancer is not publishable now")
        return 1
    try:
        require_drains_unchanged(drains, mode=current)
    except DrainsChangedError as exc:
        log(f"balancer setting unchanged ({current}): {exc}")
        return 1
    set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains, target))
    log(f"balancer setting: {current} -> {target}")
    return 0


class _Parser(argparse.ArgumentParser):
    """argparse's parser, whose diagnostics go through _redacted: a refused
    argument is quoted in them, and they are printed before the balancer's
    address is read, while any address could be it."""

    def error(self, message: str) -> NoReturn:
        super().error(_redacted(message))


def _main_unlocked() -> int:
    ap = _Parser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dry-run", action="store_true",
                   help="(default) print the would-be healthy set; change nothing")
    g.add_argument("--apply", action="store_true", help="reconcile the DNS record")
    g.add_argument(
        "--start-drain-region",
        metavar="REGION",
        help="take REGION out of the balancer ahead of --set-drain-region, record no drain, "
             "and print the seconds to wait before it",
    )
    g.add_argument(
        "--set-drain-region",
        metavar="REGION",
        help="persistently exclude REGION from canonical DNS",
    )
    g.add_argument(
        "--clear-drain-region",
        metavar="REGION",
        help="remove REGION from the persistent canonical-DNS drain set",
    )
    g.add_argument(
        "--list-drain-regions",
        action="store_true",
        help="print REGION<TAB>ORIGIN for the persistent drain set",
    )
    g.add_argument(
        "--balancer-mode",
        action="store_true",
        help="print the balancer setting (off, mixed or only)",
    )
    g.add_argument(
        "--balancer-status",
        action="store_true",
        help="evaluate whether the balancer could be published now; change nothing",
    )
    g.add_argument(
        "--set-balancer-mode",
        choices=BALANCER_MODES,
        help="change the balancer setting (off is never refused)",
    )
    ap.add_argument(
        "--drain-origin",
        choices=("operator", "rollout"),
        default="operator",
        help="origin for --set-drain-region (default: operator)",
    )
    ap.add_argument(
        "--github-run-id",
        help="GitHub run ID required when --drain-origin=rollout",
    )
    ap.add_argument(
        "--regions-only",
        action="store_true",
        help="with --list-drain-regions, print only region names",
    )
    ap.add_argument(
        "--strict-membership",
        action="store_true",
        help="with --apply, fail the pass (exit status 4) on any membership record "
             "not reconciled, whatever its marker's age",
    )
    args = ap.parse_args()
    run_started = _RUN_STARTED if _RUN_STARTED is not None else balancer._monotonic()
    # When the job started, if this is the scheduled job: only it writes the
    # membership first, and has deadlines for the names after it.
    started = job_started()
    # Flags that do not go together are refused before anything is read.
    if args.regions_only and not args.list_drain_regions:
        ap.error("--regions-only requires --list-drain-regions")
    origin = "operator"
    if args.set_drain_region:
        if args.drain_origin == "rollout":
            if not args.github_run_id or not re.fullmatch(
                r"[1-9][0-9]*", args.github_run_id
            ):
                ap.error(
                    "--drain-origin=rollout requires a numeric --github-run-id"
                )
            origin = f"rollout:{args.github_run_id}"
        elif args.github_run_id:
            ap.error("--github-run-id requires --drain-origin=rollout")
    elif args.drain_origin != "operator" or args.github_run_id:
        ap.error("--drain-origin/--github-run-id require --set-drain-region")
    # Before anything that can print a record, whatever the setting and the
    # flag: a record can hold the balancer's address in any setting (the
    # first pass after the way back, `off`, replaces what `only` left).
    read_balancer_address()

    if args.start_drain_region:
        try:
            settle = start_drain(args.start_drain_region)
        except balancer.Unreadable as exc:
            sys.exit(f"[FAIL] {args.start_drain_region} could not be taken out of the balancer: {exc}")
        print(f"{settle:g}")
        return 0
    if args.set_drain_region:
        try:
            drains = update_persistent_drain(
                args.set_drain_region,
                enabled=True,
                origin=origin,
            )
        except balancer.Unreadable as exc:
            sys.exit(
                f"[FAIL] {args.set_drain_region} could not be taken out of the "
                f"balancer, so its drain was not recorded: {exc}"
            )
        log(
            "persistent canonical drains: "
            + ", ".join(f"{region} ({drains[region]})" for region in sorted(drains))
        )
        return 0
    if args.clear_drain_region:
        drains = update_persistent_drain(args.clear_drain_region, enabled=False)
        log(
            "persistent canonical drains: "
            + (
                ", ".join(
                    f"{region} ({drains[region]})" for region in sorted(drains)
                )
                if drains
                else "<none>"
            )
        )
        return 0
    if args.list_drain_regions:
        drains = persistent_drains()
        if args.regions_only:
            print("\n".join(sorted(drains)))
        else:
            print(
                "\n".join(
                    f"{region}\t{drains[region]}" for region in sorted(drains)
                )
            )
        return 0
    if args.balancer_mode:
        persistent_drains()
        print(observed_balancer_mode())
        return 0
    if args.balancer_status:
        return report_balancer_status()
    if args.set_balancer_mode:
        return set_balancer_mode(args.set_balancer_mode)

    # Before anything is read: a pass that fails before its records are
    # published, or whose drains change under it, hands the Route 53 copy
    # nothing (balancer.membership_file, written below). A dry run changes
    # nothing, this file included. Every caller names a new file for each
    # pass (enclave-rollout-drain-lib.sh, new_pass_handover), so there is
    # nothing to remove; a file named again by hand that cannot be removed
    # is an error, and the pass goes on, since DNS comes first. Such a file
    # may well not be replaceable either (a directory, say): never name the
    # same file for two passes.
    _PUBLISHED.clear()
    if args.apply:
        try:
            balancer.clear_membership()
        except OSError as exc:
            _error(f"reconcile: the file an earlier pass handed over could not be removed "
                   f"({type(exc).__name__}); see QUILL_MEMBERSHIP_FILE")

    # DNS membership is gated first on the signed trust digest set. Artifact
    # Registry is a recovery-only fallback: consult it only when a live instance
    # fails the signed set, rather than scanning release history every two
    # minutes during steady state.
    # The membership records that fail the pass, as reconcile_membership finds them.
    membership_failed: list[str] = []
    # The certificate delegations touch no A record and need nothing below,
    # so they run beside the attestation round. They are waited for before
    # the first A record is written (pinned_drains, below): they still end
    # before any A record changes, as they did when they ran first. In the
    # job they end by the derived names' deadline, so that none is created
    # after the lease is released.
    delegated = _background("delegations").submit(
        _call_until, derived_deadline(started), "the derived phase", provision_delegations, apply=args.apply)
    trusted = trust_digests()
    fleet = discover_instances()
    if not fleet:
        sys.exit("[FAIL] no running enclave instances discovered")

    results, allowed = attest_fleet_with_release_fallback(fleet, trusted)
    digest = ",".join(allowed)
    log(f"reconcile: {len(fleet)} running enclave instances; accepting digest(s) "
        + " + ".join(d[:23] + "…" for d in allowed))

    healthy: list[dict] = []
    by_region: dict[str, list[str]] = {}
    for inst, ok in results:
        mark = "ok " if ok else "FAIL"
        log(f"  [{mark}] {inst['region']:14s} {inst['ip']:15s} {inst['name']}")
        if ok:
            healthy.append(inst)
            by_region.setdefault(inst["region"], []).append(inst["ip"])

    # One snapshot of the drains feeds every write below. The attestation
    # rounds between here and those writes take tens of seconds, and a deploy
    # can set a drain meanwhile, so every write re-reads and compares first
    # (pinned_drains -> _check_pinned_drains); a pass whose snapshot went
    # stale stops there.
    persistent = persistent_drains()
    balancer_mode = observed_balancer_mode()
    # With the setting on, an instance its group is deleting or abandoning is
    # no member: it leaves every name this pass publishes, the per-region
    # names included, and is no balancer target. The tooling never lets an
    # autoscaler scale in (tools/gcp-mig-autoscaler.sh); a roll, the stockout
    # relief or the group itself can still remove an instance. With `off`
    # the groups are not read here (below the floor, canonical_below_the_floor
    # reads them; above it, reconcile_membership reads the members' groups
    # for the membership records alone), and every other name is what it
    # always was. Each region's group is read on its own (read_groups): one
    # that cannot be read leaves nothing of its own region out, and none of
    # its instances is in the attested membership handed to the Route 53
    # copy (staying_instances). Nor is it read again for the derived and
    # regional names (unread_groups, instances_staying).
    leaving: frozenset[str] = frozenset()
    listing = GroupListing({}, frozenset())
    # What the groups said, kept for the membership records: None if one
    # could not be read (or, with `off`, they were not read here); the
    # membership then reads its members' own groups (membership_leaving).
    leaving_read: frozenset[str] | None = None
    if balancer_mode != "off":
        listing = read_groups(inst for inst, _ok in results)
        leaving = leaving_instances(listing)
        if not listing.unread:
            leaving_read = leaving
        gone = sorted(inst["name"] for inst in healthy if inst["name"] in leaving)
        if gone:
            log(
                f"reconcile: leaving out {gone}: their group is deleting or abandoning "
                "them, so no name keeps them"
            )
            healthy = [inst for inst in healthy if inst["name"] not in leaving]
            by_region = {}
            for inst in healthy:
                by_region.setdefault(inst["region"], []).append(inst["ip"])
    persistent_excludes = set(persistent)
    canonical_excludes = canonical_excluded_regions() | persistent_excludes
    canonical_healthy = [
        i for i in healthy if i["region"] not in canonical_excludes
    ]
    healthy_ips = sorted({i["ip"] for i in canonical_healthy})
    # The derived names' probes start here, on the instances and digests
    # they would get below, and run while the balancer is checked and the
    # records before them are written (start_derived_probes). Each step
    # then writes for the instances still running and staying once its
    # probes have answered, and has until derived_deadline to get there.
    unread_groups = set(listing.unread)
    derived = start_derived_probes(canonical_healthy, digest, trusted, mode=balancer_mode,
                                   unread=unread_groups, deadline=derived_deadline(started))
    # The regional probes start once the derived ones have ended, and run as
    # the derived names, the canonical name and its mirrors are written; they
    # are read, and logged, where they always were (probe_regional_after).
    regional_probes: concurrent.futures.Future | None = None
    if PUBLISH_REGIONAL:
        ahead = next(iter(derived.values())).probes if derived else None
        regional_probes = _background("regional-probes").submit(
            _call_until, canonical_deadline(started), "the canonical phase",
            probe_regional_after, healthy, digest, ahead)
    # With the setting `off` nothing below knows a balancer exists: no read
    # (but of its address, for redaction, at the start of the run), no probe,
    # no extra argument, the records of every pass before it. The
    # one exception is below the floor, where a last-good canonical record is
    # checked against the balancer's address (canonical_below_the_floor): the
    # address goes from a record that holds instances beside it, and a record
    # that is the balancer's address alone gets the instances that attest
    # now and are confirmed not to be leaving (floor_survivors), or is
    # reported as an error.
    # Otherwise the balancer is checked from here on, in the background:
    # the check only reads and probes, and the membership records, which
    # never hold the balancer's address, are written meanwhile. Nothing
    # that publishes the balancer is written before its verdict
    # (with_publisher, below). In the job it is waited for until
    # canonical_deadline at most, by the run's end too (_end_run): its reads
    # have their own timeouts alone, so it runs on a thread that can be left
    # behind (_answer_by), and its probes end then too.
    publisher: BalancerPublisher | None = None
    checked: concurrent.futures.Future | None = None
    if balancer_mode != "off":
        ends = canonical_deadline(started)
        check = functools.partial(_call_until, ends, "the balancer's check",
                                  evaluate_balancer, results, allowed, canonical_excludes, leaving)
        if ends is not None:
            check = functools.partial(_answer_by, ends, check, "the balancer's check reached its deadline",
                                      worker="balancer-check")
        checked = _background("balancer-check", finish=True).submit(check)
    regions = sorted(by_region)
    log(f"reconcile: {len(healthy_ips)} healthy across {len(regions)} regions {regions}")
    if GCP_ENCLAVE_PENDING_REGIONS:
        log(
            "reconcile: pending regions get regional DNS only, never canonical: "
            + ", ".join(sorted(GCP_ENCLAVE_PENDING_REGIONS))
        )
    if canonical_excludes:
        log(
            "reconcile: excluding from canonical "
            + ", ".join(sorted(canonical_excludes))
        )
    if persistent_excludes:
        log(
            "reconcile: persistent drains "
            + ", ".join(
                f"{region} ({persistent[region]})"
                for region in sorted(persistent)
            )
        )

    def probed(tier: str) -> dict[str, Probed]:
        return {"probed": derived[tier]} if tier in derived else {}

    def with_publisher() -> dict[str, BalancerPublisher]:
        """The balancer's verdict, for what writes a name that may hold its
        address: waited for, once, by the first that needs it. Nothing with
        the setting `off`.

        In the job the wait, and the probe through the balancer after it,
        end at the calling phase's deadline (DeadlineExceeded). A check cut
        short says nothing of the balancer: the names that wait for it keep
        what they hold, and none is written as if it had been withdrawn.
        """
        nonlocal publisher
        if checked is not None and publisher is None:
            verified = BalancerPublisher(balancer_mode, _answer_of(checked))
            verified.require_canonical(API_HOST.rstrip("."))
            log_balancer_verdict(verified)
            publisher = verified
        return {} if publisher is None else {"publisher": publisher}

    confidential_failed = delegated.result()
    # The floor, as the first round leaves it: known here, before the derived
    # names, whose reads can only lower it (below).
    below_the_floor = not healthy_ips or (not CANONICAL_GEO and len(healthy_ips) < MIN_HEALTHY)

    # Where the membership records are written. They need nothing the derived
    # names find, whose probes and writes can take most of a pass (80 s on
    # 2026-12-06, when a membership phase after them started 121 s in and was
    # left no time), so the scheduled job writes them first. Every other pass
    # writes them where it always did, just before the canonical name, and so
    # does the job with GEO routing, whose checks come before them. Like the
    # canonical name, they are written only above the floor.
    membership_first = started is not None and not CANONICAL_GEO and not below_the_floor

    def membership() -> None:
        # No setting puts an instance its group is deleting or abandoning
        # in the membership. With the setting on the pass has read the
        # groups; with `off`, or if that read failed, the members' own
        # groups are read there, for the membership alone. Bounded by its
        # own deadline, so that it leaves the names after it the time they
        # had before it (membership_deadline).
        reconcile_membership(
            canonical_healthy, leaving_read, apply=args.apply,
            strict=args.strict_membership, deadline=membership_deadline(run_started),
            failed=membership_failed,
        )

    # Whether the derived names' or the canonical phase's deadline cut it
    # short, and whether the canonical phase got to its end.
    derived_cut = canonical_cut = canonical_reconciled = False
    # Whether the regional names kept what they held because who is still
    # running and staying could not be read (reconcile_regional).
    regional_unknown = False
    geo_degraded = False
    # The attested membership handed to the Route 53 copy with what this pass
    # published (_hand_over, below); set only with the setting on, above the
    # floor.
    handed_over: list[str] | None = None
    drains_moved = False
    try:
        with pinned_drains(persistent, mode=balancer_mode):
            if membership_first:
                membership()
            # In the job, the derived names have until derived_deadline. One whose
            # probes or writes it cuts short keeps its last-good record: a probe cut
            # short raises (attest), so it never reads as an instance that
            # failed, nor a name as one with no qualified instance to delete.
            # Every derived name after the cut fails at its first call.
            with _calls_until(derived_deadline(started), phase="the derived phase"):
                try:
                    reconcile_nyte(canonical_healthy, digest, apply=args.apply, **with_publisher(),
                                   **probed("nyte"))
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    confidential_failed = True
                    derived_cut |= isinstance(exc, DeadlineExceeded)
                    log(f"reconcile: NYTE membership update failed: {exc}")
                try:
                    reconcile_confidential(canonical_healthy, digest, apply=args.apply, **with_publisher(),
                                           **probed("confidential"))
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    confidential_failed = True
                    derived_cut |= isinstance(exc, DeadlineExceeded)
                    log(f"reconcile: confidential membership update failed: {exc}")

                try:
                    reconcile_trusted(canonical_healthy, trusted, apply=args.apply, **with_publisher(),
                                      **probed("trusted"))
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    confidential_failed = True
                    derived_cut |= isinstance(exc, DeadlineExceeded)
                    log(f"reconcile: Trusted membership update failed: {exc}")
            stop_derived_probes(derived)
            # An instance a derived name's read found stopped, replaced or
            # leaving its group since the first round (DerivedProbes.read)
            # leaves the canonical names too: they are written after those
            # reads, and that is the last word on who is running. If no read
            # got that far, the canonical names are what the first round
            # found, as they always were.
            gone: set[str] = set().union(*(probed.probes.dropped() for probed in derived.values()))
            first_round_ips = healthy_ips
            left = sorted(inst["name"] for inst in canonical_healthy if inst["ip"] in gone)
            if left:
                log(f"reconcile: leaving {left} out of the canonical names: since the first round, "
                    "they stopped running or began leaving their group")
                canonical_healthy = [inst for inst in canonical_healthy if inst["ip"] not in gone]
                healthy_ips = sorted({inst["ip"] for inst in canonical_healthy})
                below_the_floor = not healthy_ips or (not CANONICAL_GEO and len(healthy_ips) < MIN_HEALTHY)

            if below_the_floor:

                def floor_survivors() -> tuple[list[str], str | None]:
                    # Only `off` asks, and with `off` the groups were not read.
                    # Each survivor is one its own group lists as staying.
                    staying, unconfirmed = staying_instances(read_groups(canonical_healthy),
                                                             canonical_healthy)
                    if unconfirmed:
                        log(f"reconcile: floor: not confirmed as staying in their group: {unconfirmed}")
                    survivors = sorted({inst["ip"] for inst in staying})
                    if not survivors and unconfirmed:
                        return [], "no instance that attests is confirmed as staying in its group"
                    return survivors, None

                # The floor phase, in the canonical phase's place, and in the
                # job until the same deadline. Cut short, it has answered for
                # no record it had not finished with, so the line the pass
                # ends with does not say what those hold.
                replaced = floor_cut = False
                try:
                    with _calls_until(canonical_deadline(started), phase="the floor phase"):
                        # The balancer's verdict, if the derived phase ended without it.
                        with_publisher()
                        replaced = canonical_below_the_floor(
                            balancer_mode,
                            None if publisher is None else publisher.verdict,
                            apply=args.apply,
                            survivors=floor_survivors,
                        )
                except DeadlineExceeded as exc:
                    floor_cut = True
                    log(f"reconcile: ERROR: {exc}; the canonical and mirror records it had not "
                        "finished with are as they were, unless a write it cut short landed")
                if publisher is not None and publisher.verdict.emergency:
                    # The floor fails the pass as it always has; the B7
                    # emergency keeps its own status (BALANCER_EMERGENCY_STATUS),
                    # raised so the lease is still released as failed.
                    log(f"[FAIL] only {len(healthy_ips)} healthy (< MIN_HEALTHY={MIN_HEALTHY}); "
                        + ("the floor phase reached its deadline (the ERROR line above)" if floor_cut
                           else "the last-good record is left in place")
                        + ", and the B7 emergency stands")
                    sys.exit(BALANCER_EMERGENCY_STATUS)
                if floor_cut:
                    sys.exit(f"[FAIL] only {len(healthy_ips)} healthy (< MIN_HEALTHY={MIN_HEALTHY}); "
                             "the floor phase reached its deadline (the ERROR line above)")
                if replaced:
                    sys.exit(f"[FAIL] only {len(healthy_ips)} healthy (< MIN_HEALTHY={MIN_HEALTHY}); "
                             "the canonical record is the floor fallback of the setting off (the "
                             "instances that attest now, in the balancer's place), not a last-good "
                             "record")
                sys.exit(f"[FAIL] only {len(healthy_ips)} healthy (< MIN_HEALTHY={MIN_HEALTHY}); "
                         "refusing to shrink DNS — leaving last-good record in place")
            # The canonical phase: the canonical name, its mirrors and the
            # regional names, in the job until canonical_deadline. A name it does not
            # reach keeps its last-good record, and the pass still ends, with
            # its [FAIL] line and its lease released, before the job's timeout.
            try:
                with _calls_until(canonical_deadline(started), phase="the canonical phase"):
                    # The balancer's verdict, if the derived phase ended without it.
                    with_publisher()
                    # The floor above counts attested instances, not addresses in the
                    # record, so it holds in every setting: the balancer's address
                    # alone is a record of one, published only with MIN_HEALTHY
                    # attested, healthy instances behind it (evaluate_balancer).
                    canonical_ips = healthy_ips
                    if publisher is not None:
                        # Whether the balancer's address goes out is decided on the
                        # set the balancer's verdict was checked against, the first
                        # round's (Q1), as it always was: an instance found gone since
                        # is still one the balancer may send to until its own health
                        # check says otherwise, and the next pass, which reads it
                        # leaving or gone, counts it out of the targets. Only the
                        # instance addresses leave it out now.
                        canonical_ips = [ip for ip in publisher.addresses(
                            "canonical", [API_HOST.rstrip(".")], first_round_ips,
                        ) if ip not in gone]

                    if CANONICAL_GEO:
                        try:
                            verify_health_check(GEO_HEALTH_CHECK, PROJECT, gcloud_json)
                        except DeadlineExceeded:
                            # Cut short by the phase's deadline: it says nothing of
                            # the check, so no record is made flat for it.
                            raise
                        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                            geo_degraded = True
                            log(f"reconcile: ERROR: GEO health check invalid: {exc}; "
                                "reconciling existing canonical records as flat attested survivors")
                    # Degraded GEO must remove unsafe membership even below the floor.
                    # The guard above still enforces nonempty survivors and OFF's floor.
                    if CANONICAL_GEO and not geo_degraded:
                        verify_geo_zones(canonical_healthy)

                    if not membership_first:
                        membership()

                    reconcile_canonical_record(
                        DNS_ZONE,
                        RECORD,
                        canonical_ips,
                        canonical_healthy,
                        apply=args.apply,
                        label="canonical",
                        force_flat=geo_degraded,
                    )
                    for mirror_zone, mirror_record in CANONICAL_MIRRORS:
                        reconcile_canonical_record(
                            mirror_zone,
                            mirror_record,
                            canonical_ips,
                            canonical_healthy,
                            apply=args.apply,
                            label="compatibility mirror",
                            force_flat=geo_degraded,
                        )
                    # The canonical record is published above the floor: the copy
                    # that runs next gets, in place of a record that is the
                    # balancer's address alone, what attested in this pass and its
                    # own group lists as staying (staying_instances): each instance
                    # handed over is confirmed by name. With the setting on only,
                    # where the groups are read; `off` never publishes the
                    # balancer's address alone. At least MIN_HEALTHY, or none.
                    if args.apply and publisher is not None:
                        staying, unconfirmed = staying_instances(listing, canonical_healthy)
                        if unconfirmed:
                            _warn(f"reconcile: left out of the attested membership handed to the Route 53 "
                                  f"copy, as not confirmed staying in their group: {unconfirmed}")
                        confirmed = sorted({inst["ip"] for inst in staying})
                        if len(confirmed) >= MIN_HEALTHY:
                            handed_over = confirmed
                        else:
                            _warn(f"reconcile: no attested membership is handed to the Route 53 copy: "
                                  f"{len(confirmed)} instance(s) confirmed staying (< MIN_HEALTHY="
                                  f"{MIN_HEALTHY}); a backup name copied from a record that is the "
                                  "balancer's address alone keeps what it has")

                    if regional_probes is not None:
                        if gone:
                            log(f"reconcile: leaving {sorted(i['name'] for i in healthy if i['ip'] in gone)} out "
                                "of the regional names: they stopped running or began leaving their group")
                        try:
                            if ahead is not None:
                                ahead.check_used()
                            # An instance the derived names found stopped, replaced
                            # or leaving its group since the first round is left out,
                            # if its regional probe ran before the read that found it.
                            regional_results = [result for result in _answer_of(regional_probes)
                                                if result[0]["ip"] not in gone]
                            # Who is still running and staying is read again once the
                            # probes have answered and the canonical and mirror names
                            # are written, right before the regional writes.
                            passing = [inst for inst, _host, ok in regional_results if ok]
                            reconcile_regional(
                                regional_attested(regional_results),
                                args.apply,
                                drained_regions=persistent_excludes,
                                staying=lambda: staying_addresses(passing, balancer_mode, unread_groups),
                            )
                        except StayingUnknown as exc:
                            if started is not None:
                                regional_unknown = True
                                log(f"reconcile: ERROR: {exc}; the regional names keep their last-good records")
                            else:
                                # As the derived names are (_probe_results): probed
                                # here, where they are written. A read that failed for
                                # one of those is not tried again (check_used).
                                log(f"reconcile: {exc}; not using the regional probes started ahead, probing now")
                                reconcile_regional(
                                    attest_regional_instances(
                                        [inst for inst in healthy if inst["ip"] not in gone], digest),
                                    args.apply,
                                    drained_regions=persistent_excludes,
                                )
            except DeadlineExceeded as exc:
                canonical_cut = True
                log(f"reconcile: ERROR: {exc}; the canonical, mirror and regional names "
                    "it had not reconciled keep their last-good records")
            else:
                canonical_reconciled = True
    except DrainsChangedError as exc:
        drains_moved = True
        if "balancer setting" in str(exc):
            log(
                f"reconcile: REFUSED: {exc}. Nothing more is written from the "
                "old setting; the next pass reads the new one."
            )
        else:
            log(
                f"reconcile: REFUSED: {exc}. A drain was set or cleared after this "
                "pass read the drain set, so nothing more is written from that "
                "snapshot; the next pass reads the new set."
            )
        # Raised, not returned: main() turns it into exit 1 after the lease
        # has been released through its failure path.
        raise
    finally:
        # Surface failures to monitoring, but only after ordinary DNS is reconciled,
        # or once it is clear that it will not be: a pass that a changed drain, the
        # floor or any other failure stops says what had already failed, too. The
        # lease is released after these lines.
        if membership_failed:
            # A line that starts with the marker, at column 0 on stderr, is what
            # the reconciler's alert reads: quill-router infra/
            # dns_reconciler_alerts.tf (quill-router#3203), the policy "TR
            # Gateway: the DNS reconciler stopped a pass on a [FAIL] guard", on
            # textPayload=~"^\[FAIL\] ". Only an ERROR gets here
            # (_membership_not_reconciled): a write that failed after its
            # retries, no instance left, the phase's deadline, a strict pass, or
            # a failure that could wait but whose marker is
            # MEMBERSHIP_MARKER_ALERT_SECONDS old or untrustworthy. A failure
            # that could wait, with a younger marker, was a warning.
            log("[FAIL] the gateway membership records were not all reconciled (the "
                "ERROR lines above say why); the canonical names do not depend on them"
                + (" and were reconciled as usual" if canonical_reconciled else ""))
        # The same alert reads these. A derived name or a canonical-phase name
        # that its phase's deadline cut short keeps its last-good record.
        if derived_cut:
            log("[FAIL] the derived names (NYTE, confidential, Trusted) were not all "
                "reconciled: the derived phase reached its deadline (the lines above say "
                "where); a name it cut short keeps its last-good record")
        if canonical_cut:
            log("[FAIL] the canonical phase reached its deadline (the ERROR line above): "
                "the canonical, mirror and regional names it had not reconciled keep their "
                "last-good records")
        # Below the floor and after a failure in the records too: the copy
        # copies what this pass did publish, and nothing of a record it did
        # not (the canonical record below the floor).
        if args.apply:
            _hand_over(handed_over, persistent, mode=balancer_mode, drains_moved=drains_moved)
    if publisher is not None:
        # A balancer that was not published is not a failed pass: instance
        # addresses went out, as they would with `off`, and the withdrawal
        # line above is what monitoring reads. Two findings do fail it, and
        # with it a rollout step that ran it: the balancer taking a caller's
        # PROXY line for its own, and a drained region that is still a target.
        if publisher.verdict.emergency:
            return BALANCER_EMERGENCY_STATUS
        if publisher.verdict.inconsistent:
            return 1
    failed = confidential_failed or geo_degraded or canonical_cut or regional_unknown
    if membership_failed and not failed:
        return MEMBERSHIP_FAILED_STATUS
    return 1 if failed else 0


def _printed(exc: BaseException) -> str:
    """What Python prints for `exc`: its frames, notes, group members and
    every exception chained to it."""
    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))


def _without_the_address(run):
    """Run `run`; a failure whose traceback would print the balancer's address
    (any address, while it is unknown) is raised again without it.

    log() already redacts. This covers what is not logged: an uncaught
    failure, in a job log that may be public. All of what Python prints for
    it is checked, not only its message: an error chained to it (a write
    that quoted a record, then a read after it that failed), its notes, and
    a cancellation (KeyboardInterrupt) or an exit raised while such an error
    was handled. Such a failure is raised again as one of its kind, so that
    main() still tells a DrainsChangedError and an exit keeps its status,
    with its message redacted and from None; a RuntimeError of that message
    when its kind cannot be made from one. sync-route53-api-aliases.py's
    without_address does the same for the copy. main() runs the whole run
    through it, the lease included, with the address unknown until it is
    read: any address in what is printed before then is redacted.

    The check (_printable) runs after the handler is left, with nothing
    being handled: what it raises, a cancellation while it formats the
    traceback say, has nothing chained to it. Even so, that is not raised:
    a failure of the stopped run's kind that carries nothing of either is
    (_value_free).
    """
    try:
        return run()
    except BaseException as exc:
        stopped = exc
    failed: BaseException | None = None
    try:
        raised = _printable(stopped)
    except BaseException as exc:  # noqa: BLE001 - a cancellation of the check too
        failed = exc
    if failed is not None:
        raise _value_free(stopped, failed) from None
    if raised is stopped:
        raise stopped
    raise raised from None


def _printable(exc: BaseException) -> BaseException:
    """`exc` if nothing Python prints for it names the address; otherwise one
    of its kind with the message redacted and the same frames, to be raised
    from None: made from its own arguments when only what is chained to it
    names the address, a RuntimeError of the redacted message when its kind
    cannot be made from one or still names it."""
    printed = _printed(exc)
    if _redacted(printed) == printed:
        return exc
    text = _text(exc)
    message = _redacted(text)
    try:
        replacement = type(exc)(message) if message != text else type(exc)(*exc.args)
    except Exception:  # noqa: BLE001 - a kind made from other arguments
        replacement = RuntimeError(message)
    if _redacted(_printed(replacement)) != _printed(replacement):
        replacement = RuntimeError(message)
    return replacement.with_traceback(exc.__traceback__)


# What _without_the_address raises in place of a failure it could not check
# for the balancer's address: this, and nothing of the failure.
UNCHECKED_FAILURE = ("the run failed, and its failure could not be checked for the balancer's address, "
                     "so nothing more of it is printed")


def _value_free(exc: BaseException, failed: BaseException) -> BaseException:
    """What _without_the_address raises when checking `exc` raised `failed`:
    a failure of `exc`'s broad kind that carries nothing of either. A
    cancellation, of the run or of the check, stays a KeyboardInterrupt; an
    exit keeps its status (1, with this said, for an exit with a message); a
    DrainsChangedError stays one, so that main() still tells it; anything
    else is a RuntimeError that says only this."""
    if isinstance(failed, KeyboardInterrupt) or isinstance(exc, KeyboardInterrupt):
        return KeyboardInterrupt()
    if isinstance(exc, SystemExit):
        return SystemExit(exc.code if exc.code is None or isinstance(exc.code, int) else UNCHECKED_FAILURE)
    if isinstance(exc, DrainsChangedError):
        return DrainsChangedError(UNCHECKED_FAILURE)
    return RuntimeError(UNCHECKED_FAILURE)


# When main() began this run (balancer._monotonic), the lease's acquisition
# included: the scheduled job's timeout, RECONCILE_JOB_SECONDS, counts from
# a little before then (job_started). None outside main(), where a pass
# counts from its own start.
_RUN_STARTED: float | None = None


def main() -> int:
    global _RUN_STARTED, _PROBES, _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD
    _RUN_STARTED = balancer._monotonic()
    _PROBES = run_probes = ProbeLimiter()
    # Unknown until this run reads it (read_balancer_address, after the
    # lease): nothing printed or raised before then names an address.
    _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD = None, True

    def run() -> int:
        # The run's end is checked too: what it raises goes through the
        # same redaction as the run.
        try:
            return _main_once()
        finally:
            _end_run(run_probes)

    try:
        return _without_the_address(run)
    finally:
        _RUN_STARTED = None


def _end_run(run_probes: ProbeLimiter) -> None:
    """Leave nothing of a run behind (_main_once, inside the lease, and main()).

    Ending a run twice is ending it once. A probe the run left waiting (one
    started ahead for a step an early exit never reached) returns unhealthy
    at once instead of running after the run ended; one already running
    finishes within its own timeout and is waited for, as is background
    work that has begun (the balancer check and the delegations finish
    their remaining calls); the rest is cancelled, newest executor first,
    but for the balancer check, which is run and waited for even if its
    worker had not begun it: it is what raises the B7 alarm, however early
    the pass was stopped (evaluate_balancer). A Ctrl-C cancels that too.
    On a run's ordinary end, the lease is released after this. In the
    scheduled job all of it ends by canonical_deadline, so the release
    still has the time it was left (cleanup_deadline): every probe, read
    and write of it is bounded (_call_until), and the balancer check, whose
    reads are not, is waited for no longer than that. It is then left to a
    daemon thread, which does not keep the process and can only read: the
    deadline of its probes has passed, so it starts none.

    A Ctrl-C can cut a join short. Then what has not begun is cancelled
    in every executor, nothing is waited for again (the executors were
    taken off the list before the first join, so main()'s end finds none),
    and the run's limiter stays the one attest() asks, closed, so what is
    still running starts no probe. The lease is then released as failed
    (reconcile_singleflight), or expires. What is still running ends within
    its own bound: a probe at its timeout, a verifier whose kill was cut
    short at its limit (_VERIFIER_LIMIT); Python joins those threads as the
    process exits, as it joins every pool's, until a further Ctrl-C.
    """
    global _PROBES
    ending = not run_probes.closed
    interrupted = isinstance(sys.exc_info()[1], KeyboardInterrupt)
    # Taken in one statement that calls nothing, so that a Ctrl-C leaves
    # them either all listed (for a later end) or all in hand here.
    executors, _RUN_EXECUTORS[:] = _RUN_EXECUTORS[::-1], []
    try:
        run_probes.close()
        for executor, finish in executors:
            executor.shutdown(wait=True, cancel_futures=interrupted or not finish)
    except BaseException:
        run_probes.close()
        for executor, _finish in executors:
            executor.shutdown(wait=False, cancel_futures=True)
        raise
    if ending:
        # Nothing of this run runs any more: what attest() asks next is open.
        _PROBES = ProbeLimiter()


def _main_once() -> int:
    drain_flags = {
        "--start-drain-region",
        "--set-drain-region",
        "--clear-drain-region",
        "--list-drain-regions",
        "--balancer-mode",
        "--balancer-status",
        "--set-balancer-mode",
    }
    if any(arg.split("=", 1)[0] in drain_flags for arg in sys.argv[1:]):
        return _without_the_address(_main_unlocked)
    status = 0
    try:
        with reconcile_singleflight() as acquired:
            if not acquired:
                return 0
            try:
                status = _without_the_address(_main_unlocked)
            finally:
                # Before the lease is released, on every way out: no probe
                # or delegation of this run may still be running, or start,
                # once another run can take the lease (but for what a Ctrl-C
                # in this very wait leaves running: _end_run).
                _end_run(_PROBES)
    except DrainsChangedError:
        # The lease was released with succeeded=False on the way out, so the
        # next execution may retry after the failure cooldown, not the
        # success interval.
        return 1
    except Exception as exc:
        # A pass that found the B7 emergency keeps its status, as below the
        # floor (reconcile_singleflight), when the release after it fails or
        # its deadline cuts it short. After any other status, and in a pass
        # that had none, what was raised is how the run ends.
        if status != BALANCER_EMERGENCY_STATUS:
            raise
        log(f"reconcile: failed to release the lease: {exc}")
    return status


if __name__ == "__main__":
    sys.exit(main())
