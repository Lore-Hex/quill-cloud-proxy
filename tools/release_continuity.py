#!/usr/bin/env python3
"""Read-only blocking continuity interlock for GCP enclave rollout boundaries.

Two phases run at the edges of a rollout, and one before its last wave:
- ``before`` (after reservation, before rollout): captures a verified baseline
  across the full settled fleet, requiring a fresh signed custody list on both
  trust hosts carrying the same signer commit whose policy file matches
  ``--policy-sha256``, naming at least two images, and containing all current
  donor digests plus the incoming digest. When any live (unexpired) epoch is
  held, every instance must have adopted that list, and every live epoch must
  have at least two independent holders overall and at least two in the last
  rollout wave. When no live epoch is held, the baseline carries no epochs.
  It also reads which machines of the project are told a workload image. One
  that the inventory does not hold, and whose image the list names or cannot
  be told, could hold a key that no check sees. In the first release that
  carries this rule it refuses nothing (``OUTSIDE_INVENTORY_BLOCKS``): entry
  makes none of its reads then, and ``outside`` reports it instead.
  On success, stdout emits only a single opaque alphanumeric binding envelope
  (lowercase hex, under 64 KiB) carrying hashed live epochs and their
  ``open_not_after`` expiries.
- ``last-wave`` (inside the rollout, before anything of the last wave is
  replaced): reads that exact baseline envelope from bounded stdin and proves
  in one fresh signed round that every instance of the last wave's regions
  gives a complete signed answer, and that every unexpired initial epoch, and
  every epoch one of those instances holds, is proven by at least two settled
  instances outside those regions that are not draining. An instance of the
  last wave that carries a drain value already is asked all the same. Regions
  outside the last wave need not be settled as a whole; an instance there
  that is not settled counts as no holder. A round in which two verified
  documents describe one epoch differently ends the phase, as an expiry that
  changes from one round to the next does.
- ``outside`` (right after ``before`` has passed, in a step of its own, while
  the rule about a machine outside the inventory does not block): reads for
  itself what that rule takes from entry's round, the inventory and the list
  that both trust hosts serve, judges the rule once, and prints on stdout
  what it would have refused, as a warning of the runner, or that it would
  have refused nothing. Its exit status is 0 whatever it finds or fails to
  read: it can change neither entry's result nor entry's time.
- ``after`` (after successful rollout, before trust narrowing): reads that
  exact baseline envelope from bounded stdin and proves in one fresh signed
  round that every current instance is settled on the incoming image digest,
  not draining, and holds every unexpired initial and newly observed epoch
  while both trust hosts still serve the matching fresh signed list containing
  all committed donors plus the incoming digest. An empty required epoch set
  passes.

Prerequisites:
- The ``before`` stdout envelope must travel to ``last-wave`` and ``after`` solely through
  trusted direct workflow job outputs (protected ``needs`` channel), never
  supplied or edited by operators.
- Separate rollout reservation checks and concurrency ownership remain
  prerequisites. This check never writes instance metadata, touches the
  reservation itself, or authorizes individual template setters, and is
  independent of the separate simultaneous per-action possession gate.
- Neither later phase accepts input data as permission; the envelope only binds
  release identity, committed donors, prior challenge hash, and hashed initial
  epochs with their expiries for fresh verification.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import functools
import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import sys
import threading
import time

try:
    from tools import release_custody as release
    from tools import release_possession as gate
except ModuleNotFoundError:
    import release_custody as release
    import release_possession as gate


SCHEMA = "tr.release-continuity/2"
EPOCH_HASH_DOMAIN = b"tr.release-continuity/2/epoch\x00"
CHECKSUM_DOMAIN = b"tr.release-continuity/2/binding\x00"

LAST_WAVE_REGIONS = frozenset(gate.ACTIONS[release.ROLLOUT_STEPS[-1]])

ENTRY_SECONDS = 25 * 60
# Spent from what the step before the last wave is counted at and did not
# use (tools/last-wave-continuity.sh), and only while something is waited
# for: a round that finds everything in place takes seconds.
LAST_WAVE_SECONDS = 5 * 60
EXIT_SECONDS = 4 * 60
POLL_SECONDS = 5
INVENTORY_SECONDS = gate.READ_SECONDS * 3
COLLECT_MARGIN_SECONDS = 2
# Room for a full keyring. One instance holds at most 256 epochs and a custody
# list names at most 64 images: a baseline of that many epochs and donors,
# with the largest numbers its fields allow, takes 53,400 characters. That
# bounds one keyring, not a fleet: instances whose keyrings differ could hold
# more live epochs between them. Such a baseline is refused by name
# (envelope_too_large), never cut short.
MAX_ENVELOPE_CHARS = 64 * 1024 - 1
# Entry's rule about a machine outside the inventory reports in the first
# release that carries it, so that its first judgement of the real project
# costs no release: entry does not judge it then, and the ``outside`` phase,
# a step of its own after entry, reports what it would refuse. The change
# after that one sets this, judges the rule in entry's round, where it
# refuses, and takes the step away.
OUTSIDE_INVENTORY_BLOCKS = False
# What one judgement of that rule may take: the listing and the registry
# reads together, and how many registry reads. With more release tags
# outside the inventory than that, or less time, the rule refuses. The
# judgement ends that long after it starts, or when its caller's own time
# ends, whichever comes first. Each read must be over by then and takes at
# most READ_SECONDS, the time gcloud takes to start included, and ends with
# its whole process group.
OUTSIDE_SECONDS = 30
MAX_OUTSIDE_READS = 4
# The whole time of the report: its inventory read, the list's reads on
# both trust hosts, and the judgement. The step that runs it allows two
# minutes, the interpreter's start included.
REPORT_SECONDS = 90
# What the report prints: one of these lines. The first is a warning of the
# runner's; its reason is one of REASONS, and nothing else that was read is
# printed.
NOTE_OUTPUT = "::warning::release continuity: a rule that does not block yet would have refused ({})"
REPORT_OUTPUT = "release continuity: a rule that does not block yet would have refused nothing"

SUCCESS_OUTPUT = "release continuity verified"

REASONS = frozenset((
    "invalid_arguments",
    "invalid_binding",
    "binding_mismatch",
    "invalid_fleet",
    "fleet_changed",
    "list_unavailable",
    "list_mismatch",
    "list_expired",
    "list_not_own",
    "list_single_image",
    "list_not_adopted",
    "clock_error",
    "proof_incomplete",
    "insufficient_holders",
    "insufficient_last_wave_holders",
    "insufficient_outside_holders",
    "outside_inventory",
    "image_mismatch",
    "coverage_incomplete",
    "nonce_reused",
    "deadline_exceeded",
    "envelope_too_large",
    "internal_error",
))

_BINDING_KEYS = frozenset((
    "schema",
    "phase",
    "run",
    "attempt",
    "source",
    "incoming",
    "donor_digests",
    "epoch_hashes",
    "epoch_expiries",
    "nonce_sha256",
    "checksum",
))

_DECIMAL_RE = re.compile(r"[1-9][0-9]{0,18}", re.ASCII)
_NUMERIC_ID_RE = re.compile(r"[1-9][0-9]{0,19}", re.ASCII)
_HEX32_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_HEX40_RE = re.compile(r"[0-9a-f]{40}", re.ASCII)
_HEX64_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_HEX_RE = re.compile(r"[0-9a-f]+", re.ASCII)
_INSTANCE_NAME_RE = re.compile(r"quill-enclave-mig-[a-z0-9-]{1,63}", re.ASCII)


class Refused(RuntimeError):
    """Refusal with a fixed, safe public diagnostic code."""

    def __init__(self, reason: str) -> None:
        safe = reason if reason in REASONS else "internal_error"
        self.reason = safe
        super().__init__(f"release continuity refused ({safe})")


@dataclass(frozen=True, repr=False)
class ReleaseIdentity:
    run: int
    attempt: int
    source: str
    incoming: str


@dataclass(frozen=True, repr=False)
class Baseline:
    identity: ReleaseIdentity
    donor_digests: tuple[str, ...]
    epoch_hashes: tuple[str, ...]
    epoch_expiries: tuple[int, ...]
    nonce_sha256: str


class _Wall:
    """Non-regressing finite positive wall clock for one invocation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last: float = 0.0

    def read(self) -> float:
        with self._lock:
            now = time.time()
            if (
                type(now) not in (int, float)
                or not math.isfinite(now)
                or now <= 0
                or now > gate.check.MAX_SAFE_INT
                or now < self._last
            ):
                raise Refused("clock_error")
            self._last = now
            return now


class _Monotonic:
    """Non-regressing monotonic deadline tracker for one invocation."""

    def __init__(self, limit_seconds: float) -> None:
        if (
            type(limit_seconds) not in (int, float)
            or not math.isfinite(limit_seconds)
            or limit_seconds <= 0
        ):
            raise Refused("clock_error")
        self._last = self._sample()
        self.deadline = self._last + limit_seconds

    def _sample(self) -> float:
        now = time.monotonic()
        if type(now) not in (int, float) or not math.isfinite(now) or now < 0:
            raise Refused("clock_error")
        return now

    def now(self) -> float:
        current = self._sample()
        if current < self._last:
            raise Refused("clock_error")
        self._last = current
        return current

    def remaining(self) -> float:
        left = self.deadline - self.now()
        if left <= 0:
            raise Refused("deadline_exceeded")
        return left


class _OnceAction(argparse.Action):
    """Reject duplicate occurrences of a CLI option."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            raise Refused("invalid_arguments")
        setattr(namespace, self.dest, values)


class _QuietParser(argparse.ArgumentParser):
    """Argument parser that never emits raw inputs or usage text."""

    def error(self, message):
        raise Refused("invalid_arguments")

    def exit(self, status=0, message=None):
        raise Refused("invalid_arguments")


def _parse_positive_int(value: object) -> int:
    if not isinstance(value, str) or _DECIMAL_RE.fullmatch(value) is None:
        raise Refused("invalid_arguments")
    parsed = int(value)
    if not 0 < parsed < (1 << 63):
        raise Refused("invalid_arguments")
    return parsed


def _numeric_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and _NUMERIC_ID_RE.fullmatch(value) is not None
        and int(value) < (1 << 64)
    )


def _epoch_hash(epoch_id: str) -> str:
    if not isinstance(epoch_id, str) or _HEX32_RE.fullmatch(epoch_id) is None:
        raise Refused("internal_error")
    return hashlib.sha256(EPOCH_HASH_DOMAIN + epoch_id.encode("ascii")).hexdigest()


def _canonical_json(obj: dict) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=True,
    ).encode("ascii")


def _binding_checksum(body: dict) -> str:
    return hashlib.sha256(CHECKSUM_DOMAIN + _canonical_json(body)).hexdigest()


def _validate_identity(identity: ReleaseIdentity) -> None:
    if (
        type(identity) is not ReleaseIdentity
        or type(identity.run) is not int
        or type(identity.attempt) is not int
        or not 0 < identity.run < (1 << 63)
        or not 0 < identity.attempt < (1 << 63)
        or not isinstance(identity.source, str)
        or _HEX40_RE.fullmatch(identity.source) is None
        or not isinstance(identity.incoming, str)
        or release.DIGEST.fullmatch(identity.incoming) is None
    ):
        raise Refused("invalid_arguments")


def encode_binding(baseline: Baseline) -> str:
    """Encode a verified ``before`` baseline into an opaque hex envelope."""
    if type(baseline) is not Baseline:
        raise Refused("internal_error")
    _validate_identity(baseline.identity)
    if (
        type(baseline.donor_digests) is not tuple
        or type(baseline.epoch_hashes) is not tuple
        or type(baseline.epoch_expiries) is not tuple
    ):
        raise Refused("internal_error")
    donors = list(baseline.donor_digests)
    epochs = list(baseline.epoch_hashes)
    expiries = list(baseline.epoch_expiries)
    if (
        not donors
        or len(donors) > gate.check.MAX_CUSTODY_LIST_DIGESTS
        or any(not isinstance(d, str) or release.DIGEST.fullmatch(d) is None for d in donors)
        or donors != sorted(set(donors))
        or any(not isinstance(e, str) or _HEX64_RE.fullmatch(e) is None for e in epochs)
        or epochs != sorted(set(epochs))
        or len(expiries) != len(epochs)
        or any(
            type(x) is not int or not 1 <= x <= gate.check.MAX_SAFE_INT
            for x in expiries
        )
        or not isinstance(baseline.nonce_sha256, str)
        or _HEX64_RE.fullmatch(baseline.nonce_sha256) is None
    ):
        raise Refused("internal_error")
    body = {
        "schema": SCHEMA,
        "phase": "before",
        "run": baseline.identity.run,
        "attempt": baseline.identity.attempt,
        "source": baseline.identity.source,
        "incoming": baseline.identity.incoming,
        "donor_digests": donors,
        "epoch_hashes": epochs,
        "epoch_expiries": expiries,
        "nonce_sha256": baseline.nonce_sha256,
    }
    envelope_obj = {**body, "checksum": _binding_checksum(body)}
    encoded = _canonical_json(envelope_obj).hex()
    if len(encoded) > MAX_ENVELOPE_CHARS:
        raise Refused("envelope_too_large")
    return encoded


def decode_binding(raw_text: str, expected: ReleaseIdentity) -> Baseline:
    """Strictly decode and check a ``before`` envelope against release identity."""
    _validate_identity(expected)
    if not isinstance(raw_text, str):
        raise Refused("invalid_binding")
    if len(raw_text) > MAX_ENVELOPE_CHARS + 1:
        raise Refused("invalid_binding")
    token = raw_text[:-1] if raw_text.endswith("\n") else raw_text
    if (
        not token
        or len(token) > MAX_ENVELOPE_CHARS
        or len(token) % 2 != 0
        or _HEX_RE.fullmatch(token) is None
    ):
        raise Refused("invalid_binding")
    try:
        raw_bytes = bytes.fromhex(token)
        obj = gate.check._loads_strict_object(
            raw_bytes,
            max_bytes=MAX_ENVELOPE_CHARS // 2,
            too_large_reason="binding_too_large",
            invalid_reason="invalid_binding",
        )
    except Exception:
        raise Refused("invalid_binding") from None
    if set(obj) != _BINDING_KEYS or _canonical_json(obj) != raw_bytes:
        raise Refused("invalid_binding")
    if obj["schema"] != SCHEMA or obj["phase"] != "before":
        raise Refused("invalid_binding")
    run_id, attempt = obj["run"], obj["attempt"]
    source, incoming = obj["source"], obj["incoming"]
    donors, epochs = obj["donor_digests"], obj["epoch_hashes"]
    expiries = obj["epoch_expiries"]
    nonce_sha256, checksum = obj["nonce_sha256"], obj["checksum"]
    if (
        type(run_id) is not int
        or type(attempt) is not int
        or not 0 < run_id < (1 << 63)
        or not 0 < attempt < (1 << 63)
        or not isinstance(source, str)
        or _HEX40_RE.fullmatch(source) is None
        or not isinstance(incoming, str)
        or release.DIGEST.fullmatch(incoming) is None
        or not isinstance(nonce_sha256, str)
        or _HEX64_RE.fullmatch(nonce_sha256) is None
        or not isinstance(checksum, str)
        or _HEX64_RE.fullmatch(checksum) is None
        or type(donors) is not list
        or not 1 <= len(donors) <= gate.check.MAX_CUSTODY_LIST_DIGESTS
        or any(not isinstance(d, str) or release.DIGEST.fullmatch(d) is None for d in donors)
        or donors != sorted(set(donors))
        or type(epochs) is not list
        or any(not isinstance(e, str) or _HEX64_RE.fullmatch(e) is None for e in epochs)
        or epochs != sorted(set(epochs))
        or type(expiries) is not list
        or len(expiries) != len(epochs)
        or any(
            type(x) is not int or not 1 <= x <= gate.check.MAX_SAFE_INT
            for x in expiries
        )
    ):
        raise Refused("invalid_binding")
    body = {k: v for k, v in obj.items() if k != "checksum"}
    if not hmac.compare_digest(checksum, _binding_checksum(body)):
        raise Refused("invalid_binding")
    identity = ReleaseIdentity(run_id, attempt, source, incoming)
    if identity != expected:
        raise Refused("binding_mismatch")
    return Baseline(identity, tuple(donors), tuple(epochs), tuple(expiries), nonce_sha256)


def _read_bounded_stdin(stream) -> str:
    raw_stream = getattr(stream, "buffer", None)
    reader = stream if raw_stream is None else raw_stream
    try:
        data = reader.read(MAX_ENVELOPE_CHARS + 2)
    except Exception:
        raise Refused("invalid_binding") from None
    if isinstance(data, bytes):
        if len(data) > MAX_ENVELOPE_CHARS + 1:
            raise Refused("invalid_binding")
        try:
            data = data.decode("ascii")
        except UnicodeDecodeError:
            raise Refused("invalid_binding") from None
    elif isinstance(data, str):
        if len(data) > MAX_ENVELOPE_CHARS + 1 or not data.isascii():
            raise Refused("invalid_binding")
    else:
        raise Refused("invalid_binding")
    return data


def _bounded(call, seconds: float) -> tuple[bool, object]:
    """Run a single blocking read under a bounded monotonic wait."""
    if seconds <= 0:
        return False, None

    def run():
        try:
            return True, call()
        except Exception:
            return False, None

    outcome = release.parallel({"op": run}, seconds)["op"]
    if outcome is None:
        return False, None
    return outcome


def _settled(member, targets) -> bool:
    """Whether nothing is creating, replacing or draining this instance."""
    target = targets.get(member.region)
    return bool(
        target
        and member.template
        and member.template == target
        and member.action == "NONE"
        and member.drain is None
    )


def _validate_fleet(fleet, *, leaving: frozenset[str] | None = None) -> tuple[bool, str | None]:
    """Check strict fleet shape, unique identities, targets, stability, and drains.

    Structural and identity violations refuse immediately. Unsettled operational
    states return ``(False, reason)`` so the caller can retry within deadline.

    With ``leaving``, the regions of the wave that is about to be replaced,
    only those regions have to be settled, and an instance of them may carry
    a drain value. What an instance outside them is worth as a holder is
    judged for each one by ``_settled``.
    """
    expected_regions = set(gate.REGIONS)
    if not expected_regions:
        raise Refused("invalid_fleet")
    if (
        not isinstance(fleet, gate.Fleet)
        or not isinstance(fleet.members, dict)
        or not isinstance(fleet.targets, dict)
        or not isinstance(fleet.stable, dict)
        or not isinstance(fleet.without_vm, dict)
        or len(fleet.members) > gate.MAX_INSTANCES
        or set(fleet.targets) != expected_regions
        or set(fleet.stable) != expected_regions
        or not set(fleet.without_vm).issubset(expected_regions)
        or any(not isinstance(v, list) for v in fleet.without_vm.values())
    ):
        raise Refused("invalid_fleet")

    seen_ids: set[str] = set()
    seen_names: set[tuple[str, str]] = set()
    seen_ips: set[str] = set()
    member_regions: set[str] = set()

    for region in expected_regions:
        if not isinstance(fleet.targets[region], str):
            raise Refused("invalid_fleet")

    unsettled = False
    for key, member in fleet.members.items():
        if not isinstance(member, gate.Member) or not isinstance(member.vm, release.Instance):
            raise Refused("invalid_fleet")
        vm = member.vm
        if (
            member.region not in expected_regions
            or not isinstance(vm.zone, str)
            or re.fullmatch(re.escape(member.region) + r"-[a-z]", vm.zone, re.ASCII) is None
            or not isinstance(vm.name, str)
            or _INSTANCE_NAME_RE.fullmatch(vm.name) is None
            or not _numeric_id(vm.instance_id)
            or key != member.key
            or vm.instance_id in seen_ids
            or (vm.zone, vm.name) in seen_names
            or not isinstance(member.template, str)
            or not isinstance(member.action, str)
        ):
            raise Refused("invalid_fleet")
        seen_ids.add(vm.instance_id)
        seen_names.add((vm.zone, vm.name))
        if vm.ip is not None:
            if not isinstance(vm.ip, str):
                raise Refused("invalid_fleet")
            try:
                canonical_ip = str(ipaddress.ip_address(vm.ip))
            except ValueError:
                raise Refused("invalid_fleet") from None
            if canonical_ip in seen_ips:
                raise Refused("invalid_fleet")
            seen_ips.add(canonical_ip)
        member_regions.add(member.region)
        if leaving is not None and member.region not in leaving:
            continue
        target = fleet.targets[member.region]
        if (
            vm.ip is None
            or not target
            or not member.template
            or member.template != target
            or member.action != "NONE"
            or (leaving is None and member.drain is not None)
        ):
            unsettled = True

    required = expected_regions if leaving is None else set(leaving)
    if (
        unsettled
        or not fleet.members
        or not required <= member_regions
        or any(fleet.without_vm.get(r) for r in required)
        or any(fleet.stable[r] is not True for r in required)
        or any(not fleet.targets[r] for r in required)
    ):
        return False, "invalid_fleet"
    return True, None


def _verified_answers(raw_answers, fleet) -> dict[str, dict]:
    """Return strictly shaped verified answers belonging to members of ``fleet``."""
    if not isinstance(raw_answers, dict):
        return {}
    verified: dict[str, dict] = {}
    for key in fleet.members:
        answer = raw_answers.get(key)
        if not isinstance(answer, dict) or answer.get("verification") != "ok":
            continue
        epochs = answer.get("epochs")
        digest = answer.get("image_digest")
        draining = answer.get("draining")
        names_list = answer.get("names_list")
        open_not_after = answer.get("open_not_after")
        if (
            type(epochs) is not list
            or any(not isinstance(e, str) or _HEX32_RE.fullmatch(e) is None for e in epochs)
            or len(set(epochs)) != len(epochs)
            or not isinstance(digest, str)
            or release.DIGEST.fullmatch(digest) is None
            or type(draining) is not int
            or draining not in (0, 1)
            or type(names_list) is not bool
            or type(open_not_after) is not dict
            or set(open_not_after) != set(epochs)
            or any(
                type(v) is not int or not 1 <= v <= gate.check.MAX_SAFE_INT
                for v in open_not_after.values()
            )
        ):
            continue
        verified[key] = answer
    return verified


def _verify_lists(
    lists: dict,
    incoming: str,
    required_donors: set[str],
    expected_sha256: str,
    wall: _Wall,
    mono: _Monotonic,
    round_wall_start: float,
    round_mono_start: float,
    *,
    policy_sha256: str | None = None,
    policy_cache: dict[str, str] | None = None,
) -> tuple[release.VerifiedList | None, str | None]:
    """Verify repeated custody list reads from all trust hosts."""
    hosts = release.TRUST_HOSTS
    if len(hosts) < 2 or len(set(hosts)) != len(hosts):
        raise Refused("list_unavailable")
    if set(lists) != set(hosts):
        return None, "list_unavailable"
    if not all(isinstance(lists[h], release.VerifiedList) for h in hosts):
        return None, "list_unavailable"
    if len({lists[h].raw for h in hosts}) != 1:
        return None, "list_mismatch"
    if release.decision(lists, incoming, required_donors, []):
        return None, "list_mismatch"

    listing = lists[hosts[0]]
    if not isinstance(listing.raw, bytes) or not isinstance(listing.parsed, gate.check.CustodyList):
        return None, "list_unavailable"
    try:
        reparsed = gate.check.parse_custody_list(listing.raw)
    except Exception:
        return None, "list_unavailable"
    if (
        reparsed != listing.parsed
        or reparsed.schema != gate.check.CUSTODY_LIST_SCHEMA
        or reparsed.plane != gate.check.CUSTODY_LIST_PLANE
    ):
        return None, "list_unavailable"
    if reparsed.sha256_hex != expected_sha256:
        return None, "list_mismatch"

    now_wall = wall.read()
    now_mono = mono.now()
    for host in hosts:
        integrated = lists[host].integrated_time
        if (
            type(integrated) is not int
            or integrated < 0
            or integrated > gate.check.MAX_SAFE_INT
            or reparsed.issued_at > integrated + gate.check.MAX_CUSTODY_LIST_SKEW_SECONDS
        ):
            return None, "list_expired"
    if (
        now_wall >= reparsed.expires_at
        or reparsed.issued_at > now_wall + gate.check.MAX_CUSTODY_LIST_SKEW_SECONDS
        or now_mono >= round_mono_start + (reparsed.expires_at - round_wall_start)
    ):
        return None, "list_expired"

    if policy_sha256 is not None:
        commits = [lists[h].signer_commit for h in hosts]
        if any(not isinstance(c, str) or _HEX40_RE.fullmatch(c) is None for c in commits):
            return None, "list_mismatch"
        if len(set(commits)) != 1:
            return None, "list_mismatch"
        commit = commits[0]
        cached = None if policy_cache is None else policy_cache.get(commit)
        if cached is None:
            policy_budget = min(gate.READ_SECONDS, mono.remaining())
            ok, fetched_sha256 = _bounded(
                functools.partial(release.policy_sha256_at, commit),
                policy_budget,
            )
            if mono.now() >= mono.deadline:
                raise Refused("deadline_exceeded")
            if (
                not ok
                or not isinstance(fetched_sha256, str)
                or _HEX64_RE.fullmatch(fetched_sha256) is None
            ):
                return None, "list_unavailable"
            if policy_cache is not None:
                policy_cache[commit] = fetched_sha256
            actual_policy_sha256 = fetched_sha256
        else:
            actual_policy_sha256 = cached
        if not hmac.compare_digest(actual_policy_sha256, policy_sha256):
            return None, "list_not_own"
        if len(reparsed.image_digests) < 2:
            raise Refused("list_single_image")

    return listing, None


def _list_still_fresh(
    listing: release.VerifiedList,
    wall: _Wall,
    mono: _Monotonic,
    round_wall_start: float,
    round_mono_start: float,
) -> bool:
    final_wall = wall.read()
    final_mono = mono.now()
    parsed = listing.parsed
    return (
        round_wall_start <= final_wall < parsed.expires_at
        and parsed.issued_at <= final_wall + gate.check.MAX_CUSTODY_LIST_SKEW_SECONDS
        and final_mono < round_mono_start + (parsed.expires_at - round_wall_start)
        and final_mono < mono.deadline
    )


def _outside_reason(members, listed: tuple[str, ...], phase_end: float) -> str | None:
    """Why a machine outside the inventory refuses the entry, or None.

    One listing of the machines of the project that are told a workload
    image, and at most MAX_OUTSIDE_READS registry reads, over by the
    judgement's end: OUTSIDE_SECONDS after it starts, and no later than
    ``phase_end``, the ``time.monotonic()`` instant at which the caller's
    own time ends. That instant is handed down as it is, never as a time
    left, so that what passes before the judgement starts is not given to
    it again.

    The listing counts only when it shows every machine of the inventory:
    one that leaves a gateway out may leave another machine out too. A
    machine outside the inventory refuses when the list names its image, and
    when its image cannot be told. A reference that carries a digest is
    compared as it stands, before anything is asked. A release's own tag is
    resolved by the registry. Any other reference cannot be told.

    The reads are made on the caller's own thread, and each must be over by
    the judgement's end: the time gcloud takes to start counts, an answer
    that is read and parsed only later is refused, and a read ends with its
    whole process group. A read that raises is a read that failed.
    """
    end = min(phase_end, time.monotonic() + OUTSIDE_SECONDS)
    try:
        machines = gate.workload_machines(end)
    except Exception:
        return "invalid_fleet"
    if not set(members) <= set(machines):
        return "invalid_fleet"
    tags = []
    for reference in sorted(
        {reference for key, reference in machines.items() if key not in members}
    ):
        digest = gate.pinned_digest(reference)
        if digest is None:
            tags.append(reference)
        elif digest in listed:
            return "outside_inventory"
    if len(tags) > MAX_OUTSIDE_READS:
        return "outside_inventory"
    for reference in tags:
        # A read that failed, or had no time left, gives None, as a
        # reference that is no release's tag does.
        try:
            digest = gate.image_digest(reference, end)
        except Exception:
            digest = None
        if digest is None or digest in listed:
            return "outside_inventory"
    if not time.monotonic() <= end:
        return "outside_inventory"
    return None


def _fresh_nonce(used_nonce_hashes: set[str]) -> tuple[str, str]:
    nonce = secrets.token_hex(32)
    if not isinstance(nonce, str) or _HEX64_RE.fullmatch(nonce) is None:
        raise Refused("internal_error")
    nonce_sha256 = hashlib.sha256(nonce.encode("ascii")).hexdigest()
    if nonce_sha256 in used_nonce_hashes:
        raise Refused("nonce_reused")
    used_nonce_hashes.add(nonce_sha256)
    return nonce, nonce_sha256


def _pause_for_retry(mono: _Monotonic) -> bool:
    left = mono.deadline - mono.now()
    if left <= 0:
        return False
    time.sleep(min(POLL_SECONDS, left))
    return mono.now() < mono.deadline


def _run_phase(
    phase: str,
    identity: ReleaseIdentity,
    *,
    baseline: Baseline | None = None,
    policy_sha256: str | None = None,
) -> str:
    _validate_identity(identity)
    if phase == "before":
        if baseline is not None:
            raise Refused("invalid_binding")
        if not isinstance(policy_sha256, str) or _HEX64_RE.fullmatch(policy_sha256) is None:
            raise Refused("invalid_arguments")
        budget = ENTRY_SECONDS
        used_nonce_hashes: set[str] = set()
        observed_epochs: dict[str, int] = {}
        required_epochs: dict[str, int] = {}
        seen_expiries: dict[str, int] = {}
        committed_donors: set[str] = set()
    elif phase in ("last-wave", "after"):
        if policy_sha256 is not None:
            raise Refused("invalid_arguments")
        if type(baseline) is not Baseline or baseline.identity != identity:
            raise Refused("binding_mismatch")
        budget = LAST_WAVE_SECONDS if phase == "last-wave" else EXIT_SECONDS
        used_nonce_hashes = {baseline.nonce_sha256}
        observed_epochs = {}
        required_epochs = dict(zip(baseline.epoch_hashes, baseline.epoch_expiries))
        seen_expiries = dict(required_epochs)
        committed_donors = set(baseline.donor_digests)
    else:
        raise Refused("invalid_arguments")

    expected_regions = set(gate.REGIONS)
    if not expected_regions:
        raise Refused("invalid_fleet")
    last_wave_regions = frozenset(LAST_WAVE_REGIONS)
    if not last_wave_regions or not last_wave_regions < expected_regions:
        raise Refused("invalid_fleet")
    if len(release.TRUST_HOSTS) < 2 or len(set(release.TRUST_HOSTS)) != len(release.TRUST_HOSTS):
        raise Refused("list_unavailable")

    mono = _Monotonic(budget)
    wall = _Wall()
    wall.read()
    reader = gate.ProofReader()
    policy_cache: dict[str, str] = {}
    last_reason = "deadline_exceeded"

    while mono.now() < mono.deadline:
        wall.read()
        left = mono.remaining()
        ok, fleet_before = _bounded(
            functools.partial(gate.inventory, strict=True),
            min(INVENTORY_SECONDS, left),
        )
        if mono.now() >= mono.deadline:
            raise Refused("deadline_exceeded")
        if not ok or fleet_before is None:
            last_reason = "invalid_fleet"
            if not _pause_for_retry(mono):
                break
            continue

        ready, reason = _validate_fleet(
            fleet_before,
            leaving=last_wave_regions if phase == "last-wave" else None,
        )
        if not ready:
            last_reason = reason or "invalid_fleet"
            if not _pause_for_retry(mono):
                break
            continue

        nonce, nonce_sha256 = _fresh_nonce(used_nonce_hashes)
        round_mono_start = mono.now()
        round_wall_start = wall.read()
        remaining = mono.remaining()
        if remaining > COLLECT_MARGIN_SECONDS:
            round_budget = min(gate.ROUND_SECONDS, remaining - COLLECT_MARGIN_SECONDS)
            wait_budget = min(remaining, round_budget + COLLECT_MARGIN_SECONDS)
        else:
            round_budget = remaining / 2
            wait_budget = remaining

        collect_call = functools.partial(
            reader.collect,
            dict(fleet_before.members),
            nonce,
            round_budget,
            custody=True,
        )
        ok, collected = _bounded(collect_call, wait_budget)
        now_wall = wall.read()
        if mono.now() >= mono.deadline:
            raise Refused("deadline_exceeded")
        if not ok or not isinstance(collected, tuple) or len(collected) != 2:
            # Never retry after abandoning an in-flight collect or an exception
            # that could have observed verified epochs.
            raise Refused("proof_incomplete")

        raw_answers, list_sha256 = collected
        has_list_hash = isinstance(list_sha256, str) and _HEX64_RE.fullmatch(list_sha256) is not None
        if not isinstance(raw_answers, dict) or (list_sha256 is not None and not has_list_hash):
            raise Refused("proof_incomplete")
        verified = _verified_answers(raw_answers, fleet_before) if has_list_hash else {}

        # Retain every verified epoch observed on any attempt; never carry over
        # partial proofs across rounds. Refuse if any epoch reports two
        # different open_not_after values. Before the last wave an epoch joins
        # the required ones only when an instance of that wave holds it: the
        # wave can take nothing else away.
        for key, answer in verified.items():
            joins = phase != "last-wave" or fleet_before.members[key].region in last_wave_regions
            for epoch_id, expiry in answer["open_not_after"].items():
                if phase == "before":
                    prev = observed_epochs.get(epoch_id)
                    if prev is not None and prev != expiry:
                        raise Refused("proof_incomplete")
                    observed_epochs[epoch_id] = expiry
                else:
                    eh = _epoch_hash(epoch_id)
                    prev = seen_expiries.get(eh)
                    if prev is not None and prev != expiry:
                        raise Refused("proof_incomplete")
                    seen_expiries[eh] = expiry
                    if joins:
                        required_epochs[eh] = expiry

        if not has_list_hash:
            last_reason = "list_unavailable"
            if not _pause_for_retry(mono):
                break
            continue

        if phase == "last-wave":
            # Every instance of the wave answers, draining or not. Outside it
            # an instance without an answer is no holder, and nothing more.
            complete = all(
                key in verified
                for key, member in fleet_before.members.items()
                if member.region in last_wave_regions
            )
        else:
            complete = verified.keys() == fleet_before.members.keys() and all(
                a["draining"] == 0 for a in verified.values()
            )
        if not complete:
            last_reason = "proof_incomplete"
            if not _pause_for_retry(mono):
                break
            continue

        if phase == "before":
            donors = {a["image_digest"] for a in verified.values()}
            live_epochs = {
                epoch_id: expiry
                for epoch_id, expiry in observed_epochs.items()
                if now_wall < expiry
            }
            required_list_donors = donors
        elif phase == "last-wave":
            live_required = {
                eh for eh, expiry in required_epochs.items() if now_wall < expiry
            }
            outside_holders = [
                {_epoch_hash(e) for e in verified[key]["epochs"]}
                for key, member in fleet_before.members.items()
                if member.region not in last_wave_regions
                and key in verified
                and verified[key]["draining"] == 0
                and _settled(member, fleet_before.targets)
            ]
            if any(
                sum(1 for held in outside_holders if eh in held) < 2
                for eh in live_required
            ):
                last_reason = "insufficient_outside_holders"
                if not _pause_for_retry(mono):
                    break
                continue
            required_list_donors = committed_donors
        else:
            if any(a["image_digest"] != identity.incoming for a in verified.values()):
                last_reason = "image_mismatch"
                if not _pause_for_retry(mono):
                    break
                continue
            live_required = {
                eh for eh, expiry in required_epochs.items() if now_wall < expiry
            }
            covered = all(
                live_required.issubset({_epoch_hash(e) for e in a["epochs"]})
                for a in verified.values()
            )
            if not covered:
                last_reason = "coverage_incomplete"
                if not _pause_for_retry(mono):
                    break
                continue
            required_list_donors = committed_donors

        list_budget = min(gate.READ_SECONDS, mono.remaining())
        if phase == "before":
            list_calls = {
                host: functools.partial(release.list_attempt, host, signer=True)
                for host in release.TRUST_HOSTS
            }
        else:
            list_calls = {
                host: functools.partial(release.list_attempt, host)
                for host in release.TRUST_HOSTS
            }
        lists = release.parallel(list_calls, list_budget)
        if mono.now() >= mono.deadline:
            raise Refused("deadline_exceeded")

        listing, list_reason = _verify_lists(
            lists,
            identity.incoming,
            required_list_donors,
            list_sha256,
            wall,
            mono,
            round_wall_start,
            round_mono_start,
            policy_sha256=policy_sha256 if phase == "before" else None,
            policy_cache=policy_cache if phase == "before" else None,
        )
        if listing is None:
            last_reason = list_reason or "list_unavailable"
            if not _pause_for_retry(mono):
                break
            continue

        # Whose list it is and how many images it names were settled just
        # above, before anything here is waited for. A list of the release's
        # own policy that names one image has been refused at once, and the
        # policy read is remembered while the documents catch up.
        if phase == "before" and live_epochs:
            if not all(a["names_list"] for a in verified.values()):
                last_reason = "list_not_adopted"
                if not _pause_for_retry(mono):
                    break
                continue
            insufficient = any(
                sum(1 for a in verified.values() if epoch in a["epochs"]) < 2
                for epoch in live_epochs
            )
            if insufficient:
                last_reason = "insufficient_holders"
                if not _pause_for_retry(mono):
                    break
                continue
            last_wave_answers = [
                a
                for key, a in verified.items()
                if fleet_before.members[key].region in last_wave_regions
            ]
            insufficient_last_wave = any(
                sum(1 for a in last_wave_answers if epoch in a["epochs"]) < 2
                for epoch in live_epochs
            )
            if insufficient_last_wave:
                last_reason = "insufficient_last_wave_holders"
                if not _pause_for_retry(mono):
                    break
                continue

        post_budget = min(INVENTORY_SECONDS, mono.remaining())
        ok, fleet_after = _bounded(
            functools.partial(gate.inventory, strict=True), post_budget
        )
        if mono.now() >= mono.deadline:
            raise Refused("deadline_exceeded")
        if not ok or fleet_after is None:
            last_reason = "fleet_changed"
            if not _pause_for_retry(mono):
                break
            continue
        if fleet_after != fleet_before:
            last_reason = "fleet_changed"
            if not _pause_for_retry(mono):
                break
            continue
        if phase == "before" and OUTSIDE_INVENTORY_BLOCKS:
            # Judged when everything else of the round has passed, so that
            # these reads cost a round nothing that would have refused it
            # anyway. Only the list's freshness is asked after them: the time
            # they take counts against it.
            outside_reason = _outside_reason(
                fleet_before.members,
                listing.parsed.image_digests,
                mono.deadline,
            )
            if mono.now() >= mono.deadline:
                raise Refused("deadline_exceeded")
            if outside_reason is not None:
                last_reason = outside_reason
                if not _pause_for_retry(mono):
                    break
                continue

        if not _list_still_fresh(listing, wall, mono, round_wall_start, round_mono_start):
            last_reason = "list_expired"
            if not _pause_for_retry(mono):
                break
            continue

        if phase == "before":
            hashed_epochs = sorted(
                (_epoch_hash(epoch_id), expiry)
                for epoch_id, expiry in live_epochs.items()
            )
            epoch_hashes = tuple(h for h, _ in hashed_epochs)
            epoch_expiries = tuple(exp for _, exp in hashed_epochs)
            result = Baseline(
                identity,
                tuple(sorted(donors)),
                epoch_hashes,
                epoch_expiries,
                nonce_sha256,
            )
            return encode_binding(result)
        return SUCCESS_OUTPUT

    raise Refused(last_reason)


def run_before(identity: ReleaseIdentity, policy_sha256: str) -> str:
    """Capture and encode the verified pre-rollout continuity baseline."""
    return _run_phase("before", identity, policy_sha256=policy_sha256)


def run_last_wave(identity: ReleaseIdentity, raw_envelope: str) -> str:
    """Verify, before the last wave is replaced, that its epochs are held outside it."""
    baseline = decode_binding(raw_envelope, identity)
    return _run_phase("last-wave", identity, baseline=baseline)


def run_after(identity: ReleaseIdentity, raw_envelope: str) -> str:
    """Verify post-rollout epoch coverage against the pre-rollout baseline."""
    baseline = decode_binding(raw_envelope, identity)
    return _run_phase("after", identity, baseline=baseline)


def _report_input(kind):
    """Return only the member keys or the digests needed by the judgement."""
    if kind == "inventory":
        fleet = gate.inventory(strict=True)
        ready, reason = _validate_fleet(fleet)
        if not ready:
            raise Refused(reason or "invalid_fleet")
        return sorted(fleet.members)
    if kind != "lists":
        raise ValueError("unknown report input")
    hosts = release.TRUST_HOSTS
    lists = release.parallel(
        {host: functools.partial(release.list_attempt, host, signer=True) for host in hosts},
        gate.READ_SECONDS,
    )
    if not all(isinstance(lists[host], release.VerifiedList) for host in hosts):
        raise Refused("list_unavailable")
    if len({lists[host].raw for host in hosts}) != 1:
        # There is no common list naming the incoming image.
        return []
    return lists[hosts[0]].parsed.image_digests


def _read_report_input(kind, deadline):
    """Own a group for the entire read, including its parallel workers and
    their commands. End the group even if a worker stalls or finishes early.
    The worker has the observer settings and no access to the step's stdout.
    """
    command = [sys.executable, "-B", "-c",
               "import json, sys; from tools.release_continuity import _report_input; "
               "print(json.dumps(_report_input(sys.argv[1])))", kind]
    return json.loads(gate.read_observer_group(command, deadline))


def _report_prerequisite(kind, seconds, mono):
    end = min(mono.deadline, mono.now() + seconds)
    try:
        values = _read_report_input(kind, end)
    except Exception:
        values = None
    now = mono.now()
    if now >= mono.deadline:
        raise Refused("deadline_exceeded")
    if now > end or not isinstance(values, (list, tuple)):
        return None
    return values


def run_outside(identity: ReleaseIdentity) -> str | None:
    """Judge once, while it does not block, the rule about a machine outside
    the inventory: the reason it would refuse the release's entry for, or
    None.

    It is entry's rule, judged in a step of its own after entry has passed,
    so that it can change neither entry's result nor entry's time. It reads
    for itself what the rule takes from entry's round: the inventory, whose
    groups must be settled, and the list that both trust hosts serve, alike,
    verified and naming the incoming image. Its whole time is REPORT_SECONDS,
    and the judgement ends when that time does.
    """
    _validate_identity(identity)
    hosts = release.TRUST_HOSTS
    if len(hosts) < 2 or len(set(hosts)) != len(hosts):
        raise Refused("list_unavailable")
    mono = _Monotonic(REPORT_SECONDS)
    members = _report_prerequisite("inventory", INVENTORY_SECONDS, mono)
    if not members:
        return "invalid_fleet"
    listed = _report_prerequisite("lists", gate.READ_SECONDS, mono)
    if listed is None:
        return "list_unavailable"
    if identity.incoming not in listed:
        return "list_mismatch"
    return _outside_reason(frozenset(members), tuple(listed), mono.deadline)


def _report_outside(identity: ReleaseIdentity, out_stream) -> int:
    """Print what ``run_outside`` finds: one line on stdout, whatever it
    finds, fails to read or raises, and the exit status 0."""
    try:
        reason = run_outside(identity)
    except Refused as refused:
        reason = refused.reason
    except BaseException:
        reason = "internal_error"
    line = REPORT_OUTPUT if reason is None else NOTE_OUTPUT.format(reason)
    try:
        out_stream.write(line + "\n")
        out_stream.flush()
    except Exception:
        pass
    return 0


def parse_args(argv: list[str] | None) -> tuple[str, ReleaseIdentity, str | None]:
    """Parse strict CLI arguments."""
    parser = _QuietParser(prog="release_continuity", add_help=False, allow_abbrev=False)
    parser.add_argument("phase", choices=("before", "last-wave", "after", "outside"))
    parser.add_argument("--run", required=True, action=_OnceAction, default=None)
    parser.add_argument("--attempt", required=True, action=_OnceAction, default=None)
    parser.add_argument("--source", required=True, action=_OnceAction, default=None)
    parser.add_argument("--incoming", required=True, action=_OnceAction, default=None)
    parser.add_argument("--policy-sha256", action=_OnceAction, default=None)
    args = parser.parse_args(argv)
    run_id = _parse_positive_int(args.run)
    attempt = _parse_positive_int(args.attempt)
    if (
        not isinstance(args.source, str)
        or _HEX40_RE.fullmatch(args.source) is None
        or not isinstance(args.incoming, str)
        or release.DIGEST.fullmatch(args.incoming) is None
    ):
        raise Refused("invalid_arguments")
    policy_sha256 = args.policy_sha256
    if args.phase == "before":
        if not isinstance(policy_sha256, str) or _HEX64_RE.fullmatch(policy_sha256) is None:
            raise Refused("invalid_arguments")
    else:
        if policy_sha256 is not None:
            raise Refused("invalid_arguments")
    return args.phase, ReleaseIdentity(run_id, attempt, args.source, args.incoming), policy_sha256


def main(
    argv: list[str] | None = None,
    *,
    stdin=None,
    stdout=None,
    stderr=None,
) -> int:
    """Blocking CLI entry point; nonzero exit with fixed safe diagnostic on refusal."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr
    try:
        phase, identity, policy_sha256 = parse_args(argv)
        if phase == "outside":
            return _report_outside(identity, out_stream)
        if phase == "before":
            assert policy_sha256 is not None
            output = run_before(identity, policy_sha256)
        elif phase == "last-wave":
            raw_envelope = _read_bounded_stdin(in_stream)
            output = run_last_wave(identity, raw_envelope)
        else:
            raw_envelope = _read_bounded_stdin(in_stream)
            output = run_after(identity, raw_envelope)
        out_stream.write(output + "\n")
        out_stream.flush()
        return 0
    except Refused as exc:
        err_stream.write(f"release continuity refused ({exc.reason})\n")
        err_stream.flush()
        return 1
    except BaseException:
        err_stream.write("release continuity refused (internal_error)\n")
        err_stream.flush()
        return 1


if __name__ == "__main__":
    sys.exit(main())
