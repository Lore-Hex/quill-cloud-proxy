"""Synchronous proof for one prepared replacement. No command-line entry point.

The owner of the action must hold the rollout reservation, own all drain
writes, and keep the affected VMs drained until deletion or cancellation.
This check starts with that owner's strict inventory after the drains.
It neither changes metadata nor grants a reusable permission.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import secrets
import time

from tools import release_possession as gate


class Refused(RuntimeError):
    """No replacement was requested by the proof check."""


@dataclass(frozen=True)
class Evidence:
    action: str
    kept_templates: tuple[tuple[str, str], ...]
    nonce_sha256: str
    custody_list_sha256: str
    outgoing: tuple[str, ...]
    proofs: tuple[tuple[str, str, str], ...]
    holders: tuple[tuple[str, tuple[str, ...]], ...]


def outgoing(action, prepared, keep, replacing):
    # A forward wave always covers both regions, even if one worker
    # reaches the rendezvous first. A recovery may restore just one.
    regions = gate.ACTIONS.get(action)
    if not regions and action.startswith("recovery:"):
        region = action.removeprefix("recovery:")
        if region in gate.REGIONS:
            regions = (region,)
    if not regions or set(regions) != set(keep) or not all(isinstance(t, str) and t for t in keep.values()):
        raise Refused("invalid replacement scope")
    if set(prepared.targets) != set(gate.REGIONS) or set(prepared.stable) != set(gate.REGIONS):
        raise Refused("incomplete group inventory")
    if any(k != m.key or m.region not in gate.REGIONS or m.vm.zone.rsplit("-", 1)[0] != m.region
           for k, m in prepared.members.items()):
        raise Refused("inconsistent group membership")
    if any(prepared.stable[r] is not True for r in regions):
        raise Refused("affected group not stable")
    if any(not prepared.targets[r] or prepared.without_vm.get(r) for r in regions):
        raise Refused("incomplete replacement group")
    if any(not any(m.region == r for m in prepared.members.values()) for r in regions):
        raise Refused("empty replacement group")
    if any(not m.template or m.action != "NONE" for m in prepared.members.values() if m.region in regions):
        raise Refused("replacement already in progress")
    if not replacing.issubset(gate.REGIONS):
        raise Refused("unknown concurrent replacement")
    if replacing.intersection(keep):
        raise Refused("overlapping replacement")
    selected = gate.cohort(prepared, regions, keep)
    if not selected:
        raise Refused("empty replacement cohort")
    return selected


def _unchanged(prepared, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise Refused("proof deadline")
    # Only a read may outlive this call. No worker can authorize or
    # initiate a replacement after the caller stops waiting.
    current = gate.release.parallel({"fleet": lambda: gate.inventory(strict=True)}, remaining)["fleet"]
    if current != prepared:
        raise Refused("inventory changed")
    if time.monotonic() >= deadline:
        raise Refused("proof deadline")


def with_proof(action, prepared, keep, replacing, started, still_reserved, dispatch):
    """Check and call dispatch once, in this process, or raise.

    started is the monotonic time before drain preparation. keep maps each
    affected region to the template that the action will keep. replacing
    includes any other group committed to change concurrently. The caller
    checks the reservation, abort state and concurrent replacements in
    still_reserved, then dispatches the exact operation while holding
    exclusive control. The dispatch function must check the local abort
    and reservation state at the setter. Cleanup, rollback and retries
    must never reuse the record. No callback runs on a worker thread.
    """
    deadline = started + gate.GATE_SECONDS
    if not started <= time.monotonic() < deadline:
        raise Refused("proof deadline")
    keep = dict(keep)
    replacing = frozenset(replacing)
    selected = outgoing(action, prepared, keep, replacing)
    if not selected or any(m.drain is None for m in selected.values()):
        raise Refused("complete drained cohort required")
    excluded = set(keep) | replacing
    excluded.update(r for r, stable in prepared.stable.items() if not stable)
    excluded.update(m.region for m in prepared.members.values() if m.action != "NONE")
    reader = gate.ProofReader()
    while True:
        _unchanged(prepared, deadline)
        nonce = secrets.token_hex(32)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Refused("proof deadline")
        answers, digest = reader.collect(prepared.members, nonce, min(gate.ROUND_SECONDS, remaining))
        # Never pool proofs across rounds. A holder must still be outside
        # every replacement and known to be stable on this same read.
        passed, _, holders = gate.verdict(selected, prepared.members, answers, excluded, set(selected))
        if digest and passed:
            used = set(selected).union(*holders.values())
            record = Evidence(
                action, tuple(sorted(keep.items())), hashlib.sha256(nonce.encode()).hexdigest(),
                digest, tuple(sorted(selected)),
                tuple((k, answers[k]["image_digest"], answers[k]["answer_sha256"]) for k in sorted(used)),
                tuple((e, tuple(holders[e])) for e in sorted(holders)))
            _unchanged(prepared, deadline)
            if still_reserved(record, replacing, deadline) is not True:
                raise Refused("replacement no longer reserved")
            if time.monotonic() >= deadline:
                raise Refused("proof deadline")
            # Reservation work can itself take time. Under the caller's
            # exclusive fence, confirm the exact same fleet once more.
            _unchanged(prepared, deadline)
            return dispatch(record)
        time.sleep(min(5, max(0, deadline - time.monotonic())))
