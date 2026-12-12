"""Prepare one exclusive, already reserved replacement before proving it.

read(member, seconds) returns a fresh instance description. update(member,
fingerprint, items, seconds) is a conditional write. It must finish the
operation, including checking its target, before returning the target ID.
Only a confirmed conflict or confirmed no-write may raise Retry. A timeout
of an unconfirmed write is terminal. The owner retains the reservation
and drains on all failures until cancellation or completion is proven.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import re
import time

from tools import release_possession as gate
from tools import replacement_proof as proof


class Retry(Exception):
    """No write occurred. Another bounded attempt may be made."""


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise proof.Refused("drain deadline")
    return min(gate.READ_SECONDS, left)


def _read(member, read, deadline):
    row = read(member, _remaining(deadline))
    if (not isinstance(row, dict) or str(row.get("id")) != member.vm.instance_id
            or row.get("name") != member.vm.name
            or str(row.get("zone", "")).rsplit("/", 1)[-1] != member.vm.zone):
        raise proof.Refused("drain identity changed")
    metadata = row.get("metadata")
    if not isinstance(metadata, dict):
        raise proof.Refused("metadata unavailable")
    fingerprint = metadata.get("fingerprint")
    items = metadata.get("items", [])
    if not isinstance(fingerprint, str) or not fingerprint or not isinstance(items, list):
        raise proof.Refused("conditional metadata unavailable")
    attrs = {}
    for pair in items:
        if (not isinstance(pair, dict) or not isinstance(pair.get("key"), str)
                or not pair["key"] or pair["key"] in attrs
                or set(pair) - {"key", "value"} or not isinstance(pair.get("value", ""), str)):
            raise proof.Refused("ambiguous metadata")
        attrs[pair["key"]] = pair.get("value", "")
    return fingerprint, items, attrs.get(gate.DRAIN)


def _one(member, owner, read, update, deadline):
    written = False
    while True:
        try:
            fingerprint, items, observed = _read(member, read, deadline)
            if written and observed != owner:
                raise proof.Refused("drain write not confirmed")
            if member.drain is not None and observed != member.drain:
                raise proof.Refused("existing drain changed")
            if observed is not None:
                # Includes empty or unfamiliar values. No other writer's
                # marker is replaced, even a marker from an earlier rollout.
                return replace(member, drain=observed)
            proposal = [*items, {"key": gate.DRAIN, "value": owner}]
            target = update(member, fingerprint, proposal, _remaining(deadline))
            if str(target) != member.vm.instance_id:
                raise proof.Refused("drain operation identity changed")
            written = True
        except Retry:
            time.sleep(min(1, _remaining(deadline)))
        except proof.Refused:
            raise
        except Exception:
            raise proof.Refused("drain operation unconfirmed") from None


def prepare_and_prove(action, before, keep, replacing, owner, started, read, update, still_reserved, dispatch):
    """The caller records the action and candidate identities before entry.

    Never supply unbounded operations or release the exclusive reservation
    while a write is in flight. No background writer can outlive this call.
    Any uncertainty prevents dispatch. No automatic undo on error.
    """
    prepared, keep, replacing = _prepare(action, before, keep, replacing, owner, started, read, update)
    return proof.with_proof(action, prepared, keep, replacing, started, still_reserved, dispatch)


def _prepare(action, before, keep, replacing, owner, started, read, update):
    """Join the conditional writes and observations. No dispatch authority."""
    deadline = started + gate.GATE_SECONDS
    if started > time.monotonic() or not re.fullmatch(r"release:[1-9][0-9]*", owner):
        raise proof.Refused("invalid drain owner or start")
    keep = dict(keep)
    replacing = frozenset(replacing)
    selected = proof.outgoing(action, before, keep, replacing)
    proof._unchanged(before, deadline)
    members = dict(before.members)
    with ThreadPoolExecutor(max_workers=min(16, len(selected))) as pool:
        pending = {key: pool.submit(_one, m, owner, read, update, deadline) for key, m in selected.items()}
        try:
            for key, result in pending.items():
                members[key] = result.result()
        except BaseException:
            for result in pending.values():
                result.cancel()
            raise
    return replace(before, members=members), keep, replacing
