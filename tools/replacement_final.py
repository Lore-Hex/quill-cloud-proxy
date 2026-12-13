"""Fresh proof before the successful rollout can release its donors.

This consumes trusted in-process records of completed forward actions.
It cannot authenticate records from a file or another runner. A recovery,
a partial rollout or an unproved handoff must keep the transitional list.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import secrets
import time

from tools import release_possession as gate
from tools import replacement_proof as proof


FORWARD = (gate.release.CENTRAL_STEP, *gate.release.ROLLOUT_STEPS[1:])


@dataclass(frozen=True)
class Transition:
    run: int
    attempt: int
    source: str
    incoming: str
    targets: tuple[tuple[str, str], ...]
    initial_epochs: frozenset[str]


@dataclass(frozen=True)
class Completed:
    transition: Transition
    evidence: proof.Evidence


@dataclass(frozen=True)
class Coverage:
    transition: Transition
    actions: tuple[Completed, ...]
    nonce_sha256: str
    custody_list_sha256: str
    epochs: tuple[str, ...]
    answers: tuple[tuple[str, str], ...]


def _required(plan, actions):
    if (any(type(n) is not int or n < 1 for n in (plan.run, plan.attempt))
            or not re.fullmatch("[0-9a-f]{40}", plan.source)
            or not re.fullmatch("sha256:[0-9a-f]{64}", plan.incoming)):
        raise proof.Refused("incomplete release identity")
    targets = dict(plan.targets)
    if (len(targets) != len(plan.targets) or set(targets) != set(gate.REGIONS)
            or not all(isinstance(t, str) and t for t in targets.values())):
        raise proof.Refused("incomplete release targets")
    if tuple(a.evidence.action for a in actions) != FORWARD:
        raise proof.Refused("incomplete replacement history")
    prior, epochs = set(), set(plan.initial_epochs)
    for action in actions:
        record = action.evidence
        expected = tuple(sorted((r, targets[r]) for r in gate.ACTIONS[record.action]))
        if action.transition != plan or record.kept_templates != expected:
            raise proof.Refused("different release or targets")
        if record.nonce_sha256 in prior:
            raise proof.Refused("repeated challenge")
        prior.add(record.nonce_sha256)
        epochs.update(epoch for epoch, _ in record.holders)
    if not epochs or any(not re.fullmatch("[0-9a-f]{32}", e) for e in epochs):
        raise proof.Refused("missing or invalid epoch inventory")
    return epochs, prior


def _settled(plan, fleet):
    if (fleet.targets != dict(plan.targets) or set(fleet.stable) != set(gate.REGIONS)
            or not all(s is True for s in fleet.stable.values()) or fleet.without_vm
            or {m.region for m in fleet.members.values()} != set(gate.REGIONS)):
        raise proof.Refused("replacement not complete")
    for key, member in fleet.members.items():
        if (member.key != key or member.vm.zone.rsplit("-", 1)[0] != member.region
                or member.template != fleet.targets[member.region]
                or member.action != "NONE" or member.drain is not None):
            raise proof.Refused("unsettled member")


def with_coverage(plan, completed, fleet, started, still_reserved, narrow):
    """Re-prove the entire epoch inventory on the stable incoming fleet.

    The owner supplies the original release plan and every completed
    action. It must exclude any concurrent change, confirm reservation,
    success and the exact published transition at the point of narrowing.
    Only the synchronous callback can act. No proof is reused across rounds.
    """
    actions = tuple(completed)
    epochs, prior = _required(plan, actions)
    _settled(plan, fleet)
    deadline = started + gate.GATE_SECONDS
    if not started <= time.monotonic() < deadline:
        raise proof.Refused("coverage deadline")
    reader = gate.ProofReader()
    while True:
        proof._unchanged(fleet, deadline)
        nonce = secrets.token_hex(32)
        challenge = hashlib.sha256(nonce.encode()).hexdigest()
        if challenge in prior:
            raise proof.Refused("repeated challenge")
        prior.add(challenge)
        left = deadline - time.monotonic()
        if left <= 0:
            raise proof.Refused("coverage deadline")
        answers, listing = reader.collect(fleet.members, nonce, min(left, gate.ROUND_SECONDS))
        verified = {}
        for key in fleet.members:
            answer = answers.get(key)
            if not answer or answer["verification"] != "ok":
                continue
            # A draining or older image can still reveal an epoch that
            # the incoming fleet must prove in a single fresh round.
            epochs.update(answer["epochs"])
            if answer["image_digest"] == plan.incoming and answer["draining"] == 0:
                verified[key] = answer
        if (listing and verified.keys() == fleet.members.keys()
                and all(epochs.issubset(a["epochs"]) for a in verified.values())):
            coverage = Coverage(plan, actions, challenge, listing, tuple(sorted(epochs)),
                                tuple(sorted((k, v["answer_sha256"]) for k, v in verified.items())))
            proof._unchanged(fleet, deadline)
            if still_reserved(coverage, deadline) is not True:
                raise proof.Refused("transition not reserved")
            proof._unchanged(fleet, deadline)
            return narrow(coverage)
        time.sleep(min(5, max(0, deadline - time.monotonic())))
