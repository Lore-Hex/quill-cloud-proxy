"""Admission for one already reserved and drained replacement.

No command or activation. The owner must authenticate the release, exact
reservation, action, template contents and image resolutions independently.
A tag alone cannot establish a digest. Keep these bindings under exclusive
control through submission. Admission never grants permission to resume,
clear a drain, narrow the list or start a second action.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, replace
from hashlib import sha256
import math
import re
import secrets
import threading
import time

from tools import release_possession as gate
from tools import replacement_final as final
from tools import replacement_hold as hold_mod
from tools import replacement_journal as journal
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof


class ProofInsufficient(proof.Refused):
    """Pre-pin proof round did not satisfy draining or outside-holder quorum."""


@dataclass(frozen=True, repr=False)
class Reserved:
    action: journal.Action
    transition: final.Transition
    # Region, complete previous template reference, resolved image digest.
    restoration: tuple[tuple[str, str, str], ...]
    # Exact additional live template references with independent resolutions.
    extra_templates: tuple[tuple[str, str], ...]
    replacing: frozenset[str]


@dataclass(frozen=True, repr=False)
class Admission:
    reserved: Reserved
    evidence: proof.Evidence
    issued_at: int
    expires_at: int
    deadline: float
    hold: hold_mod.HoldBinding | None = None


def _require(ok):
    if not ok:
        raise proof.Refused("custody admission refused")


class _Wall:
    """One floor for all wall observations made by this action."""

    def __init__(self):
        self._lock = threading.Lock()
        self._last = 0

    def read(self):
        with self._lock:
            now = time.time()
            _require(type(now) in (int, float) and math.isfinite(now) and now > 0 and self._last <= now)
            self._last = now
            return now


def _left(deadline):
    remaining = deadline - time.monotonic()
    _require(remaining > 0)
    return remaining


def _template(reference):
    match = re.fullmatch(r"https://(?:www|compute)\.googleapis\.com/compute/v1/projects/"
                         + re.escape(gate.release.PROJECT)
                         + r"/global/instanceTemplates/([a-z](?:[-a-z0-9]{0,61}[a-z0-9])?)", reference)
    _require(match)
    return match[1]


def _bind(plan, before):
    _require(type(plan) is Reserved and type(plan.action) is journal.Action
             and type(plan.transition) is final.Transition and type(plan.replacing) is frozenset)
    action, transition = plan.action, plan.transition
    _require(type(action.targets) is tuple and all(type(t) is tuple and type(t[3]) is bool for t in action.targets))
    _require(type(transition.run) is int and type(transition.attempt) is int
             and (transition.run, transition.attempt, transition.source) == (action.run, action.attempt, action.source)
             and gate.release.DIGEST.fullmatch(transition.incoming))
    _require(type(transition.initial_epochs) is frozenset
             and all(re.fullmatch("[0-9a-f]{32}", e) for e in transition.initial_epochs))
    for rows in (transition.targets, plan.restoration):
        _require(type(rows) is tuple and all(type(row) is tuple for row in rows)
                 and len(rows) == len(gate.REGIONS) and {row[0] for row in rows} == set(gate.REGIONS))
    targets = dict(transition.targets)
    previous = {r: template for r, template, _ in plan.restoration}
    expected = {_template(template): transition.incoming for template in targets.values()}
    for region, template, digest in plan.restoration:
        _require(gate.release.DIGEST.fullmatch(digest)
                 and expected.setdefault(_template(template), digest) == digest
                 and before.targets[region] in (targets[region], previous[region]))
    missing = {m.template for m in before.members.values() if _template(m.template) not in expected}
    _require(type(plan.extra_templates) is tuple)
    for row in plan.extra_templates:
        _require(type(row) is tuple)
        template, digest = row
        name = _template(template)
        _require(template in missing and name not in expected and gate.release.DIGEST.fullmatch(digest))
        expected[name] = digest
        missing.remove(template)
    _require(not missing)
    regions = gate.ACTIONS.get(action.name) or (action.name.removeprefix("recovery:"),)
    destination = targets if action.name in final.FORWARD else previous
    keep = {r: destination[r] for r in regions}
    _require(action == journal.Action.bind(action.run, action.attempt, action.source, action.reservation_sha256,
                                          action.ordinal, action.name, before, keep, plan.replacing))
    selected = proof.outgoing(action.name, before, keep, plan.replacing)
    return keep, selected, expected


def _prepared(plan, before, selected):
    # Every VM is a potential donor, even when its answer would earn no
    # outside credit. This path handles existing groups only.
    _require(not before.without_vm and 0 < len(before.members) <= gate.MAX_INSTANCES
             and {m.region for m in before.members.values()} == set(gate.REGIONS))
    seen, members = set(), {}
    for key, member in before.members.items():
        vm = member.vm
        _require(metadata._numeric(vm.instance_id) and vm.instance_id not in seen and vm.ip)
        seen.add(vm.instance_id)
        if key in selected and member.drain is None:
            member = replace(member, drain=f"release:{plan.action.run}")
        members[key] = member
    return replace(before, members=members)


def _confirm(read_reserved, plan, before, deadline, clock):
    clock.read()
    _left(deadline)
    current = read_reserved(deadline)
    _bind(current, before)
    _require(current == plan)
    clock.read()
    _left(deadline)


def _admit(plan, before, started, read_reserved, clock):
    _require(type(started) in (int, float) and math.isfinite(started) and 0 <= started <= time.monotonic())
    deadline = started + gate.GATE_SECONDS
    keep, selected, expected = _bind(plan, before)
    prepared = _prepared(plan, before, selected)
    _confirm(read_reserved, plan, before, deadline, clock)
    proof._unchanged(prepared, deadline)
    began, wall = time.monotonic(), clock.read()
    nonce = secrets.token_hex(32)
    results, digest = gate.ProofReader().collect(prepared.members, nonce, min(gate.ROUND_SECONDS, _left(deadline)))
    answers = {k: a for k, a in results.items() if a and a["verification"] == "ok"}
    _require(digest and answers.keys() == prepared.members.keys())
    donors = set()
    for key, answer in answers.items():
        member = prepared.members[key]
        image = answer["image_digest"]
        _require(gate.release.DIGEST.fullmatch(image) and expected[_template(member.template)] == image)
        donors.add(image)

    excluded = set(keep) | plan.replacing
    excluded.update(r for r, stable in prepared.stable.items() if stable is not True)
    excluded.update(m.region for m in prepared.members.values() if m.action != "NONE")
    passed, _, holders = gate.verdict(selected, prepared.members, answers, excluded, set(selected))
    _require(passed)
    _confirm(read_reserved, plan, before, deadline, clock)

    # Read and verify both hosts again. A reissue is fine on a new round,
    # but this round must finish with the exact bytes its proofs used.
    release = gate.release
    lists = release.parallel({h: lambda h=h: release.list_attempt(h) for h in release.TRUST_HOSTS},
                             min(gate.READ_SECONDS, _left(deadline)))
    clock.read()
    required = donors | {image for _, _, image in plan.restoration}
    _require(not release.decision(lists, plan.transition.incoming, required, []))
    listing = lists[release.TRUST_HOSTS[0]].parsed
    _require(listing.sha256_hex == digest)
    evidence = proof.Evidence(
        plan.action.name, tuple(sorted(keep.items())), sha256(nonce.encode()).hexdigest(),
        digest, tuple(sorted(selected)),
        tuple((k, answers[k]["image_digest"], answers[k]["answer_sha256"]) for k in sorted(answers)),
        tuple((epoch, tuple(holders[epoch])) for epoch in sorted(holders)))
    deadline = min(deadline, began + (listing.expires_at - wall))
    # Also cover changes during the final host reads.
    proof._unchanged(prepared, deadline)
    _confirm(read_reserved, plan, before, deadline, clock)
    _require(wall <= clock.read() < listing.expires_at)
    _left(deadline)
    return Admission(plan, evidence, listing.issued_at, listing.expires_at, deadline)


def with_admission(expected, before, started, *, read_reserved, dispatch):
    """Run one complete round and call dispatch once in this process.

    before is the original strict inventory used to reserve and drain the
    action. started predates preparation. read_reserved(deadline) must
    freshly authenticate the complete Reserved plan, including the active
    published transition, and refuse abort or unresolved work.
    Dispatch must hold the same reservation, recheck the
    deadline, expiry, local abort and control at the setter, and durably
    record the exact evidence. An exception after entry to dispatch can
    mean an outstanding submission. Never retry from this record.
    """
    return _with_admission(expected, before, started, read_reserved=read_reserved, dispatch=dispatch, clock=_Wall())


def _with_admission(expected, before, started, *, read_reserved, dispatch, clock):
    try:
        decision = _admit(deepcopy(expected), deepcopy(before), started, read_reserved, clock)
    except Exception:
        raise proof.Refused("custody admission refused") from None
    return dispatch(decision)


def _validate_untouched_fleet(before):
    """Validate strict fleet membership without mutating or synthesizing drains."""
    _require(not before.without_vm and 0 < len(before.members) <= gate.MAX_INSTANCES
             and {m.region for m in before.members.values()} == set(gate.REGIONS))
    seen = set()
    for member in before.members.values():
        vm = member.vm
        _require(metadata._numeric(vm.instance_id) and vm.instance_id not in seen and vm.ip)
        seen.add(vm.instance_id)


def _fresh_challenge(seen_nonces):
    nonce = secrets.token_hex(32)
    _require(hold_mod._nonzero_hex(nonce, hold_mod._HEX64))
    digest = sha256(nonce.encode()).hexdigest()
    _require(hold_mod._nonzero_hex(digest, hold_mod._HEX64) and digest not in seen_nonces)
    seen_nonces.add(digest)
    return nonce, digest


def _check_verified_answers(before, expected, floor, results, *, expected_boots=None):
    """Validate complete verified answers, non-zero boot IDs, and floor images."""
    answers = {}
    boots = {}
    seen_boots = set()
    donors = set()
    for key, member in before.members.items():
        raw_ans = results.get(key)
        _require(raw_ans and raw_ans.get("verification") == "ok")
        image = raw_ans.get("image_digest")
        boot_id = raw_ans.get("boot_id")
        _require(
            type(image) is str and bool(gate.release.DIGEST.fullmatch(image))
            and expected[_template(member.template)] == image
            and image in floor.digests
        )
        _require(hold_mod._nonzero_hex(boot_id, hold_mod._HEX32) and boot_id not in seen_boots)
        if expected_boots is not None:
            _require(expected_boots.get(key) == boot_id)
        seen_boots.add(boot_id)
        boots[key] = boot_id
        donors.add(image)
        answers[key] = raw_ans
    _require(len(answers) == len(before.members))
    return answers, boots, donors


def _verify_trust_lists(plan, donors, digest, deadline, clock, *, wall_floor):
    release = gate.release
    lists = release.parallel({h: lambda h=h: release.list_attempt(h) for h in release.TRUST_HOSTS},
                             min(gate.READ_SECONDS, _left(deadline)))
    now = clock.read()
    required = donors | {image for _, _, image in plan.restoration}
    _require(not release.decision(lists, plan.transition.incoming, required, []))
    listing = lists[release.TRUST_HOSTS[0]].parsed
    _require(listing.sha256_hex == digest and wall_floor <= now < listing.expires_at)
    return listing


def _observe_boots(
    plan,
    before,
    floor,
    deadline,
    clock,
    *,
    read_reserved,
    seen_nonces,
    prior_fleet_epochs=frozenset(),
):
    """Authenticate current fleet boots and pre-hold epochs before requesting a hold."""
    _, selected, expected = _bind(plan, before)
    _validate_untouched_fleet(before)
    hold_mod.validate_floor(floor, set(expected.values()))
    _confirm(read_reserved, plan, before, deadline, clock)
    proof._unchanged(before, deadline)
    wall = clock.read()
    nonce, nonce_sha = _fresh_challenge(seen_nonces)
    results, digest = gate.ProofReader().collect(
        before.members, nonce, min(gate.ROUND_SECONDS, _left(deadline)), include_boot_id=True
    )
    _require(digest)
    answers, boots, donors = _check_verified_answers(before, expected, floor, results, expected_boots=None)
    _verify_trust_lists(plan, donors, digest, deadline, clock, wall_floor=wall)
    outgoing_boots = tuple(
        (before.members[k].vm.zone, before.members[k].vm.name, before.members[k].vm.instance_id,
         boots[k], answers[k]["image_digest"])
        for k in sorted(selected)
    )
    pre_epochs = frozenset(e for k in selected for e in answers[k]["epochs"])
    pre_fleet_epochs = frozenset(e for a in answers.values() for e in a["epochs"])
    _require(prior_fleet_epochs.issubset(pre_fleet_epochs))
    proof._unchanged(before, deadline)
    _confirm(read_reserved, plan, before, deadline, clock)
    return nonce_sha, outgoing_boots, boots, pre_epochs, pre_fleet_epochs


def _outside_holders(selected, before, answers, excluded, required_epochs):
    holders = {}
    for epoch in sorted(required_epochs):
        eligible = sorted({
            key for key, answer in answers.items()
            if key in before.members and key not in selected
            and before.members[key].region not in excluded
            and before.members[key].action == "NONE"
            and epoch in answer["epochs"]
        })
        if len(eligible) < 2:
            raise ProofInsufficient("insufficient outside holders")
        holders[epoch] = eligible
    return holders


def _admit_protected(
    plan,
    before,
    started,
    *,
    floor,
    verified_hold,
    pre_nonce_sha256,
    pre_boots,
    pre_epochs,
    pre_fleet_epochs,
    prior_fleet_epochs=frozenset(),
    observed_epochs=None,
    read_reserved,
    clock,
    seen_nonces,
):
    """Run one post-hold proof round without altering or inventing VM metadata."""
    _require(type(started) in (int, float) and math.isfinite(started) and 0 <= started <= time.monotonic())
    deadline = started + gate.GATE_SECONDS
    keep, selected, expected = _bind(plan, before)
    _validate_untouched_fleet(before)
    hold_mod.validate_floor(floor, set(expected.values()))
    _confirm(read_reserved, plan, before, deadline, clock)
    proof._unchanged(before, deadline)
    began, wall = time.monotonic(), clock.read()
    nonce, nonce_sha = _fresh_challenge(seen_nonces)
    results, digest = gate.ProofReader().collect(
        before.members, nonce, min(gate.ROUND_SECONDS, _left(deadline)), include_boot_id=True
    )
    _require(digest)
    answers, boots, donors = _check_verified_answers(before, expected, floor, results, expected_boots=pre_boots)
    actual_outgoing = tuple(
        (before.members[k].vm.zone, before.members[k].vm.name, before.members[k].vm.instance_id,
         boots[k], answers[k]["image_digest"])
        for k in sorted(selected)
    )
    _require(actual_outgoing == verified_hold.outgoing_boots)
    post_fleet_epochs = frozenset(e for a in answers.values() for e in a["epochs"])
    if observed_epochs is not None:
        observed_epochs.update(post_fleet_epochs)
    _require((pre_fleet_epochs | prior_fleet_epochs).issubset(post_fleet_epochs))
    for key in selected:
        if answers[key]["draining"] != 1:
            raise ProofInsufficient("drain not applied")

    excluded = set(keep) | plan.replacing
    excluded.update(r for r, stable in before.stable.items() if stable is not True)
    excluded.update(m.region for m in before.members.values() if m.action != "NONE")
    required_epochs = set(pre_epochs)
    for key in selected:
        required_epochs.update(answers[key]["epochs"])
    holders = _outside_holders(selected, before, answers, excluded, required_epochs)

    _confirm(read_reserved, plan, before, deadline, clock)
    listing = _verify_trust_lists(plan, donors, digest, deadline, clock, wall_floor=wall)
    evidence = proof.Evidence(
        plan.action.name,
        tuple(sorted(keep.items())),
        nonce_sha,
        digest,
        tuple(sorted(selected)),
        tuple((k, answers[k]["image_digest"], answers[k]["answer_sha256"]) for k in sorted(answers)),
        tuple((epoch, tuple(holders[epoch])) for epoch in sorted(holders)),
    )
    binding = hold_mod.HoldBinding(
        hold=verified_hold,
        proof_boots=tuple(sorted(boots.items())),
        pre_nonce_sha256=pre_nonce_sha256,
        pre_epochs=tuple(sorted(pre_epochs)),
        fleet_epochs=tuple(sorted(post_fleet_epochs)),
    )
    deadline = min(deadline, began + (listing.expires_at - wall))
    proof._unchanged(before, deadline)
    _confirm(read_reserved, plan, before, deadline, clock)
    _require(wall <= clock.read() < listing.expires_at)
    _left(deadline)
    return Admission(plan, evidence, listing.issued_at, listing.expires_at, deadline, hold=binding)


def _recheck_protected(
    decision,
    before,
    *,
    floor,
    prior_fleet_epochs=frozenset(),
    observed_epochs=None,
    read_reserved,
    clock,
    seen_nonces,
):
    """Re-challenge the entire fleet inside preflight after blocking preparation."""
    plan = decision.reserved
    binding = decision.hold
    _require(type(binding) is hold_mod.HoldBinding)
    deadline = decision.deadline
    keep, selected, expected = _bind(plan, before)
    _validate_untouched_fleet(before)
    expected_boots = dict(binding.proof_boots)
    wall = clock.read()
    _require(wall < decision.expires_at)
    nonce, nonce_sha = _fresh_challenge(seen_nonces)
    results, digest = gate.ProofReader().collect(
        before.members, nonce, min(gate.ROUND_SECONDS, _left(deadline)), include_boot_id=True
    )
    _require(digest == decision.evidence.custody_list_sha256)
    answers, boots, donors = _check_verified_answers(before, expected, floor, results, expected_boots=expected_boots)
    recheck_fleet_epochs = frozenset(e for a in answers.values() for e in a["epochs"])
    if observed_epochs is not None:
        observed_epochs.update(recheck_fleet_epochs)
    _require((frozenset(binding.fleet_epochs) | prior_fleet_epochs).issubset(recheck_fleet_epochs))
    for key in selected:
        _require(answers[key]["draining"] == 1)

    excluded = set(keep) | plan.replacing
    excluded.update(r for r, stable in before.stable.items() if stable is not True)
    excluded.update(m.region for m in before.members.values() if m.action != "NONE")
    required_epochs = set(binding.pre_epochs) | {e for e, _ in decision.evidence.holders}
    for key in selected:
        required_epochs.update(answers[key]["epochs"])
    try:
        holders = _outside_holders(selected, before, answers, excluded, required_epochs)
    except ProofInsufficient:
        raise proof.Refused("recheck outside holders lost") from None

    _verify_trust_lists(plan, donors, digest, deadline, clock, wall_floor=wall)
    proof._unchanged(before, deadline)
    _confirm(read_reserved, plan, before, deadline, clock)
    _require(wall <= clock.read() < decision.expires_at)
    _left(deadline)
    return hold_mod.RecheckEvidence(
        nonce_sha256=nonce_sha,
        custody_list_sha256=digest,
        proof_boots=tuple(sorted(boots.items())),
        proofs=tuple((k, answers[k]["image_digest"], answers[k]["answer_sha256"]) for k in sorted(answers)),
        holders=tuple((epoch, tuple(holders[epoch])) for epoch in sorted(holders)),
        fleet_epochs=tuple(sorted(recheck_fleet_epochs)),
    )
