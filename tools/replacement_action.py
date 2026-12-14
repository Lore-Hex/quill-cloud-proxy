"""One offline action from a reserved plan to a recorded submission.

There is no command, production caller or path from a prior receipt to a
new submission. A slot is consumed even on uncertainty. Only the owner
can reconcile the operation, release the reservation or clear a drain.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import astuple, dataclass
from hashlib import sha256
import json
import math
import threading
import time

from tools import release_possession as gate
from tools import replacement_admission as admission
from tools import replacement_drain as drain
from tools import replacement_hold as hold_mod
from tools import replacement_journal as journal
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof


class Uncertain(RuntimeError):
    """A setter may have run. Never repeat, narrow or clean up from this result."""


class ProtectedRefusal(proof.Refused):
    """Protected refusal carrying any durable hold already acknowledged."""

    def __init__(self, reason, *, verified_hold=None, clean_proof_insufficient=False):
        super().__init__(reason)
        self.verified_hold = verified_hold
        self.clean_proof_insufficient = clean_proof_insufficient


@dataclass(frozen=True, repr=False)
class Submitted:
    decision: admission.Admission
    audit_sha256: str
    recheck_sha256: str | None = None


def _digest(decision):
    # Both proof events commit to the entire private decision. Preserve
    # ordered tuples as supplied. Sort only sets. The monotonic deadline
    # identifies the original round and has no meaning on another runner.
    plan = decision.reserved
    t = plan.transition
    if decision.hold is not None:
        record = ("reserved-protected-action-v1", astuple(plan.action),
                  (t.run, t.attempt, t.source, t.incoming, t.targets, sorted(t.initial_epochs)),
                  plan.restoration, plan.extra_templates, sorted(plan.replacing),
                  astuple(decision.evidence), decision.issued_at, decision.expires_at,
                  float(decision.deadline).hex(), hold_mod.binding_record(decision.hold))
        return sha256(journal._line(record)).hexdigest()
    record = ("reserved-action-v1", astuple(plan.action),
              (t.run, t.attempt, t.source, t.incoming, t.targets, sorted(t.initial_epochs)),
              plan.restoration, plan.extra_templates, sorted(plan.replacing),
              astuple(decision.evidence), decision.issued_at, decision.expires_at,
              float(decision.deadline).hex())
    return sha256(journal._line(record)).hexdigest()


def verify_submission(
    expected,
    decision,
    raw,
    signature,
    signer,
    expected_sha256,
    *,
    protected=False,
    expected_recheck_sha256=None,
):
    """Check the mapping from independently retained evidence to a signed audit.

    Pin the plan, signer and final receipt through a separate trusted source.
    This verifies an audit only. It cannot establish rollout completion.
    """
    try:
        if type(expected) is not admission.Reserved or type(decision) is not admission.Admission:
            return False
        if decision.reserved != expected:
            return False
        if bool(protected):
            if type(decision.hold) is not hold_mod.HoldBinding or type(decision.hold.hold) is not hold_mod.VerifiedHold:
                return False
            if not hold_mod._nonzero_hex(expected_recheck_sha256, hold_mod._HEX64):
                return False
            h = decision.hold.hold
            expected_hold = (
                h.receipt_sha256,
                h.decision_id,
                h.generation,
                h.floor_sha256,
                h.authority_key_sha256,
            )
            audit_ok = journal.verify_audit(
                expected.action,
                raw,
                signature,
                signer,
                expected_sha256,
                protected=True,
                expected_hold=expected_hold,
                expected_recheck_sha256=expected_recheck_sha256,
            )
        else:
            if decision.hold is not None or expected_recheck_sha256 is not None:
                return False
            audit_ok = journal.verify_audit(
                expected.action,
                raw,
                signature,
                signer,
                expected_sha256,
                protected=False,
            )
        if not audit_ok:
            return False
        # verify_audit requires the terminal digest to equal the proved one.
        return json.loads(raw.splitlines()[-1])[1] == _digest(decision)
    except Exception:
        return False


def _require(ok):
    if not ok:
        raise proof.Refused("reserved action refused")


def _dispatch(decision, dispatch, check):
    """One synchronous preflight, consumed even on error."""
    owner = threading.current_thread()
    invalid = threading.Event()
    available, used, checked = True, False, False

    def preflight():
        nonlocal used, checked
        if not available or used or threading.current_thread() is not owner:
            invalid.set()
            raise proof.Refused("invalid setter preflight")
        used = True
        check()
        _require(not invalid.is_set())
        checked = True

    try:
        _require(dispatch(decision, preflight) is True)
    finally:
        available = False
    _require(checked and not invalid.is_set())


def rehearse(directory, expected, before, started, *, request, fenced, read_reserved, active, retain, dispatch):
    """Perform a single synchronous rehearsal with trusted offline callbacks.

    Supply the original strict fleet and start time before preparation.
    read_reserved(deadline) authenticates the reservation and exact plan,
    rejecting competing, aborted and unresolved actions. active(plan,
    deadline) checks local abort, reservation, peers and exclusive control
    with the same plan. request and fenced obey replacement_metadata.
    Keep the identity holds through reconciliation.

    retain(decision, digest, prefix, deadline) must durably sign and pin
    the private decision and exact journal prefix before returning its
    prefix hash. dispatch(decision, preflight) must hold exclusive local
    control and call preflight() exactly once on this thread immediately
    before the synchronous setter. Stop on any error. Only True acknowledges
    submission of the whole action. All callbacks obey the shared deadline.

    Sampling cannot establish a continuous clock or prove that the caller
    held the lock or ordered the setter correctly. Keep the same trusted
    time source, check local controls and time bounds atomically at mutation
    and never queue or defer the setter after preflight.
    The returned receipt needs separate signed transfer and reconciliation.
    """
    try:
        plan, before = deepcopy(expected), deepcopy(before)
        _require(type(started) in (int, float) and math.isfinite(started) and 0 <= started <= time.monotonic())
        _require(all(callable(f) for f in (request, fenced, read_reserved, active, retain, dispatch)))
        keep, selected, _ = admission._bind(plan, before)
        required = admission._prepared(plan, before, selected)
        scope = plan.action
        owner = f"release:{scope.run}"
        clock = admission._Wall()
        admission._confirm(read_reserved, plan, before, started + gate.GATE_SECONDS, clock)
        log = journal._Journal(directory, scope, started)
        try:
            def control(deadline):
                clock.read()
                journal._left(deadline)
                _require(active(plan, deadline) is True)
                clock.read()
                journal._left(deadline)

            def hold(attempt, seconds):
                deadline = min(log.deadline, time.monotonic() + seconds)
                _require(fenced(attempt, seconds) is True)
                control(deadline)
                return True

            control(log.deadline)
            adapter = metadata.ConditionalMetadata(scope.name, before, keep, plan.replacing, owner, started,
                                                   request=request, fenced=hold, record=log.record)

            def read(member, seconds):
                deadline = min(log.deadline, time.monotonic() + seconds)
                row = adapter.read(member, seconds)
                _, _, marker = drain._read(member, lambda *_: row, deadline)
                if marker is not None:
                    log.observe(member, deadline)
                return row

            prepared, _, _ = drain._prepare(scope.name, before, keep, plan.replacing, owner, started,
                                             read, adapter.update)
            _require(not adapter.unresolved and prepared == required)

            def submit(decision):
                deadline = decision.deadline
                wall = clock.read()

                def live():
                    _require(wall <= clock.read() < decision.expires_at)
                    journal._left(deadline)

                def local():
                    control(deadline)
                    live()

                live()
                evidence = decision.evidence
                _require(decision.reserved == plan and evidence.action == scope.name
                         and evidence.outgoing == tuple(z + "/" + i for z, _, i, _ in scope.targets))
                digest = _digest(decision)
                log._send(["proved", digest], deadline)
                live()
                prefix = log._send(None, deadline)
                live()
                pinned = retain(decision, digest, prefix, deadline)
                _require(type(pinned) is str and pinned == prefix)
                live()
                admission._confirm(read_reserved, plan, before, deadline, clock)
                live()
                _require(log._send(None, deadline) == prefix)
                live()
                proof._unchanged(prepared, deadline)
                local()
                try:
                    _dispatch(decision, dispatch, local)
                    live()
                    log._send(["submitted", digest], deadline)
                    live()
                    receipt = log._send(None, deadline)
                    live()
                    return Submitted(decision, receipt)
                except Exception:
                    raise Uncertain("replacement submission unconfirmed") from None

            return admission._with_admission(plan, before, started, read_reserved=read_reserved,
                                             dispatch=submit, clock=clock)
        finally:
            log.close()
    except Uncertain:
        raise
    except Exception:
        raise proof.Refused("reserved action refused") from None


def rehearse_protected(
    directory,
    expected,
    before,
    started,
    *,
    floor,
    predecessor,
    authority_signer,
    request_hold,
    check_hold,
    read_reserved,
    active,
    retain,
    dispatch,
    seen_nonces,
    seen_decisions,
    seen_holds,
    seen_live,
    prior_fleet_epochs=frozenset(),
    observed_epochs=None,
    clock=None,
    on_hold_verified=None,
):
    """Perform one synchronous protected boot-hold action without metadata writes.

    Never writes or clears VM metadata, never synthesizes drains on inventory,
    and never releases a hold on failure. Obtains a durable signed boot hold
    from the pinned authority, proves applied draining and >=2 outside holders
    with fresh challenges after the hold, pins the proved journal prefix,
    re-challenges the full fleet and authority live-hold state inside dispatch
    preflight after any blocking preparation, pins the recheck digest in the
    durable journal, and hands off synchronously with no expensive work after
    final local checks.
    """
    verified_hold = None
    try:
        plan, before = deepcopy(expected), deepcopy(before)
        _require(type(started) in (int, float) and math.isfinite(started) and 0 <= started <= time.monotonic())
        _require(all(callable(f) for f in (request_hold, check_hold, read_reserved, active, retain, dispatch)))
        keep, _, expected_digests = admission._bind(plan, before)
        admission._validate_untouched_fleet(before)
        hold_mod.validate_floor(floor, set(expected_digests.values()))
        hold_mod.validate_predecessor(predecessor)
        scope = plan.action
        clock = admission._Wall() if clock is None else clock
        prior_epochs = frozenset(prior_fleet_epochs) | (
            frozenset(observed_epochs) if observed_epochs is not None else frozenset()
        )
        admission._confirm(read_reserved, plan, before, started + gate.GATE_SECONDS, clock)
        log = journal._Journal(directory, scope, started, protected=True)
        try:
            def control(deadline):
                clock.read()
                journal._left(deadline)
                _require(active(plan, deadline) is True)
                clock.read()
                journal._left(deadline)

            control(log.deadline)
            pre_nonce_sha, outgoing_boots, pre_boots, pre_epochs, pre_fleet_epochs = admission._observe_boots(
                plan,
                before,
                floor,
                log.deadline,
                clock,
                read_reserved=read_reserved,
                seen_nonces=seen_nonces,
                prior_fleet_epochs=prior_epochs,
            )
            if observed_epochs is not None:
                observed_epochs.update(pre_fleet_epochs)
            control(log.deadline)

            hold_challenge, _ = admission._fresh_challenge(seen_nonces)
            hold_req = hold_mod.build_hold_request(
                reserved=plan,
                affected_regions=tuple(sorted(keep)),
                outgoing_boots=outgoing_boots,
                floor=floor,
                predecessor=predecessor,
                challenge=hold_challenge,
                authority_signer=authority_signer,
            )
            wall_before = clock.read()
            hold_receipt = request_hold(hold_req, log.deadline)
            wall_after = clock.read()
            journal._left(log.deadline)
            verified_hold = hold_mod.verify_hold_receipt(
                hold_req,
                hold_receipt,
                authority_signer,
                wall_before=wall_before,
                wall_after=wall_after,
            )
            _require(verified_hold.decision_id not in seen_decisions)
            _require(verified_hold.receipt_sha256 not in seen_holds)
            seen_decisions.add(verified_hold.decision_id)
            seen_holds.add(verified_hold.receipt_sha256)
            log.record_hold(
                verified_hold.receipt_sha256,
                verified_hold.decision_id,
                verified_hold.generation,
                verified_hold.floor_sha256,
                verified_hold.authority_key_sha256,
                log.deadline,
            )
            if on_hold_verified is not None:
                on_hold_verified(verified_hold)
            control(log.deadline)

            try:
                decision = admission._admit_protected(
                    plan,
                    before,
                    started,
                    floor=floor,
                    verified_hold=verified_hold,
                    pre_nonce_sha256=pre_nonce_sha,
                    pre_boots=pre_boots,
                    pre_epochs=pre_epochs,
                    pre_fleet_epochs=pre_fleet_epochs,
                    prior_fleet_epochs=prior_epochs,
                    observed_epochs=observed_epochs,
                    read_reserved=read_reserved,
                    clock=clock,
                    seen_nonces=seen_nonces,
                )
            except admission.ProofInsufficient:
                raise ProtectedRefusal(
                    "reserved action refused",
                    verified_hold=verified_hold,
                    clean_proof_insufficient=True,
                ) from None

            deadline = decision.deadline
            wall = clock.read()

            def live():
                _require(wall <= clock.read() < decision.expires_at)
                journal._left(deadline)

            def local():
                control(deadline)
                live()

            live()
            evidence = decision.evidence
            _require(
                decision.reserved == plan
                and evidence.action == scope.name
                and evidence.outgoing == tuple(z + "/" + i for z, _, i, _ in scope.targets)
            )
            if observed_epochs is not None:
                observed_epochs.update(e for e, _ in evidence.holders)
                observed_epochs.update(decision.hold.fleet_epochs)
            digest = _digest(decision)
            log._send(["proved", digest], deadline)
            live()
            prefix = log._send(None, deadline)
            live()
            pinned = retain(decision, digest, prefix, deadline)
            _require(type(pinned) is str and pinned == prefix)
            live()
            admission._confirm(read_reserved, plan, before, deadline, clock)
            live()
            _require(log._send(None, deadline) == prefix)
            local()

            recheck_sha_box: list[str | None] = [None]

            def preflight_work():
                recheck = admission._recheck_protected(
                    decision,
                    before,
                    floor=floor,
                    prior_fleet_epochs=prior_epochs,
                    observed_epochs=observed_epochs,
                    read_reserved=read_reserved,
                    clock=clock,
                    seen_nonces=seen_nonces,
                )
                live()
                live_challenge, _ = admission._fresh_challenge(seen_nonces)
                live_req = hold_mod.build_live_request(verified_hold, "preflight", live_challenge)
                live_wb = clock.read()
                live_rec = check_hold(live_req, deadline)
                live_wa = clock.read()
                live()
                verified_live = hold_mod.verify_hold_live_receipt(
                    live_req,
                    live_rec,
                    verified_hold,
                    authority_signer,
                    wall_before=live_wb,
                    wall_after=live_wa,
                )
                _require(verified_live.receipt_sha256 not in seen_live)
                seen_live.add(verified_live.receipt_sha256)
                recheck_sha = hold_mod.recheck_digest(recheck, verified_live)
                _require(log._send(None, deadline) == prefix)
                live()
                log.record_rechecked(recheck.nonce_sha256, verified_live.receipt_sha256, recheck_sha, deadline)
                recheck_sha_box[0] = recheck_sha
                admission._confirm(read_reserved, plan, before, deadline, clock)
                proof._unchanged(before, deadline)
                # Final local control and deadline checks last; no expensive work follows.
                local()

            try:
                _dispatch(decision, dispatch, preflight_work)
                _require(recheck_sha_box[0] is not None)
                live()
                log._send(["submitted", digest], deadline)
                live()
                receipt = log._send(None, deadline)
                live()
                return Submitted(decision, receipt, recheck_sha256=recheck_sha_box[0])
            except Exception:
                raise Uncertain("replacement submission unconfirmed") from None
        finally:
            log.close()
    except Uncertain:
        raise
    except ProtectedRefusal:
        raise
    except Exception:
        raise ProtectedRefusal(
            "reserved action refused",
            verified_hold=verified_hold,
            clean_proof_insufficient=False,
        ) from None
