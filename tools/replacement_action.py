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
from tools import replacement_journal as journal
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof


class Uncertain(RuntimeError):
    """A setter may have run. Never repeat, narrow or clean up from this result."""


@dataclass(frozen=True, repr=False)
class Submitted:
    decision: admission.Admission
    audit_sha256: str


def _digest(decision):
    # Both proof events commit to the entire private decision. Preserve
    # ordered tuples as supplied. Sort only sets. The monotonic deadline
    # identifies the original round and has no meaning on another runner.
    plan = decision.reserved
    t = plan.transition
    record = ("reserved-action-v1", astuple(plan.action),
              (t.run, t.attempt, t.source, t.incoming, t.targets, sorted(t.initial_epochs)),
              plan.restoration, plan.extra_templates, sorted(plan.replacing),
              astuple(decision.evidence), decision.issued_at, decision.expires_at,
              float(decision.deadline).hex())
    return sha256(journal._line(record)).hexdigest()


def verify_submission(expected, decision, raw, signature, signer, expected_sha256):
    """Check the mapping from independently retained evidence to a signed audit.

    Pin the plan, signer and final receipt through a separate trusted source.
    This verifies an audit only. It cannot establish rollout completion.
    """
    try:
        if (type(expected) is not admission.Reserved or type(decision) is not admission.Admission
                or decision.reserved != expected
                or not journal.verify_audit(expected.action, raw, signature, signer, expected_sha256)):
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
