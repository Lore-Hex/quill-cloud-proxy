"""Concrete ProtectedHost adapter composing scoped protected-release collaborators.

Fulfils tools.replacement_hold.ProtectedHostAdapter for one isolated,
single-thread, synchronous release without CLI, disk, network clients,
key material, environment switches, metadata writes, or external state.

Assumptions and trust boundaries:
- Explicit role separation: four distinct, authenticated collaborators are
  supplied via keyword-only control, audit, boot, and transport parameters.
  Required methods are validated at construction; no __getattr__ or general
  mutation forwarding exists.
  - control owns reserve_action, read_reserved, check_control, read_deletions,
    read_template_changes, check_final_reservation, and narrow_custody_list.
  - audit owns retain_audit_prefix, fetch_audit_receipt, and
    retain_final_coverage.
  - boot owns request_boot_hold, check_boot_hold, and
    reconcile_forward(decision_id, deadline) only, validated at construction
    to accept exactly two required positional arguments (no defaults, *args,
    **kwargs, keyword-only, or extra parameters).
  - transport implements tools.replacement_dispatch.ComputeTransport (request, read_group).
- Armed single-use dispatch: ProtectedDispatcher is constructed and armed only
  after exact successful retain_audit_prefix, from the verified decision,
  exact digest, transport, and control.check_control. An armed dispatcher is
  never overwritten, is consumed atomically before any call on matching
  dispatch_replacement, never retries, and never delegates dispatch_replacement
  to any collaborator. Preflight is assumed to be the trusted interlock's
  synchronous preflight callback.
- Guarded narrow preflight: narrow_custody_list wraps the trusted preflight
  callback with cross-thread state protection (without holding locks across
  external callbacks). Any duplicate, off-thread, invalid, non-None-returning,
  or swallowed failed preflight attempt during the active narrow permanently
  invalidates the narrow, poisons the host, and raises Refused; a single
  owner-thread failed preflight that propagates cleanly refuses without
  poisoning; late invocations after return are refused without invoking the
  original preflight.
- Clock and fail-closed poisoning: shares tools.replacement_dispatch.time as
  the monotonic/wall clock. Malformed, deadline, store, and uncertain failures
  refuse with generic tools.replacement_proof.Refused without leaking input;
  any uncertain mutation or commitment failure permanently poisons this host.
- Reconciled operation binding: accepted operations are bounded to this
  release's lifetime. read_deletions and read_template_changes enforce
  MAX_HISTORY_RECORDS via len() before iterating, iterate boundedly with exact
  declared-size and element-type verification, and recheck the deadline at the
  end. read_template_changes freezes the complete returned history without
  filtering, refuses if any submitted region for the latest dispatch is outside
  the requested scope or lacks a unique matching DONE record with exact
  operation_id, region, template, and error is None, and preserves all other
  history for interlock validation.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from copy import deepcopy
import inspect
import re
import threading
from typing import Protocol, TypeVar

from tools import deployment_interlock as interlock
from tools import release_possession as gate
from tools import replacement_action as action
from tools import replacement_admission as admission
from tools import replacement_dispatch as dispatch_mod
from tools import replacement_final as final
from tools import replacement_hold as hold_mod
from tools import replacement_journal as journal
from tools import replacement_proof as proof


MAX_DISPATCHES = interlock.MAX_ACTIONS
MAX_ACCEPTED_OPERATIONS = MAX_DISPATCHES * len(gate.REGIONS)
MAX_HISTORY_RECORDS = 1024

_REFUSED = "protected host refused"

_CONTROL_METHODS = (
    "reserve_action",
    "read_reserved",
    "check_control",
    "read_deletions",
    "read_template_changes",
    "check_final_reservation",
    "narrow_custody_list",
)
_AUDIT_METHODS = (
    "retain_audit_prefix",
    "fetch_audit_receipt",
    "retain_final_coverage",
)
_BOOT_METHODS = (
    "request_boot_hold",
    "check_boot_hold",
    "reconcile_forward",
)
_TRANSPORT_METHODS = ("request", "read_group")


class ControlCollaborator(Protocol):
    """Scoped reservation, control, reconciled history, and narrowing role."""

    def reserve_action(self, expected: admission.Reserved, deadline: float) -> bool: ...

    def read_reserved(self, deadline: float) -> admission.Reserved: ...

    def check_control(self, scope: admission.Reserved | interlock.ReleasePlan, deadline: float) -> bool: ...

    def read_deletions(
        self, since_wall: float, zones: tuple[str, ...], deadline: float
    ) -> Sequence[interlock.DeletionRecord]: ...

    def read_template_changes(
        self, since_wall: float, regions: tuple[str, ...], deadline: float
    ) -> Sequence[interlock.TemplateChangeRecord]: ...

    def check_final_reservation(self, plan: interlock.ReleasePlan, deadline: float) -> bool: ...

    def narrow_custody_list(
        self,
        scope: interlock.NarrowScope,
        preflight: Callable[[], None],
        deadline: float,
    ) -> bool: ...


class AuditCollaborator(Protocol):
    """Scoped independent audit retention and receipt role."""

    def retain_audit_prefix(
        self,
        decision: admission.Admission,
        digest: str,
        prefix: str,
        deadline: float,
    ) -> str: ...

    def fetch_audit_receipt(
        self,
        submitted: action.Submitted,
        raw_audit: bytes,
        deadline: float,
    ) -> interlock.AuditReceipt: ...

    def retain_final_coverage(self, coverage: final.Coverage, deadline: float) -> bool: ...


class BootCollaborator(Protocol):
    """Scoped independent boot-hold authority and forward reconciliation role."""

    def request_boot_hold(
        self, request: hold_mod.HoldRequest, deadline: float
    ) -> hold_mod.HoldReceipt: ...

    def check_boot_hold(
        self, request: hold_mod.HoldLiveRequest, deadline: float
    ) -> hold_mod.HoldLiveReceipt: ...

    def reconcile_forward(self, decision_id: str, deadline: float) -> hold_mod.PredecessorEvidence: ...


def _require(condition: object) -> None:
    if not condition:
        raise proof.Refused(_REFUSED)


_T = TypeVar("_T")


def _has_methods(obj: object, names: tuple[str, ...]) -> bool:
    for name in names:
        if not callable(getattr(obj, name, None)):
            return False
    return True


def _valid_reconcile_signature(fn: object) -> bool:
    if not callable(fn):
        return False
    sig = inspect.signature(fn, follow_wrapped=False)
    params = tuple(sig.parameters.values())
    if len(params) != 2:
        return False
    if not all(
        p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        and p.default is inspect.Parameter.empty
        for p in params
    ):
        return False
    sig.bind("hold-1", 1.0)
    return True


def _materialize_history(raw: object, record_type: type[_T]) -> tuple[_T, ...]:
    _require(
        isinstance(raw, Sequence)
        and not isinstance(raw, (str, bytes, bytearray, memoryview))
    )
    declared = len(raw)
    _require(type(declared) is int and 0 <= declared <= MAX_HISTORY_RECORDS)
    items: list[_T] = []
    it = iter(raw)
    for _ in range(declared):
        try:
            rec = next(it)
        except StopIteration:
            raise proof.Refused(_REFUSED) from None
        _require(type(rec) is record_type)
        items.append(rec)
    try:
        next(it)
    except StopIteration:
        pass
    else:
        raise proof.Refused(_REFUSED)
    _require(len(items) == declared and len(raw) == declared)
    return tuple(items)


def _valid_zone(zone: object) -> bool:
    if type(zone) is not str or "-" not in zone:
        return False
    region = zone.rsplit("-", 1)[0]
    return region in gate.REGIONS and bool(re.fullmatch(re.escape(region) + r"-[a-z]\Z", zone))


def _valid_zones(zones: object) -> bool:
    return (
        type(zones) is tuple
        and bool(zones)
        and len(set(zones)) == len(zones)
        and all(_valid_zone(z) for z in zones)
    )


def _valid_regions(regions: object) -> bool:
    return (
        type(regions) is tuple
        and bool(regions)
        and len(set(regions)) == len(regions)
        and all(type(r) is str and r in gate.REGIONS for r in regions)
    )


class ProtectedHost:
    """Concrete ProtectedHostAdapter for one isolated synchronous protected release."""

    def __init__(
        self,
        *,
        control: ControlCollaborator,
        audit: AuditCollaborator,
        boot: BootCollaborator,
        transport: dispatch_mod.ComputeTransport,
    ) -> None:
        try:
            collaborators = (control, audit, boot, transport)
            _require(
                not any(isinstance(c, type) for c in collaborators)
                and len({id(c) for c in collaborators}) == 4
                and _has_methods(control, _CONTROL_METHODS)
                and _has_methods(audit, _AUDIT_METHODS)
                and _has_methods(boot, _BOOT_METHODS)
                and _has_methods(transport, _TRANSPORT_METHODS)
                and _valid_reconcile_signature(boot.reconcile_forward)
            )
        except Exception:
            raise proof.Refused(_REFUSED) from None

        self._control = control
        self._audit = audit
        self._boot = boot
        self._transport = transport
        self._owner_thread = threading.current_thread()
        self._lock = threading.Lock()
        self._poisoned = False
        self._in_critical = False
        self._armed: dispatch_mod.ProtectedDispatcher | None = None
        self._dispatch_count = 0
        self._accepted: list[dispatch_mod.AcceptedOperation] = []
        self._accepted_op_ids: set[str] = set()
        self._latest_ops: tuple[dispatch_mod.AcceptedOperation, ...] = ()
        self._seen_prefixes: set[str] = set()
        self._seen_digests: set[str] = set()
        self._seen_nonces: set[str] = set()
        self._seen_holds: set[str] = set()

    def __repr__(self) -> str:
        return "<ProtectedHost>"

    @property
    def poisoned(self) -> bool:
        with self._lock:
            return self._poisoned

    @property
    def armed(self) -> bool:
        with self._lock:
            return self._armed is not None

    @property
    def accepted_operations(self) -> tuple[dispatch_mod.AcceptedOperation, ...]:
        with self._lock:
            return tuple(self._accepted)

    def _poison(self) -> None:
        with self._lock:
            self._poisoned = True
            self._armed = None

    def _check_ready(self, *, allow_critical: bool = False) -> None:
        with self._lock:
            if (
                threading.current_thread() is not self._owner_thread
                or self._poisoned
                or (not allow_critical and self._in_critical)
            ):
                raise proof.Refused(_REFUSED)

    def _check_deadline(self, deadline: object) -> float:
        _require(dispatch_mod._exact_finite(deadline) and deadline > 0)
        now = dispatch_mod.time.monotonic()
        _require(dispatch_mod._exact_finite(now) and now >= 0 and now < deadline)
        return float(deadline)

    def _dispatch_check_control(self, scope: admission.Reserved, deadline: float) -> bool:
        with self._lock:
            if self._poisoned or threading.current_thread() is not self._owner_thread:
                return False
        if type(scope) is not admission.Reserved:
            return False
        bound = self._check_deadline(deadline)
        ok = self._control.check_control(scope, bound)
        if threading.current_thread() is not self._owner_thread:
            return False
        self._check_deadline(bound)
        return ok is True

    def _record_partial_ops(self, ops: object) -> None:
        if type(ops) is not tuple:
            return
        with self._lock:
            for op in ops:
                if (
                    type(op) is dispatch_mod.AcceptedOperation
                    and op.operation_id not in self._accepted_op_ids
                    and len(self._accepted) < MAX_ACCEPTED_OPERATIONS
                ):
                    self._accepted.append(op)
                    self._accepted_op_ids.add(op.operation_id)

    def request_boot_hold(
        self, request: hold_mod.HoldRequest, deadline: float
    ) -> hold_mod.HoldReceipt:
        self._check_ready()
        try:
            _require(type(request) is hold_mod.HoldRequest)
            bound = self._check_deadline(deadline)
        except Exception:
            raise proof.Refused(_REFUSED) from None
        try:
            receipt = self._boot.request_boot_hold(request, bound)
            _require(
                threading.current_thread() is self._owner_thread
                and type(receipt) is hold_mod.HoldReceipt
            )
            self._check_deadline(bound)
            return receipt
        except Exception:
            self._poison()
            raise proof.Refused(_REFUSED) from None

    def check_boot_hold(
        self, request: hold_mod.HoldLiveRequest, deadline: float
    ) -> hold_mod.HoldLiveReceipt:
        self._check_ready(allow_critical=True)
        try:
            _require(type(request) is hold_mod.HoldLiveRequest)
            bound = self._check_deadline(deadline)
            receipt = self._boot.check_boot_hold(request, bound)
            _require(
                threading.current_thread() is self._owner_thread
                and type(receipt) is hold_mod.HoldLiveReceipt
            )
            self._check_deadline(bound)
            return receipt
        except Exception:
            raise proof.Refused(_REFUSED) from None

    def reconcile_forward(
        self, decision_id: str, deadline: float
    ) -> hold_mod.PredecessorEvidence:
        self._check_ready()
        try:
            _require(
                type(decision_id) is str
                and bool(hold_mod._DECISION_ID.fullmatch(decision_id))
            )
            bound = self._check_deadline(deadline)
        except Exception:
            raise proof.Refused(_REFUSED) from None
        try:
            committed = self._boot.reconcile_forward(decision_id, bound)
            _require(
                threading.current_thread() is self._owner_thread
                and type(committed) is hold_mod.PredecessorEvidence
            )
            hold_mod.validate_predecessor(committed)
            self._check_deadline(bound)
            return committed
        except Exception:
            self._poison()
            raise proof.Refused(_REFUSED) from None

    def reserve_action(self, expected: admission.Reserved, deadline: float) -> bool:
        self._check_ready()
        try:
            _require(type(expected) is admission.Reserved)
            bound = self._check_deadline(deadline)
        except Exception:
            raise proof.Refused(_REFUSED) from None
        try:
            ok = self._control.reserve_action(expected, bound)
            _require(
                threading.current_thread() is self._owner_thread
                and type(ok) is bool
            )
            self._check_deadline(bound)
            return ok
        except Exception:
            self._poison()
            raise proof.Refused(_REFUSED) from None

    def read_reserved(self, deadline: float) -> admission.Reserved:
        self._check_ready(allow_critical=True)
        try:
            bound = self._check_deadline(deadline)
            reserved = self._control.read_reserved(bound)
            _require(
                threading.current_thread() is self._owner_thread
                and type(reserved) is admission.Reserved
            )
            self._check_deadline(bound)
            return reserved
        except Exception:
            raise proof.Refused(_REFUSED) from None

    def check_control(
        self, scope: admission.Reserved | interlock.ReleasePlan, deadline: float
    ) -> bool:
        self._check_ready(allow_critical=True)
        try:
            _require(type(scope) in (admission.Reserved, interlock.ReleasePlan))
            bound = self._check_deadline(deadline)
            ok = self._control.check_control(scope, bound)
            _require(
                threading.current_thread() is self._owner_thread
                and type(ok) is bool
            )
            self._check_deadline(bound)
            return ok
        except Exception:
            raise proof.Refused(_REFUSED) from None

    def retain_audit_prefix(
        self,
        decision: admission.Admission,
        digest: str,
        prefix: str,
        deadline: float,
    ) -> str:
        with self._lock:
            if (
                threading.current_thread() is not self._owner_thread
                or self._poisoned
                or self._in_critical
                or self._armed is not None
                or self._dispatch_count >= MAX_DISPATCHES
            ):
                raise proof.Refused(_REFUSED)
            self._in_critical = True

        try:
            try:
                _require(
                    hold_mod._nonzero_hex(prefix, hold_mod._HEX64)
                    and hold_mod._nonzero_hex(digest, hold_mod._HEX64)
                )
                bound = self._check_deadline(deadline)
                snap, computed, _, _, _ = dispatch_mod._validate_decision(decision, digest)
                mono = dispatch_mod.time.monotonic()
                wall = dispatch_mod.time.time()
                _require(
                    dispatch_mod._exact_finite(mono) and mono >= 0
                    and dispatch_mod._exact_finite(wall) and wall > 0
                    and wall < snap.expires_at
                    and 0 < snap.deadline - mono <= gate.GATE_SECONDS + 1e-6
                )
                with self._lock:
                    _require(
                        prefix not in self._seen_prefixes
                        and computed not in self._seen_digests
                        and snap.evidence.nonce_sha256 not in self._seen_nonces
                        and snap.hold.hold.receipt_sha256 not in self._seen_holds
                        and len(self._accepted) + len(snap.hold.hold.affected_regions) <= MAX_ACCEPTED_OPERATIONS
                    )
            except Exception:
                raise proof.Refused(_REFUSED) from None

            try:
                pinned = self._audit.retain_audit_prefix(deepcopy(snap), computed, prefix, bound)
                _require(
                    threading.current_thread() is self._owner_thread
                    and type(pinned) is str
                    and pinned == prefix
                )
                self._check_deadline(bound)
                dispatcher = dispatch_mod.ProtectedDispatcher(
                    snap,
                    computed,
                    self._transport,
                    self._dispatch_check_control,
                )
                with self._lock:
                    _require(not self._poisoned and self._armed is None)
                    self._seen_prefixes.add(prefix)
                    self._seen_digests.add(computed)
                    self._seen_nonces.add(snap.evidence.nonce_sha256)
                    self._seen_holds.add(snap.hold.hold.receipt_sha256)
                    self._armed = dispatcher
                return pinned
            except Exception:
                self._poison()
                raise proof.Refused(_REFUSED) from None
        finally:
            with self._lock:
                self._in_critical = False

    def dispatch_replacement(
        self,
        scope: interlock.MutationScope,
        preflight: Callable[[], None],
        deadline: float,
    ) -> bool:
        with self._lock:
            if self._in_critical or self._poisoned:
                raise proof.Refused(_REFUSED)
            dispatcher = self._armed
            self._armed = None
            if dispatcher is None or threading.current_thread() is not self._owner_thread:
                raise proof.Refused(_REFUSED)
            self._in_critical = True

        try:
            try:
                _require(type(scope) is interlock.MutationScope and callable(preflight))
                bound = self._check_deadline(deadline)
            except Exception:
                raise proof.Refused(_REFUSED) from None

            try:
                ok = dispatcher.dispatch_replacement(scope, preflight, bound)
            except proof.Refused:
                raise proof.Refused(_REFUSED) from None
            except Exception:
                self._record_partial_ops(dispatcher.accepted_operations)
                self._poison()
                raise proof.Refused(_REFUSED) from None
            except BaseException:
                self._record_partial_ops(dispatcher.accepted_operations)
                self._poison()
                raise

            try:
                _require(ok is True and threading.current_thread() is self._owner_thread)
                self._check_deadline(bound)
                ops = dispatcher.accepted_operations
                expected_regions = {r for r, _ in scope.region_targets}
                _require(
                    type(ops) is tuple
                    and len(ops) == len(scope.region_targets)
                    and all(type(op) is dispatch_mod.AcceptedOperation for op in ops)
                    and {op.region for op in ops} == expected_regions
                    and len({op.operation_id for op in ops}) == len(ops)
                )
                with self._lock:
                    _require(
                        not self._poisoned
                        and self._dispatch_count < MAX_DISPATCHES
                        and len(self._accepted) + len(ops) <= MAX_ACCEPTED_OPERATIONS
                        and all(op.operation_id not in self._accepted_op_ids for op in ops)
                    )
                    self._dispatch_count += 1
                    self._accepted.extend(ops)
                    self._accepted_op_ids.update(op.operation_id for op in ops)
                    self._latest_ops = ops
                return True
            except Exception:
                self._record_partial_ops(dispatcher.accepted_operations)
                self._poison()
                raise proof.Refused(_REFUSED) from None
        finally:
            with self._lock:
                self._in_critical = False

    def fetch_audit_receipt(
        self,
        submitted: action.Submitted,
        raw_audit: bytes,
        deadline: float,
    ) -> interlock.AuditReceipt:
        self._check_ready()
        try:
            _require(
                type(submitted) is action.Submitted
                and type(raw_audit) is bytes
                and 0 < len(raw_audit) <= journal._LIMIT
            )
            bound = self._check_deadline(deadline)
        except Exception:
            raise proof.Refused(_REFUSED) from None
        try:
            receipt = self._audit.fetch_audit_receipt(submitted, raw_audit, bound)
            _require(
                threading.current_thread() is self._owner_thread
                and type(receipt) is interlock.AuditReceipt
                and type(receipt.raw) is bytes
                and type(receipt.signature) is bytes
                and type(receipt.sha256) is str
            )
            self._check_deadline(bound)
            return receipt
        except Exception:
            self._poison()
            raise proof.Refused(_REFUSED) from None

    def read_deletions(
        self, since_wall: float, zones: tuple[str, ...], deadline: float
    ) -> tuple[interlock.DeletionRecord, ...]:
        self._check_ready()
        try:
            _require(
                dispatch_mod._exact_finite(since_wall)
                and since_wall >= 0
                and _valid_zones(zones)
            )
            bound = self._check_deadline(deadline)
            raw = self._control.read_deletions(float(since_wall), zones, bound)
            _require(threading.current_thread() is self._owner_thread)
            self._check_deadline(bound)
            records = _materialize_history(raw, interlock.DeletionRecord)
            _require(threading.current_thread() is self._owner_thread)
            self._check_deadline(bound)
            return records
        except Exception:
            raise proof.Refused(_REFUSED) from None

    def read_template_changes(
        self, since_wall: float, regions: tuple[str, ...], deadline: float
    ) -> tuple[interlock.TemplateChangeRecord, ...]:
        self._check_ready()
        try:
            _require(
                dispatch_mod._exact_finite(since_wall)
                and since_wall >= 0
                and _valid_regions(regions)
            )
            bound = self._check_deadline(deadline)
            with self._lock:
                latest = self._latest_ops
            requested = set(regions)
            _require(all(op.region in requested for op in latest))
            raw = self._control.read_template_changes(float(since_wall), regions, bound)
            _require(threading.current_thread() is self._owner_thread)
            self._check_deadline(bound)
            records = _materialize_history(raw, interlock.TemplateChangeRecord)
            for op in latest:
                matches = [
                    rec
                    for rec in records
                    if type(rec.operation_id) is str and rec.operation_id == op.operation_id
                ]
                _require(len(matches) == 1)
                rec = matches[0]
                _require(
                    type(rec.region) is str
                    and rec.region == op.region
                    and type(rec.template) is str
                    and rec.template == op.template
                    and type(rec.status) is str
                    and rec.status == "DONE"
                    and rec.error is None
                    and dispatch_mod._exact_finite(rec.inserted_at)
                )
            _require(threading.current_thread() is self._owner_thread)
            self._check_deadline(bound)
            return records
        except Exception:
            raise proof.Refused(_REFUSED) from None

    def check_final_reservation(self, plan: interlock.ReleasePlan, deadline: float) -> bool:
        self._check_ready(allow_critical=True)
        try:
            _require(type(plan) is interlock.ReleasePlan)
            bound = self._check_deadline(deadline)
            ok = self._control.check_final_reservation(plan, bound)
            _require(
                threading.current_thread() is self._owner_thread
                and type(ok) is bool
            )
            self._check_deadline(bound)
            return ok
        except Exception:
            raise proof.Refused(_REFUSED) from None

    def retain_final_coverage(self, coverage: final.Coverage, deadline: float) -> bool:
        self._check_ready()
        try:
            _require(type(coverage) is final.Coverage)
            bound = self._check_deadline(deadline)
        except Exception:
            raise proof.Refused(_REFUSED) from None
        try:
            ok = self._audit.retain_final_coverage(coverage, bound)
            _require(
                threading.current_thread() is self._owner_thread
                and type(ok) is bool
            )
            self._check_deadline(bound)
            return ok
        except Exception:
            self._poison()
            raise proof.Refused(_REFUSED) from None

    def narrow_custody_list(
        self,
        scope: interlock.NarrowScope,
        preflight: Callable[[], None],
        deadline: float,
    ) -> bool:
        with self._lock:
            if (
                threading.current_thread() is not self._owner_thread
                or self._poisoned
                or self._in_critical
            ):
                raise proof.Refused(_REFUSED)
            self._in_critical = True

        preflight_lock = threading.Lock()
        preflight_open = True
        preflight_called = 0
        preflight_ok = False
        preflight_failed = False
        preflight_invalid = False
        preflight_exc: BaseException | None = None
        try:
            try:
                _require(type(scope) is interlock.NarrowScope and callable(preflight))
                bound = self._check_deadline(deadline)
            except Exception:
                raise proof.Refused(_REFUSED) from None

            def guarded_preflight() -> None:
                nonlocal preflight_called, preflight_ok, preflight_failed, preflight_invalid, preflight_exc
                with self._lock:
                    host_poisoned = self._poisoned
                with preflight_lock:
                    if (
                        not preflight_open
                        or host_poisoned
                        or threading.current_thread() is not self._owner_thread
                        or preflight_called != 0
                        or preflight_invalid
                        or preflight_failed
                        or preflight_ok
                    ):
                        preflight_invalid = True
                        preflight_ok = False
                        raise proof.Refused(_REFUSED)
                    preflight_called = 1

                try:
                    result = preflight()
                except BaseException as exc:
                    with preflight_lock:
                        preflight_failed = True
                        preflight_ok = False
                        preflight_exc = exc
                    raise

                with self._lock:
                    host_poisoned = self._poisoned
                with preflight_lock:
                    if (
                        not preflight_open
                        or host_poisoned
                        or threading.current_thread() is not self._owner_thread
                        or preflight_invalid
                        or preflight_failed
                        or preflight_called != 1
                        or result is not None
                    ):
                        preflight_invalid = True
                        preflight_ok = False
                        raise proof.Refused(_REFUSED)
                    preflight_ok = True

            try:
                try:
                    ok = self._control.narrow_custody_list(scope, guarded_preflight, bound)
                finally:
                    with preflight_lock:
                        preflight_open = False
            except Exception as exc:
                with preflight_lock:
                    clean_failure = (
                        preflight_called == 1
                        and preflight_failed
                        and not preflight_ok
                        and not preflight_invalid
                        and exc is preflight_exc
                    )
                if not clean_failure:
                    self._poison()
                raise proof.Refused(_REFUSED) from None
            except BaseException as exc:
                with preflight_lock:
                    clean_failure = (
                        preflight_called == 1
                        and preflight_failed
                        and not preflight_ok
                        and not preflight_invalid
                        and exc is preflight_exc
                    )
                if not clean_failure:
                    self._poison()
                raise

            with preflight_lock:
                called = preflight_called
                pf_ok = preflight_ok
                pf_failed = preflight_failed
                pf_invalid = preflight_invalid

            if called == 0 and not pf_ok and not pf_failed and not pf_invalid and ok is False:
                try:
                    with self._lock:
                        host_poisoned = self._poisoned
                    _require(not host_poisoned and threading.current_thread() is self._owner_thread)
                    self._check_deadline(bound)
                    return False
                except Exception:
                    raise proof.Refused(_REFUSED) from None

            try:
                with self._lock:
                    host_poisoned = self._poisoned
                _require(
                    called == 1
                    and pf_ok
                    and not pf_failed
                    and not pf_invalid
                    and not host_poisoned
                    and ok is True
                    and threading.current_thread() is self._owner_thread
                )
                self._check_deadline(bound)
                return True
            except Exception:
                self._poison()
                raise proof.Refused(_REFUSED) from None
        finally:
            with preflight_lock:
                preflight_open = False
            with self._lock:
                self._in_critical = False
