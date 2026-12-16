"""One-shot protected GCP regional MIG template switch dispatcher.

Implements the concrete synchronous replacement handoff for a trusted,
authenticated host implementing deployment_interlock.ProtectedHostAdapter
for forward waves and single-region recoveries.

Assumptions and boundaries:
- Trusted construction: ProtectedDispatcher is constructed inside the host
  solely from a verified protected admission.Admission and exact digest
  captured at successful retain_audit_prefix. This module does not duplicate
  cryptographic signature verification; it strictly validates the untrusted
  interlock.MutationScope against that retained decision and action._digest.
- Single use, same thread: Consumed atomically on first dispatch_replacement
  (including refusal, error, or concurrent access) and executed synchronously
  on the constructing thread with no queues or retries.
- Narrow scope: Issues only POST setInstanceTemplate for approved regional
  managed instance groups derived from repository constants. Performs no CLI
  handling, network clients, logging, credentials, metadata writes, resizing,
  update-policy changes, custody narrowing, or permission release.
- Submission vs. settlement: A validated 200 Operation reply (PENDING, RUNNING,
  or DONE) confirms API submission acceptance only; completed settlement
  remains owned by deployment_interlock.confirm_completion and reconciled
  operation history.

Trusted transport and host obligations:
- Group readiness: Each target MIG is already verified stable with the required
  proactive update policy and no prior policy change or broad action.
- Pinned authenticated transport: transport.request performs one authenticated
  HTTPS call to https://compute.googleapis.com using the exact method, relative
  path, and JSON body, obeying the per-request seconds timeout and limit byte
  bound, with no redirects, automatic retries, ambient proxies, or logging.
- Per-request finish cutoff: Each send pins monotonic and wall finish cutoffs
  from MAX_REQUEST_SECONDS, remaining caller/decision monotonic deadline, and
  decision wall expiry, and enforces them with non-regression checks at
  transport return and after reply parsing. Any overrun, clock regression, or
  expiry after a send starts fails closed with action.Uncertain without
  starting further sends or accepting the late reply.
- Atomic control and fencing: The host holds exclusive release/lifecycle
  control and enforces request checks and local fencing atomically at send.
  On refusal, control loss, or ambiguity (including partial wave failure), the
  host never retries, resumes, clears holds, releases locks, or narrows.
"""
from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
import json
import math
import re
import threading
import time
from typing import Protocol
import uuid

from tools import deployment_interlock as interlock
from tools import release_custody as release
from tools import release_possession as gate
from tools import replacement_action as action
from tools import replacement_admission as admission
from tools import replacement_final as final
from tools import replacement_hold as hold_mod
from tools import replacement_journal as journal
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof


MAX_RESPONSE_BYTES = 256 * 1024
MAX_REQUEST_SECONDS = gate.READ_SECONDS

_REFUSED = "replacement dispatch refused"
_UNCERTAIN = "replacement dispatch unconfirmed"
_ACCEPTED_STATUSES = frozenset(("PENDING", "RUNNING", "DONE"))
_ERROR_FIELDS = ("error", "errors", "httpErrorStatusCode", "httpErrorMessage")
_CANONICAL_ORIGINS = ("https://www.googleapis.com", "https://compute.googleapis.com")
_PROJECT_RE = re.compile(r"\A[a-z][a-z0-9-]{4,28}[a-z0-9]\Z")
_MIG_NAME_RE = re.compile(r"\Aquill-enclave-mig-[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_VM_NAME_RE = re.compile(r"\Aquill-enclave-mig-[a-z0-9-]*[a-z0-9]\Z")
_OP_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_UUID4_RE = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")


class ComputeTransport(Protocol):
    """Narrow trusted transport for one bounded regional Compute Engine POST."""

    def request(
        self,
        method: str,
        path: str,
        body: bytes,
        seconds: float,
        limit: int,
    ) -> tuple[int, bytes]: ...


@dataclass(frozen=True, repr=False)
class AcceptedOperation:
    """Informational record of one accepted setInstanceTemplate API submission.

    Distinguishes accepted API submission from completed rollout settlement.
    """

    region: str
    group: str
    template: str
    request_id: str
    operation_id: str
    status: str


@dataclass(frozen=True, repr=False)
class _PreparedRequest:
    region: str
    group: str
    template: str
    request_id: str
    region_path: str
    manager_path: str
    post_path: str
    body: bytes


def _require(condition: object) -> None:
    if not condition:
        raise proof.Refused(_REFUSED)


def _exact_int(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _exact_finite(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _nonzero_hex(value: object, pattern: re.Pattern[str]) -> bool:
    return type(value) is str and bool(pattern.fullmatch(value)) and any(ch != "0" for ch in value)


def _numeric_id(value: object) -> bool:
    return type(value) is str and metadata._numeric(value)


def _str_tuples_equal(actual: object, expected: tuple[tuple[str, ...], ...], width: int) -> bool:
    return (
        type(actual) is tuple
        and len(actual) == len(expected)
        and all(
            type(row) is tuple and len(row) == width and all(type(x) is str for x in row) and row == exp
            for row, exp in zip(actual, expected)
        )
    )


def _validate_decision(
    decision: admission.Admission,
    digest: str,
) -> tuple[admission.Admission, str, str, dict[str, str], interlock.MutationScope]:
    _require(
        type(decision) is admission.Admission
        and type(decision.reserved) is admission.Reserved
        and type(decision.reserved.action) is journal.Action
        and type(decision.reserved.transition) is final.Transition
        and type(decision.evidence) is proof.Evidence
        and type(decision.hold) is hold_mod.HoldBinding
        and type(decision.hold.hold) is hold_mod.VerifiedHold
        and _nonzero_hex(digest, hold_mod._HEX64)
    )
    snap = deepcopy(decision)
    computed = action._digest(snap)
    _require(type(computed) is str and computed == digest)

    plan, act, trans = snap.reserved, snap.reserved.action, snap.reserved.transition
    ev, binding, vhold = snap.evidence, snap.hold, snap.hold.hold
    project = release.PROJECT
    _require(
        _exact_int(act.run, 1, hold_mod.MAX_SAFE_INT)
        and type(trans.run) is int and trans.run == act.run
        and _exact_int(act.attempt, 1, hold_mod.MAX_SAFE_INT)
        and type(trans.attempt) is int and trans.attempt == act.attempt
        and _exact_int(act.ordinal, 1, hold_mod.MAX_SAFE_INT)
        and _nonzero_hex(act.source, hold_mod._HEX40)
        and type(trans.source) is str and trans.source == act.source
        and _nonzero_hex(act.reservation_sha256, hold_mod._HEX64)
        and _nonzero_hex(act.plan_sha256, hold_mod._HEX64)
        and type(trans.incoming) is str and bool(release.DIGEST.fullmatch(trans.incoming))
        and type(plan.replacing) is frozenset
        and type(trans.initial_epochs) is frozenset
        and all(type(e) is str and bool(hold_mod._HEX32.fullmatch(e)) for e in trans.initial_epochs)
        and type(act.name) is str and bool(act.name)
        and type(ev.action) is str and ev.action == act.name
        and _nonzero_hex(ev.nonce_sha256, hold_mod._HEX64)
        and _nonzero_hex(ev.custody_list_sha256, hold_mod._HEX64)
        and _nonzero_hex(vhold.receipt_sha256, hold_mod._HEX64)
        and _exact_int(vhold.generation, 1, hold_mod.MAX_GENERATION)
        and type(vhold.transition_sha256) is str
        and vhold.transition_sha256 == hold_mod.transition_digest(plan)
        and type(project) is str and bool(_PROJECT_RE.fullmatch(project))
    )

    all_regions = set(gate.REGIONS)
    _require(bool(all_regions))
    groups: dict[str, str] = {}
    for reg, grp in gate.REGIONS.items():
        _require(type(reg) is str and type(grp) is str and len(grp) <= 63 and bool(_MIG_NAME_RE.fullmatch(grp)))
        groups[reg] = grp
    _require(all(type(r) is str and r in all_regions for r in plan.replacing))

    _require(type(trans.targets) is tuple and len(trans.targets) == len(all_regions))
    target_map: dict[str, str] = {}
    known_tpls: set[str] = set()
    for row in trans.targets:
        _require(type(row) is tuple and len(row) == 2)
        region, tpl = row
        _require(type(region) is str and region in all_regions and region not in target_map and type(tpl) is str)
        known_tpls.add(admission._template(tpl))
        target_map[region] = tpl

    _require(type(plan.restoration) is tuple and len(plan.restoration) == len(all_regions))
    restoration_map: dict[str, str] = {}
    for row in plan.restoration:
        _require(type(row) is tuple and len(row) == 3)
        region, tpl, img = row
        _require(
            type(region) is str and region in all_regions and region not in restoration_map
            and type(tpl) is str and type(img) is str and bool(release.DIGEST.fullmatch(img))
            and tpl != target_map[region]
        )
        known_tpls.add(admission._template(tpl))
        restoration_map[region] = tpl

    _require(type(plan.extra_templates) is tuple)
    seen_extra: set[str] = set()
    for row in plan.extra_templates:
        _require(type(row) is tuple and len(row) == 2)
        tpl, img = row
        _require(type(tpl) is str and type(img) is str and bool(release.DIGEST.fullmatch(img)))
        tpl_name = admission._template(tpl)
        _require(tpl_name not in seen_extra and tpl_name not in known_tpls)
        seen_extra.add(tpl_name)

    if act.name in final.FORWARD:
        raw_regions = gate.ACTIONS.get(act.name)
        _require(type(raw_regions) is tuple and bool(raw_regions))
        dest_map = target_map
    elif act.name == gate.PRIMARY_RECOVERY:
        raw_regions = ("us-central1",)
        dest_map = restoration_map
    elif act.name.startswith("recovery:"):
        rec_region = act.name.removeprefix("recovery:")
        _require(rec_region in all_regions)
        raw_regions = (rec_region,)
        dest_map = restoration_map
    else:
        raise proof.Refused(_REFUSED)

    expected_regions = tuple(sorted(raw_regions))
    _require(
        len(expected_regions) == len(set(raw_regions))
        and all(type(r) is str and r in all_regions for r in expected_regions)
        and plan.replacing.isdisjoint(expected_regions)
    )
    expected_region_targets = tuple((r, dest_map[r]) for r in expected_regions)
    _require(
        _str_tuples_equal(ev.kept_templates, expected_region_targets, 2)
        and type(vhold.affected_regions) is tuple
        and len(vhold.affected_regions) == len(expected_regions)
        and all(type(r) is str and r == er for r, er in zip(vhold.affected_regions, expected_regions))
    )

    _require(type(binding.proof_boots) is tuple and 0 < len(binding.proof_boots) <= gate.MAX_INSTANCES)
    proof_boot_map: dict[str, str] = {}
    seen_proof_boots: set[str] = set()
    for row in binding.proof_boots:
        _require(type(row) is tuple and len(row) == 2)
        key, boot_id = row
        _require(
            type(key) is str and key not in proof_boot_map
            and _nonzero_hex(boot_id, hold_mod._HEX32) and boot_id not in seen_proof_boots
        )
        proof_boot_map[key] = boot_id
        seen_proof_boots.add(boot_id)

    _require(
        type(act.targets) is tuple and 0 < len(act.targets) <= gate.MAX_INSTANCES
        and type(vhold.outgoing_boots) is tuple and len(vhold.outgoing_boots) == len(act.targets)
        and type(ev.outgoing) is tuple and len(ev.outgoing) == len(act.targets)
    )
    seen_ids: set[str] = set()
    seen_names: set[tuple[str, str]] = set()
    seen_boots: set[str] = set()
    seen_keys: set[str] = set()
    seen_regions: set[str] = set()
    outgoing: list[tuple[str, str, str]] = []
    outgoing_boots: list[tuple[str, str, str, str]] = []
    keys: list[str] = []
    for t_row, b_row, ev_key in zip(act.targets, vhold.outgoing_boots, ev.outgoing):
        _require(
            type(t_row) is tuple and len(t_row) == 4 and type(t_row[3]) is bool
            and type(b_row) is tuple and len(b_row) == 5
            and all(type(x) is str for x in t_row[:3])
            and all(type(x) is str for x in b_row)
            and type(ev_key) is str
        )
        zone, name, inst_id, _ = t_row
        bz, bn, bi, boot_id, img = b_row
        _require((zone, name, inst_id) == (bz, bn, bi) and "-" in zone)
        region = zone.rsplit("-", 1)[0]
        _require(
            region in expected_regions
            and bool(re.fullmatch(re.escape(region) + r"-[a-z]\Z", zone))
            and len(name) <= 63 and bool(_VM_NAME_RE.fullmatch(name))
            and _numeric_id(inst_id)
            and _nonzero_hex(boot_id, hold_mod._HEX32)
            and bool(release.DIGEST.fullmatch(img))
        )
        key = f"{zone}/{inst_id}"
        _require(
            ev_key == key and proof_boot_map.get(key) == boot_id
            and inst_id not in seen_ids and (zone, name) not in seen_names
            and boot_id not in seen_boots and key not in seen_keys
        )
        seen_ids.add(inst_id)
        seen_names.add((zone, name))
        seen_boots.add(boot_id)
        seen_keys.add(key)
        seen_regions.add(region)
        keys.append(key)
        outgoing.append((zone, name, inst_id))
        outgoing_boots.append((zone, name, inst_id, boot_id))
    _require(keys == sorted(keys) and seen_regions == set(expected_regions))

    _require(
        _exact_int(snap.issued_at, 1, hold_mod.MAX_SAFE_INT)
        and _exact_int(snap.expires_at, 1, hold_mod.MAX_SAFE_INT)
        and snap.issued_at < snap.expires_at
        and _exact_finite(snap.deadline) and snap.deadline > 0
    )

    expected_scope = interlock.MutationScope(
        run=act.run,
        attempt=act.attempt,
        source=act.source,
        reservation_sha256=act.reservation_sha256,
        ordinal=act.ordinal,
        action=act.name,
        region_targets=expected_region_targets,
        outgoing=tuple(outgoing),
        nonce_sha256=ev.nonce_sha256,
        decision_sha256=computed,
        hold_receipt_sha256=vhold.receipt_sha256,
        hold_generation=vhold.generation,
        outgoing_boots=tuple(outgoing_boots),
    )
    expected_groups = {r: groups[r] for r in expected_regions}
    return snap, computed, project, expected_groups, expected_scope


class ProtectedDispatcher:
    """Single-use synchronous dispatcher for one retained protected decision."""

    def __init__(
        self,
        decision: admission.Admission,
        digest: str,
        transport: ComputeTransport,
        check_control: Callable[[admission.Reserved, float], bool],
    ) -> None:
        try:
            _require(callable(getattr(transport, "request", None)) and callable(check_control))
            snap, computed, project, groups, expected_scope = _validate_decision(decision, digest)
            mono, wall = time.monotonic(), time.time()
            _require(
                _exact_finite(mono) and mono >= 0
                and _exact_finite(wall) and wall > 0
                and wall < snap.expires_at
                and 0 < snap.deadline - mono <= gate.GATE_SECONDS + 1e-6
            )
        except Exception:
            raise proof.Refused(_REFUSED) from None

        self._decision = snap
        self._reserved = snap.reserved
        self._digest = computed
        self._project = project
        self._groups = groups
        self._expected_scope = expected_scope
        self._expires_at = snap.expires_at
        self._decision_deadline = float(snap.deadline)
        self._transport = transport
        self._check_control = check_control
        self._owner_thread = threading.current_thread()
        self._last_mono = float(mono)
        self._last_wall = float(wall)
        self._lock = threading.Lock()
        self._consumed = False
        self._accepted: list[AcceptedOperation] = []

    @property
    def consumed(self) -> bool:
        with self._lock:
            return self._consumed

    @property
    def accepted_operations(self) -> tuple[AcceptedOperation, ...]:
        with self._lock:
            return tuple(self._accepted)

    def _check_time(self, bound: float, wall_bound: float | None = None) -> float:
        mono, wall = time.monotonic(), time.time()
        _require(
            _exact_finite(mono) and mono >= self._last_mono
            and _exact_finite(wall) and wall > 0 and wall >= self._last_wall
            and wall < self._expires_at
            and (wall_bound is None or (_exact_finite(wall_bound) and wall < wall_bound))
        )
        remaining = bound - mono
        _require(_exact_finite(remaining) and 0 < remaining <= gate.GATE_SECONDS + 1e-6)
        self._last_mono = float(mono)
        self._last_wall = float(wall)
        return float(remaining)

    def _verify_scope(self, scope: object) -> None:
        exp = self._expected_scope
        _require(
            type(scope) is interlock.MutationScope
            and type(scope.run) is int and scope.run == exp.run
            and type(scope.attempt) is int and scope.attempt == exp.attempt
            and type(scope.source) is str and scope.source == exp.source
            and type(scope.reservation_sha256) is str and scope.reservation_sha256 == exp.reservation_sha256
            and type(scope.ordinal) is int and scope.ordinal == exp.ordinal
            and type(scope.action) is str and scope.action == exp.action
            and type(scope.nonce_sha256) is str and scope.nonce_sha256 == exp.nonce_sha256
            and type(scope.decision_sha256) is str and scope.decision_sha256 == exp.decision_sha256
            and type(scope.hold_receipt_sha256) is str and scope.hold_receipt_sha256 == exp.hold_receipt_sha256
            and type(scope.hold_generation) is int and scope.hold_generation == exp.hold_generation
            and _str_tuples_equal(scope.region_targets, exp.region_targets, 2)
            and _str_tuples_equal(scope.outgoing, exp.outgoing, 3)
            and _str_tuples_equal(scope.outgoing_boots, exp.outgoing_boots, 4)
            and action._digest(self._decision) == self._digest
        )

    def _prepare_requests(self) -> tuple[_PreparedRequest, ...]:
        _require(type(release.PROJECT) is str and release.PROJECT == self._project)
        prepared: list[_PreparedRequest] = []
        seen_req_ids: set[str] = set()
        for region, template in self._expected_scope.region_targets:
            group = gate.REGIONS.get(region)
            _require(type(group) is str and group == self._groups[region])
            admission._template(template)
            request_id = str(uuid.uuid4())
            _require(bool(_UUID4_RE.fullmatch(request_id)) and request_id not in seen_req_ids)
            seen_req_ids.add(request_id)
            region_path = f"/compute/v1/projects/{self._project}/regions/{region}"
            manager_path = f"{region_path}/instanceGroupManagers/{group}"
            post_path = f"{manager_path}/setInstanceTemplate?requestId={request_id}"
            body = json.dumps({"instanceTemplate": template}, allow_nan=False, separators=(",", ":")).encode("utf-8")
            _require(0 < len(body) <= MAX_RESPONSE_BYTES)
            prepared.append(
                _PreparedRequest(region, group, template, request_id, region_path, manager_path, post_path, body)
            )
        return tuple(prepared)

    def _verify_reply(self, req: _PreparedRequest, result: object, seen_op_ids: set[str]) -> AcceptedOperation:
        _require(type(result) is tuple and len(result) == 2)
        status_code, raw = result
        _require(
            type(status_code) is int and status_code == 200
            and type(raw) is bytes and 0 < len(raw) <= MAX_RESPONSE_BYTES
        )
        row = gate.check._loads_strict_object(
            raw, max_bytes=MAX_RESPONSE_BYTES, too_large_reason="response_too_large"
        )
        _require(type(row) is dict and not any(k in row for k in _ERROR_FIELDS))
        client_op, op_type = row.get("clientOperationId"), row.get("operationType")
        target_link, op_id, op_status = row.get("targetLink"), row.get("id"), row.get("status")
        _require(
            type(client_op) is str and client_op == req.request_id
            and type(op_type) is str and op_type == "setInstanceTemplate"
            and type(target_link) is str and metadata._matches(target_link, req.manager_path)
            and _numeric_id(op_id) and op_id not in seen_op_ids
            and type(op_status) is str and op_status in _ACCEPTED_STATUSES
        )
        if "kind" in row:
            _require(type(row["kind"]) is str and row["kind"] == "compute#operation")
        if "region" in row:
            _require(type(row["region"]) is str and metadata._matches(row["region"], req.region_path))
        if "zone" in row:
            _require(row["zone"] is None)
        if "progress" in row:
            _require(_exact_int(row["progress"], 0, 100) and (op_status != "DONE" or row["progress"] == 100))
        if "name" in row:
            _require(type(row["name"]) is str and bool(_OP_NAME_RE.fullmatch(row["name"])))
        if "selfLink" in row:
            self_link = row["selfLink"]
            _require(type(self_link) is str)
            if "name" in row:
                _require(metadata._matches(self_link, f"{req.region_path}/operations/{row['name']}"))
            else:
                _require(
                    any(
                        self_link.startswith(f"{origin}{req.region_path}/operations/")
                        and bool(_OP_NAME_RE.fullmatch(self_link[len(f"{origin}{req.region_path}/operations/"):]))
                        for origin in _CANONICAL_ORIGINS
                    )
                )
        seen_op_ids.add(op_id)
        return AcceptedOperation(req.region, req.group, req.template, req.request_id, op_id, op_status)

    def dispatch_replacement(
        self,
        scope: interlock.MutationScope,
        preflight: Callable[[], None],
        deadline: float,
    ) -> bool:
        """Validate scope, run preflight once, and send setInstanceTemplate POST(s)."""
        with self._lock:
            if self._consumed:
                raise proof.Refused(_REFUSED)
            self._consumed = True

        try:
            _require(
                threading.current_thread() is self._owner_thread
                and callable(preflight)
                and _exact_finite(deadline) and deadline > 0
            )
            bound = min(float(deadline), self._decision_deadline)
            self._check_time(bound)
            self._verify_scope(scope)
            prepared = self._prepare_requests()
            self._check_time(bound)
            preflight()
            _require(threading.current_thread() is self._owner_thread)
            self._check_time(bound)
        except Exception:
            raise proof.Refused(_REFUSED) from None

        any_sent = False
        seen_op_ids: set[str] = set()
        for req in prepared:
            try:
                _require(threading.current_thread() is self._owner_thread)
                self._check_time(bound)
                _require(self._check_control(self._reserved, bound) is True)
                remaining = self._check_time(bound)
                _require(_exact_finite(MAX_REQUEST_SECONDS) and MAX_REQUEST_SECONDS > 0)
                wall_remaining = float(self._expires_at - self._last_wall)
                seconds = min(float(MAX_REQUEST_SECONDS), remaining, wall_remaining)
                _require(_exact_finite(seconds) and 0 < seconds <= gate.GATE_SECONDS + 1e-6)
                req_mono_bound = min(bound, self._last_mono + seconds)
                req_wall_bound = min(float(self._expires_at), self._last_wall + seconds)
                _require(
                    _exact_finite(req_mono_bound) and self._last_mono < req_mono_bound
                    and _exact_finite(req_wall_bound) and self._last_wall < req_wall_bound
                )
            except Exception:
                if any_sent:
                    raise action.Uncertain(_UNCERTAIN) from None
                raise proof.Refused(_REFUSED) from None

            any_sent = True
            try:
                result = self._transport.request("POST", req.post_path, req.body, seconds, MAX_RESPONSE_BYTES)
                _require(threading.current_thread() is self._owner_thread)
                self._check_time(req_mono_bound, req_wall_bound)
                accepted = self._verify_reply(req, result, seen_op_ids)
                self._check_time(req_mono_bound, req_wall_bound)
            except Exception:
                raise action.Uncertain(_UNCERTAIN) from None

            with self._lock:
                self._accepted.append(accepted)

        try:
            self._check_time(bound)
            _require(len(self._accepted) == len(prepared))
        except Exception:
            raise action.Uncertain(_UNCERTAIN) from None
        return True
