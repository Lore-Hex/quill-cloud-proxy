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
- Narrow scope: Not a production controller. Performs bounded regional MIG
  reads (GET) and issues only POST setInstanceTemplate for stable, existing
  approved regional managed instance groups derived from repository constants,
  covering whole-group switches only and scoped to groups enforcing the
  repository deploy script's required readiness hold (minReadySec == 600).
  Mixed-version, unstable, or already-restored groups fail closed for
  independent reconciliation. Performs no CLI handling, network clients,
  logging, credentials, metadata writes, resizing, update-policy writes,
  workflow changes, custody narrowing, or permission release.
- Defense in depth, not atomic compare-and-set: Every target regional group is
  read and verified before preflight and read again immediately before each
  target's per-send control check, refusing drift between reads. Because API
  reads and setInstanceTemplate are not an atomic compare-and-set, the existing
  exclusive controller still owns fencing, effective update policy, independent
  lifecycle, and automatic repair coverage. Requiring autoHealingPolicies to be
  omitted or empty checks only optional application health-check autohealing
  and does not disable underlying platform repairs.
- Submission vs. settlement: A validated 200 Operation reply (PENDING, RUNNING,
  or DONE) confirms API submission acceptance only; completed settlement
  remains owned by deployment_interlock.confirm_completion and reconciled
  operation history.

Trusted transport and host obligations:
- Pinned authenticated reads: transport.read_group(request, seconds, limit)
  performs one uncached, no-retry, no-redirect, bounded authenticated HTTPS GET
  to https://compute.googleapis.com using ONLY request.path
  (/compute/beta/projects/{project}/regions/{region}/instanceGroupManagers/{group}),
  obeying the per-request seconds timeout and limit byte bound, with no ambient
  proxies or logging. Non-path fields on GroupReadRequest are immutable reviewed
  expectations for synthetic test transports only and must be ignored by live
  transports.
- Pinned authenticated writes: transport.request performs one authenticated
  HTTPS call to https://compute.googleapis.com using the exact method, relative
  path, and JSON body, obeying the per-request seconds timeout and limit byte
  bound, with no redirects, automatic retries, ambient proxies, or logging.
- Per-request finish cutoff: Each read and send pins monotonic and wall finish
  cutoffs from MAX_REQUEST_SECONDS, remaining caller/decision monotonic
  deadline, and decision wall expiry, and enforces them with non-regression
  checks at transport return and after reply parsing. Any overrun, clock
  regression, or expiry fails closed (proof.Refused before any send starts,
  action.Uncertain once any send has started) without starting further sends or
  accepting a late reply.
- Atomic control and fencing: The existing exclusive controller holds release
  and lifecycle ownership (fencing, effective policy, independent lifecycle,
  and automatic repair coverage) and enforces request checks and local fencing
  atomically at send. On refusal, control loss, or ambiguity (including partial
  wave failure), the host never retries, resumes, clears holds, releases locks,
  or narrows.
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
REQUIRED_MIN_READY_SEC = 600

_REFUSED = "replacement dispatch refused"
_UNCERTAIN = "replacement dispatch unconfirmed"
_ACCEPTED_STATUSES = frozenset(("PENDING", "RUNNING", "DONE"))
_ERROR_FIELDS = ("error", "errors", "httpErrorStatusCode", "httpErrorMessage")
_CANONICAL_ORIGINS = ("https://www.googleapis.com", "https://compute.googleapis.com")
_PROJECT_RE = re.compile(r"\A[a-z][a-z0-9-]{4,28}[a-z0-9]\Z")
_MIG_NAME_RE = re.compile(r"\Aquill-enclave-mig-[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_VM_NAME_RE = re.compile(r"\Aquill-enclave-mig-[a-z0-9-]*[a-z0-9]\Z")
_TEMPLATE_NAME_RE = re.compile(r"\A[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?\Z")
_OP_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_UUID4_RE = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")


@dataclass(frozen=True, repr=False)
class GroupReadRequest:
    """Immutable descriptor for one regional MIG read.

    Trusted transport obligation: perform one uncached, no-retry, no-redirect,
    bounded authenticated HTTPS GET to https://compute.googleapis.com using
    ONLY ``path``. Other fields carry immutable reviewed expectations solely so
    synthetic in-memory test transports can build valid responses without
    callbacks; a live transport must ignore them.
    """

    path: str
    region: str
    group: str
    expected_template: str
    expected_target_size: int


class ComputeTransport(Protocol):
    """Narrow trusted transport for bounded regional Compute Engine reads and POST."""

    def read_group(
        self,
        request: GroupReadRequest,
        seconds: float,
        limit: int,
    ) -> tuple[int, bytes]: ...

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
    dest_template_name: str
    expected_old_template_name: str
    request_id: str
    region_path: str
    manager_path: str
    post_path: str
    beta_region_path: str
    read_request: GroupReadRequest
    body: bytes


@dataclass(frozen=True, repr=False)
class _VerifiedGroupState:
    group_id: str
    update_policy: dict[str, object]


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


def _template_name(reference: object, project: str, *, allow_beta: bool) -> str:
    _require(type(reference) is str and type(project) is str and bool(_PROJECT_RE.fullmatch(project)))
    api_versions = ("v1", "beta") if allow_beta else ("v1",)
    for origin in _CANONICAL_ORIGINS:
        for api_ver in api_versions:
            prefix = f"{origin}/compute/{api_ver}/projects/{project}/global/instanceTemplates/"
            if reference.startswith(prefix):
                name = reference[len(prefix):]
                _require(bool(_TEMPLATE_NAME_RE.fullmatch(name)))
                return name
    raise proof.Refused(_REFUSED)


def _json_exact_equal(a: object, b: object) -> bool:
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(_json_exact_equal(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(_json_exact_equal(x, y) for x, y in zip(a, b))
    return a == b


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
        restore_name = admission._template(tpl)
        _require(restore_name != admission._template(target_map[region]))
        known_tpls.add(restore_name)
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
            _require(
                callable(getattr(transport, "request", None))
                and callable(getattr(transport, "read_group", None))
                and callable(check_control)
            )
            snap, computed, project, groups, expected_scope = _validate_decision(decision, digest)
            if expected_scope.action in final.FORWARD:
                expected_old_templates = {
                    r: tpl for r, tpl, _ in snap.reserved.restoration if r in groups
                }
            elif (
                expected_scope.action == gate.PRIMARY_RECOVERY
                or expected_scope.action.startswith("recovery:")
            ):
                expected_old_templates = {
                    r: tpl for r, tpl in snap.reserved.transition.targets if r in groups
                }
            else:
                raise proof.Refused(_REFUSED)
            _require(expected_old_templates.keys() == groups.keys())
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
        self._expected_old_templates = expected_old_templates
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

    def _call_window(self, bound: float) -> tuple[float, float, float]:
        _require(threading.current_thread() is self._owner_thread)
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
        return seconds, req_mono_bound, req_wall_bound

    def _prepare_requests(self) -> tuple[_PreparedRequest, ...]:
        _require(type(release.PROJECT) is str and release.PROJECT == self._project)
        _require(0 < len(self._expected_scope.outgoing) <= gate.MAX_INSTANCES)
        region_counts: dict[str, int] = {}
        for zone, _, _ in self._expected_scope.outgoing:
            reg = zone.rsplit("-", 1)[0]
            _require(reg in self._groups)
            region_counts[reg] = region_counts.get(reg, 0) + 1
        _require(
            region_counts.keys() == self._groups.keys()
            and all(_exact_int(count, 1, gate.MAX_INSTANCES) for count in region_counts.values())
        )
        prepared: list[_PreparedRequest] = []
        seen_req_ids: set[str] = set()
        for region, template in self._expected_scope.region_targets:
            group = gate.REGIONS.get(region)
            _require(type(group) is str and group == self._groups[region])
            dest_template_name = _template_name(template, self._project, allow_beta=False)
            _require(admission._template(template) == dest_template_name)
            old_template = self._expected_old_templates[region]
            expected_old_template_name = _template_name(old_template, self._project, allow_beta=False)
            _require(admission._template(old_template) == expected_old_template_name)
            _require(expected_old_template_name != dest_template_name)
            expected_target_size = region_counts[region]
            request_id = str(uuid.uuid4())
            _require(bool(_UUID4_RE.fullmatch(request_id)) and request_id not in seen_req_ids)
            seen_req_ids.add(request_id)
            region_path = f"/compute/v1/projects/{self._project}/regions/{region}"
            manager_path = f"{region_path}/instanceGroupManagers/{group}"
            post_path = f"{manager_path}/setInstanceTemplate?requestId={request_id}"
            beta_region_path = f"/compute/beta/projects/{self._project}/regions/{region}"
            beta_manager_path = f"{beta_region_path}/instanceGroupManagers/{group}"
            read_request = GroupReadRequest(
                path=beta_manager_path,
                region=region,
                group=group,
                expected_template=old_template,
                expected_target_size=expected_target_size,
            )
            body = json.dumps({"instanceTemplate": template}, allow_nan=False, separators=(",", ":")).encode("utf-8")
            _require(0 < len(body) <= MAX_RESPONSE_BYTES)
            prepared.append(
                _PreparedRequest(
                    region,
                    group,
                    template,
                    dest_template_name,
                    expected_old_template_name,
                    request_id,
                    region_path,
                    manager_path,
                    post_path,
                    beta_region_path,
                    read_request,
                    body,
                )
            )
        return tuple(prepared)

    def _verify_group(
        self,
        req: _PreparedRequest,
        result: object,
        baseline: _VerifiedGroupState | None,
    ) -> _VerifiedGroupState:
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

        group_id = row.get("id")
        kind = row.get("kind")
        name = row.get("name")
        region_link = row.get("region")
        self_link = row.get("selfLink")
        _require(
            _numeric_id(group_id)
            and type(kind) is str and kind == "compute#instanceGroupManager"
            and type(name) is str and name == req.group
            and type(region_link) is str and metadata._matches(region_link, req.beta_region_path)
            and type(self_link) is str and metadata._matches(self_link, req.read_request.path)
        )
        if "zone" in row:
            _require(row["zone"] is None)

        target_size = row.get("targetSize")
        _require(
            _exact_int(target_size, 1, gate.MAX_INSTANCES)
            and target_size == req.read_request.expected_target_size
        )

        status = row.get("status")
        _require(type(status) is dict and status.get("isStable") is True)
        version_target = status.get("versionTarget")
        _require(type(version_target) is dict and version_target.get("isReached") is True)

        if "autoHealingPolicies" in row:
            auto_healing = row["autoHealingPolicies"]
            _require(type(auto_healing) is list and len(auto_healing) == 0)

        actions = row.get("currentActions")
        _require(type(actions) is dict and "none" in actions)
        _require(_exact_int(actions["none"], 1, gate.MAX_INSTANCES) and actions["none"] == target_size)
        for act_key, act_val in actions.items():
            _require(type(act_key) is str and bool(act_key))
            if act_key != "none":
                _require(type(act_val) is int and act_val == 0)

        group_tpl_name = _template_name(row.get("instanceTemplate"), self._project, allow_beta=True)
        _require(group_tpl_name == req.expected_old_template_name and group_tpl_name != req.dest_template_name)

        versions = row.get("versions")
        _require(type(versions) is list and len(versions) == 1 and type(versions[0]) is dict)
        ver = versions[0]
        ver_tpl_name = _template_name(ver.get("instanceTemplate"), self._project, allow_beta=True)
        _require(
            ver_tpl_name == req.expected_old_template_name
            and ver_tpl_name == group_tpl_name
            and ver_tpl_name != req.dest_template_name
        )
        ver_target_size = ver.get("targetSize")
        _require(
            type(ver_target_size) is dict
            and _exact_int(ver_target_size.get("calculated"), 1, gate.MAX_INSTANCES)
            and ver_target_size["calculated"] == target_size
        )

        policy = row.get("updatePolicy")
        _require(type(policy) is dict)
        _require(
            type(policy.get("type")) is str and policy["type"] == "PROACTIVE"
            and type(policy.get("minimalAction")) is str and policy["minimalAction"] == "REPLACE"
            and type(policy.get("replacementMethod")) is str and policy["replacementMethod"] == "SUBSTITUTE"
            and type(policy.get("instanceRedistributionType")) is str
            and policy["instanceRedistributionType"] == "NONE"
            and type(policy.get("minReadySec")) is int and policy["minReadySec"] == REQUIRED_MIN_READY_SEC
        )
        max_unavail = policy.get("maxUnavailable")
        _require(
            type(max_unavail) is dict
            and "percent" not in max_unavail
            and type(max_unavail.get("fixed")) is int and max_unavail["fixed"] == 0
            and type(max_unavail.get("calculated")) is int and max_unavail["calculated"] == 0
        )
        max_surge = policy.get("maxSurge")
        _require(
            type(max_surge) is dict
            and "percent" not in max_surge
            and _exact_int(max_surge.get("fixed"), 1, hold_mod.MAX_SAFE_INT)
            and type(max_surge.get("calculated")) is int and max_surge["calculated"] == max_surge["fixed"]
        )

        state = _VerifiedGroupState(group_id=group_id, update_policy=deepcopy(policy))
        if baseline is not None:
            _require(
                state.group_id == baseline.group_id
                and _json_exact_equal(state.update_policy, baseline.update_policy)
            )
        return state

    def _read_and_verify_group(
        self,
        req: _PreparedRequest,
        bound: float,
        baseline: _VerifiedGroupState | None = None,
    ) -> _VerifiedGroupState:
        _require(callable(getattr(self._transport, "read_group", None)))
        seconds, req_mono_bound, req_wall_bound = self._call_window(bound)
        result = self._transport.read_group(req.read_request, seconds, MAX_RESPONSE_BYTES)
        _require(threading.current_thread() is self._owner_thread)
        self._check_time(req_mono_bound, req_wall_bound)
        state = self._verify_group(req, result, baseline)
        _require(threading.current_thread() is self._owner_thread)
        self._check_time(req_mono_bound, req_wall_bound)
        return state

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
        """Validate scope, verify target groups, run preflight once, and send POST(s)."""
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
            initial_groups: dict[str, _VerifiedGroupState] = {}
            for req in prepared:
                initial_groups[req.region] = self._read_and_verify_group(req, bound)
            _require(len(initial_groups) == len(prepared))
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
                self._read_and_verify_group(req, bound, baseline=initial_groups[req.region])
                _require(threading.current_thread() is self._owner_thread)
                self._check_time(bound)
                _require(self._check_control(self._reserved, bound) is True)
                seconds, req_mono_bound, req_wall_bound = self._call_window(bound)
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
