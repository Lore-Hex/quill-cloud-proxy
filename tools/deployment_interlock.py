"""Synchronous release-wide deployment interlock for ordered gateway rollouts.

Owns one release transaction on a single runner holding the release reservation
and exclusive lifecycle control:

    Central -> Joint two-region wave (Europe + US East) -> West -> Finalize

Each action executes in a freshly allocated, non-replayable ordinal slot under
a private 0o700 root directory, composing replacement_action,
replacement_admission, replacement_journal, replacement_proof, and
replacement_final without altering existing APIs, executing external commands,
or branching on environment variables.

Trusted, authenticated backend operations are supplied explicitly through the
HostAdapter interface (or ProtectedHostAdapter in protected mode). In protected
mode, forward confirmation requires independent reconciliation through
reconcile_forward(decision_id, deadline) before local state advances, while
recovery and cancellation remain separate without invoking forward
reconciliation. Protected confirmation requires exact canonical types for the
reserved plan and every settling fleet snapshot (including boolean stability
flags), revalidates the private release root, exact reservation, live exclusive
control, and monotonic/wall-clock deadlines around both the pre-reconciliation
and post-reconciliation inventory reads, and performs no further slow work
after the final control check before advancing local state. A lost response,
partial action, unverified external audit receipt, failed reconciliation,
broken settlement history, or loss of exclusive control permanently poisons the
release: no second attempt, recovery, cleanup, lock release, or custody list
narrowing is permitted from this interlock.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from copy import deepcopy
from dataclasses import astuple, dataclass, replace
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import stat
import threading
import time
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tools import release_possession as gate
from tools import replacement_action as action
from tools import replacement_admission as admission
from tools import replacement_final as final
from tools import replacement_hold as hold_mod
from tools import replacement_journal as journal
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof


MAX_ACTIONS = gate.MAX_ACTIONS
MAX_RECOVERIES = len(gate.REGIONS)
DEFAULT_SETTLEMENT_SECONDS = gate.GATE_SECONDS
MAX_SETTLEMENT_SECONDS = 3600
DEFAULT_POLL_SECONDS = 5

_HEX32 = re.compile(r"[0-9a-f]{32}\Z")
_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_VM_NAME = re.compile(r"quill-enclave-mig-[a-z0-9-]*[a-z0-9]\Z")
_OPERATION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_REQUIRED_ADAPTER_METHODS = (
    "metadata_request",
    "fence_identity",
    "reserve_action",
    "read_reserved",
    "check_control",
    "retain_audit_prefix",
    "dispatch_replacement",
    "fetch_audit_receipt",
    "read_deletions",
    "read_template_changes",
    "check_final_reservation",
    "retain_final_coverage",
    "narrow_custody_list",
)
_REQUIRED_PROTECTED_ADAPTER_METHODS = (
    "request_boot_hold",
    "check_boot_hold",
    "reconcile_forward",
    "reserve_action",
    "read_reserved",
    "check_control",
    "retain_audit_prefix",
    "dispatch_replacement",
    "fetch_audit_receipt",
    "read_deletions",
    "read_template_changes",
    "check_final_reservation",
    "retain_final_coverage",
    "narrow_custody_list",
)
ProtectedHostAdapter = hold_mod.ProtectedHostAdapter


def _require(condition: object, reason: str = "deployment interlock refused") -> None:
    if not condition:
        raise proof.Refused(reason)


def _finite_number(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _left(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    _require(_finite_number(remaining) and remaining > 0, "interlock deadline")
    return remaining


class _Wall:
    """Monotonic wall-clock floor shared across the whole release transaction."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last: float = 0.0

    def read(self) -> float:
        with self._lock:
            now = time.time()
            _require(_finite_number(now) and now > 0 and self._last <= now, "wall clock invalid")
            self._last = float(now)
            return self._last


@dataclass(frozen=True, repr=False)
class ReleasePlan:
    """Immutable release plan owned by one DeploymentInterlock instance."""

    transition: final.Transition
    reservation_sha256: str
    # (region, previous_template_url, resolved_image_digest) for every region.
    restoration: tuple[tuple[str, str, str], ...]
    # Optional (template_url, resolved_image_digest) for live pre-existing
    # templates outside targets and restoration.
    extra_templates: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        _validate_plan(self)


@dataclass(frozen=True, repr=False)
class MutationScope:
    """Exact approved replacement scope passed into the synchronous handoff.

    Strictly scoped to the approved region templates and outgoing VM
    identities. Excludes group size changes, shrink, and stockout operations.
    """

    run: int
    attempt: int
    source: str
    reservation_sha256: str
    ordinal: int
    action: str
    region_targets: tuple[tuple[str, str], ...]
    outgoing: tuple[tuple[str, str, str], ...]
    nonce_sha256: str
    decision_sha256: str
    hold_receipt_sha256: str | None = None
    hold_generation: int | None = None
    outgoing_boots: tuple[tuple[str, str, str, str], ...] = ()


@dataclass(frozen=True, repr=False)
class AuditReceipt:
    """Externally signed audit receipt for one finalized action journal."""

    raw: bytes
    signature: bytes
    sha256: str


@dataclass(frozen=True, repr=False)
class DeletionRecord:
    """Authenticated reconciled terminal cloud deletion operation for one VM."""

    zone: str
    name: str
    instance_id: str
    inserted_at: float
    operation_id: str
    status: str = "DONE"
    error: str | None = None


@dataclass(frozen=True, repr=False)
class TemplateChangeRecord:
    """Authenticated reconciled terminal setInstanceTemplate operation."""

    region: str
    template: str
    inserted_at: float
    operation_id: str
    status: str = "DONE"
    error: str | None = None


@dataclass(frozen=True, repr=False)
class NarrowScope:
    """Exact approved scope for narrowing the custody list after completion."""

    transition: final.Transition
    reservation_sha256: str
    incoming: str
    nonce_sha256: str
    custody_list_sha256: str
    epochs: tuple[str, ...]
    holders: tuple[str, ...]


@dataclass(frozen=True, repr=False)
class SubmittedAction:
    """Informational record of one submitted, audited action awaiting settlement.

    Cannot authorize another action, recovery, cleanup, or finalization.
    """

    ordinal: int
    action: str
    regions: tuple[str, ...]
    outgoing: tuple[str, ...]
    audit_sha256: str
    nonce_sha256: str
    hold_receipt_sha256: str | None = None
    hold_generation: int | None = None


@dataclass(frozen=True, repr=False)
class ConfirmedAction:
    """Informational record of one settled and reconciled action.

    Cannot authorize another action, recovery, cleanup, or finalization.
    """

    ordinal: int
    action: str
    regions: tuple[str, ...]
    outgoing: tuple[str, ...]
    settled: tuple[str, ...]
    audit_sha256: str
    nonce_sha256: str
    hold_receipt_sha256: str | None = None
    hold_generation: int | None = None


@dataclass(frozen=True, repr=False)
class RecoveryNoOp:
    """Distinguishes an already-restored region from a performed recovery."""

    region: str
    action: str
    target: str


@dataclass(frozen=True, repr=False)
class Finalized:
    """Informational summary of a completed custody list narrowing.

    Cannot be reused as permission by any caller.
    """

    run: int
    attempt: int
    source: str
    nonce_sha256: str
    custody_list_sha256: str
    epochs: tuple[str, ...]
    holder_count: int


class HostAdapter(Protocol):
    """Single trusted interface between the interlock and the host platform.

    Host adapter obligations:
    - Exclusive lifecycle control: hold the single-runner release reservation
      and abort monitor for the full release through asynchronous completion.
      Never clear existing drain markers or release locks on refusal or
      uncertainty.
    - VM identity fence: fence_identity must enforce an actual hold on the
      exact VM name and numeric instance ID (preventing automatic recreation,
      replacement, or name reuse) through resolution of any pending metadata
      write. A rollout reservation or lease alone does not prove VM
      exclusivity and must never be used as a fallback.
    - Bounded authenticated metadata transport: metadata_request performs a
      single authenticated Compute Engine API request obeying seconds and
      limit, with no redirects, automatic retries, ambient proxies, or logging
      of headers, metadata, or responses.
    - Synchronous checked mutations: dispatch_replacement and
      narrow_custody_list must hold exclusive local control, invoke the
      supplied preflight() exactly once on the calling thread immediately
      before the synchronous mutation, never defer or queue the mutation,
      never touch regions or VMs outside the approved scope, and never
      perform shrink, resize, or stockout replacements.
    - Independent audit signing and durable pinning: retain_audit_prefix,
      fetch_audit_receipt, and retain_final_coverage must durably persist
      private audit records; fetch_audit_receipt must return the finalized
      journal signed by the pinned independent Ed25519 signer.
    - Fresh strict inventory and operation history: release_possession.inventory
      provides strict fleet reads shared with the composed proof modules;
      read_deletions and read_template_changes must freshly read bounded,
      authenticated cloud operation history and return only reconciled,
      successful terminal operations (status == "DONE", error is None),
      refusing ambiguous, pending, partial, or error results.
    """

    def metadata_request(
        self,
        method: str,
        path: str,
        body: bytes | None,
        seconds: float,
        limit: int,
    ) -> tuple[int, bytes]: ...

    def fence_identity(self, attempt: metadata.Attempt, seconds: float) -> bool: ...

    def reserve_action(self, expected: admission.Reserved, deadline: float) -> bool: ...

    def read_reserved(self, deadline: float) -> admission.Reserved: ...

    def check_control(self, scope: admission.Reserved | ReleasePlan, deadline: float) -> bool: ...

    def retain_audit_prefix(
        self,
        decision: admission.Admission,
        digest: str,
        prefix: str,
        deadline: float,
    ) -> str: ...

    def dispatch_replacement(
        self,
        scope: MutationScope,
        preflight: Callable[[], None],
        deadline: float,
    ) -> bool: ...

    def fetch_audit_receipt(
        self,
        submitted: action.Submitted,
        raw_audit: bytes,
        deadline: float,
    ) -> AuditReceipt: ...

    def read_deletions(
        self,
        since_wall: float,
        zones: tuple[str, ...],
        deadline: float,
    ) -> Sequence[DeletionRecord]: ...

    def read_template_changes(
        self,
        since_wall: float,
        regions: tuple[str, ...],
        deadline: float,
    ) -> Sequence[TemplateChangeRecord]: ...

    def check_final_reservation(self, plan: ReleasePlan, deadline: float) -> bool: ...

    def retain_final_coverage(self, coverage: final.Coverage, deadline: float) -> bool: ...

    def narrow_custody_list(
        self,
        scope: NarrowScope,
        preflight: Callable[[], None],
        deadline: float,
    ) -> bool: ...


@dataclass(frozen=True, repr=False)
class _Inflight:
    ordinal: int
    slot_name: str
    is_forward: bool
    reserved: admission.Reserved
    submitted: action.Submitted
    receipt: AuditReceipt
    before: gate.Fleet
    affected_regions: tuple[str, ...]
    keep: dict[str, str]
    outgoing: dict[str, gate.Member]
    kept_in_affected: dict[str, gate.Member]
    action_start_wall: float
    preflight_wall: float
    verified_hold: hold_mod.VerifiedHold | None = None


def _validate_plan(plan: ReleasePlan) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    _require(type(plan) is ReleasePlan, "invalid release plan")
    transition = plan.transition
    _require(type(transition) is final.Transition, "invalid release transition")
    _require(
        type(transition.run) is int and 0 < transition.run < 1 << 63
        and type(transition.attempt) is int and 0 < transition.attempt < 1 << 63
        and type(transition.source) is str and bool(_HEX40.fullmatch(transition.source))
        and type(transition.incoming) is str and bool(gate.release.DIGEST.fullmatch(transition.incoming))
        and type(plan.reservation_sha256) is str and bool(_HEX64.fullmatch(plan.reservation_sha256)),
        "invalid release identity",
    )
    _require(
        type(transition.initial_epochs) is frozenset
        and bool(transition.initial_epochs)
        and all(type(e) is str and bool(_HEX32.fullmatch(e)) for e in transition.initial_epochs),
        "invalid initial epochs",
    )
    regions = set(gate.REGIONS)
    _require(
        type(transition.targets) is tuple
        and len(transition.targets) == len(regions)
        and all(type(row) is tuple and len(row) == 2 for row in transition.targets),
        "invalid release targets",
    )
    target_map: dict[str, str] = {}
    resolved: dict[str, str] = {}
    for region, template in transition.targets:
        _require(type(region) is str and region in regions and region not in target_map, "invalid target region")
        _require(type(template) is str, "invalid target template")
        name = admission._template(template)
        target_map[region] = template
        resolved[name] = transition.incoming

    _require(
        type(plan.restoration) is tuple
        and len(plan.restoration) == len(regions)
        and all(type(row) is tuple and len(row) == 3 for row in plan.restoration),
        "invalid restoration binding",
    )
    restoration_map: dict[str, str] = {}
    for region, template, digest in plan.restoration:
        _require(
            type(region) is str and region in regions and region not in restoration_map
            and type(template) is str and type(digest) is str
            and bool(gate.release.DIGEST.fullmatch(digest)),
            "invalid restoration entry",
        )
        name = admission._template(template)
        _require(template != target_map[region], "restoration matches target")
        _require(resolved.setdefault(name, digest) == digest, "conflicting template resolution")
        restoration_map[region] = template

    _require(type(plan.extra_templates) is tuple, "invalid extra templates")
    seen_extra: set[str] = set()
    for row in plan.extra_templates:
        _require(type(row) is tuple and len(row) == 2, "invalid extra template entry")
        template, digest = row
        _require(
            type(template) is str and type(digest) is str
            and bool(gate.release.DIGEST.fullmatch(digest)),
            "invalid extra template binding",
        )
        name = admission._template(template)
        _require(name not in seen_extra and name not in resolved, "duplicate or conflicting extra template")
        seen_extra.add(name)
        resolved[name] = digest

    return target_map, restoration_map, resolved


def _open_private_dir(path: Path) -> int:
    try:
        fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    except Exception:
        raise proof.Refused("private directory unavailable") from None
    try:
        info = os.fstat(fd)
        _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "private directory required")
        return fd
    except proof.Refused:
        os.close(fd)
        raise
    except Exception:
        os.close(fd)
        raise proof.Refused("private directory unavailable") from None


def _read_private_file(parent_fd: int, name: str, limit: int) -> tuple[bytes, tuple[int, int]]:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    except FileNotFoundError:
        raise
    except Exception:
        raise proof.Refused("private file unavailable") from None
    try:
        info = os.fstat(fd)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_nlink == 1
            and info.st_size <= limit,
            "invalid private file",
        )
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        _require(len(data) == info.st_size and len(data) <= limit, "private file size mismatch")
        return bytes(data), (info.st_dev, info.st_ino)
    except proof.Refused:
        raise
    except Exception:
        raise proof.Refused("private file unavailable") from None
    finally:
        os.close(fd)


def _read_inventory(deadline: float) -> gate.Fleet:
    remaining = _left(deadline)
    fleet = gate.release.parallel(
        {"fleet": lambda: gate.inventory(strict=True)},
        min(gate.READ_SECONDS * 2 + 1, remaining),
    )["fleet"]
    _left(deadline)
    _require(type(fleet) is gate.Fleet, "strict inventory unavailable")
    return deepcopy(fleet)


def _validate_member_identity(key: str, member: gate.Member) -> None:
    _require(type(member) is gate.Member and type(member.vm) is gate.release.Instance, "invalid member")
    vm = member.vm
    _require(
        member.key == key
        and member.region in gate.REGIONS
        and bool(re.fullmatch(re.escape(member.region) + r"-[a-z]\Z", vm.zone))
        and type(vm.name) is str and len(vm.name) <= 63 and bool(_VM_NAME.fullmatch(vm.name))
        and metadata._numeric(vm.instance_id)
        and type(vm.ip) is str and bool(vm.ip),
        "invalid member identity",
    )


def _validate_fleet_identities(fleet: gate.Fleet) -> None:
    _require(
        set(fleet.targets) == set(gate.REGIONS)
        and set(fleet.stable) == set(gate.REGIONS)
        and 0 < len(fleet.members) <= gate.MAX_INSTANCES
        and {m.region for m in fleet.members.values()} == set(gate.REGIONS),
        "incomplete fleet inventory",
    )
    seen_ids: set[str] = set()
    seen_names: set[tuple[str, str]] = set()
    for key, member in fleet.members.items():
        _validate_member_identity(key, member)
        _require(member.vm.instance_id not in seen_ids, "duplicate instance identity")
        _require((member.vm.zone, member.vm.name) not in seen_names, "duplicate instance name")
        seen_ids.add(member.vm.instance_id)
        seen_names.add((member.vm.zone, member.vm.name))


def _validate_protected_settling_fleet(fleet: gate.Fleet) -> None:
    _require(
        type(fleet) is gate.Fleet
        and type(fleet.members) is dict
        and type(fleet.targets) is dict
        and type(fleet.stable) is dict
        and type(fleet.without_vm) is dict,
        "invalid fleet inventory",
    )
    _validate_fleet_identities(fleet)
    _require(
        all(type(region) is str and type(flag) is bool for region, flag in fleet.stable.items())
        and all(type(region) is str and type(target) is str for region, target in fleet.targets.items())
        and all(
            type(region) is str
            and type(names) is list
            and all(type(name) is str for name in names)
            for region, names in fleet.without_vm.items()
        )
        and all(
            type(key) is str
            and type(member.region) is str
            and type(member.template) is str
            and type(member.action) is str
            and (member.drain is None or type(member.drain) is str)
            and type(member.vm.zone) is str
            and type(member.vm.instance_id) is str
            and type(member.vm.inventory_status) is str
            for key, member in fleet.members.items()
        ),
        "invalid protected fleet field types",
    )


def _require_exact_reserved(current: object, expected: admission.Reserved) -> None:
    _require(type(expected) is admission.Reserved and type(current) is admission.Reserved, "reserved plan mismatch")
    cur_action = current.action
    exp_action = expected.action
    _require(type(cur_action) is journal.Action and type(exp_action) is journal.Action, "reserved plan mismatch")
    _require(
        type(cur_action.run) is int
        and type(cur_action.attempt) is int
        and type(cur_action.source) is str
        and type(cur_action.reservation_sha256) is str
        and type(cur_action.ordinal) is int
        and type(cur_action.name) is str
        and type(cur_action.targets) is tuple
        and type(cur_action.plan_sha256) is str
        and all(
            type(row) is tuple
            and len(row) == 4
            and type(row[0]) is str
            and type(row[1]) is str
            and type(row[2]) is str
            and type(row[3]) is bool
            for row in cur_action.targets
        ),
        "reserved plan mismatch",
    )
    cur_trans = current.transition
    exp_trans = expected.transition
    _require(type(cur_trans) is final.Transition and type(exp_trans) is final.Transition, "reserved plan mismatch")
    _require(
        type(cur_trans.run) is int
        and type(cur_trans.attempt) is int
        and type(cur_trans.source) is str
        and type(cur_trans.incoming) is str
        and type(cur_trans.targets) is tuple
        and all(
            type(row) is tuple and len(row) == 2 and type(row[0]) is str and type(row[1]) is str
            for row in cur_trans.targets
        )
        and type(cur_trans.initial_epochs) is frozenset
        and all(type(epoch) is str for epoch in cur_trans.initial_epochs),
        "reserved plan mismatch",
    )
    _require(
        type(current.restoration) is tuple
        and all(
            type(row) is tuple
            and len(row) == 3
            and type(row[0]) is str
            and type(row[1]) is str
            and type(row[2]) is str
            for row in current.restoration
        )
        and type(current.extra_templates) is tuple
        and all(
            type(row) is tuple and len(row) == 2 and type(row[0]) is str and type(row[1]) is str
            for row in current.extra_templates
        )
        and type(current.replacing) is frozenset
        and all(type(region) is str for region in current.replacing),
        "reserved plan mismatch",
    )
    _require(current == expected, "reserved plan mismatch")


class DeploymentInterlock:
    """Releasing owner for one complete, non-resumable gateway rollout."""

    def __init__(
        self,
        plan: ReleasePlan,
        slots_root: str | os.PathLike[str],
        adapter: HostAdapter,
        *,
        audit_signer: Ed25519PublicKey,
        settlement_seconds: float = DEFAULT_SETTLEMENT_SECONDS,
        poll_seconds: float = DEFAULT_POLL_SECONDS,
    ) -> None:
        self._init_instance(
            plan=plan,
            slots_root=slots_root,
            adapter=adapter,
            audit_signer=audit_signer,
            settlement_seconds=settlement_seconds,
            poll_seconds=poll_seconds,
            protected=False,
            hold_authority=None,
            compatibility_floor=None,
            predecessor=None,
        )

    @classmethod
    def protected(
        cls,
        plan: ReleasePlan,
        slots_root: str | os.PathLike[str],
        adapter: ProtectedHostAdapter,
        *,
        audit_signer: Ed25519PublicKey,
        hold_authority: Ed25519PublicKey,
        compatibility_floor: hold_mod.CompatibilityFloor,
        predecessor: hold_mod.PredecessorEvidence,
        settlement_seconds: float = DEFAULT_SETTLEMENT_SECONDS,
        poll_seconds: float = DEFAULT_POLL_SECONDS,
    ) -> DeploymentInterlock:
        """Construct a protected interlock backed by independent signed boot holds.

        Never requires or calls metadata_request or fence_identity, never writes
        or clears operator metadata, and never falls back to the legacy path.
        """
        instance = cls.__new__(cls)
        instance._init_instance(
            plan=plan,
            slots_root=slots_root,
            adapter=adapter,
            audit_signer=audit_signer,
            settlement_seconds=settlement_seconds,
            poll_seconds=poll_seconds,
            protected=True,
            hold_authority=hold_authority,
            compatibility_floor=compatibility_floor,
            predecessor=predecessor,
        )
        return instance

    def _init_instance(
        self,
        *,
        plan: ReleasePlan,
        slots_root: str | os.PathLike[str],
        adapter: object,
        audit_signer: Ed25519PublicKey,
        settlement_seconds: float,
        poll_seconds: float,
        protected: bool,
        hold_authority: Ed25519PublicKey | None,
        compatibility_floor: hold_mod.CompatibilityFloor | None,
        predecessor: hold_mod.PredecessorEvidence | None,
    ) -> None:
        self._plan = deepcopy(plan)
        self._targets, self._restoration, resolved = _validate_plan(self._plan)
        _require(isinstance(audit_signer, Ed25519PublicKey), "pinned Ed25519 audit signer required")
        required_methods = _REQUIRED_PROTECTED_ADAPTER_METHODS if protected else _REQUIRED_ADAPTER_METHODS
        _require(
            all(callable(getattr(adapter, name, None)) for name in required_methods),
            "incomplete host adapter",
        )
        _require(
            _finite_number(settlement_seconds) and 0 < settlement_seconds <= MAX_SETTLEMENT_SECONDS,
            "invalid settlement deadline",
        )
        _require(
            _finite_number(poll_seconds) and 0 <= poll_seconds <= gate.READ_SECONDS,
            "invalid settlement poll interval",
        )
        _require(isinstance(slots_root, (str, os.PathLike)), "invalid slots directory")
        self._protected = bool(protected)
        self._hold_authority: Ed25519PublicKey | None = None
        self._compatibility_floor: hold_mod.CompatibilityFloor | None = None
        self._predecessor: hold_mod.PredecessorEvidence | None = None
        self._last_generation = 0
        if self._protected:
            t = self._plan.transition
            _require(
                hold_mod._int_in_range(t.run, 1, hold_mod.MAX_SAFE_INT)
                and hold_mod._int_in_range(t.attempt, 1, hold_mod.MAX_SAFE_INT)
                and hold_mod._nonzero_hex(t.source, hold_mod._HEX40)
                and hold_mod._nonzero_hex(self._plan.reservation_sha256, hold_mod._HEX64),
                "invalid protected release identity",
            )
            _require(
                isinstance(hold_authority, Ed25519PublicKey),
                "pinned Ed25519 hold authority required",
            )
            _require(
                hold_mod.authority_key_digest(hold_authority) != hold_mod.authority_key_digest(audit_signer),
                "hold authority must be distinct from audit signer",
            )
            hold_mod.validate_floor(compatibility_floor, set(resolved.values()))
            hold_mod.validate_predecessor(predecessor)
            self._hold_authority = hold_authority
            self._compatibility_floor = deepcopy(compatibility_floor)
            self._predecessor = deepcopy(predecessor)
            self._last_generation = predecessor.generation

        self._slots_root = Path(slots_root)
        self._adapter = adapter
        self._audit_signer = audit_signer
        self._settlement_seconds = float(settlement_seconds)
        self._poll_seconds = float(poll_seconds)
        self._release_bytes, self._release_identity = self._bind_release_root()

        self._state_lock = threading.Lock()
        self._busy = False
        self._poisoned = False
        self._recovered = False
        self._finalized = False
        self._ordinal = 0
        self._recovery_count = 0
        self._recovered_regions: set[str] = set()
        self._next_forward_index = 0
        self._completed_forward: list[final.Completed] = []
        self._verified_audits: list[tuple[admission.Reserved, action.Submitted, AuditReceipt, str]] = []
        self._inflight: _Inflight | None = None
        self._committed_regions: set[str] = set()
        self._settled_forward_members: dict[str, dict[str, gate.Member]] = {}
        self._last_settled_fleet: gate.Fleet | None = None
        self._baseline_fleet: gate.Fleet | None = None
        self._retired_instance_ids: set[str] = set()
        self._accepted_ops: dict[str, tuple[str, DeletionRecord | TemplateChangeRecord]] = {}
        self._forward_started: dict[str, float] = {}
        self._expired_forward_steps: set[str] = set()
        self._recovery_started: dict[str, float] = {}
        self._expired_recovery_regions: set[str] = set()
        self._seen_nonces: set[str] = set()
        self._retained_nonces: set[str] = set()
        self._seen_decisions: set[str] = set()
        self._seen_holds: set[str] = set()
        self._seen_live: set[str] = set()
        self._active_holds: list[hold_mod.VerifiedHold] = []
        self._pending_refused: tuple[str, tuple[str, ...], hold_mod.VerifiedHold] | None = None
        self._observed_epochs: set[str] = set()
        self._wall = _Wall()
        self._last_monotonic = 0.0

    def _bind_release_root(self) -> tuple[bytes, tuple[int, int]]:
        t = self._plan.transition
        if self._protected:
            _require(
                self._hold_authority is not None
                and self._compatibility_floor is not None
                and self._predecessor is not None,
                "protected release context missing",
            )
            header = journal._line([
                "release-protected-interlock-v1",
                t.run,
                t.attempt,
                t.source,
                self._plan.reservation_sha256,
                t.incoming,
                list(t.targets),
                list(self._plan.restoration),
                list(self._plan.extra_templates),
                sorted(t.initial_epochs),
                hold_mod.authority_key_digest(self._audit_signer),
                hold_mod.authority_key_digest(self._hold_authority),
                self._compatibility_floor.sha256,
                list(astuple(self._predecessor)),
            ])
        else:
            header = journal._line([
                "release-interlock-v1",
                t.run,
                t.attempt,
                t.source,
                self._plan.reservation_sha256,
                t.incoming,
                list(t.targets),
                list(self._plan.restoration),
                list(self._plan.extra_templates),
                sorted(t.initial_epochs),
            ])
        root_fd = _open_private_dir(self._slots_root)
        try:
            fd = os.open(
                "release",
                os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR | os.O_NONBLOCK,
                0o600,
                dir_fd=root_fd,
            )
            try:
                info = os.fstat(fd)
                _require(
                    stat.S_ISREG(info.st_mode)
                    and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o600
                    and info.st_nlink == 1,
                    "invalid release marker",
                )
                _require(os.write(fd, header) == len(header), "incomplete release marker")
                os.fsync(fd)
                identity = (info.st_dev, info.st_ino)
            finally:
                os.close(fd)
            os.fsync(root_fd)
            return header, identity
        except proof.Refused:
            raise
        except Exception:
            raise proof.Refused("release slot root unavailable") from None
        finally:
            os.close(root_fd)

    def _verify_release_root(self) -> None:
        try:
            root_fd = _open_private_dir(self._slots_root)
        except Exception:
            raise proof.Refused("release slot root unavailable") from None
        try:
            raw, identity = _read_private_file(root_fd, "release", journal._LIMIT)
            _require(identity == self._release_identity and raw == self._release_bytes, "release marker changed")
        except proof.Refused:
            raise
        except Exception:
            raise proof.Refused("release marker unavailable") from None
        finally:
            os.close(root_fd)

    def _allocate_slot(self, ordinal: int) -> tuple[str, Path]:
        slot_name = f"slot-{ordinal:03d}"
        try:
            root_fd = _open_private_dir(self._slots_root)
        except Exception:
            raise proof.Refused("release slot root unavailable") from None
        try:
            os.mkdir(slot_name, 0o700, dir_fd=root_fd)
            os.fsync(root_fd)
            return slot_name, self._slots_root / slot_name
        except Exception:
            raise proof.Refused("action slot unavailable") from None
        finally:
            os.close(root_fd)

    def _read_slot_journal(self, slot_name: str) -> bytes | None:
        root_fd = _open_private_dir(self._slots_root)
        try:
            try:
                slot_fd = os.open(slot_name, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=root_fd)
            except FileNotFoundError:
                return None
            except Exception:
                raise proof.Refused("slot directory unavailable") from None
            try:
                slot_info = os.fstat(slot_fd)
                _require(
                    slot_info.st_uid == os.geteuid() and stat.S_IMODE(slot_info.st_mode) == 0o700,
                    "invalid slot directory",
                )
                try:
                    action_fd = os.open("action", os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=slot_fd)
                except FileNotFoundError:
                    return None
                except Exception:
                    raise proof.Refused("action directory unavailable") from None
                try:
                    action_info = os.fstat(action_fd)
                    _require(
                        action_info.st_uid == os.geteuid() and stat.S_IMODE(action_info.st_mode) == 0o700,
                        "invalid action directory",
                    )
                    try:
                        raw, _ = _read_private_file(action_fd, "events", journal._LIMIT)
                        return raw
                    except FileNotFoundError:
                        return None
                finally:
                    os.close(action_fd)
            finally:
                os.close(slot_fd)
        finally:
            os.close(root_fd)

    @property
    def plan(self) -> ReleasePlan:
        return deepcopy(self._plan)

    @property
    def poisoned(self) -> bool:
        with self._state_lock:
            return self._poisoned

    @property
    def recovered(self) -> bool:
        with self._state_lock:
            return self._recovered

    @property
    def finalized(self) -> bool:
        with self._state_lock:
            return self._finalized

    @property
    def has_inflight(self) -> bool:
        with self._state_lock:
            return self._inflight is not None

    @property
    def next_forward_step(self) -> str | None:
        with self._state_lock:
            if (
                self._poisoned
                or self._recovered
                or self._finalized
                or self._next_forward_index >= len(final.FORWARD)
            ):
                return None
            return final.FORWARD[self._next_forward_index]

    @property
    def completed_forward_steps(self) -> tuple[str, ...]:
        with self._state_lock:
            return tuple(c.evidence.action for c in self._completed_forward)

    @property
    def protected_mode(self) -> bool:
        return self._protected

    @property
    def last_generation(self) -> int:
        with self._state_lock:
            return self._last_generation

    @property
    def active_holds(self) -> tuple[hold_mod.VerifiedHold, ...]:
        with self._state_lock:
            return tuple(self._active_holds)

    @property
    def predecessor(self) -> hold_mod.PredecessorEvidence | None:
        with self._state_lock:
            return deepcopy(self._predecessor)

    def _enter_exclusive(self) -> None:
        with self._state_lock:
            if self._busy:
                raise proof.Refused("concurrent interlock call")
            self._busy = True

    def _leave_exclusive(self) -> None:
        with self._state_lock:
            self._busy = False

    def _poison(self) -> None:
        with self._state_lock:
            self._poisoned = True

    def _monotonic_now(self) -> float:
        now = time.monotonic()
        _require(_finite_number(now) and now >= 0 and now >= self._last_monotonic, "clock invalid")
        self._last_monotonic = float(now)
        return self._last_monotonic

    def _fresh_start(self) -> float:
        started = self._monotonic_now()
        self._wall.read()
        return started

    def _build_reserved(
        self,
        ordinal: int,
        action_name: str,
        before: gate.Fleet,
        keep: dict[str, str],
        replacing: frozenset[str],
    ) -> admission.Reserved:
        known = {admission._template(t) for t in self._targets.values()}
        known.update(admission._template(t) for t in self._restoration.values())
        missing = {m.template for m in before.members.values() if admission._template(m.template) not in known}
        extras = tuple((t, d) for t, d in self._plan.extra_templates if t in missing)
        t = self._plan.transition
        scope = journal.Action.bind(
            t.run,
            t.attempt,
            t.source,
            self._plan.reservation_sha256,
            ordinal,
            action_name,
            before,
            keep,
            replacing,
        )
        reserved = admission.Reserved(scope, t, self._plan.restoration, extras, replacing)
        admission._bind(reserved, before)
        return reserved

    def _validate_forward_before(self, step: str, before: gate.Fleet) -> None:
        _validate_fleet_identities(before)
        _require(
            all(m.vm.instance_id not in self._retired_instance_ids for m in before.members.values()),
            "retired instance identity reused",
        )
        _require(not before.without_vm and all(s is True for s in before.stable.values()), "fleet not stable")
        _require(all(m.action == "NONE" for m in before.members.values()), "replacement in progress")
        completed_regions = {
            r for prior in final.FORWARD[: self._next_forward_index] for r in gate.ACTIONS[prior]
        }
        for region in gate.REGIONS:
            expected_target = self._targets[region] if region in completed_regions else self._restoration[region]
            _require(before.targets[region] == expected_target, "unexpected region target")
        for region in completed_regions:
            prior_members = self._settled_forward_members[region]
            current_members = {k: m for k, m in before.members.items() if m.region == region}
            _require(current_members == prior_members, "settled region drifted")
        if self._baseline_fleet is not None:
            _require(before == self._baseline_fleet, "unaccounted fleet drift")

    def _validate_recovery_action_name(self, region: str, action_name: str | None) -> str:
        _require(type(region) is str and region in gate.REGIONS, "unknown recovery region")
        if action_name is None:
            return gate.PRIMARY_RECOVERY if region == "us-central1" else f"recovery:{region}"
        _require(type(action_name) is str and action_name not in final.FORWARD, "invalid recovery action")
        allowed = {f"recovery:{region}"}
        if region == "us-central1":
            allowed.add(gate.PRIMARY_RECOVERY)
        _require(action_name in allowed, "recovery action mismatch")
        return action_name

    def _is_same_target_noop(self, region: str, before: gate.Fleet) -> bool:
        if (
            before.targets.get(region) != self._restoration[region]
            or before.stable.get(region) is not True
            or before.without_vm.get(region)
        ):
            return False
        region_members = [m for m in before.members.values() if m.region == region]
        return bool(region_members) and all(
            m.template == self._restoration[region] and m.action == "NONE" for m in region_members
        )

    def _journal_clean_after_refusal(
        self,
        slot_name: str,
        expected: admission.Reserved,
        post_started: int,
    ) -> tuple[bool, bool]:
        """Return (clean, drains_completed) for a pre-dispatch refusal."""
        try:
            raw = self._read_slot_journal(slot_name)
        except Exception:
            return False, False
        if raw is None:
            return post_started == 0, False
        header = expected.action.header()
        if not raw.startswith(header) or not raw.endswith(b"\n"):
            return False, False
        try:
            history = journal._History(expected.action)
            body = raw[len(header) :]
            if body:
                for line in body[:-1].split(b"\n"):
                    event = json.loads(line)
                    if type(event) is not list or journal._line(event) != line + b"\n":
                        return False, False
                    history.accept(event)
        except Exception:
            return False, False
        if history.phase != "preparing":
            return False, False
        if any(last[0] not in ("seen", "kept") for last in history.last.values()):
            return False, False
        if len(history.last) == 0:
            return post_started == 0, False
        done = len(history.last) == len(expected.action.targets)
        return done, done

    def _protected_journal_clean_after_refusal(
        self,
        slot_name: str,
        expected: admission.Reserved,
        verified_hold: hold_mod.VerifiedHold,
    ) -> bool:
        try:
            raw = self._read_slot_journal(slot_name)
        except Exception:
            return False
        if raw is None:
            return False
        header = expected.action.header(protected=True)
        if not raw.startswith(header) or not raw.endswith(b"\n"):
            return False
        try:
            history = journal._History(expected.action, protected=True)
            body = raw[len(header) :]
            if not body:
                return False
            for line in body[:-1].split(b"\n"):
                event = json.loads(line)
                if type(event) is not list or journal._line(event) != line + b"\n":
                    return False
                history.accept(event)
        except Exception:
            return False
        expected_hold = (
            verified_hold.receipt_sha256,
            verified_hold.decision_id,
            verified_hold.generation,
            verified_hold.floor_sha256,
            verified_hold.authority_key_sha256,
        )
        return history.phase == "held" and history.hold_event == expected_hold

    def _check_live_hold(
        self,
        verified_hold: hold_mod.VerifiedHold,
        boundary: str,
        deadline: float,
    ) -> hold_mod.VerifiedHoldLive:
        _require(self._hold_authority is not None, "missing hold authority")
        _left(deadline)
        challenge, _ = admission._fresh_challenge(self._seen_nonces)
        req = hold_mod.build_live_request(verified_hold, boundary, challenge)
        wall_before = self._wall.read()
        receipt = self._adapter.check_boot_hold(req, deadline)
        wall_after = self._wall.read()
        _left(deadline)
        verified = hold_mod.verify_hold_live_receipt(
            req,
            receipt,
            verified_hold,
            self._hold_authority,
            wall_before=wall_before,
            wall_after=wall_after,
        )
        _require(verified.receipt_sha256 not in self._seen_live, "replayed live hold receipt")
        self._seen_live.add(verified.receipt_sha256)
        return verified

    def _execute_protected_action(
        self,
        *,
        is_forward: bool,
        action_name: str,
        affected_regions: tuple[str, ...],
        before: gate.Fleet,
        keep: dict[str, str],
        replacing: frozenset[str],
        started: float,
    ) -> SubmittedAction:
        _require(
            self._hold_authority is not None
            and self._compatibility_floor is not None
            and self._predecessor is not None,
            "protected release context missing",
        )
        deadline = started + gate.GATE_SECONDS
        _left(deadline)
        self._verify_release_root()
        _require(self._ordinal < MAX_ACTIONS, "action count bound reached")
        self._ordinal += 1
        ordinal = self._ordinal

        expected = self._build_reserved(ordinal, action_name, before, keep, replacing)
        _, selected, expected_digests = admission._bind(expected, before)
        admission._validate_untouched_fleet(before)
        hold_mod.validate_floor(self._compatibility_floor, set(expected_digests.values()))
        kept_in_affected = {
            k: m for k, m in before.members.items() if m.region in affected_regions and k not in selected
        }
        action_start_wall = self._wall.read()

        try:
            _require(self._adapter.check_control(self._plan, deadline) is True, "control unavailable")
            reserved_ok = self._adapter.reserve_action(expected, deadline)
            _require(reserved_ok is True, "action reservation refused")
            _left(deadline)
            self._wall.read()
        except Exception:
            self._poison()
            raise proof.Refused("action reservation failed") from None

        slot_name, slot_dir = self._allocate_slot(ordinal)
        owner_thread = threading.current_thread()
        expected_outgoing_keys = tuple(sorted(selected))
        expected_kept_templates = tuple(sorted(keep.items()))
        outgoing_tuples = tuple(
            (m.vm.zone, m.vm.name, m.vm.instance_id) for _, m in sorted(selected.items())
        )
        predecessor_snapshot = deepcopy(self._predecessor)

        hold_uncertain = False
        control_failed = False
        reservation_failed = False
        retain_entered = False
        dispatch_entered = False
        dispatched_once = False
        preflight_wall: float | None = None
        state_guard = threading.Lock()
        action_observed_epochs: set[str] = set()

        def guarded_request_hold(req, hold_deadline):
            nonlocal hold_uncertain
            bound = min(deadline, hold_deadline)
            _left(bound)
            self._wall.read()
            try:
                receipt = self._adapter.request_boot_hold(req, bound)
            except Exception:
                with state_guard:
                    hold_uncertain = True
                raise
            if type(receipt) is not hold_mod.HoldReceipt:
                with state_guard:
                    hold_uncertain = True
                raise proof.Refused("invalid boot hold receipt")
            self._wall.read()
            _left(bound)
            return receipt

        def guarded_check_hold(req, check_deadline):
            nonlocal control_failed
            bound = min(deadline, check_deadline)
            _left(bound)
            self._wall.read()
            try:
                receipt = self._adapter.check_boot_hold(req, bound)
            except Exception:
                with state_guard:
                    control_failed = True
                raise
            if type(receipt) is not hold_mod.HoldLiveReceipt:
                with state_guard:
                    control_failed = True
                raise proof.Refused("invalid live hold receipt")
            self._wall.read()
            _left(bound)
            return receipt

        def guarded_read_reserved(read_deadline):
            nonlocal reservation_failed
            bound = min(deadline, read_deadline)
            _left(bound)
            self._wall.read()
            try:
                current = self._adapter.read_reserved(bound)
            except Exception:
                with state_guard:
                    reservation_failed = True
                raise
            try:
                _require_exact_reserved(current, expected)
            except proof.Refused:
                with state_guard:
                    reservation_failed = True
                raise
            self._wall.read()
            _left(bound)
            return current

        def guarded_active(plan, check_deadline):
            nonlocal control_failed
            try:
                _require_exact_reserved(plan, expected)
            except proof.Refused:
                with state_guard:
                    control_failed = True
                return False
            bound = min(deadline, check_deadline)
            _left(bound)
            self._wall.read()
            try:
                ok = self._adapter.check_control(expected, bound)
            except Exception:
                with state_guard:
                    control_failed = True
                raise
            if ok is not True:
                with state_guard:
                    control_failed = True
                return False
            self._wall.read()
            _left(bound)
            return True

        def guarded_retain(decision, digest, prefix, pin_deadline):
            nonlocal retain_entered
            retain_entered = True
            bound = min(deadline, pin_deadline)
            _left(bound)
            now = self._wall.read()
            _require(now < decision.expires_at, "custody list expired")
            _require_exact_reserved(decision.reserved, expected)
            _require(type(decision.hold) is hold_mod.HoldBinding, "missing protected hold binding")
            _require(decision.evidence.nonce_sha256 not in self._retained_nonces, "replayed challenge")
            pinned = self._adapter.retain_audit_prefix(decision, digest, prefix, bound)
            _require(type(pinned) is str and pinned == prefix, "audit prefix pin mismatch")
            self._retained_nonces.add(decision.evidence.nonce_sha256)
            return pinned

        def guarded_dispatch(decision, preflight):
            nonlocal dispatch_entered, dispatched_once, preflight_wall
            dispatch_entered = True
            _require(threading.current_thread() is owner_thread, "off-thread dispatch")
            _require(not dispatched_once, "duplicate dispatch")
            dispatched_once = True
            _require_exact_reserved(decision.reserved, expected)
            _require(type(decision.hold) is hold_mod.HoldBinding, "missing protected hold binding")
            _require(
                decision.evidence.action == action_name
                and decision.evidence.outgoing == expected_outgoing_keys
                and decision.evidence.kept_templates == expected_kept_templates,
                "dispatched evidence mismatch",
            )
            bound = min(deadline, decision.deadline)
            _left(bound)
            _require(self._wall.read() < decision.expires_at, "custody list expired")
            vhold = decision.hold.hold

            scope = MutationScope(
                run=expected.action.run,
                attempt=expected.action.attempt,
                source=expected.action.source,
                reservation_sha256=expected.action.reservation_sha256,
                ordinal=expected.action.ordinal,
                action=action_name,
                region_targets=expected_kept_templates,
                outgoing=outgoing_tuples,
                nonce_sha256=decision.evidence.nonce_sha256,
                decision_sha256=action._digest(decision),
                hold_receipt_sha256=vhold.receipt_sha256,
                hold_generation=vhold.generation,
                outgoing_boots=tuple((z, n, i, b) for z, n, i, b, _ in vhold.outgoing_boots),
            )

            preflight_open = True
            preflight_used = False
            preflight_ok = False
            preflight_invalid = threading.Event()

            def checked_preflight() -> None:
                nonlocal preflight_used, preflight_ok, preflight_wall
                if not preflight_open or preflight_used or threading.current_thread() is not owner_thread:
                    preflight_invalid.set()
                    raise proof.Refused("invalid mutation preflight")
                preflight_used = True
                try:
                    _left(bound)
                    _require(self._wall.read() < decision.expires_at, "custody list expired")
                    self._verify_release_root()
                    _require_exact_reserved(self._adapter.read_reserved(bound), expected)
                    # Runs full attested boot/epoch recheck, live hold confirmation,
                    # durable recheck journal pin, membership check, and final local
                    # control/deadline checks with no expensive work following.
                    preflight()
                    now = self._wall.read()
                    _require(now < decision.expires_at, "custody list expired")
                    _left(bound)
                    _require(not preflight_invalid.is_set(), "invalid mutation preflight")
                    preflight_wall = now
                    preflight_ok = True
                except BaseException:
                    preflight_invalid.set()
                    raise

            try:
                ack = self._adapter.dispatch_replacement(scope, checked_preflight, bound)
            finally:
                preflight_open = False

            _require(
                preflight_ok and not preflight_invalid.is_set() and ack is True,
                "mutation dispatch unconfirmed",
            )
            _require(self._wall.read() < decision.expires_at, "custody list expired")
            _left(bound)
            return True

        def on_hold_verified(verified_hold: hold_mod.VerifiedHold) -> None:
            self._active_holds.append(verified_hold)
            self._last_generation = max(self._last_generation, verified_hold.generation)

        try:
            submitted = action.rehearse_protected(
                slot_dir,
                expected,
                before,
                started,
                floor=self._compatibility_floor,
                predecessor=predecessor_snapshot,
                authority_signer=self._hold_authority,
                request_hold=guarded_request_hold,
                check_hold=guarded_check_hold,
                read_reserved=guarded_read_reserved,
                active=guarded_active,
                retain=guarded_retain,
                dispatch=guarded_dispatch,
                seen_nonces=self._seen_nonces,
                seen_decisions=self._seen_decisions,
                seen_holds=self._seen_holds,
                seen_live=self._seen_live,
                prior_fleet_epochs=frozenset(self._observed_epochs),
                observed_epochs=action_observed_epochs,
                clock=self._wall,
                on_hold_verified=on_hold_verified,
            )
        except action.Uncertain:
            self._observed_epochs.update(action_observed_epochs)
            self._poison()
            raise
        except action.ProtectedRefusal as exc:
            self._observed_epochs.update(action_observed_epochs)
            clean = (
                exc.clean_proof_insufficient
                and exc.verified_hold is not None
                and not dispatch_entered
                and not retain_entered
                and not hold_uncertain
                and not control_failed
                and not reservation_failed
                and self._protected_journal_clean_after_refusal(slot_name, expected, exc.verified_hold)
            )
            if not clean:
                self._poison()
            else:
                self._pending_refused = (action_name, affected_regions, exc.verified_hold)
                self._predecessor = replace(
                    self._predecessor,
                    generation=self._last_generation,
                    interrupted_hold_sha256=exc.verified_hold.receipt_sha256,
                )
                if time.monotonic() >= deadline:
                    if is_forward:
                        self._expired_forward_steps.add(action_name)
                    else:
                        self._expired_recovery_regions.add(affected_regions[0])
            raise
        except BaseException:
            self._observed_epochs.update(action_observed_epochs)
            self._poison()
            raise action.Uncertain("unexpected action failure") from None

        try:
            _require(
                type(submitted) is action.Submitted
                and preflight_wall is not None
                and type(submitted.decision.hold) is hold_mod.HoldBinding
                and hold_mod._nonzero_hex(submitted.recheck_sha256, hold_mod._HEX64),
                "invalid protected submission",
            )
            verified_hold = submitted.decision.hold.hold
            self._observed_epochs.update(action_observed_epochs)
            _left(deadline)
            self._wall.read()
            self._verify_release_root()
            raw_audit = self._read_slot_journal(slot_name)
            _require(
                raw_audit is not None and sha256(raw_audit).hexdigest() == submitted.audit_sha256,
                "audit journal digest mismatch",
            )
            receipt = self._adapter.fetch_audit_receipt(submitted, raw_audit, deadline)
            _require(
                type(receipt) is AuditReceipt
                and type(receipt.raw) is bytes
                and type(receipt.signature) is bytes
                and type(receipt.sha256) is str
                and receipt.raw == raw_audit
                and receipt.sha256 == submitted.audit_sha256
                and action.verify_submission(
                    expected,
                    submitted.decision,
                    receipt.raw,
                    receipt.signature,
                    self._audit_signer,
                    submitted.audit_sha256,
                    protected=True,
                    expected_recheck_sha256=submitted.recheck_sha256,
                ),
                "external audit receipt unverified",
            )
            _require_exact_reserved(self._adapter.read_reserved(deadline), expected)
            _require(self._adapter.check_control(expected, deadline) is True, "control lost after audit")
            _left(deadline)
            self._wall.read()
        except BaseException:
            self._poison()
            raise action.Uncertain("external audit receipt unverified") from None

        self._pending_refused = None

        self._inflight = _Inflight(
            ordinal=ordinal,
            slot_name=slot_name,
            is_forward=is_forward,
            reserved=expected,
            submitted=submitted,
            receipt=receipt,
            before=deepcopy(before),
            affected_regions=affected_regions,
            keep=dict(keep),
            outgoing=dict(selected),
            kept_in_affected=kept_in_affected,
            action_start_wall=action_start_wall,
            preflight_wall=preflight_wall,
            verified_hold=verified_hold,
        )
        self._committed_regions.update(affected_regions)
        return SubmittedAction(
            ordinal=ordinal,
            action=action_name,
            regions=affected_regions,
            outgoing=expected_outgoing_keys,
            audit_sha256=submitted.audit_sha256,
            nonce_sha256=submitted.decision.evidence.nonce_sha256,
            hold_receipt_sha256=verified_hold.receipt_sha256,
            hold_generation=verified_hold.generation,
        )

    def _execute_action(
        self,
        *,
        is_forward: bool,
        action_name: str,
        affected_regions: tuple[str, ...],
        before: gate.Fleet,
        keep: dict[str, str],
        replacing: frozenset[str],
        started: float,
    ) -> SubmittedAction:
        if self._protected:
            return self._execute_protected_action(
                is_forward=is_forward,
                action_name=action_name,
                affected_regions=affected_regions,
                before=before,
                keep=keep,
                replacing=replacing,
                started=started,
            )
        deadline = started + gate.GATE_SECONDS
        _left(deadline)
        self._verify_release_root()
        _require(self._ordinal < MAX_ACTIONS, "action count bound reached")
        self._ordinal += 1
        ordinal = self._ordinal

        expected = self._build_reserved(ordinal, action_name, before, keep, replacing)
        selected = proof.outgoing(action_name, before, keep, replacing)
        prepared_fleet = admission._prepared(expected, before, selected)
        kept_in_affected = {
            k: m for k, m in before.members.items() if m.region in affected_regions and k not in selected
        }
        action_start_wall = self._wall.read()

        try:
            _require(self._adapter.check_control(self._plan, deadline) is True, "control unavailable")
            reserved_ok = self._adapter.reserve_action(expected, deadline)
            _require(reserved_ok is True, "action reservation refused")
            _left(deadline)
            self._wall.read()
        except Exception:
            self._poison()
            raise proof.Refused("action reservation failed") from None

        slot_name, slot_dir = self._allocate_slot(ordinal)
        owner_thread = threading.current_thread()
        expected_outgoing_keys = tuple(sorted(selected))
        expected_kept_templates = tuple(sorted(keep.items()))
        outgoing_tuples = tuple(
            (m.vm.zone, m.vm.name, m.vm.instance_id) for _, m in sorted(selected.items())
        )

        post_started = 0
        write_uncertain = False
        control_failed = False
        reservation_failed = False
        retain_entered = False
        dispatch_entered = False
        dispatched_once = False
        preflight_wall: float | None = None
        state_guard = threading.Lock()

        def guarded_request(method, path, body, seconds, limit):
            nonlocal post_started, write_uncertain
            _left(deadline)
            self._wall.read()
            if method == "POST":
                with state_guard:
                    post_started += 1
            try:
                result = self._adapter.metadata_request(method, path, body, seconds, limit)
            except Exception:
                if method == "POST":
                    with state_guard:
                        write_uncertain = True
                raise
            if (
                method == "POST"
                and (
                    type(result) is not tuple
                    or len(result) != 2
                    or result[0] not in (200, 412)
                )
            ):
                with state_guard:
                    write_uncertain = True
            return result

        def guarded_fenced(attempt, seconds):
            nonlocal control_failed
            _left(deadline)
            self._wall.read()
            try:
                ok = self._adapter.fence_identity(attempt, seconds)
            except Exception:
                with state_guard:
                    control_failed = True
                raise
            if ok is not True:
                with state_guard:
                    control_failed = True
                return False
            return True

        def guarded_read_reserved(read_deadline):
            nonlocal reservation_failed
            bound = min(deadline, read_deadline)
            _left(bound)
            self._wall.read()
            try:
                current = self._adapter.read_reserved(bound)
            except Exception:
                with state_guard:
                    reservation_failed = True
                raise
            if current != expected:
                with state_guard:
                    reservation_failed = True
                raise proof.Refused("reserved plan mismatch")
            self._wall.read()
            _left(bound)
            return current

        def guarded_active(plan, check_deadline):
            nonlocal control_failed
            if plan != expected:
                with state_guard:
                    control_failed = True
                return False
            bound = min(deadline, check_deadline)
            _left(bound)
            self._wall.read()
            try:
                ok = self._adapter.check_control(expected, bound)
            except Exception:
                with state_guard:
                    control_failed = True
                raise
            if ok is not True:
                with state_guard:
                    control_failed = True
                return False
            self._wall.read()
            _left(bound)
            return True

        def guarded_retain(decision, digest, prefix, pin_deadline):
            nonlocal retain_entered
            retain_entered = True
            bound = min(deadline, pin_deadline)
            _left(bound)
            now = self._wall.read()
            _require(now < decision.expires_at, "custody list expired")
            _require(decision.reserved == expected, "retained plan mismatch")
            _require(decision.evidence.nonce_sha256 not in self._seen_nonces, "replayed challenge")
            pinned = self._adapter.retain_audit_prefix(decision, digest, prefix, bound)
            _require(type(pinned) is str and pinned == prefix, "audit prefix pin mismatch")
            self._seen_nonces.add(decision.evidence.nonce_sha256)
            return pinned

        def guarded_dispatch(decision, preflight):
            nonlocal dispatch_entered, dispatched_once, preflight_wall
            dispatch_entered = True
            _require(threading.current_thread() is owner_thread, "off-thread dispatch")
            _require(not dispatched_once, "duplicate dispatch")
            dispatched_once = True
            _require(decision.reserved == expected, "dispatched plan mismatch")
            _require(
                decision.evidence.action == action_name
                and decision.evidence.outgoing == expected_outgoing_keys
                and decision.evidence.kept_templates == expected_kept_templates,
                "dispatched evidence mismatch",
            )
            bound = min(deadline, decision.deadline)
            _left(bound)
            _require(self._wall.read() < decision.expires_at, "custody list expired")

            scope = MutationScope(
                run=expected.action.run,
                attempt=expected.action.attempt,
                source=expected.action.source,
                reservation_sha256=expected.action.reservation_sha256,
                ordinal=expected.action.ordinal,
                action=action_name,
                region_targets=expected_kept_templates,
                outgoing=outgoing_tuples,
                nonce_sha256=decision.evidence.nonce_sha256,
                decision_sha256=action._digest(decision),
            )

            preflight_open = True
            preflight_used = False
            preflight_ok = False
            preflight_invalid = threading.Event()

            def checked_preflight() -> None:
                nonlocal preflight_used, preflight_ok, preflight_wall
                if not preflight_open or preflight_used or threading.current_thread() is not owner_thread:
                    preflight_invalid.set()
                    raise proof.Refused("invalid mutation preflight")
                preflight_used = True
                try:
                    _left(bound)
                    _require(self._wall.read() < decision.expires_at, "custody list expired")
                    self._verify_release_root()
                    _require(self._adapter.read_reserved(bound) == expected, "reservation lost at mutation")
                    _require(self._adapter.check_control(expected, bound) is True, "control lost at mutation")
                    proof._unchanged(prepared_fleet, bound)
                    preflight()
                    now = self._wall.read()
                    _require(now < decision.expires_at, "custody list expired")
                    _left(bound)
                    _require(not preflight_invalid.is_set(), "invalid mutation preflight")
                    preflight_wall = now
                    preflight_ok = True
                except BaseException:
                    preflight_invalid.set()
                    raise

            try:
                ack = self._adapter.dispatch_replacement(scope, checked_preflight, bound)
            finally:
                preflight_open = False

            _require(
                preflight_ok and not preflight_invalid.is_set() and ack is True,
                "mutation dispatch unconfirmed",
            )
            _require(self._wall.read() < decision.expires_at, "custody list expired")
            _left(bound)
            return True

        try:
            submitted = action.rehearse(
                slot_dir,
                expected,
                before,
                started,
                request=guarded_request,
                fenced=guarded_fenced,
                read_reserved=guarded_read_reserved,
                active=guarded_active,
                retain=guarded_retain,
                dispatch=guarded_dispatch,
            )
        except action.Uncertain:
            self._poison()
            raise
        except proof.Refused:
            journal_clean, drains_done = self._journal_clean_after_refusal(slot_name, expected, post_started)
            clean = (
                not dispatch_entered
                and not retain_entered
                and not write_uncertain
                and not control_failed
                and not reservation_failed
                and journal_clean
            )
            if not clean:
                self._poison()
            else:
                if is_forward and drains_done:
                    self._baseline_fleet = deepcopy(prepared_fleet)
                if time.monotonic() >= deadline:
                    if is_forward:
                        self._expired_forward_steps.add(action_name)
                    else:
                        self._expired_recovery_regions.add(affected_regions[0])
            raise
        except BaseException:
            self._poison()
            raise action.Uncertain("unexpected action failure") from None

        try:
            _require(type(submitted) is action.Submitted and preflight_wall is not None, "invalid submission")
            _left(deadline)
            self._wall.read()
            self._verify_release_root()
            raw_audit = self._read_slot_journal(slot_name)
            _require(
                raw_audit is not None and sha256(raw_audit).hexdigest() == submitted.audit_sha256,
                "audit journal digest mismatch",
            )
            receipt = self._adapter.fetch_audit_receipt(submitted, raw_audit, deadline)
            _require(
                type(receipt) is AuditReceipt
                and type(receipt.raw) is bytes
                and type(receipt.signature) is bytes
                and type(receipt.sha256) is str
                and receipt.raw == raw_audit
                and receipt.sha256 == submitted.audit_sha256
                and action.verify_submission(
                    expected,
                    submitted.decision,
                    receipt.raw,
                    receipt.signature,
                    self._audit_signer,
                    submitted.audit_sha256,
                ),
                "external audit receipt unverified",
            )
            _require(self._adapter.read_reserved(deadline) == expected, "reservation lost after audit")
            _require(self._adapter.check_control(expected, deadline) is True, "control lost after audit")
            _left(deadline)
            self._wall.read()
        except BaseException:
            self._poison()
            raise action.Uncertain("external audit receipt unverified") from None

        self._inflight = _Inflight(
            ordinal=ordinal,
            slot_name=slot_name,
            is_forward=is_forward,
            reserved=expected,
            submitted=submitted,
            receipt=receipt,
            before=deepcopy(before),
            affected_regions=affected_regions,
            keep=dict(keep),
            outgoing=dict(selected),
            kept_in_affected=kept_in_affected,
            action_start_wall=action_start_wall,
            preflight_wall=preflight_wall,
        )
        self._committed_regions.update(affected_regions)
        return SubmittedAction(
            ordinal=ordinal,
            action=action_name,
            regions=affected_regions,
            outgoing=expected_outgoing_keys,
            audit_sha256=submitted.audit_sha256,
            nonce_sha256=submitted.decision.evidence.nonce_sha256,
        )

    def submit_forward(self, step: str) -> SubmittedAction:
        """Prepare, prove, audit, and synchronously submit the next forward wave."""
        self._enter_exclusive()
        try:
            _require(not self._poisoned, "deployment interlock poisoned")
            _require(not self._recovered, "forward action refused after recovery")
            _require(not self._finalized, "release already finalized")
            _require(self._inflight is None, "prior action awaiting confirmation")
            _require(self._next_forward_index < len(final.FORWARD), "all forward waves completed")
            expected_step = final.FORWARD[self._next_forward_index]
            _require(type(step) is str and step == expected_step, "unexpected forward action order")
            if self._protected and self._pending_refused is not None:
                prev_action, prev_regions, prev_hold = self._pending_refused
                _require(
                    prev_action == step
                    and prev_regions == gate.ACTIONS[step]
                    and prev_hold.affected_regions == tuple(sorted(prev_regions)),
                    "cannot switch action after interrupted hold",
                )
            _require(step not in self._expired_forward_steps, "forward action budget exhausted")

            now = self._fresh_start()
            started = self._forward_started.setdefault(step, now)
            deadline = started + gate.GATE_SECONDS
            if now >= deadline:
                self._expired_forward_steps.add(step)
                raise proof.Refused("forward action budget exhausted")

            try:
                self._verify_release_root()
                _require(self._adapter.check_control(self._plan, deadline) is True, "control unavailable")
                before = _read_inventory(deadline)
                self._validate_forward_before(step, before)
            except Exception:
                if time.monotonic() >= deadline:
                    self._expired_forward_steps.add(step)
                self._poison()
                raise proof.Refused("forward prerequisites failed") from None

            if self._baseline_fleet is None:
                self._baseline_fleet = deepcopy(before)
            regions = gate.ACTIONS[step]
            keep = {r: self._targets[r] for r in regions}
            return self._execute_action(
                is_forward=True,
                action_name=step,
                affected_regions=regions,
                before=before,
                keep=keep,
                replacing=frozenset(),
                started=started,
            )
        finally:
            self._leave_exclusive()

    def submit_recovery(
        self,
        region: str,
        *,
        committed: Iterable[str] = (),
        action_name: str | None = None,
    ) -> SubmittedAction | RecoveryNoOp:
        """Run one bounded recovery over the fresh current cohort.

        Permanently prevents further forward actions and successful
        finalization. Distinguishes a same-target no-op from a performed
        recovery without silently cancelling an active participant. Excludes
        all other committed or switching regions from outside holder credit.
        """
        self._enter_exclusive()
        try:
            _require(not self._poisoned, "deployment interlock poisoned")
            _require(not self._finalized, "release already finalized")
            if self._inflight is not None:
                _require(self._inflight.is_forward, "prior recovery awaiting confirmation")
            name = self._validate_recovery_action_name(region, action_name)
            extra_committed = frozenset(committed)
            _require(extra_committed.issubset(gate.REGIONS), "unknown committed region")
            _require(region not in extra_committed, "recovery region marked externally committed")
            _require(self._recovery_count < MAX_RECOVERIES, "recovery bound reached")
            _require(region not in self._expired_recovery_regions, "recovery action budget exhausted")
            if self._protected and self._inflight is None and self._pending_refused is not None:
                prev_action = self._pending_refused[0]
                _require(
                    prev_action == name or prev_action in final.FORWARD,
                    "cannot switch recovery action after interrupted hold",
                )

            now = self._fresh_start()
            started = self._recovery_started.setdefault(region, now)
            deadline = started + gate.GATE_SECONDS
            if now >= deadline:
                self._expired_recovery_regions.add(region)
                raise proof.Refused("recovery action budget exhausted")

            self._verify_release_root()
            try:
                _require(self._adapter.check_control(self._plan, deadline) is True, "control unavailable")
            except Exception:
                self._poison()
                raise proof.Refused("recovery control unavailable") from None
            before = _read_inventory(deadline)
            _validate_fleet_identities(before)
            _require(
                all(m.vm.instance_id not in self._retired_instance_ids for m in before.members.values()),
                "retired instance identity reused",
            )

            # Entering recovery permanently prevents successful finalization
            # and forward continuation, including for a same-target no-op.
            if self._protected and self._inflight is not None:
                _require(
                    self._inflight.verified_hold is not None and self._predecessor is not None,
                    "missing protected hold",
                )
                _require(
                    self._inflight.verified_hold.affected_regions == tuple(sorted(self._inflight.affected_regions)),
                    "interrupted hold scope mismatch",
                )
                try:
                    self._check_live_hold(self._inflight.verified_hold, "cancellation", deadline)
                except BaseException:
                    self._poison()
                    raise proof.Refused("interrupted hold unverified at cancellation") from None
                self._predecessor = replace(
                    self._predecessor,
                    generation=max(self._predecessor.generation, self._last_generation),
                    interrupted_hold_sha256=self._inflight.verified_hold.receipt_sha256,
                )
            elif self._protected and self._pending_refused is not None:
                prev_action, prev_regions, prev_hold = self._pending_refused
                _require(
                    prev_action == name or prev_action in final.FORWARD,
                    "cannot switch recovery action after interrupted hold",
                )
                _require(
                    self._predecessor is not None
                    and prev_hold.affected_regions == tuple(sorted(prev_regions)),
                    "interrupted hold scope mismatch",
                )
                try:
                    self._check_live_hold(prev_hold, "cancellation", deadline)
                except BaseException:
                    self._poison()
                    raise proof.Refused("interrupted hold unverified at cancellation") from None
                self._predecessor = replace(
                    self._predecessor,
                    generation=max(self._predecessor.generation, self._last_generation),
                    interrupted_hold_sha256=prev_hold.receipt_sha256,
                )
                if prev_action in final.FORWARD:
                    self._committed_regions.update(prev_regions)
                    self._pending_refused = None
            self._recovered = True
            self._inflight = None

            if self._is_same_target_noop(region, before):
                _require(
                    region not in self._committed_regions,
                    "active participant requires reconciled completion or cancellation",
                )
                try:
                    _left(deadline)
                    self._wall.read()
                    self._verify_release_root()
                    _require(self._adapter.check_control(self._plan, deadline) is True, "control lost")
                    confirmed = _read_inventory(deadline)
                    _require(confirmed == before, "inventory changed during recovery check")
                except proof.Refused:
                    self._poison()
                    raise
                except Exception:
                    self._poison()
                    raise proof.Refused("recovery control unavailable") from None
                self._recovery_count += 1
                return RecoveryNoOp(region=region, action=name, target=self._restoration[region])

            _require(region not in self._recovered_regions, "region already recovered")
            _require(
                before.stable.get(region) is True and not before.without_vm.get(region),
                "recovery region not stable",
            )
            _require(
                all(m.action == "NONE" for m in before.members.values() if m.region == region),
                "recovery region busy",
            )

            excluded = set(self._committed_regions - {region}) | set(extra_committed)
            excluded.update(r for r, stable in before.stable.items() if r != region and stable is not True)
            excluded.update(r for r, missing in before.without_vm.items() if r != region and missing)
            excluded.update(
                m.region for m in before.members.values() if m.region != region and m.action != "NONE"
            )
            self._recovery_count += 1
            keep = {region: self._restoration[region]}
            return self._execute_action(
                is_forward=False,
                action_name=name,
                affected_regions=(region,),
                before=before,
                keep=keep,
                replacing=frozenset(excluded),
                started=started,
            )
        finally:
            self._leave_exclusive()

    def confirm_cancellation(self) -> hold_mod.VerifiedHoldLive:
        """Verify that the active protected boot hold remains live at cancellation.

        Never clears or releases the hold, permanently blocks forward progress
        and finalization, and poisons the release on any failure or ambiguity.
        """
        self._enter_exclusive()
        try:
            _require(self._protected, "cancellation hold check requires protected mode")
            _require(not self._poisoned, "deployment interlock poisoned")
            _require(not self._finalized, "release already finalized")
            target_hold = (
                self._inflight.verified_hold
                if self._inflight is not None and self._inflight.verified_hold is not None
                else (self._active_holds[-1] if self._active_holds else None)
            )
            _require(target_hold is not None, "no active boot hold to verify at cancellation")
            started = self._fresh_start()
            deadline = started + gate.GATE_SECONDS
            try:
                self._verify_release_root()
                _require(self._adapter.check_control(self._plan, deadline) is True, "control unavailable")
                verified = self._check_live_hold(target_hold, "cancellation", deadline)
                _left(deadline)
                self._wall.read()
            except BaseException:
                self._poison()
                raise proof.Refused("boot hold unverified at cancellation") from None
            self._recovered = True
            return verified
        finally:
            self._leave_exclusive()

    def _check_nonparticipants_and_kept(
        self,
        inflight: _Inflight,
        after: gate.Fleet,
        nonparticipant_regions: set[str],
    ) -> None:
        _validate_fleet_identities(after)
        for region in nonparticipant_regions:
            _require(after.targets[region] == inflight.before.targets[region], "nonparticipant target changed")
            _require(
                after.without_vm.get(region, []) == inflight.before.without_vm.get(region, []),
                "nonparticipant pending VM changed",
            )
            before_members = {k: m for k, m in inflight.before.members.items() if m.region == region}
            after_members = {k: m for k, m in after.members.items() if m.region == region}
            _require(after_members == before_members, "nonparticipant members changed")

        for key, member in inflight.kept_in_affected.items():
            _require(after.members.get(key) == member, "kept member changed or disappeared")

        for region in inflight.affected_regions:
            _require(
                after.targets[region] in (inflight.before.targets[region], inflight.keep[region]),
                "unexpected target during settlement",
            )

    def _is_settled(self, inflight: _Inflight, after: gate.Fleet) -> bool:
        if not inflight.outgoing.keys().isdisjoint(after.members.keys()):
            return False
        for region in inflight.affected_regions:
            if (
                after.targets[region] != inflight.keep[region]
                or after.stable[region] is not True
                or after.without_vm.get(region)
            ):
                return False
            members = [m for m in after.members.values() if m.region == region]
            if not members:
                return False
            if any(m.template != inflight.keep[region] or m.action != "NONE" for m in members):
                return False
        return True

    def _verify_settled_identities(
        self,
        inflight: _Inflight,
        after: gate.Fleet,
        watched_regions: set[str],
    ) -> tuple[str, ...]:
        before_watched = {k for k, m in inflight.before.members.items() if m.region in watched_regions}
        after_watched = {k for k, m in after.members.items() if m.region in watched_regions}
        disappeared = before_watched - after_watched
        _require(disappeared == set(inflight.outgoing.keys()), "unexplained VM disappearance")

        outgoing_ids = {m.vm.instance_id for m in inflight.outgoing.values()}
        settled_keys: list[str] = []
        for region in inflight.affected_regions:
            before_count = sum(1 for m in inflight.before.members.values() if m.region == region)
            after_region = {k: m for k, m in after.members.items() if m.region == region}
            _require(len(after_region) == before_count, "affected region size changed")
            for key, member in sorted(after_region.items()):
                _require(member.template == inflight.keep[region], "settled member template mismatch")
                _require(member.action == "NONE", "settled member action active")
                if key not in inflight.kept_in_affected:
                    _require(
                        member.vm.instance_id not in outgoing_ids
                        and member.vm.instance_id not in self._retired_instance_ids,
                        "reused outgoing or retired identity",
                    )
                    _require(member.drain is None, "fresh settled member unexpectedly drained")
                settled_keys.append(key)
        return tuple(sorted(settled_keys))

    def _verify_operation_history(
        self,
        inflight: _Inflight,
        watched_regions: set[str],
        nonparticipant_regions: set[str],
        deadline: float,
    ) -> dict[str, tuple[str, DeletionRecord | TemplateChangeRecord]]:
        watched_zones = tuple(
            sorted({m.vm.zone for m in inflight.before.members.values() if m.region in watched_regions})
        )
        deletions = self._adapter.read_deletions(inflight.action_start_wall, watched_zones, deadline)
        _left(deadline)
        after_del_wall = self._wall.read()
        _require(
            isinstance(deletions, Sequence) and not isinstance(deletions, (str, bytes)),
            "invalid deletion history",
        )
        _require(len(deletions) <= 1024, "deletion history bound exceeded")

        outgoing_ids = {(m.vm.zone, m.vm.name, m.vm.instance_id) for m in inflight.outgoing.values()}
        accounted: set[tuple[str, str, str]] = set()
        seen_del_ops: set[str] = set()
        new_ops: dict[str, tuple[str, DeletionRecord | TemplateChangeRecord]] = {}
        for record in deletions:
            _require(type(record) is DeletionRecord, "invalid deletion record")
            _require(
                type(record.zone) is str
                and "-" in record.zone
                and type(record.name) is str
                and len(record.name) <= 63
                and bool(_VM_NAME.fullmatch(record.name))
                and metadata._numeric(record.instance_id)
                and _finite_number(record.inserted_at)
                and type(record.operation_id) is str
                and bool(_OPERATION_ID.fullmatch(record.operation_id))
                and type(record.status) is str
                and record.status == "DONE"
                and record.error is None,
                "malformed or non-terminal deletion record",
            )
            region = record.zone.rsplit("-", 1)[0]
            _require(
                region in gate.REGIONS
                and bool(re.fullmatch(re.escape(region) + r"-[a-z]\Z", record.zone)),
                "invalid deletion zone",
            )
            _require(record.inserted_at <= after_del_wall, "future deletion timestamp")
            _require(record.operation_id not in seen_del_ops, "duplicate deletion operation id")
            seen_del_ops.add(record.operation_id)
            if record.operation_id in self._accepted_ops:
                prev_kind, prev_rec = self._accepted_ops[record.operation_id]
                _require(prev_kind == "delete" and prev_rec == record, "changed or reused operation id")
                continue
            if record.inserted_at < inflight.action_start_wall:
                continue
            if region not in watched_regions:
                continue
            identity = (record.zone, record.name, record.instance_id)
            _require(identity in outgoing_ids, "unapproved VM deletion in history")
            _require(identity not in accounted, "duplicate deletion for outgoing VM")
            _require(record.inserted_at >= inflight.preflight_wall, "deletion predates preflight")
            accounted.add(identity)
            new_ops[record.operation_id] = ("delete", record)
        _require(accounted == outgoing_ids and len(new_ops) == len(outgoing_ids), "missing approved deletion history")

        watched_sorted = tuple(sorted(watched_regions))
        changes = self._adapter.read_template_changes(inflight.action_start_wall, watched_sorted, deadline)
        _left(deadline)
        after_tpl_wall = self._wall.read()
        _require(
            isinstance(changes, Sequence) and not isinstance(changes, (str, bytes)),
            "invalid template change history",
        )
        _require(len(changes) <= 1024, "template history bound exceeded")

        by_region: dict[str, list[TemplateChangeRecord]] = {r: [] for r in watched_regions}
        seen_tpl_ops: set[str] = set()
        for record in changes:
            _require(type(record) is TemplateChangeRecord, "invalid template change record")
            _require(
                type(record.region) is str
                and record.region in gate.REGIONS
                and type(record.template) is str
                and _finite_number(record.inserted_at)
                and type(record.operation_id) is str
                and bool(_OPERATION_ID.fullmatch(record.operation_id))
                and type(record.status) is str
                and record.status == "DONE"
                and record.error is None,
                "malformed or non-terminal template change record",
            )
            admission._template(record.template)
            _require(record.inserted_at <= after_tpl_wall, "future template change timestamp")
            _require(record.operation_id not in seen_tpl_ops, "duplicate template operation id")
            _require(record.operation_id not in seen_del_ops, "operation id reused across kinds")
            seen_tpl_ops.add(record.operation_id)
            if record.operation_id in self._accepted_ops:
                prev_kind, prev_rec = self._accepted_ops[record.operation_id]
                _require(prev_kind == "template" and prev_rec == record, "changed or reused operation id")
                continue
            if record.inserted_at < inflight.action_start_wall:
                continue
            if record.region in by_region:
                by_region[record.region].append(record)

        for region in inflight.affected_regions:
            entries = by_region[region]
            _require(len(entries) == 1, "missing or extra template change (possible missed recovery)")
            entry = entries[0]
            _require(entry.template == inflight.keep[region], "template history target mismatch")
            _require(entry.inserted_at >= inflight.preflight_wall, "template change predates preflight")
            _require(entry.operation_id not in new_ops, "reused operation id across wave peers")
            new_ops[entry.operation_id] = ("template", entry)

        for region in nonparticipant_regions:
            _require(not by_region[region], "unexpected nonparticipant template change")

        return new_ops

    def _derive_settled_predecessor(
        self,
        inflight: _Inflight,
        settled_keys: tuple[str, ...],
        new_ops: dict[str, tuple[str, DeletionRecord | TemplateChangeRecord]],
    ) -> hold_mod.PredecessorEvidence:
        _require(inflight.verified_hold is not None, "missing protected hold")
        settled_sha = hold_mod.settlement_digest(
            ordinal=inflight.ordinal,
            action_name=inflight.reserved.action.name,
            outgoing=sorted(inflight.outgoing),
            settled=settled_keys,
            operation_ids=sorted(new_ops),
            hold_receipt_sha256=inflight.verified_hold.receipt_sha256,
            audit_sha256=inflight.submitted.audit_sha256,
        )
        return hold_mod.PredecessorEvidence(
            generation=inflight.verified_hold.generation,
            settlement_sha256=settled_sha,
            audit_sha256=inflight.submitted.audit_sha256,
            hold_sha256=inflight.verified_hold.receipt_sha256,
            interrupted_hold_sha256="",
        )

    def _verify_protected_control_and_reservation(
        self,
        expected: admission.Reserved,
        deadline: float,
        *,
        min_monotonic: float | None = None,
    ) -> float:
        started_mono = self._monotonic_now()
        _require(started_mono < deadline, "interlock deadline")
        if min_monotonic is not None:
            _require(started_mono >= min_monotonic, "clock invalid")
        self._wall.read()
        self._verify_release_root()
        _require_exact_reserved(self._adapter.read_reserved(deadline), expected)
        mid_mono = self._monotonic_now()
        _require(mid_mono >= started_mono and mid_mono < deadline, "interlock deadline")
        self._wall.read()
        _require(self._adapter.check_control(expected, deadline) is True, "control lost")
        finished_mono = self._monotonic_now()
        _require(finished_mono >= mid_mono and finished_mono < deadline, "interlock deadline")
        self._wall.read()
        return finished_mono

    def _confirm_protected_settled_boundary(
        self,
        expected: admission.Reserved,
        settled_fleet: gate.Fleet,
        deadline: float,
        *,
        min_monotonic: float | None = None,
    ) -> float:
        before_mono = self._verify_protected_control_and_reservation(
            expected,
            deadline,
            min_monotonic=min_monotonic,
        )
        observed = _read_inventory(deadline)
        after_read_mono = self._monotonic_now()
        _require(after_read_mono >= before_mono and after_read_mono < deadline, "interlock deadline")
        self._wall.read()
        _validate_protected_settling_fleet(observed)
        _require(observed == settled_fleet, "fleet drifted during settlement verification")
        return self._verify_protected_control_and_reservation(
            expected,
            deadline,
            min_monotonic=after_read_mono,
        )

    def _reconcile_protected_forward(
        self,
        *,
        inflight: _Inflight,
        expected_predecessor: hold_mod.PredecessorEvidence,
        settled_fleet: gate.Fleet,
        deadline: float,
    ) -> None:
        _require(inflight.verified_hold is not None, "missing protected hold")
        decision_id = inflight.verified_hold.decision_id
        _require(
            type(decision_id) is str and bool(hold_mod._DECISION_ID.fullmatch(decision_id)),
            "invalid hold decision id",
        )
        hold_mod.validate_predecessor(expected_predecessor)

        reconcile_started = self._monotonic_now()
        _require(reconcile_started < deadline, "interlock deadline")
        self._wall.read()
        reconcile_deadline = float(min(deadline, reconcile_started + gate.READ_SECONDS))
        _require(_finite_number(reconcile_deadline) and reconcile_deadline > reconcile_started, "interlock deadline")

        committed = self._adapter.reconcile_forward(decision_id, reconcile_deadline)

        reconcile_finished = self._monotonic_now()
        _require(
            reconcile_finished >= reconcile_started
            and reconcile_finished < reconcile_deadline
            and reconcile_finished < deadline,
            "reconciliation deadline exceeded",
        )
        self._wall.read()

        hold_mod.validate_predecessor(committed)
        _require(
            type(committed.generation) is int
            and committed.generation == expected_predecessor.generation
            and type(committed.settlement_sha256) is str
            and committed.settlement_sha256 == expected_predecessor.settlement_sha256
            and type(committed.audit_sha256) is str
            and committed.audit_sha256 == expected_predecessor.audit_sha256
            and type(committed.hold_sha256) is str
            and committed.hold_sha256 == expected_predecessor.hold_sha256
            and type(committed.interrupted_hold_sha256) is str
            and committed.interrupted_hold_sha256 == expected_predecessor.interrupted_hold_sha256
            and committed == expected_predecessor,
            "reconciled predecessor mismatch",
        )

        # Confirm release root, exact reservation, control, unchanged fleet,
        # and clocks before and after the post-reconciliation inventory read
        # without re-checking the live hold, which may now be completed remotely.
        self._confirm_protected_settled_boundary(
            inflight.reserved,
            settled_fleet,
            deadline,
            min_monotonic=reconcile_finished,
        )

    def confirm_completion(
        self,
        *,
        settlement_seconds: float | None = None,
        poll_seconds: float | None = None,
    ) -> ConfirmedAction:
        """Wait for and verify full settlement of the single in-flight action.

        Verifies live lifecycle control, fresh exact settled identities,
        unchanged nonparticipants, exact targets, approved deletion and
        template history, no unexplained disappearance, and no missed
        recovery. Any failure or timeout poisons the release.
        """
        self._enter_exclusive()
        try:
            _require(not self._poisoned, "deployment interlock poisoned")
            _require(not self._finalized, "release already finalized")
            inflight = self._inflight
            _require(inflight is not None, "no submitted action awaiting confirmation")
            if inflight.is_forward:
                _require(not self._recovered, "forward confirmation refused after recovery")

            budget = self._settlement_seconds if settlement_seconds is None else settlement_seconds
            interval = self._poll_seconds if poll_seconds is None else poll_seconds
            _require(_finite_number(budget) and 0 < budget <= MAX_SETTLEMENT_SECONDS, "invalid settlement budget")
            _require(_finite_number(interval) and 0 <= interval <= gate.READ_SECONDS, "invalid poll interval")

            started = self._fresh_start()
            deadline = started + float(budget)
            watched_regions = set(gate.REGIONS) - set(inflight.reserved.replacing)
            nonparticipant_regions = watched_regions - set(inflight.affected_regions)

            try:
                settled_fleet: gate.Fleet | None = None
                while True:
                    if self._protected:
                        poll_mono = self._verify_protected_control_and_reservation(inflight.reserved, deadline)
                    else:
                        _left(deadline)
                        self._wall.read()
                        self._verify_release_root()
                        _require(self._adapter.read_reserved(deadline) == inflight.reserved, "reservation lost")
                        _require(self._adapter.check_control(inflight.reserved, deadline) is True, "control lost")

                    current = _read_inventory(deadline)
                    if self._protected:
                        after_poll_mono = self._monotonic_now()
                        _require(after_poll_mono >= poll_mono and after_poll_mono < deadline, "interlock deadline")
                        self._wall.read()
                        _validate_protected_settling_fleet(current)
                    self._check_nonparticipants_and_kept(inflight, current, nonparticipant_regions)
                    if self._is_settled(inflight, current):
                        settled_fleet = current
                        break

                    remaining = deadline - time.monotonic()
                    _require(remaining > 0, "settlement deadline exceeded")
                    wait = min(float(interval), remaining)
                    if wait > 0:
                        time.sleep(wait)
                    _left(deadline)

                _require(settled_fleet is not None, "settlement unavailable")
                settled_keys = self._verify_settled_identities(inflight, settled_fleet, watched_regions)
                new_ops = self._verify_operation_history(
                    inflight, watched_regions, nonparticipant_regions, deadline
                )
                next_predecessor: hold_mod.PredecessorEvidence | None = None
                if self._protected:
                    _require(inflight.verified_hold is not None, "missing protected hold")
                    self._check_live_hold(inflight.verified_hold, "completion", deadline)
                    next_predecessor = self._derive_settled_predecessor(inflight, settled_keys, new_ops)
                    self._confirm_protected_settled_boundary(inflight.reserved, settled_fleet, deadline)
                    if inflight.is_forward:
                        self._reconcile_protected_forward(
                            inflight=inflight,
                            expected_predecessor=next_predecessor,
                            settled_fleet=settled_fleet,
                            deadline=deadline,
                        )
                else:
                    # Confirm control, reservation, and exact settled fleet once more
                    # after history verification before counting completion.
                    _left(deadline)
                    self._wall.read()
                    self._verify_release_root()
                    _require(self._adapter.read_reserved(deadline) == inflight.reserved, "reservation lost after history")
                    _require(self._adapter.check_control(inflight.reserved, deadline) is True, "control lost after history")
                    final_check = _read_inventory(deadline)
                    _require(final_check == settled_fleet, "fleet drifted during settlement verification")
                    _left(deadline)
                    self._wall.read()
            except BaseException:
                self._poison()
                raise action.Uncertain("action settlement unconfirmed") from None

            self._inflight = None
            for region in inflight.affected_regions:
                self._committed_regions.discard(region)
            self._last_settled_fleet = deepcopy(settled_fleet)
            self._retired_instance_ids.update(m.vm.instance_id for m in inflight.outgoing.values())
            self._accepted_ops.update(new_ops)
            if self._protected:
                _require(next_predecessor is not None, "missing protected predecessor")
                self._predecessor = next_predecessor

            if inflight.is_forward:
                self._baseline_fleet = deepcopy(settled_fleet)
                self._completed_forward.append(
                    final.Completed(self._plan.transition, inflight.submitted.decision.evidence)
                )
                self._verified_audits.append(
                    (inflight.reserved, inflight.submitted, inflight.receipt, inflight.slot_name)
                )
                for region in inflight.affected_regions:
                    self._settled_forward_members[region] = {
                        k: m for k, m in settled_fleet.members.items() if m.region == region
                    }
                self._next_forward_index += 1
            else:
                self._recovered_regions.add(inflight.affected_regions[0])

            return ConfirmedAction(
                ordinal=inflight.ordinal,
                action=inflight.reserved.action.name,
                regions=inflight.affected_regions,
                outgoing=tuple(sorted(inflight.outgoing)),
                settled=settled_keys,
                audit_sha256=inflight.submitted.audit_sha256,
                nonce_sha256=inflight.submitted.decision.evidence.nonce_sha256,
                hold_receipt_sha256=inflight.verified_hold.receipt_sha256 if inflight.verified_hold else None,
                hold_generation=inflight.verified_hold.generation if inflight.verified_hold else None,
            )
        finally:
            self._leave_exclusive()

    def run_forward(
        self,
        step: str,
        *,
        settlement_seconds: float | None = None,
        poll_seconds: float | None = None,
    ) -> ConfirmedAction:
        """Submit and confirm the next forward wave in strict release order."""
        self.submit_forward(step)
        return self.confirm_completion(settlement_seconds=settlement_seconds, poll_seconds=poll_seconds)

    def run_recovery(
        self,
        region: str,
        *,
        committed: Iterable[str] = (),
        action_name: str | None = None,
        settlement_seconds: float | None = None,
        poll_seconds: float | None = None,
    ) -> ConfirmedAction | RecoveryNoOp:
        """Submit and confirm one recovery action, or return RecoveryNoOp."""
        outcome = self.submit_recovery(region, committed=committed, action_name=action_name)
        if type(outcome) is RecoveryNoOp:
            return outcome
        return self.confirm_completion(settlement_seconds=settlement_seconds, poll_seconds=poll_seconds)

    def _reverify_completed_audits(self) -> None:
        _require(len(self._verified_audits) == len(final.FORWARD), "missing completed wave audits")
        for expected, submitted, receipt, slot_name in self._verified_audits:
            raw = self._read_slot_journal(slot_name)
            _require(
                raw is not None
                and raw == receipt.raw
                and sha256(raw).hexdigest() == submitted.audit_sha256
                and action.verify_submission(
                    expected,
                    submitted.decision,
                    receipt.raw,
                    receipt.signature,
                    self._audit_signer,
                    submitted.audit_sha256,
                    protected=self._protected,
                    expected_recheck_sha256=submitted.recheck_sha256 if self._protected else None,
                ),
                "completed wave audit evidence missing or altered",
            )

    def _verify_final_accepted_list(
        self,
        coverage: final.Coverage,
        required_digests: set[str],
        deadline: float,
    ) -> int:
        _left(deadline)
        now_before = self._wall.read()
        release = gate.release
        lists = release.parallel(
            {h: lambda h=h: release.list_attempt(h) for h in release.TRUST_HOSTS},
            min(gate.READ_SECONDS, _left(deadline)),
        )
        _left(deadline)
        now_after = self._wall.read()
        _require(
            not release.decision(lists, self._plan.transition.incoming, required_digests, []),
            "final accepted list incomplete or disagreed",
        )
        first = lists[release.TRUST_HOSTS[0]]
        parsed = first.parsed
        _require(
            parsed.sha256_hex == coverage.custody_list_sha256
            and sha256(first.raw).hexdigest() == coverage.custody_list_sha256,
            "final accepted list digest mismatch",
        )
        _require(now_before <= now_after < parsed.expires_at, "final accepted list expired")
        return parsed.expires_at

    def finalize(self) -> Finalized:
        """Prove full epoch union on all incoming VMs and narrow synchronously.

        Reachable only after confirmed completion of all three forward waves
        with zero recoveries and zero poisoning. Verifies all incoming
        instances, at least two separate matching holders, no challenge
        replay, exact transition, retained final evidence, verified accepted
        list identity and expiry across both trust hosts, and live exclusive
        control before invoking the synchronous narrow callback.
        """
        self._enter_exclusive()
        try:
            _require(not self._poisoned, "deployment interlock poisoned")
            _require(not self._recovered, "finalization refused after recovery")
            _require(not self._finalized, "release already finalized")
            _require(self._inflight is None and not self._committed_regions, "unconfirmed work pending")
            _require(
                self._next_forward_index == len(final.FORWARD)
                and len(self._completed_forward) == len(final.FORWARD)
                and tuple(c.evidence.action for c in self._completed_forward) == final.FORWARD,
                "incomplete forward replacement history",
            )

            started = self._fresh_start()
            start_wall = self._wall.read()
            deadline = started + gate.GATE_SECONDS
            try:
                self._verify_release_root()
                self._reverify_completed_audits()
                _require(self._adapter.check_control(self._plan, deadline) is True, "control unavailable")
                _require(self._adapter.check_final_reservation(self._plan, deadline) is True, "reservation lost")
                fleet = _read_inventory(deadline)
                _validate_fleet_identities(fleet)
                _require(
                    all(m.vm.instance_id not in self._retired_instance_ids for m in fleet.members.values()),
                    "retired instance identity reused",
                )
                final._settled(self._plan.transition, fleet)
                _require(len(fleet.members) >= 2, "at least two separate incoming holders required")
                _require(
                    self._last_settled_fleet is not None
                    and self._baseline_fleet is not None
                    and fleet == self._baseline_fleet
                    and fleet.members == self._last_settled_fleet.members,
                    "settled incoming fleet drifted before finalization",
                )
            except Exception:
                self._poison()
                raise proof.Refused("finalization prerequisites unavailable") from None

            expected_epochs = set(self._plan.transition.initial_epochs)
            if self._protected:
                expected_epochs.update(self._observed_epochs)
            donor_digests: set[str] = set()
            for completed in self._completed_forward:
                expected_epochs.update(epoch for epoch, _ in completed.evidence.holders)
                donor_digests.update(digest for _, digest, _ in completed.evidence.proofs)
            restoration_digests = {digest for _, _, digest in self._plan.restoration}
            required_digests = donor_digests | restoration_digests
            if self._protected:
                _require(self._compatibility_floor is not None, "missing compatibility floor")
                hold_mod.validate_floor(
                    self._compatibility_floor,
                    required_digests | {self._plan.transition.incoming},
                )
            _require(bool(expected_epochs), "missing epoch union")

            owner_thread = threading.current_thread()
            narrow_entered = False
            still_reserved_ok = False
            control_or_evidence_lost = False
            final_expires_at: int | None = None
            narrow_deadline = deadline
            final_result: list[Finalized] = []

            def still_reserved(coverage: final.Coverage, check_deadline: float) -> bool:
                nonlocal still_reserved_ok, control_or_evidence_lost, final_expires_at, narrow_deadline
                _require(threading.current_thread() is owner_thread, "off-thread final reservation")
                _require(type(coverage) is final.Coverage, "invalid coverage record")
                bound = min(deadline, check_deadline)
                _left(bound)
                began_mono = time.monotonic()
                began_wall = self._wall.read()
                _require(coverage.transition == self._plan.transition, "final transition mismatch")
                _require(coverage.actions == tuple(self._completed_forward), "final actions mismatch")
                _require(coverage.nonce_sha256 not in self._seen_nonces, "replayed final challenge")
                _require(expected_epochs.issubset(coverage.epochs), "incomplete final epoch union")
                _require(
                    len(coverage.answers) == len(fleet.members)
                    and {k for k, _ in coverage.answers} == fleet.members.keys(),
                    "incomplete incoming coverage answers",
                )
                distinct_holders = {fleet.members[k].vm.instance_id for k, _ in coverage.answers}
                _require(len(distinct_holders) >= 2, "fewer than two separate matching holders")

                try:
                    self._verify_release_root()
                    self._reverify_completed_audits()
                    _require(self._adapter.check_control(self._plan, bound) is True, "control lost")
                    _require(self._adapter.check_final_reservation(self._plan, bound) is True, "reservation lost")
                    expires_at = self._verify_final_accepted_list(coverage, required_digests, bound)
                    tightened = min(
                        bound,
                        started + (expires_at - start_wall),
                        began_mono + (expires_at - began_wall),
                    )
                    _left(tightened)
                    _require(self._wall.read() < expires_at, "final accepted list expired")
                    _require(
                        self._adapter.retain_final_coverage(coverage, tightened) is True,
                        "final evidence not retained",
                    )
                except Exception:
                    control_or_evidence_lost = True
                    raise

                self._seen_nonces.add(coverage.nonce_sha256)
                final_expires_at = expires_at
                narrow_deadline = tightened
                _require(self._wall.read() < expires_at, "final accepted list expired")
                _left(narrow_deadline)
                still_reserved_ok = True
                return True

            def narrow(coverage: final.Coverage) -> bool:
                nonlocal narrow_entered
                narrow_entered = True
                _require(
                    still_reserved_ok and final_expires_at is not None and threading.current_thread() is owner_thread,
                    "unchecked narrow",
                )
                bound = narrow_deadline
                _left(bound)
                _require(self._wall.read() < final_expires_at, "final accepted list expired")

                scope = NarrowScope(
                    transition=self._plan.transition,
                    reservation_sha256=self._plan.reservation_sha256,
                    incoming=self._plan.transition.incoming,
                    nonce_sha256=coverage.nonce_sha256,
                    custody_list_sha256=coverage.custody_list_sha256,
                    epochs=coverage.epochs,
                    holders=tuple(sorted(k for k, _ in coverage.answers)),
                )

                preflight_open = True
                preflight_used = False
                preflight_ok = False
                preflight_invalid = threading.Event()
                preflight_expires = final_expires_at

                def checked_preflight() -> None:
                    nonlocal preflight_used, preflight_ok, preflight_expires
                    if not preflight_open or preflight_used or threading.current_thread() is not owner_thread:
                        preflight_invalid.set()
                        raise proof.Refused("invalid narrow preflight")
                    preflight_used = True
                    try:
                        _left(bound)
                        _require(self._wall.read() < final_expires_at, "final accepted list expired")
                        self._verify_release_root()
                        self._reverify_completed_audits()
                        _require(self._adapter.check_control(self._plan, bound) is True, "control lost at narrow")
                        _require(
                            self._adapter.check_final_reservation(self._plan, bound) is True,
                            "reservation lost at narrow",
                        )
                        checked_exp = self._verify_final_accepted_list(coverage, required_digests, bound)
                        _require(checked_exp == final_expires_at, "final accepted list expiry changed")
                        proof._unchanged(fleet, bound)
                        _require(self._wall.read() < checked_exp, "final accepted list expired")
                        _left(bound)
                        _require(not preflight_invalid.is_set(), "invalid narrow preflight")
                        preflight_expires = checked_exp
                        preflight_ok = True
                    except BaseException:
                        preflight_invalid.set()
                        raise

                try:
                    ack = self._adapter.narrow_custody_list(scope, checked_preflight, bound)
                finally:
                    preflight_open = False

                _require(
                    preflight_ok and not preflight_invalid.is_set() and ack is True,
                    "narrowing unconfirmed",
                )
                _require(self._wall.read() < preflight_expires, "final accepted list expired")
                _left(bound)
                final_result.append(
                    Finalized(
                        run=self._plan.transition.run,
                        attempt=self._plan.transition.attempt,
                        source=self._plan.transition.source,
                        nonce_sha256=coverage.nonce_sha256,
                        custody_list_sha256=coverage.custody_list_sha256,
                        epochs=coverage.epochs,
                        holder_count=len(coverage.answers),
                    )
                )
                return True

            try:
                ok = final.with_coverage(
                    self._plan.transition,
                    tuple(self._completed_forward),
                    fleet,
                    started,
                    still_reserved,
                    narrow,
                )
            except BaseException:
                if narrow_entered:
                    self._poison()
                    raise action.Uncertain("final narrowing unconfirmed") from None
                if control_or_evidence_lost:
                    self._poison()
                raise proof.Refused("finalization refused") from None

            if ok is not True or len(final_result) != 1:
                self._poison()
                raise action.Uncertain("final narrowing unconfirmed")

            self._finalized = True
            return final_result[0]
        finally:
            self._leave_exclusive()

    def run_release(
        self,
        *,
        settlement_seconds: float | None = None,
        poll_seconds: float | None = None,
    ) -> Finalized:
        """Execute Central, Joint Wave, West, and final narrowing end-to-end."""
        for step in final.FORWARD:
            self.run_forward(step, settlement_seconds=settlement_seconds, poll_seconds=poll_seconds)
        return self.finalize()
