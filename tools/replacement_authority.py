"""Independent authority decision logic for boot-hold clearance and protected audits.

Narrow decision component for a separate trusted service: no CLI, listener,
transport, private keys, cloud APIs, environment switches, runner hooks, fake
signers, production deployment, or raw signing entry. No permissive defaults.

External obligations:
- AuthorityAdapter: authenticated independent reads only; never learns expected
  state from requests. Supplies immutable boot challenges (issue/expiry),
  authorized release snapshots (image floor, member, numeric uint64 VM id,
  non-zero boot id, generation, prior settled action digest, reservation,
  signed custody list digest, sorted unique nonempty required epochs, operator
  drain, durable holds incl. successor groups, pending/unreconciled mutations,
  rollback regression), and separately retained protected audit slot records
  (plan, protected Admission with HoldBinding, floor, RecheckEvidence,
  VerifiedHoldLive at preflight, reconciled successful submission, pinned
  proved prefix hash, full audit hash, expected recheck hash, complete audit).
- AuthorityStore: atomic durable single-use consumption serialized against
  refusal-to-issue boot holds (verified by tools/replacement_hold.py). Rejects
  duplicates, active/successor holds, or generation regressions and persists
  the conservative lease upper bound ClearanceCommitment.max_lease_seconds =
  ch.expires_at - ch.issued_at (full challenge lifetime, bounded by
  MAX_BOOT_HOLD_PERMIT_SECONDS = 120s, independently of any shorter permit
  interval expires_at - not_before) BEFORE any remote sign attempt. The durable
  store MUST retain the deny/hold conflict through BOTH permit.expires_at (wall
  expiry) AND at least max_lease_seconds of trustworthy elapsed time since
  durable consume, or until positive consumption is durably recorded. Hold
  commits MUST block new clearances and wait out or positively consume ALL
  outstanding clearances (including across clock uncertainty, restarts, delayed
  or ambiguous remote sign calls, and timeouts) before acknowledging; never
  unhold on timeout or generic override. Audit slot consumption is single-use.
- RemoteSigner: backs two distinct externally pinned Ed25519 keys (clearance/
  hold authority and separate audit signer); every returned signature is
  verified with its pinned public key before use.
- Protected audit mode only: signs only journal.PROTECTED_DOMAIN + raw (max
  64 KiB incl. domain) and verifies via action.verify_submission(...,
  protected=True, expected_recheck_sha256=...) with no legacy fallback.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import math
import re
import secrets
import struct
import time
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tools import (
    release_possession as gate, replacement_action as action, replacement_admission as admission,
    replacement_final as final, replacement_hold as hold, replacement_journal as journal,
    replacement_metadata as metadata, replacement_proof as proof,
)

BOOT_HOLD_PERMIT_VERSION = 1
BOOT_HOLD_PERMIT_LABEL = "trustedrouter-sealed-v1/boot-hold-permit"
DOMAIN_PROOF_NONCE = b"replacement-authority-proof-nonce-v1\0"
MAX_BOOT_HOLD_PERMIT_SECONDS = 120
MAX_BOOT_HOLD_PERMIT_BYTES = 16 * 1024
MAX_BOOT_HOLD_EPOCHS = 256
MAX_AUDIT_SIGNING_BYTES = 64 * 1024
MAX_SAFE_INT = hold.MAX_SAFE_INT
_ZERO_KEY = b"\x00" * 32
_ZONE_RE = re.compile(r"\A[a-z]+-[a-z]+[0-9]+-[a-z]\Z", re.ASCII)
_PERMIT_KEYS = (
    "v", "generation", "reservation_sha256", "prior_actions_sha256", "instance_id", "zone",
    "image_digest", "boot_id", "challenge", "required_epochs", "not_before", "expires_at", "sig",
)

def _req(cond: object, reason: str = "authority request refused") -> None:
    if not cond:
        raise proof.Refused(reason)

def _nz32(v: object) -> bool:
    return hold._nonzero_hex(v, hold._HEX32)

def _nz64(v: object) -> bool:
    return hold._nonzero_hex(v, hold._HEX64)

def _f(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data

def _f64(n: int) -> bytes:
    return b"\x00\x00\x00\x08" + struct.pack(">Q", n)

def _pin_key(key: Ed25519PublicKey | bytes, reason: str) -> tuple[Ed25519PublicKey, bytes]:
    raw = key.public_bytes_raw() if isinstance(key, Ed25519PublicKey) else (key if type(key) is bytes else None)
    _req(type(raw) is bytes and len(raw) == 32 and raw != _ZERO_KEY, reason)
    try:
        return Ed25519PublicKey.from_public_bytes(raw), bytes(raw)
    except ValueError:
        raise proof.Refused(reason) from None

def _epochs(val: object, reason: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    _req(type(val) is tuple and (0 if allow_empty else 1) <= len(val) <= MAX_BOOT_HOLD_EPOCHS, reason)
    prev = ""
    for ep in val:
        _req(type(ep) is str and bool(hold._HEX32.fullmatch(ep)) and ep > prev, reason)
        prev = ep
    return val

def _valid_zone(zone: object) -> str:
    _req(type(zone) is str and len(zone) <= 63 and bool(_ZONE_RE.fullmatch(zone)), "invalid zone")
    region = zone.rsplit("-", 1)[0]
    _req(region in gate.REGIONS and bool(re.fullmatch(re.escape(region) + r"-[a-z]\Z", zone)), "unknown region")
    return region

class _Clock:
    def __init__(self, deadline: float) -> None:
        _req(hold._finite_number(deadline), "invalid deadline")
        self.deadline = float(deadline)
        self.mono_start = self.mono_last = self._read(time.monotonic(), 0.0)
        self.wall_start = self.wall_last = self._read(time.time(), 1e-9)
        _req(0 < self.deadline - self.mono_start <= gate.GATE_SECONDS, "invalid deadline window")

    @staticmethod
    def _read(val: object, floor: float) -> float:
        _req(hold._finite_number(val) and val >= floor, "clock invalid or regressed")
        return float(val)

    def remaining(self) -> float:
        self.mono_last = self._read(time.monotonic(), self.mono_last)
        left = self.deadline - self.mono_last
        _req(left > 0, "authority deadline expired")
        return left

    def effective_wall(self) -> float:
        self.remaining()
        self.wall_last = self._read(time.time(), self.wall_last)
        return max(self.wall_last, self.wall_start + (self.mono_last - self.mono_start))

@dataclass(frozen=True, repr=False)
class TargetVM:
    zone: str
    instance_id: str

@dataclass(frozen=True, repr=False)
class BootChallenge:
    instance_id: str
    zone: str
    boot_id: str
    generation: int
    nonce: str
    issued_at: int
    expires_at: int

@dataclass(frozen=True, repr=False)
class ReleaseSnapshot:
    member: gate.Member
    expected_boot_id: str
    expected_image_digest: str
    floor: hold.CompatibilityFloor
    generation: int
    reservation_sha256: str
    prior_actions_sha256: str
    custody_list_sha256: str
    required_epochs: tuple[str, ...]
    operator_drain: bool
    durable_hold_active: bool
    successor_group_hold_active: bool
    pending_mutation: bool
    unreconciled_mutation: bool
    rollback_regression: bool

@dataclass(frozen=True, repr=False)
class BootHoldPermit:
    generation: int
    reservation_sha256: str
    prior_actions_sha256: str
    instance_id: str
    zone: str
    image_digest: str
    boot_id: str
    challenge: str
    required_epochs: tuple[str, ...]
    not_before: int
    expires_at: int

@dataclass(frozen=True, repr=False)
class ClearanceCommitment:
    permit: BootHoldPermit
    floor_sha256: str
    custody_list_sha256: str
    proof_nonce_sha256: str
    signing_input_sha256: str
    max_lease_seconds: int

@dataclass(frozen=True, repr=False)
class IssuedClearance:
    commitment: ClearanceCommitment
    wire: bytes
    signature: bytes
    proof_answer_sha256: str
    authority_key_sha256: str
    @property
    def permit(self) -> BootHoldPermit:
        return self.commitment.permit

@dataclass(frozen=True, repr=False)
class AuditSlotRecord:
    slot_id: str
    plan: admission.Reserved
    decision: admission.Admission
    floor: hold.CompatibilityFloor
    recheck: hold.RecheckEvidence
    live_hold: hold.VerifiedHoldLive
    raw_audit: bytes
    pinned_proved_prefix_sha256: str
    expected_audit_sha256: str
    expected_recheck_sha256: str
    reconciled_submission_ok: bool
    reconciliation_sha256: str

@dataclass(frozen=True, repr=False)
class AuditCommitment:
    slot_id: str
    scope_sha256: str
    audit_sha256: str
    proved_prefix_sha256: str
    submitted_prefix_sha256: str
    decision_digest: str
    hold_receipt_sha256: str
    live_receipt_sha256: str
    recheck_sha256: str
    reconciliation_sha256: str

@dataclass(frozen=True, repr=False)
class IssuedAuditReceipt:
    commitment: AuditCommitment
    raw: bytes
    signature: bytes
    audit_key_sha256: str

class AuthorityAdapter(Protocol):
    def read_boot_challenge(self, target: TargetVM, seconds: float) -> BootChallenge: ...
    def read_release_snapshot(self, target: TargetVM, seconds: float) -> ReleaseSnapshot: ...
    def read_audit_slot(self, slot_id: str, seconds: float) -> AuditSlotRecord: ...

class AuthorityStore(Protocol):
    def consume_clearance(self, commitment: ClearanceCommitment, seconds: float) -> bool: ...
    def confirm_clearance_unheld(self, commitment: ClearanceCommitment, seconds: float) -> bool: ...
    def consume_audit_slot(self, commitment: AuditCommitment, seconds: float) -> bool: ...

class RemoteSigner(Protocol):
    def sign_boot_hold_permit(self, signing_input: bytes, seconds: float) -> bytes: ...
    def sign_audit_journal(self, signing_input: bytes, seconds: float) -> bytes: ...

def validate_boot_hold_permit(permit: BootHoldPermit) -> None:
    _req(
        type(permit) is BootHoldPermit and hold._int_in_range(permit.generation, 1, hold.MAX_GENERATION)
        and _nz64(permit.reservation_sha256) and _nz64(permit.prior_actions_sha256)
        and metadata._numeric(permit.instance_id) and _nz32(permit.boot_id) and _nz64(permit.challenge)
        and type(permit.zone) is str and len(permit.zone) <= 63 and bool(_ZONE_RE.fullmatch(permit.zone))
        and type(permit.image_digest) is str and bool(gate.release.DIGEST.fullmatch(permit.image_digest))
        and hold._int_in_range(permit.not_before, 1) and hold._int_in_range(permit.expires_at, 1)
        and 1 <= permit.expires_at - permit.not_before <= MAX_BOOT_HOLD_PERMIT_SECONDS,
        "invalid boot hold permit",
    )
    _epochs(permit.required_epochs, "invalid permit required epochs")

def boot_hold_permit_signing_input(permit: BootHoldPermit) -> bytes:
    validate_boot_hold_permit(permit)
    return b"".join((
        BOOT_HOLD_PERMIT_LABEL.encode("ascii"), b"\x00", _f64(BOOT_HOLD_PERMIT_VERSION), _f64(permit.generation),
        _f(bytes.fromhex(permit.reservation_sha256)), _f(bytes.fromhex(permit.prior_actions_sha256)),
        _f(permit.instance_id.encode("ascii")), _f(permit.zone.encode("ascii")),
        _f(permit.image_digest.encode("ascii")), _f(bytes.fromhex(permit.boot_id)),
        _f(bytes.fromhex(permit.challenge)), struct.pack(">I", len(permit.required_epochs)),
        *(_f(bytes.fromhex(ep)) for ep in permit.required_epochs), _f64(permit.not_before), _f64(permit.expires_at),
    ))

def encode_boot_hold_permit(permit: BootHoldPermit, signature: bytes) -> bytes:
    validate_boot_hold_permit(permit)
    _req(type(signature) is bytes and len(signature) == 64, "invalid permit signature length")
    wire = {
        "v": BOOT_HOLD_PERMIT_VERSION, "generation": permit.generation,
        "reservation_sha256": permit.reservation_sha256, "prior_actions_sha256": permit.prior_actions_sha256,
        "instance_id": permit.instance_id, "zone": permit.zone, "image_digest": permit.image_digest,
        "boot_id": permit.boot_id, "challenge": permit.challenge, "required_epochs": list(permit.required_epochs),
        "not_before": permit.not_before, "expires_at": permit.expires_at,
        "sig": base64.b64encode(signature).decode("ascii"),
    }
    encoded = json.dumps(wire, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")
    _req(len(encoded) <= MAX_BOOT_HOLD_PERMIT_BYTES, "boot hold permit too large")
    return encoded

def verify_boot_hold_permit(authority_key: Ed25519PublicKey | bytes, data: bytes) -> BootHoldPermit:
    key, _ = _pin_key(authority_key, "invalid boot hold authority key")
    _req(type(data) is bytes and 0 < len(data) <= MAX_BOOT_HOLD_PERMIT_BYTES, "invalid permit size")
    try:
        obj = gate.check._loads_strict_object(
            data, max_bytes=MAX_BOOT_HOLD_PERMIT_BYTES, too_large_reason="permit_too_large")
        sig = gate.check._decode_standard_b64(obj.get("sig"), field="sig", reason="invalid_sig")
    except Exception:
        raise proof.Refused("malformed boot hold permit") from None
    _req(
        tuple(obj.keys()) == _PERMIT_KEYS and type(obj["v"]) is int and obj["v"] == BOOT_HOLD_PERMIT_VERSION
        and type(obj["required_epochs"]) is list and len(sig) == 64, "invalid permit wire fields",
    )
    permit = BootHoldPermit(
        obj["generation"], obj["reservation_sha256"], obj["prior_actions_sha256"], obj["instance_id"],
        obj["zone"], obj["image_digest"], obj["boot_id"], obj["challenge"],
        tuple(obj["required_epochs"]), obj["not_before"], obj["expires_at"])
    validate_boot_hold_permit(permit)
    _req(encode_boot_hold_permit(permit, sig) == data, "non-canonical boot hold permit spelling")
    try:
        key.verify(sig, boot_hold_permit_signing_input(permit))
    except (ValueError, InvalidSignature):
        raise proof.Refused("boot hold permit signature invalid") from None
    return permit

def _validate_clearance_state(ch: BootChallenge, snap: ReleaseSnapshot, target: TargetVM, region: str) -> None:
    _req(
        type(ch) is BootChallenge and ch.instance_id == target.instance_id and ch.zone == target.zone
        and _nz32(ch.boot_id) and hold._int_in_range(ch.generation, 1, hold.MAX_GENERATION) and _nz64(ch.nonce)
        and hold._int_in_range(ch.issued_at, 1) and hold._int_in_range(ch.expires_at, 1)
        and 1 <= ch.expires_at - ch.issued_at <= MAX_BOOT_HOLD_PERMIT_SECONDS
        and type(snap) is ReleaseSnapshot and type(snap.member) is gate.Member
        and type(snap.member.vm) is gate.release.Instance, "invalid challenge or snapshot",
    )
    m, vm = snap.member, snap.member.vm
    _req(
        vm.zone == target.zone and vm.instance_id == target.instance_id and m.region == region
        and m.key == f"{target.zone}/{target.instance_id}" and type(m.template) is str and bool(m.template)
        and type(vm.name) is str and len(vm.name) <= 63 and bool(hold._VM_NAME.fullmatch(vm.name))
        and type(vm.ip) is str and bool(vm.ip) and m.action == "NONE" and m.drain is None
        and _nz32(snap.expected_boot_id) and snap.expected_boot_id == ch.boot_id
        and type(snap.expected_image_digest) is str
        and bool(gate.release.DIGEST.fullmatch(snap.expected_image_digest)), "member ineligible for clearance",
    )
    gate.release.ipaddress.ip_address(vm.ip)
    hold.validate_floor(snap.floor, {snap.expected_image_digest})
    flags = (snap.operator_drain, snap.durable_hold_active, snap.successor_group_hold_active,
             snap.pending_mutation, snap.unreconciled_mutation, snap.rollback_regression)
    _req(
        hold._int_in_range(snap.generation, snap.floor.min_generation, hold.MAX_GENERATION)
        and snap.generation == ch.generation and all(_nz64(h) for h in (
            snap.reservation_sha256, snap.prior_actions_sha256, snap.custody_list_sha256))
        and all(f is False for f in flags), "clearance blocked by release snapshot state",
    )
    _epochs(snap.required_epochs, "invalid required epochs")

def _validate_proof(answers: object, digest: object, snap: ReleaseSnapshot, ch: BootChallenge,
                    w0: float, w1: float) -> str:
    _req(
        _nz64(digest) and hmac.compare_digest(digest, snap.custody_list_sha256)
        and type(answers) is dict and set(answers) == {snap.member.key}, "proof list or member mismatch",
    )
    ans = answers[snap.member.key]
    _req(
        type(ans) is dict and ans.get("verification") == "ok"
        and type(ans.get("draining")) is int and ans["draining"] in (0, 1)
        and ans.get("image_digest") == snap.expected_image_digest and ans.get("boot_id") == ch.boot_id
        and _nz64(ans.get("answer_sha256")) and hold._finite_number(ans.get("collected_at"))
        and math.floor(w0) <= ans["collected_at"] <= math.ceil(w1)
        and ch.issued_at <= ans["collected_at"] < ch.expires_at
        and type(ans.get("epochs")) in (list, tuple), "invalid proof evidence",
    )
    proven = _epochs(tuple(ans["epochs"]), "invalid proof epoch set")
    _req(proven == snap.required_epochs, "proof epochs must exactly equal required epochs")
    return ans["answer_sha256"]

def _validate_proof_boots(boots: object) -> tuple[str, ...]:
    _req(type(boots) is tuple and 0 < len(boots) <= gate.MAX_INSTANCES, "invalid proof boots")
    prev, seen_boots, keys = "", set(), []
    for row in boots:
        _req(type(row) is tuple and len(row) == 2 and type(row[0]) is str and "/" in row[0], "invalid boot row")
        zone, inst = row[0].split("/", 1)
        _valid_zone(zone)
        _req(metadata._numeric(inst) and row[0] > prev and _nz32(row[1]) and row[1] not in seen_boots, "bad boot")
        prev = row[0]
        seen_boots.add(row[1])
        keys.append(row[0])
    return tuple(keys)

def _validate_proof_rows(rows: object, expected_keys: tuple[str, ...], floor_digests: set[str]) -> dict[str, str]:
    _req(type(rows) is tuple and len(rows) == len(expected_keys), "proof member mismatch")
    digests: dict[str, str] = {}
    for row, exp_k in zip(rows, expected_keys):
        _req(type(row) is tuple and len(row) == 3 and row[0] == exp_k and type(row[1]) is str
             and row[1] in floor_digests and _nz64(row[2]), "invalid proof record")
        digests[exp_k] = row[1]
    return digests

def _validate_holders(holders: object, proof_keys: set[str], outgoing: set[str], excluded: set[str]) -> set[str]:
    _req(type(holders) is tuple and len(holders) <= MAX_BOOT_HOLD_EPOCHS, "invalid holders")
    prev, epochs = "", set()
    for row in holders:
        _req(type(row) is tuple and len(row) == 2, "invalid holder row")
        ep, hks = row
        _req(
            type(ep) is str and bool(hold._HEX32.fullmatch(ep)) and ep > prev
            and type(hks) is tuple and len(hks) >= 2 and all(
                type(hk) is str and hk in proof_keys and hk not in outgoing
                and hk.split("/", 1)[0].rsplit("-", 1)[0] not in excluded for hk in hks
            ) and list(hks) == sorted(set(hks)), "invalid outside holders",
        )
        prev = ep
        epochs.add(ep)
    return epochs

def _validate_audit_record(rec: AuditSlotRecord, slot_id: str, hold_key_sha: str) -> tuple[str, str, str]:
    _req(
        type(rec) is AuditSlotRecord and rec.slot_id == slot_id and rec.reconciled_submission_ok is True
        and _nz64(rec.reconciliation_sha256) and type(rec.plan) is admission.Reserved
        and type(rec.decision) is admission.Admission and rec.decision.reserved == rec.plan, "invalid audit slot",
    )
    plan, dec = rec.plan, rec.decision
    sc, t, ev, b = plan.action, plan.transition, dec.evidence, dec.hold
    _req(type(sc) is journal.Action and type(t) is final.Transition and type(ev) is proof.Evidence
         and type(b) is hold.HoldBinding and type(b.hold) is hold.VerifiedHold, "missing protected audit objects")
    regions = gate.ACTIONS.get(sc.name) if type(sc.name) is str else None
    is_recovery = type(sc.name) is str and (sc.name in gate.RECOVERY_STEPS or sc.name.startswith("recovery:"))
    if not regions and type(sc.name) is str and sc.name.startswith("recovery:"):
        r = sc.name.removeprefix("recovery:")
        regions = (r,) if r in gate.REGIONS else None
    _req(
        bool(regions) and all(hold._int_in_range(n, 1) for n in (sc.run, sc.attempt, sc.ordinal))
        and hold._nonzero_hex(sc.source, hold._HEX40) and _nz64(sc.reservation_sha256) and _nz64(sc.plan_sha256)
        and type(sc.targets) is tuple and 0 < len(sc.targets) <= gate.MAX_INSTANCES
        and all(type(r) is tuple and len(r) == 4 and type(r[3]) is bool for r in sc.targets)
        and (t.run, t.attempt, t.source) == (sc.run, sc.attempt, sc.source)
        and type(t.incoming) is str and bool(gate.release.DIGEST.fullmatch(t.incoming))
        and type(t.initial_epochs) is frozenset and bool(t.initial_epochs)
        and all(type(e) is str and bool(hold._HEX32.fullmatch(e)) for e in t.initial_epochs)
        and type(plan.replacing) is frozenset and plan.replacing.issubset(gate.REGIONS)
        and not plan.replacing.intersection(regions) and type(plan.extra_templates) is tuple, "invalid protected plan",
    )
    target_map, restore_map, resolved, seen_extra = {}, {}, {}, set()
    _req(type(t.targets) is tuple and len(t.targets) == len(gate.REGIONS)
         and type(plan.restoration) is tuple and len(plan.restoration) == len(gate.REGIONS), "invalid region templates")
    for row in t.targets:
        _req(type(row) is tuple and len(row) == 2 and row[0] in gate.REGIONS and row[0] not in target_map
             and type(row[1]) is str, "bad target")
        resolved[admission._template(row[1])] = t.incoming
        target_map[row[0]] = row[1]
    for row in plan.restoration:
        _req(type(row) is tuple and len(row) == 3 and row[0] in gate.REGIONS and row[0] not in restore_map
             and type(row[1]) is str and row[1] != target_map[row[0]]
             and type(row[2]) is str and bool(gate.release.DIGEST.fullmatch(row[2])), "bad restoration")
        _req(resolved.setdefault(admission._template(row[1]), row[2]) == row[2], "conflicting template")
        restore_map[row[0]] = row[1]
    for row in plan.extra_templates:
        _req(type(row) is tuple and len(row) == 2 and type(row[0]) is str and type(row[1]) is str
             and bool(gate.release.DIGEST.fullmatch(row[1])), "bad extra template")
        name = admission._template(row[0])
        _req(name not in seen_extra and name not in resolved, "duplicate extra template")
        seen_extra.add(name)
        resolved[name] = row[1]

    hold.validate_floor(rec.floor, set(resolved.values()))
    hold.binding_record(b)
    vh, rch, live = b.hold, rec.recheck, rec.live_hold
    hold.validate_predecessor(vh.predecessor)
    hold.validate_outgoing_boots(vh.outgoing_boots, vh.affected_regions, rec.floor)
    keep_map = restore_map if is_recovery else target_map
    _req(
        ev.action == sc.name and ev.outgoing == tuple(f"{z}/{i}" for z, _, i, _ in sc.targets)
        and ev.kept_templates == tuple((r, keep_map[r]) for r in sorted(regions))
        and hold._int_in_range(dec.issued_at, 1) and hold._int_in_range(dec.expires_at, dec.issued_at + 1)
        and hold._finite_number(dec.deadline) and dec.deadline > 0
        and vh.authority_key_sha256 == hold_key_sha and vh.floor_sha256 == rec.floor.sha256
        and all(_nz64(h) for h in (vh.receipt_sha256, vh.signature_sha256, vh.challenge_sha256))
        and type(vh.decision_id) is str and bool(hold._DECISION_ID.fullmatch(vh.decision_id))
        and hold._int_in_range(vh.generation, max(rec.floor.min_generation, vh.predecessor.generation + 1),
                               hold.MAX_GENERATION)
        and hold._int_in_range(vh.issued_at, 1) and vh.transition_sha256 == hold.transition_digest(plan)
        and vh.affected_regions == tuple(sorted(regions))
        and tuple((z, n, i) for z, n, i, _, _ in vh.outgoing_boots) == tuple((z, n, i) for z, n, i, _ in sc.targets),
        "protected hold identity mismatch",
    )
    _req(
        type(rch) is hold.RecheckEvidence and type(live) is hold.VerifiedHoldLive
        and live.boundary == "preflight" and live.decision_id == vh.decision_id
        and live.hold_receipt_sha256 == vh.receipt_sha256 and live.generation == vh.generation
        and hold._int_in_range(live.issued_at, vh.issued_at) and live.receipt_sha256 != vh.receipt_sha256
        and all(_nz64(h) for h in (live.receipt_sha256, live.signature_sha256, live.challenge_sha256,
                                   b.pre_nonce_sha256, ev.nonce_sha256, rch.nonce_sha256, ev.custody_list_sha256))
        and len({b.pre_nonce_sha256, vh.challenge_sha256, ev.nonce_sha256, rch.nonce_sha256, live.challenge_sha256}) == 5
        and rch.custody_list_sha256 == ev.custody_list_sha256, "preflight live hold or nonce binding mismatch",
    )
    computed_recheck = hold.recheck_digest(rch, live)
    _req(_nz64(rec.expected_recheck_sha256) and hmac.compare_digest(rec.expected_recheck_sha256, computed_recheck),
         "recheck digest mismatch")
    proof_keys = _validate_proof_boots(b.proof_boots)
    _req(rch.proof_boots == b.proof_boots
         and {(f"{z}/{i}", bt) for z, _, i, bt, _ in vh.outgoing_boots}.issubset(b.proof_boots), "boot mismatch")
    floor_set = set(rec.floor.digests)
    ev_digs = _validate_proof_rows(ev.proofs, proof_keys, floor_set)
    rch_digs = _validate_proof_rows(rch.proofs, proof_keys, floor_set)
    _req(ev_digs == rch_digs and all(ev_digs[f"{z}/{i}"] == dig for z, _, i, _, dig in vh.outgoing_boots),
         "proof image binding mismatch")
    pre_ep = _epochs(b.pre_epochs, "invalid pre epochs", allow_empty=True)
    fleet_ep = _epochs(b.fleet_epochs, "invalid fleet epochs")
    rch_fleet_ep = _epochs(rch.fleet_epochs, "invalid recheck fleet epochs")
    excluded = set(regions) | set(plan.replacing)
    ev_h_ep = _validate_holders(ev.holders, set(proof_keys), set(ev.outgoing), excluded)
    rch_h_ep = _validate_holders(rch.holders, set(proof_keys), set(ev.outgoing), excluded)
    _req(set(t.initial_epochs).issubset(fleet_ep) and set(pre_ep).issubset(ev_h_ep) and ev_h_ep.issubset(fleet_ep)
         and ev_h_ep.issubset(rch_h_ep) and set(fleet_ep).issubset(rch_fleet_ep)
         and rch_h_ep.issubset(rch_fleet_ep), "epoch binding regression")

    decision_digest = action._digest(dec)
    raw, header = rec.raw_audit, sc.header(protected=True)
    _req(
        _nz64(rec.expected_audit_sha256) and _nz64(rec.pinned_proved_prefix_sha256)
        and type(raw) is bytes and 0 < len(raw) and len(journal.PROTECTED_DOMAIN) + len(raw) <= MAX_AUDIT_SIGNING_BYTES
        and hmac.compare_digest(sha256(raw).hexdigest(), rec.expected_audit_sha256)
        and raw.startswith(header) and raw.endswith(b"\n") and len(raw) > len(header), "invalid protected audit bytes",
    )
    history, prefix = journal._History(sc, protected=True), sha256(header)
    proved_prefix = submitted_prefix = None
    for line in raw[len(header):-1].split(b"\n"):
        try:
            event = json.loads(line, object_pairs_hook=gate.check._reject_duplicate_keys,
                               parse_constant=gate.check._reject_json_constant)
        except Exception:
            raise proof.Refused("malformed audit event") from None
        _req(type(event) is list and bool(event) and journal._line(event) == line + b"\n", "non-canonical audit")
        if event[0] == "submitted":
            _req(len(event) == 3 and type(event[2]) is str and hmac.compare_digest(event[2], prefix.hexdigest()),
                 "submitted prefix mismatch")
            submitted_prefix = event.pop()
        history.accept(event)
        prefix.update(line + b"\n")
        if event[0] == "proved":
            proved_prefix = prefix.hexdigest()
    expected_hold = (vh.receipt_sha256, vh.decision_id, vh.generation, vh.floor_sha256, vh.authority_key_sha256)
    _req(
        history.phase == "submitted" and proved_prefix is not None and submitted_prefix is not None
        and hmac.compare_digest(proved_prefix, rec.pinned_proved_prefix_sha256)
        and not hmac.compare_digest(proved_prefix, submitted_prefix)
        and hmac.compare_digest(history.digest, decision_digest) and history.hold_event == expected_hold
        and history.rechecked == (rch.nonce_sha256, live.receipt_sha256, computed_recheck), "audit prevalidation failed",
    )
    return decision_digest, submitted_prefix, computed_recheck

class ReplacementAuthority:
    """Narrow independent decision component with no raw signing entry point."""

    def __init__(self, *, clearance_public_key: Ed25519PublicKey | bytes,
                 audit_public_key: Ed25519PublicKey | bytes, adapter: AuthorityAdapter,
                 store: AuthorityStore, signer: RemoteSigner) -> None:
        self._clearance_key, c_raw = _pin_key(clearance_public_key, "invalid clearance public key")
        self._audit_key, a_raw = _pin_key(audit_public_key, "invalid audit public key")
        _req(not hmac.compare_digest(c_raw, a_raw), "clearance and audit keys must be distinct")
        for obj, methods, label in (
            (adapter, ("read_boot_challenge", "read_release_snapshot", "read_audit_slot"), "adapter"),
            (store, ("consume_clearance", "confirm_clearance_unheld", "consume_audit_slot"), "store"),
            (signer, ("sign_boot_hold_permit", "sign_audit_journal"), "signer"),
        ):
            _req(all(callable(getattr(obj, m, None)) for m in methods), f"invalid authority {label}")
        self._clearance_sha = hold.authority_key_digest(self._clearance_key)
        self._audit_sha = hold.authority_key_digest(self._audit_key)
        self._adapter, self._store, self._signer = adapter, store, signer

    @property
    def clearance_key_sha256(self) -> str:
        return self._clearance_sha

    @property
    def audit_key_sha256(self) -> str:
        return self._audit_sha

    def issue_clearance(self, target: TargetVM, deadline: float) -> IssuedClearance:
        """Issue one positive boot-hold clearance permit for target or refuse."""
        _req(type(target) is TargetVM and metadata._numeric(target.instance_id), "invalid target vm")
        region = _valid_zone(target.zone)
        clock = _Clock(deadline)
        try:
            ch = self._adapter.read_boot_challenge(target, clock.remaining())
            snap = self._adapter.read_release_snapshot(target, clock.remaining())
            _validate_clearance_state(ch, snap, target, region)
            _req(ch.issued_at <= clock.effective_wall() < ch.expires_at, "boot challenge outside validity window")
            proof_nonce = sha256(b"".join((
                DOMAIN_PROOF_NONCE, _f(bytes.fromhex(ch.nonce)), _f(bytes.fromhex(ch.boot_id)),
                _f64(ch.generation), _f64(ch.issued_at), _f64(ch.expires_at),
                _f(target.zone.encode("ascii")), _f(target.instance_id.encode("ascii")), _f(secrets.token_bytes(32)),
            ))).hexdigest()
            _req(proof_nonce != ch.nonce, "proof nonce collision")
            clock.effective_wall()
            w0, m0 = clock.wall_last, clock.mono_last
            answers, list_digest = gate.ProofReader().collect(
                {snap.member.key: snap.member}, proof_nonce, min(gate.ROUND_SECONDS, clock.remaining()),
                include_boot_id=True)
            clock.effective_wall()
            _req(clock.mono_last - m0 <= gate.ROUND_SECONDS, "proof round exceeded budget")
            answer_sha = _validate_proof(answers, list_digest, snap, ch, w0, clock.wall_last)
            _req(self._adapter.read_boot_challenge(target, clock.remaining()) == ch
                 and self._adapter.read_release_snapshot(target, clock.remaining()) == snap,
                 "authority state changed before consume")
            eff = clock.effective_wall()
            not_before = int(math.floor(eff))
            expires_at = min(ch.expires_at, not_before + MAX_BOOT_HOLD_PERMIT_SECONDS)
            _req(ch.issued_at <= not_before < expires_at <= ch.expires_at and eff < expires_at, "window exhausted")
            permit = BootHoldPermit(
                snap.generation, snap.reservation_sha256, snap.prior_actions_sha256, target.instance_id,
                target.zone, snap.expected_image_digest, ch.boot_id, ch.nonce,
                snap.required_epochs, not_before, expires_at)
            signing_input = boot_hold_permit_signing_input(permit)
            max_lease_seconds = ch.expires_at - ch.issued_at
            _req(1 <= max_lease_seconds <= MAX_BOOT_HOLD_PERMIT_SECONDS
                 and max_lease_seconds >= expires_at - not_before, "invalid clearance lease bound")
            commitment = ClearanceCommitment(
                permit, snap.floor.sha256, snap.custody_list_sha256,
                sha256(proof_nonce.encode("ascii")).hexdigest(), sha256(signing_input).hexdigest(),
                max_lease_seconds)
            _req(self._store.consume_clearance(commitment, clock.remaining()) is True, "clearance consume refused")
            _req(clock.effective_wall() < expires_at, "clearance expired after consume")
            sig = self._signer.sign_boot_hold_permit(signing_input, clock.remaining())
            wire = encode_boot_hold_permit(permit, sig)
            _req(verify_boot_hold_permit(self._clearance_key, wire) == permit, "verified permit mismatch")
            _req(self._adapter.read_boot_challenge(target, clock.remaining()) == ch
                 and self._adapter.read_release_snapshot(target, clock.remaining()) == snap
                 and self._store.confirm_clearance_unheld(commitment, clock.remaining()) is True,
                 "authority state changed or held before return")
            final_wall = clock.effective_wall()
            _req(final_wall < expires_at and final_wall < ch.expires_at, "clearance expired before return")
            return IssuedClearance(commitment, wire, sig, answer_sha, self._clearance_sha)
        except proof.Refused:
            raise
        except Exception:
            raise proof.Refused("boot hold clearance refused") from None

    def issue_audit_receipt(self, slot_id: str, deadline: float) -> IssuedAuditReceipt:
        """Sign one independently retained protected audit slot or refuse."""
        _req(type(slot_id) is str and bool(hold._DECISION_ID.fullmatch(slot_id)), "invalid audit slot id")
        clock = _Clock(deadline)
        try:
            rec = self._adapter.read_audit_slot(slot_id, clock.remaining())
            decision_digest, submitted_prefix, recheck_sha = _validate_audit_record(rec, slot_id, self._clearance_sha)
            _req(self._adapter.read_audit_slot(slot_id, clock.remaining()) == rec, "audit changed before consume")
            signing_input = journal.PROTECTED_DOMAIN + rec.raw_audit
            _req(len(signing_input) <= MAX_AUDIT_SIGNING_BYTES, "audit signing payload exceeds 64 KiB")
            commitment = AuditCommitment(
                slot_id, sha256(rec.plan.action.header(protected=True)).hexdigest(), rec.expected_audit_sha256,
                rec.pinned_proved_prefix_sha256, submitted_prefix, decision_digest,
                rec.decision.hold.hold.receipt_sha256, rec.live_hold.receipt_sha256,
                recheck_sha, rec.reconciliation_sha256)
            _req(self._store.consume_audit_slot(commitment, clock.remaining()) is True, "audit slot consume refused")
            sig = self._signer.sign_audit_journal(signing_input, clock.remaining())
            _req(type(sig) is bytes and len(sig) == 64, "invalid audit signature length")
            try:
                self._audit_key.verify(sig, signing_input)
            except (ValueError, InvalidSignature):
                raise proof.Refused("audit receipt signature invalid") from None
            _req(
                action.verify_submission(
                    rec.plan, rec.decision, rec.raw_audit, sig, self._audit_key, rec.expected_audit_sha256,
                    protected=True, expected_recheck_sha256=recheck_sha,
                ) is True, "post-sign protected submission verification failed",
            )
            _req(self._adapter.read_audit_slot(slot_id, clock.remaining()) == rec, "audit changed before return")
            clock.remaining()
            return IssuedAuditReceipt(commitment, rec.raw_audit, sig, self._audit_sha)
        except proof.Refused:
            raise
        except Exception:
            raise proof.Refused("audit receipt refused") from None
