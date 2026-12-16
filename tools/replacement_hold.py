"""Independent signed boot-hold verification for protected replacements.

This module verifies externally signed, durable refusal-to-issue boot holds
and live hold re-checks against trusted local context. It contains no signer
implementation, private keys, ambient environment switches, or live transport.

Trusted transport obligations (ProtectedHostAdapter):
- Dedicated authority: hold_authority must be an independent, externally pinned
  Ed25519 public key distinct from the audit receipt signer. The authority
  service is external; absence of the authority, a nominal acknowledgment,
  identity sampling, or TTL expiry alone never establishes a hold.
- Durable refusal-to-issue and serialization: request_boot_hold must return an
  Ed25519-signed acknowledgment from hold_authority confirming durable
  refusal-to-issue for the exact outgoing VM identities AND all successor boots
  in affected groups until explicit reconciliation. Hold activation MUST be
  serialized against clearance/permit issuance, and the authority MUST durably
  wait out or positively consume ALL pending permits and leases for affected
  groups (including ambiguous/in-flight calls) before signing the acknowledgment
  so no delayed permit can take effect after a post-hold draining proof.
- Bound context: the authority must sign the caller's exact fresh challenge,
  real reservation digest, complete action and plan bindings, compatibility
  floor digest, monotonically advancing generation, reconciled predecessor
  evidence, affected regions, and exact outgoing (zone, name, instance_id,
  boot_id, image_digest) tuples. Verifiers never learn expected fields from
  the receipt.
- Live boundary re-checks: check_boot_hold must query hold_authority with a
  fresh unpredictable challenge and return a signed confirmation that the
  identical authority decision and hold receipt remain active at preflight,
  completion, and cancellation boundaries.
- Forward settlement reconciliation: reconcile_forward(decision_id, deadline)
  contacts the independent, pinned authenticated boot authority to derive
  settlement from its own authoritative sources, perform an atomic durable
  predecessor transition for exactly one forward hold, and return the committed
  immutable PredecessorEvidence. The transport must accept only decision_id and
  an absolute monotonic deadline, never take caller-supplied proposed evidence
  or raw bytes, never expose generic mutation or clear paths, and never retry
  (including on a lost response). The authority service is external.
- Fail-closed retention: never release or clear a boot hold on failure,
  timeout, refusal, abort, or ambiguity. Keep the durable hold through
  deletion with no generic clear path.
- No metadata writes: protected replacements never call Compute Engine
  metadata writers, never synthesize drains in inventory, and preserve any
  pre-existing operator metadata unchanged.
"""
from __future__ import annotations

from dataclasses import astuple, dataclass
from hashlib import sha256
import math
import re
from typing import Protocol, Sequence, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tools import release_possession as gate
from tools import replacement_journal as journal
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof


DOMAIN_HOLD = b"replacement-boot-hold-v1\0"
DOMAIN_HOLD_LIVE = b"replacement-boot-hold-live-v1\0"

HOLD_SCHEMA = "tr.replacement-boot-hold/1"
HOLD_LIVE_SCHEMA = "tr.replacement-boot-hold-live/1"

MAX_RECEIPT_BYTES = 256 * 1024
MAX_FLOOR_DIGESTS = 64
MAX_SAFE_INT = gate.check.MAX_SAFE_INT
MAX_GENERATION = MAX_SAFE_INT
MAX_HOLD_CLOCK_SKEW_SECONDS = 60
MAX_RECEIPT_AGE_SECONDS = gate.GATE_SECONDS
VALID_LIVE_BOUNDARIES = frozenset(("preflight", "completion", "cancellation"))

_HEX32 = re.compile(r"\A[0-9a-f]{32}\Z")
_HEX40 = re.compile(r"\A[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
_DECISION_ID = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_VM_NAME = re.compile(r"\Aquill-enclave-mig-[a-z0-9-]*[a-z0-9]\Z")

_HOLD_KEYS = frozenset({
    "schema",
    "decision_id",
    "action",
    "durable",
    "until_reconciled",
    "challenge",
    "generation",
    "issued_at",
    "authority_key_sha256",
    "run",
    "attempt",
    "source",
    "reservation_sha256",
    "ordinal",
    "action_name",
    "plan_sha256",
    "transition_sha256",
    "floor_sha256",
    "predecessor",
    "affected_regions",
    "successor_boots_held",
    "pending_permits_drained",
    "outgoing",
})
_PREDECESSOR_KEYS = frozenset({
    "generation",
    "settlement_sha256",
    "audit_sha256",
    "hold_sha256",
    "interrupted_hold_sha256",
})
_OUTGOING_KEYS = frozenset({"zone", "name", "instance_id", "boot_id", "image_digest"})
_HOLD_LIVE_KEYS = frozenset({
    "schema",
    "decision_id",
    "hold_receipt_sha256",
    "generation",
    "state",
    "durable",
    "until_reconciled",
    "refusing_to_issue",
    "boundary",
    "challenge",
    "issued_at",
    "authority_key_sha256",
})


def _require(condition: object, reason: str = "boot hold refused") -> None:
    if not condition:
        raise proof.Refused(reason)


def _finite_number(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _int_in_range(value: object, low: int, high: int = MAX_SAFE_INT) -> bool:
    return type(value) is int and low <= value <= high


def _nonzero_hex(value: object, pattern: re.Pattern[str]) -> bool:
    return type(value) is str and bool(pattern.fullmatch(value)) and any(ch != "0" for ch in value)


def outgoing_sort_key(row: tuple[str, ...]) -> str:
    """Canonical member.key (zone/instance_id) ordering matching Action.bind."""
    return f"{row[0]}/{row[2]}"


def authority_key_digest(signer: Ed25519PublicKey) -> str:
    """Pinned SHA-256 digest of an Ed25519 public key's raw 32 bytes."""
    _require(isinstance(signer, Ed25519PublicKey), "pinned Ed25519 authority required")
    raw = signer.public_bytes_raw()
    _require(type(raw) is bytes and len(raw) == 32, "invalid Ed25519 authority key")
    return sha256(raw).hexdigest()


@dataclass(frozen=True, repr=False)
class CompatibilityFloor:
    """Externally pinned digest and generation compatibility floor.

    Must cover every current live image digest, incoming target digest,
    restoration/rollback digest, and any live extra template digest.
    """

    min_generation: int
    digests: tuple[str, ...]

    def __post_init__(self) -> None:
        validate_floor(self)

    @property
    def sha256(self) -> str:
        return sha256(
            journal._line(["compatibility-floor-v1", self.min_generation, list(self.digests)])
        ).hexdigest()


def validate_floor(
    floor: CompatibilityFloor,
    required_digests: set[str] | frozenset[str] | None = None,
) -> None:
    _require(type(floor) is CompatibilityFloor, "invalid compatibility floor")
    _require(_int_in_range(floor.min_generation, 1, MAX_GENERATION), "invalid compatibility floor generation")
    _require(
        type(floor.digests) is tuple and 1 <= len(floor.digests) <= MAX_FLOOR_DIGESTS,
        "invalid compatibility floor digest count",
    )
    for digest in floor.digests:
        _require(
            type(digest) is str and bool(gate.release.DIGEST.fullmatch(digest)),
            "invalid compatibility floor digest",
        )
    _require(len(set(floor.digests)) == len(floor.digests), "duplicate compatibility floor digest")
    _require(list(floor.digests) == sorted(floor.digests), "unsorted compatibility floor digests")
    if required_digests is not None:
        for digest in required_digests:
            _require(
                type(digest) is str and digest in floor.digests,
                "digest outside compatibility floor",
            )


@dataclass(frozen=True, repr=False)
class PredecessorEvidence:
    """Reconciled predecessor settlement anchor bound into the next hold.

    Live hold generations are strictly in [1, 2^53]. generation == 0 is
    permitted solely for the explicitly documented pre-migration bootstrap
    predecessor and must carry an empty interrupted_hold_sha256.
    """

    generation: int
    settlement_sha256: str
    audit_sha256: str
    hold_sha256: str
    interrupted_hold_sha256: str = ""

    def __post_init__(self) -> None:
        validate_predecessor(self)


def validate_predecessor(predecessor: PredecessorEvidence) -> None:
    _require(type(predecessor) is PredecessorEvidence, "invalid predecessor evidence")
    _require(_int_in_range(predecessor.generation, 0, MAX_GENERATION), "invalid predecessor generation")
    _require(
        _nonzero_hex(predecessor.settlement_sha256, _HEX64)
        and _nonzero_hex(predecessor.audit_sha256, _HEX64)
        and _nonzero_hex(predecessor.hold_sha256, _HEX64),
        "invalid predecessor digests",
    )
    anchors = {predecessor.settlement_sha256, predecessor.audit_sha256, predecessor.hold_sha256}
    _require(len(anchors) == 3, "non-distinct predecessor anchors")
    interrupted = predecessor.interrupted_hold_sha256
    _require(type(interrupted) is str, "invalid interrupted hold digest")
    if predecessor.generation == 0:
        _require(interrupted == "", "bootstrap predecessor cannot carry interrupted hold")
    elif interrupted != "":
        _require(
            _nonzero_hex(interrupted, _HEX64) and interrupted not in anchors,
            "invalid interrupted hold digest",
        )


def settlement_digest(
    *,
    ordinal: int,
    action_name: str,
    outgoing: Sequence[str],
    settled: Sequence[str],
    operation_ids: Sequence[str],
    hold_receipt_sha256: str,
    audit_sha256: str,
) -> str:
    """Canonical digest of one reconciled protected action settlement."""
    _require(_int_in_range(ordinal, 1, MAX_SAFE_INT), "invalid settled ordinal")
    _require(type(action_name) is str and bool(action_name), "invalid settled action")
    _require(
        _nonzero_hex(hold_receipt_sha256, _HEX64)
        and _nonzero_hex(audit_sha256, _HEX64)
        and hold_receipt_sha256 != audit_sha256,
        "invalid settlement digests",
    )
    return sha256(
        journal._line([
            "protected-settlement-v1",
            ordinal,
            action_name,
            sorted(outgoing),
            sorted(settled),
            sorted(operation_ids),
            hold_receipt_sha256,
            audit_sha256,
        ])
    ).hexdigest()


def transition_digest(plan: object) -> str:
    """Canonical digest of the complete reserved transition, restoration, extras, and replacing set."""
    t = plan.transition
    return sha256(
        journal._line([
            "protected-transition-v1",
            t.run,
            t.attempt,
            t.source,
            t.incoming,
            [list(row) for row in t.targets],
            sorted(t.initial_epochs),
            [list(row) for row in plan.restoration],
            [list(row) for row in plan.extra_templates],
            sorted(plan.replacing),
        ])
    ).hexdigest()


@dataclass(frozen=True, repr=False)
class HoldRequest:
    """Trusted local context sent to the independent boot-hold authority."""

    run: int
    attempt: int
    source: str
    reservation_sha256: str
    ordinal: int
    action_name: str
    plan_sha256: str
    transition_sha256: str
    floor_sha256: str
    min_generation: int
    predecessor: PredecessorEvidence
    affected_regions: tuple[str, ...]
    # Sorted (zone, name, instance_id, boot_id, image_digest) for every outgoing VM.
    outgoing_boots: tuple[tuple[str, str, str, str, str], ...]
    challenge: str
    authority_key_sha256: str


@dataclass(frozen=True, repr=False)
class HoldReceipt:
    """Externally signed durable refusal-to-issue boot-hold acknowledgment."""

    raw: bytes
    signature: bytes


@dataclass(frozen=True, repr=False)
class VerifiedHold:
    """Verified durable boot hold bound to one exact action and outgoing boot cohort."""

    receipt_sha256: str
    signature_sha256: str
    decision_id: str
    generation: int
    issued_at: int
    challenge_sha256: str
    authority_key_sha256: str
    floor_sha256: str
    predecessor: PredecessorEvidence
    affected_regions: tuple[str, ...]
    outgoing_boots: tuple[tuple[str, str, str, str, str], ...]
    transition_sha256: str


@dataclass(frozen=True, repr=False)
class HoldLiveRequest:
    """Fresh live-hold confirmation challenge for an identical authority decision."""

    decision_id: str
    hold_receipt_sha256: str
    generation: int
    boundary: str
    challenge: str
    authority_key_sha256: str


@dataclass(frozen=True, repr=False)
class HoldLiveReceipt:
    """Externally signed live-hold confirmation at a protected boundary."""

    raw: bytes
    signature: bytes


@dataclass(frozen=True, repr=False)
class VerifiedHoldLive:
    """Verified live-hold confirmation at preflight, completion, or cancellation."""

    receipt_sha256: str
    signature_sha256: str
    decision_id: str
    hold_receipt_sha256: str
    generation: int
    boundary: str
    issued_at: int
    challenge_sha256: str


@dataclass(frozen=True, repr=False)
class HoldBinding:
    """Verified hold and boot bindings committed into a protected Admission."""

    hold: VerifiedHold
    # Sorted (member_key, boot_id) for every fleet member in the post-hold proof round.
    proof_boots: tuple[tuple[str, str], ...]
    pre_nonce_sha256: str
    pre_epochs: tuple[str, ...]
    fleet_epochs: tuple[str, ...] = ()


@dataclass(frozen=True, repr=False)
class RecheckEvidence:
    """Full-fleet attested re-challenge captured inside preflight before dispatch."""

    nonce_sha256: str
    custody_list_sha256: str
    proof_boots: tuple[tuple[str, str], ...]
    proofs: tuple[tuple[str, str, str], ...]
    holders: tuple[tuple[str, tuple[str, ...]], ...]
    fleet_epochs: tuple[str, ...]


def recheck_digest(recheck: RecheckEvidence, live: VerifiedHoldLive) -> str:
    """Canonical digest committing full preflight recheck evidence and live hold."""
    _require(type(recheck) is RecheckEvidence and type(live) is VerifiedHoldLive, "invalid recheck evidence")
    _require(
        _nonzero_hex(recheck.nonce_sha256, _HEX64)
        and _nonzero_hex(recheck.custody_list_sha256, _HEX64)
        and bool(recheck.proof_boots)
        and bool(recheck.proofs)
        and bool(recheck.fleet_epochs),
        "incomplete recheck evidence",
    )
    return sha256(
        journal._line([
            "protected-recheck-v1",
            recheck.nonce_sha256,
            recheck.custody_list_sha256,
            [list(row) for row in recheck.proof_boots],
            [list(row) for row in recheck.proofs],
            [[epoch, list(holders)] for epoch, holders in recheck.holders],
            list(recheck.fleet_epochs),
            live.receipt_sha256,
            live.signature_sha256,
            live.decision_id,
            live.hold_receipt_sha256,
            live.generation,
            live.boundary,
            live.issued_at,
            live.challenge_sha256,
        ])
    ).hexdigest()


def validate_outgoing_boots(
    outgoing_boots: tuple[tuple[str, str, str, str, str], ...],
    affected_regions: tuple[str, ...],
    floor: CompatibilityFloor,
) -> None:
    _require(
        type(outgoing_boots) is tuple and 0 < len(outgoing_boots) <= gate.MAX_INSTANCES,
        "invalid outgoing boot set",
    )
    _require(
        type(affected_regions) is tuple
        and bool(affected_regions)
        and list(affected_regions) == sorted(set(affected_regions))
        and all(type(r) is str and r in gate.REGIONS for r in affected_regions),
        "invalid affected regions",
    )
    seen_ids: set[str] = set()
    seen_names: set[tuple[str, str]] = set()
    seen_boots: set[str] = set()
    seen_regions: set[str] = set()
    for row in outgoing_boots:
        _require(type(row) is tuple and len(row) == 5, "invalid outgoing boot row")
        zone, name, instance_id, boot_id, image_digest = row
        _require(
            type(zone) is str and "-" in zone
            and type(name) is str and len(name) <= 63 and bool(_VM_NAME.fullmatch(name))
            and metadata._numeric(instance_id)
            and _nonzero_hex(boot_id, _HEX32)
            and type(image_digest) is str and bool(gate.release.DIGEST.fullmatch(image_digest))
            and image_digest in floor.digests,
            "invalid outgoing boot identity",
        )
        region = zone.rsplit("-", 1)[0]
        _require(
            region in affected_regions
            and bool(re.fullmatch(re.escape(region) + r"-[a-z]\Z", zone)),
            "outgoing boot outside affected regions",
        )
        _require(instance_id not in seen_ids, "duplicate outgoing instance id")
        _require((zone, name) not in seen_names, "duplicate outgoing instance name")
        _require(boot_id not in seen_boots, "duplicate outgoing boot id")
        seen_ids.add(instance_id)
        seen_names.add((zone, name))
        seen_boots.add(boot_id)
        seen_regions.add(region)
    _require(list(outgoing_boots) == sorted(outgoing_boots, key=outgoing_sort_key), "unsorted outgoing boots")
    _require(seen_regions == set(affected_regions), "affected region missing outgoing boot")


def build_hold_request(
    *,
    reserved: object,
    affected_regions: tuple[str, ...],
    outgoing_boots: tuple[tuple[str, str, str, str, str], ...],
    floor: CompatibilityFloor,
    predecessor: PredecessorEvidence,
    challenge: str,
    authority_signer: Ed25519PublicKey,
) -> HoldRequest:
    """Build a complete HoldRequest solely from trusted local context."""
    validate_floor(floor)
    validate_predecessor(predecessor)
    regions = tuple(sorted(set(affected_regions)))
    validate_outgoing_boots(outgoing_boots, regions, floor)
    _require(_nonzero_hex(challenge, _HEX64), "invalid hold challenge")
    scope = reserved.action
    _require(
        _int_in_range(scope.run, 1, MAX_SAFE_INT)
        and _int_in_range(scope.attempt, 1, MAX_SAFE_INT)
        and _int_in_range(scope.ordinal, 1, MAX_SAFE_INT)
        and _nonzero_hex(scope.source, _HEX40)
        and _nonzero_hex(scope.reservation_sha256, _HEX64)
        and _nonzero_hex(scope.plan_sha256, _HEX64)
        and type(scope.name) is str and bool(scope.name),
        "invalid hold action scope",
    )
    trans_sha = transition_digest(reserved)
    floor_sha = floor.sha256
    _require(_nonzero_hex(trans_sha, _HEX64) and _nonzero_hex(floor_sha, _HEX64), "invalid hold context digest")
    expected_targets = tuple((z, n, i) for z, n, i, _ in scope.targets)
    actual_targets = tuple((z, n, i) for z, n, i, _, _ in outgoing_boots)
    _require(actual_targets == expected_targets, "outgoing boots mismatch action targets")
    min_gen = max(floor.min_generation, predecessor.generation + 1)
    _require(_int_in_range(min_gen, 1, MAX_GENERATION), "generation range exhausted")
    return HoldRequest(
        run=scope.run,
        attempt=scope.attempt,
        source=scope.source,
        reservation_sha256=scope.reservation_sha256,
        ordinal=scope.ordinal,
        action_name=scope.name,
        plan_sha256=scope.plan_sha256,
        transition_sha256=trans_sha,
        floor_sha256=floor_sha,
        min_generation=min_gen,
        predecessor=predecessor,
        affected_regions=regions,
        outgoing_boots=outgoing_boots,
        challenge=challenge,
        authority_key_sha256=authority_key_digest(authority_signer),
    )


def _verify_ed25519(
    authority_signer: Ed25519PublicKey,
    domain: bytes,
    raw: bytes,
    signature: bytes,
    reason: str,
) -> None:
    _require(
        isinstance(authority_signer, Ed25519PublicKey)
        and type(raw) is bytes and 0 < len(raw) <= MAX_RECEIPT_BYTES
        and type(signature) is bytes and len(signature) == 64,
        reason,
    )
    try:
        authority_signer.verify(signature, domain + raw)
    except (ValueError, InvalidSignature):
        raise proof.Refused(reason) from None


def _parse_receipt_object(raw: bytes, expected_keys: frozenset[str], reason: str) -> dict:
    try:
        obj = gate.check._loads_strict_object(
            raw, max_bytes=MAX_RECEIPT_BYTES, too_large_reason="receipt_too_large"
        )
    except Exception:
        raise proof.Refused(reason) from None
    _require(type(obj) is dict and set(obj) == expected_keys, reason)
    return obj


def verify_hold_receipt(
    request: HoldRequest,
    receipt: HoldReceipt,
    authority_signer: Ed25519PublicKey,
    *,
    wall_before: float,
    wall_after: float,
) -> VerifiedHold:
    """Verify an independent signed boot-hold acknowledgment against trusted context.

    Never learns expected action, plan, floor, predecessor, or outgoing boot
    identities from the receipt.
    """
    _require(type(request) is HoldRequest, "invalid hold request")
    _require(type(receipt) is HoldReceipt, "invalid hold receipt")
    _require(
        _nonzero_hex(request.challenge, _HEX64)
        and _nonzero_hex(request.reservation_sha256, _HEX64)
        and _nonzero_hex(request.plan_sha256, _HEX64)
        and _nonzero_hex(request.transition_sha256, _HEX64)
        and _nonzero_hex(request.floor_sha256, _HEX64)
        and _int_in_range(request.min_generation, 1, MAX_GENERATION),
        "invalid hold request fields",
    )
    validate_predecessor(request.predecessor)
    _require(
        _finite_number(wall_before) and _finite_number(wall_after) and 0 < wall_before <= wall_after,
        "invalid wall interval",
    )
    expected_key_sha = authority_key_digest(authority_signer)
    _require(request.authority_key_sha256 == expected_key_sha, "authority key mismatch")
    _verify_ed25519(authority_signer, DOMAIN_HOLD, receipt.raw, receipt.signature, "boot hold signature invalid")
    obj = _parse_receipt_object(receipt.raw, _HOLD_KEYS, "malformed boot hold receipt")

    _require(obj["schema"] == HOLD_SCHEMA, "boot hold schema mismatch")
    decision_id = obj["decision_id"]
    _require(type(decision_id) is str and bool(_DECISION_ID.fullmatch(decision_id)), "invalid hold decision id")
    _require(obj["action"] == "refuse_to_issue", "boot hold must refuse issuance")
    _require(obj["durable"] is True and obj["until_reconciled"] is True, "boot hold not durable until reconciled")
    _require(obj["successor_boots_held"] is True, "successor boots not held")
    _require(obj["pending_permits_drained"] is True, "pending permits not drained")
    _require(obj["challenge"] == request.challenge, "boot hold challenge mismatch")
    _require(obj["authority_key_sha256"] == expected_key_sha, "boot hold authority digest mismatch")

    generation = obj["generation"]
    _require(_int_in_range(generation, request.min_generation, MAX_GENERATION), "boot hold generation not advancing")
    issued_at = obj["issued_at"]
    _require(
        _int_in_range(issued_at, 1, MAX_SAFE_INT)
        and wall_before - MAX_HOLD_CLOCK_SKEW_SECONDS <= issued_at <= wall_after + MAX_HOLD_CLOCK_SKEW_SECONDS,
        "boot hold receipt time invalid",
    )

    _require(
        obj["run"] == request.run and type(obj["run"]) is int
        and obj["attempt"] == request.attempt and type(obj["attempt"]) is int
        and obj["source"] == request.source
        and obj["reservation_sha256"] == request.reservation_sha256
        and obj["ordinal"] == request.ordinal and type(obj["ordinal"]) is int
        and obj["action_name"] == request.action_name
        and obj["plan_sha256"] == request.plan_sha256
        and obj["transition_sha256"] == request.transition_sha256
        and obj["floor_sha256"] == request.floor_sha256,
        "boot hold context mismatch",
    )

    pred_obj = obj["predecessor"]
    _require(type(pred_obj) is dict and set(pred_obj) == _PREDECESSOR_KEYS, "invalid hold predecessor")
    pred = request.predecessor
    _require(
        type(pred_obj["generation"]) is int
        and pred_obj["generation"] == pred.generation
        and pred_obj["settlement_sha256"] == pred.settlement_sha256
        and pred_obj["audit_sha256"] == pred.audit_sha256
        and pred_obj["hold_sha256"] == pred.hold_sha256
        and pred_obj["interrupted_hold_sha256"] == pred.interrupted_hold_sha256,
        "boot hold predecessor mismatch",
    )

    regions_obj = obj["affected_regions"]
    _require(
        type(regions_obj) is list and tuple(regions_obj) == request.affected_regions,
        "boot hold affected regions mismatch",
    )

    outgoing_obj = obj["outgoing"]
    _require(
        type(outgoing_obj) is list and len(outgoing_obj) == len(request.outgoing_boots),
        "boot hold outgoing count mismatch",
    )
    parsed_outgoing: list[tuple[str, str, str, str, str]] = []
    for entry in outgoing_obj:
        _require(type(entry) is dict and set(entry) == _OUTGOING_KEYS, "malformed hold outgoing entry")
        parsed_outgoing.append((
            entry["zone"],
            entry["name"],
            entry["instance_id"],
            entry["boot_id"],
            entry["image_digest"],
        ))
    _require(tuple(parsed_outgoing) == request.outgoing_boots, "boot hold outgoing boots mismatch")

    return VerifiedHold(
        receipt_sha256=sha256(receipt.raw).hexdigest(),
        signature_sha256=sha256(receipt.signature).hexdigest(),
        decision_id=decision_id,
        generation=generation,
        issued_at=issued_at,
        challenge_sha256=sha256(request.challenge.encode()).hexdigest(),
        authority_key_sha256=expected_key_sha,
        floor_sha256=request.floor_sha256,
        predecessor=pred,
        affected_regions=request.affected_regions,
        outgoing_boots=request.outgoing_boots,
        transition_sha256=request.transition_sha256,
    )


def build_live_request(
    hold: VerifiedHold,
    boundary: str,
    challenge: str,
) -> HoldLiveRequest:
    _require(type(hold) is VerifiedHold, "invalid verified hold")
    _require(
        type(hold.decision_id) is str and bool(_DECISION_ID.fullmatch(hold.decision_id))
        and _nonzero_hex(hold.receipt_sha256, _HEX64)
        and _int_in_range(hold.generation, 1, MAX_GENERATION)
        and _nonzero_hex(hold.authority_key_sha256, _HEX64),
        "invalid verified hold fields",
    )
    _require(type(boundary) is str and boundary in VALID_LIVE_BOUNDARIES, "invalid hold boundary")
    _require(_nonzero_hex(challenge, _HEX64), "invalid live challenge")
    return HoldLiveRequest(
        decision_id=hold.decision_id,
        hold_receipt_sha256=hold.receipt_sha256,
        generation=hold.generation,
        boundary=boundary,
        challenge=challenge,
        authority_key_sha256=hold.authority_key_sha256,
    )


def verify_hold_live_receipt(
    request: HoldLiveRequest,
    receipt: HoldLiveReceipt,
    hold: VerifiedHold,
    authority_signer: Ed25519PublicKey,
    *,
    wall_before: float,
    wall_after: float,
) -> VerifiedHoldLive:
    """Verify signed confirmation that the identical authority hold remains live."""
    _require(type(request) is HoldLiveRequest and type(hold) is VerifiedHold, "invalid live hold request")
    _require(type(receipt) is HoldLiveReceipt, "invalid live hold receipt")
    _require(request.boundary in VALID_LIVE_BOUNDARIES, "invalid live hold boundary")
    _require(
        _finite_number(wall_before) and _finite_number(wall_after) and 0 < wall_before <= wall_after,
        "invalid wall interval",
    )
    expected_key_sha = authority_key_digest(authority_signer)
    _require(
        request.authority_key_sha256 == expected_key_sha
        and hold.authority_key_sha256 == expected_key_sha,
        "live hold authority mismatch",
    )
    _verify_ed25519(
        authority_signer, DOMAIN_HOLD_LIVE, receipt.raw, receipt.signature, "live hold signature invalid"
    )
    obj = _parse_receipt_object(receipt.raw, _HOLD_LIVE_KEYS, "malformed live hold receipt")

    _require(obj["schema"] == HOLD_LIVE_SCHEMA, "live hold schema mismatch")
    _require(obj["decision_id"] == hold.decision_id == request.decision_id, "live hold decision mismatch")
    _require(
        obj["hold_receipt_sha256"] == hold.receipt_sha256 == request.hold_receipt_sha256,
        "live hold receipt digest mismatch",
    )
    _require(
        _int_in_range(obj["generation"], 1, MAX_GENERATION)
        and obj["generation"] == hold.generation == request.generation,
        "live hold generation mismatch",
    )
    _require(
        obj["state"] == "active"
        and obj["durable"] is True
        and obj["until_reconciled"] is True
        and obj["refusing_to_issue"] is True,
        "boot hold no longer active",
    )
    _require(obj["boundary"] == request.boundary, "live hold boundary mismatch")
    _require(_nonzero_hex(request.challenge, _HEX64) and obj["challenge"] == request.challenge, "live hold challenge mismatch")
    _require(obj["authority_key_sha256"] == expected_key_sha, "live hold authority digest mismatch")

    issued_at = obj["issued_at"]
    _require(
        _int_in_range(issued_at, hold.issued_at, MAX_SAFE_INT)
        and wall_before - MAX_HOLD_CLOCK_SKEW_SECONDS <= issued_at <= wall_after + MAX_HOLD_CLOCK_SKEW_SECONDS,
        "live hold time invalid",
    )

    return VerifiedHoldLive(
        receipt_sha256=sha256(receipt.raw).hexdigest(),
        signature_sha256=sha256(receipt.signature).hexdigest(),
        decision_id=hold.decision_id,
        hold_receipt_sha256=hold.receipt_sha256,
        generation=hold.generation,
        boundary=request.boundary,
        issued_at=issued_at,
        challenge_sha256=sha256(request.challenge.encode()).hexdigest(),
    )


def binding_record(binding: HoldBinding) -> tuple:
    """Canonical tuple committed into protected decision digests."""
    _require(type(binding) is HoldBinding and type(binding.hold) is VerifiedHold, "invalid hold binding")
    h = binding.hold
    return (
        h.receipt_sha256,
        h.signature_sha256,
        h.decision_id,
        h.generation,
        h.issued_at,
        h.challenge_sha256,
        h.authority_key_sha256,
        h.floor_sha256,
        astuple(h.predecessor),
        h.affected_regions,
        h.outgoing_boots,
        h.transition_sha256,
        binding.proof_boots,
        binding.pre_nonce_sha256,
        binding.pre_epochs,
        binding.fleet_epochs,
    )


class ProtectedHostAdapter(Protocol):
    """Trusted interface for protected boot-hold replacements.

    Never requires or invokes metadata_request or fence_identity.
    Obligations:
    - Independent hold transport and permit serialization: request_boot_hold
      obtains a durable signed refusal-to-issue acknowledgment from the
      externally pinned hold_authority covering exact outgoing VM identities
      and all successor boots for affected groups until reconciliation. The
      authority MUST serialize hold activation against clearance/permit
      issuance and durably wait out or positively consume ALL pending permits
      and leases for affected groups (including ambiguous/in-flight calls)
      before signing so no delayed permit can take effect after a draining
      proof. Never release or clear a hold on failure, refusal, abort, or
      ambiguity.
    - Live hold re-checks: check_boot_hold obtains a fresh signed confirmation
      from hold_authority that the identical authority decision and hold
      receipt remain active at preflight, completion, and cancellation
      boundaries.
    - Forward settlement reconciliation: reconcile_forward(decision_id, deadline)
      invokes the independent, pinned authenticated boot authority, which
      derives settlement from its own authoritative sources, performs an atomic
      durable predecessor transition for exactly one forward hold, and returns
      the committed immutable PredecessorEvidence. The method signature must be
      strictly (decision_id, deadline) with an absolute monotonic deadline; it
      must not accept caller-supplied proposed evidence or bytes, expose generic
      mutation, or retry (including on a lost response).
    - Exclusive lifecycle control, reservation, synchronous checked mutations,
      independent audit signing, and strict reconciled history match HostAdapter.
    """

    def request_boot_hold(self, request: HoldRequest, deadline: float) -> HoldReceipt: ...

    def check_boot_hold(self, request: HoldLiveRequest, deadline: float) -> HoldLiveReceipt: ...

    def reconcile_forward(self, decision_id: str, deadline: float) -> PredecessorEvidence: ...

    def reserve_action(self, expected: object, deadline: float) -> bool: ...

    def read_reserved(self, deadline: float) -> object: ...

    def check_control(self, scope: object, deadline: float) -> bool: ...

    def retain_audit_prefix(self, decision: object, digest: str, prefix: str, deadline: float) -> str: ...

    def dispatch_replacement(
        self,
        scope: object,
        preflight: Callable[[], None],
        deadline: float,
    ) -> bool: ...

    def fetch_audit_receipt(self, submitted: object, raw_audit: bytes, deadline: float) -> object: ...

    def read_deletions(self, since_wall: float, zones: tuple[str, ...], deadline: float) -> Sequence[object]: ...

    def read_template_changes(
        self, since_wall: float, regions: tuple[str, ...], deadline: float
    ) -> Sequence[object]: ...

    def check_final_reservation(self, plan: object, deadline: float) -> bool: ...

    def retain_final_coverage(self, coverage: object, deadline: float) -> bool: ...

    def narrow_custody_list(
        self,
        scope: object,
        preflight: Callable[[], None],
        deadline: float,
    ) -> bool: ...
