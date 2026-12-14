"""Independent boot-hold issuance and live confirmation service logic.

Builds canonical hold and live confirmation payloads from independently
authenticated state and verifies signatures with a pinned Ed25519 public key.
Contains no private keys, fake signers, CLI entry points, environment switches,
or hold release APIs.

Trusted store guarantees.
The durable state adapter must share one atomic transaction boundary with
positive lease and permit issuance. Pinning a hold must atomically consume the
single-use challenge, close issuance for all affected groups and successor
boots, assign an independent decision ID, strictly advance generation, and
retain deny state through explicit reconciliation. Before acknowledging a hold
the state store must resolve all outstanding and ambiguous permits by
accounting for both permit wall expiry and trustworthy elapsed time from
durable consume across the full 1 to 120 second clearance lifetime, or by
authenticated positive revocation or consumption, including delayed ambiguous
responses and uncertain clocks. The issuer never sleeps and never infers a hold
from elapsed time, requiring affirmative durable conflict resolution.

Durable deduplication and local bounds.
Durable challenge and decision deduplication in the state store must survive
process restarts and ambiguous writes. In-process challenge and decision sets
enforce conservative fail-closed capacity bounds and never discard old entries.
Never assume a runner lock or timeout implies durability. Receipt freshness
proves signature recency only and never bounds the lifecycle of an active
durable hold.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import math
import threading
import time
from typing import Callable, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tools import release_possession as gate
from tools import replacement_admission as admission
from tools import replacement_final as final
from tools import replacement_hold as hold_mod
from tools import replacement_journal as journal
from tools import replacement_proof as proof


MAX_SIGNED_BYTES = 64 * 1024
MAX_CALL_SECONDS = float(gate.READ_SECONDS)
MAX_LEASE_LIFETIME_SECONDS = 120.0
MAX_HOLD_PIN_SECONDS = MAX_LEASE_LIFETIME_SECONDS + float(gate.READ_SECONDS)
MAX_ACTION_BUDGET_SECONDS = float(gate.GATE_SECONDS)
MAX_LOCAL_DECISIONS = 64
MAX_LOCAL_CHALLENGES = 256


def _require(condition: object, reason: str = "boot hold issuer refused") -> None:
    if not condition:
        raise proof.Refused(reason)


def _finite(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _canonical_json(payload: dict, domain: bytes) -> bytes:
    raw = json.dumps(payload, allow_nan=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    _require(0 < len(raw) and len(domain) + len(raw) <= MAX_SIGNED_BYTES, "signed payload bound exceeded")
    return raw


class _Clocks:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last: dict[str, float | None] = {"wall": None, "mono": None}

    def _read(self, kind: str, fn: Callable[[], float], positive: bool) -> float:
        with self._lock:
            now = fn()
            prev = self._last[kind]
            _require(_finite(now) and (now > 0 if positive else now >= 0) and (prev is None or prev <= now), f"{kind} clock invalid")
            val = float(now)
            self._last[kind] = val
            return val

    def wall(self) -> float:
        return self._read("wall", time.time, True)

    def mono(self) -> float:
        return self._read("mono", time.monotonic, False)


@dataclass(frozen=True, repr=False)
class TrustedHoldSnapshot:
    reserved: admission.Reserved
    before: gate.Fleet
    affected_regions: tuple[str, ...]
    floor: hold_mod.CompatibilityFloor
    predecessor: hold_mod.PredecessorEvidence
    outgoing_boots: tuple[tuple[str, str, str, str, str], ...]
    control_valid: bool
    reservation_active: bool
    identities_verified: bool
    min_next_generation: int


@dataclass(frozen=True, repr=False)
class TrustedLiveSnapshot:
    reserved: admission.Reserved
    reservation_active: bool
    control_valid: bool


@dataclass(frozen=True, repr=False)
class DurableHoldRecord:
    decision_id: str
    generation: int
    request: hold_mod.HoldRequest
    state: str
    released: bool
    durable: bool
    until_reconciled: bool
    refusing_to_issue: bool
    successor_boots_held: bool
    pending_permits_drained: bool
    outstanding_permits: int
    ambiguous_permits: int
    late_issuance_possible: bool
    challenge_sha256: str
    challenge_consumed: bool
    hold_receipt_sha256: str = ""
    hold_signature_sha256: str = ""
    issued_at: int = 0


class TrustedReadAdapter(Protocol):
    def read_hold_context(self, reservation_sha256: str, ordinal: int, deadline: float) -> TrustedHoldSnapshot: ...
    def read_live_context(self, reservation_sha256: str, ordinal: int, deadline: float) -> TrustedLiveSnapshot: ...


class HoldStateStore(Protocol):
    def pin_hold(self, request: hold_mod.HoldRequest, min_generation: int, deadline: float) -> DurableHoldRecord: ...
    def read_hold(self, decision_id: str, deadline: float) -> DurableHoldRecord | None: ...
    def bind_hold_receipt(
        self, decision_id: str, receipt_sha256: str, signature_sha256: str, issued_at: int, deadline: float
    ) -> DurableHoldRecord: ...
    def consume_live_challenge(
        self, decision_id: str, hold_receipt_sha256: str, generation: int, boundary: str, challenge: str, deadline: float
    ) -> DurableHoldRecord: ...


class HoldSigner(Protocol):
    def sign_hold(self, payload: bytes, deadline: float) -> bytes: ...
    def sign_live(self, payload: bytes, deadline: float) -> bytes: ...


def _validate_hold_request(req: object, authority_key_sha256: str) -> hold_mod.HoldRequest:
    _require(
        type(req) is hold_mod.HoldRequest and hold_mod._int_in_range(req.run, 1)
        and hold_mod._int_in_range(req.attempt, 1) and hold_mod._int_in_range(req.ordinal, 1)
        and hold_mod._int_in_range(req.min_generation, 1, hold_mod.MAX_GENERATION)
        and hold_mod._nonzero_hex(req.source, hold_mod._HEX40) and hold_mod._nonzero_hex(req.reservation_sha256, hold_mod._HEX64)
        and hold_mod._nonzero_hex(req.plan_sha256, hold_mod._HEX64) and hold_mod._nonzero_hex(req.transition_sha256, hold_mod._HEX64)
        and hold_mod._nonzero_hex(req.floor_sha256, hold_mod._HEX64) and hold_mod._nonzero_hex(req.challenge, hold_mod._HEX64)
        and req.authority_key_sha256 == authority_key_sha256 and type(req.action_name) is str and bool(req.action_name)
        and type(req.outgoing_boots) is tuple and 0 < len(req.outgoing_boots) <= gate.MAX_INSTANCES
        and all(type(r) is tuple and len(r) == 5 and type(r[4]) is str for r in req.outgoing_boots),
        "invalid hold request",
    )
    hold_mod.validate_predecessor(req.predecessor)
    digests = tuple(sorted({r[4] for r in req.outgoing_boots}))
    hold_mod.validate_outgoing_boots(req.outgoing_boots, req.affected_regions, hold_mod.CompatibilityFloor(1, digests))
    return req


def _validate_durable_hold(
    record: object, authority_key_sha256: str, *, expected_request: hold_mod.HoldRequest | None = None,
    min_generation: int = 1, require_receipt_bound: bool = False,
) -> DurableHoldRecord:
    _require(type(record) is DurableHoldRecord, "invalid durable hold record")
    pinned_req = _validate_hold_request(record.request, authority_key_sha256)
    _require(
        type(record.decision_id) is str and bool(hold_mod._DECISION_ID.fullmatch(record.decision_id))
        and hold_mod._int_in_range(record.generation, max(min_generation, pinned_req.min_generation), hold_mod.MAX_GENERATION)
        and record.state == "active" and record.released is False and record.durable is True
        and record.until_reconciled is True and record.refusing_to_issue is True
        and record.successor_boots_held is True and record.pending_permits_drained is True
        and type(record.outstanding_permits) is int and record.outstanding_permits == 0
        and type(record.ambiguous_permits) is int and record.ambiguous_permits == 0
        and record.late_issuance_possible is False and record.challenge_consumed is True
        and record.challenge_sha256 == sha256(pinned_req.challenge.encode()).hexdigest(),
        "durable hold state invalid",
    )
    if expected_request is not None:
        _require(pinned_req == expected_request, "durable hold mismatch")
    if require_receipt_bound:
        _require(
            hold_mod._nonzero_hex(record.hold_receipt_sha256, hold_mod._HEX64)
            and hold_mod._nonzero_hex(record.hold_signature_sha256, hold_mod._HEX64)
            and hold_mod._int_in_range(record.issued_at, 1),
            "durable hold receipt unbound",
        )
    else:
        _require(
            record.hold_receipt_sha256 == "" and record.hold_signature_sha256 == ""
            and type(record.issued_at) is int and record.issued_at == 0,
            "durable hold already bound",
        )
    return record


def _validate_live_snapshot(
    snapshot: object, *, expected_reserved: admission.Reserved | None = None, pinned: hold_mod.HoldRequest | None = None
) -> TrustedLiveSnapshot:
    _require(type(snapshot) is TrustedLiveSnapshot and snapshot.reservation_active is True and snapshot.control_valid is True, "reservation or control invalid")
    res = snapshot.reserved
    _require(type(res) is admission.Reserved and type(res.action) is journal.Action and type(res.transition) is final.Transition, "invalid reserved state")
    if expected_reserved is not None:
        _require(res == expected_reserved, "reservation or target changed")
    if pinned is not None:
        scope, trans = res.action, res.transition
        _require(
            type(scope.run) is int and scope.run == pinned.run == trans.run
            and type(scope.attempt) is int and scope.attempt == pinned.attempt == trans.attempt
            and scope.source == pinned.source == trans.source and scope.reservation_sha256 == pinned.reservation_sha256
            and type(scope.ordinal) is int and scope.ordinal == pinned.ordinal
            and scope.name == pinned.action_name and scope.plan_sha256 == pinned.plan_sha256
            and hold_mod.transition_digest(res) == pinned.transition_sha256
            and tuple((z, n, i) for z, n, i, _ in scope.targets) == tuple((z, n, i) for z, n, i, _, _ in pinned.outgoing_boots),
            "live reservation mismatch",
        )
    return snapshot


def _to_verified_hold(record: DurableHoldRecord) -> hold_mod.VerifiedHold:
    req = record.request
    return hold_mod.VerifiedHold(
        receipt_sha256=record.hold_receipt_sha256, signature_sha256=record.hold_signature_sha256,
        decision_id=record.decision_id, generation=record.generation, issued_at=record.issued_at,
        challenge_sha256=record.challenge_sha256, authority_key_sha256=req.authority_key_sha256,
        floor_sha256=req.floor_sha256, predecessor=req.predecessor,
        affected_regions=req.affected_regions, outgoing_boots=req.outgoing_boots, transition_sha256=req.transition_sha256,
    )


class BootHoldIssuer:
    """Independent negative-issuance hold authority service component."""

    def __init__(
        self, *, authority_key: Ed25519PublicKey, trusted_reader: TrustedReadAdapter,
        state_store: HoldStateStore, signer: HoldSigner,
    ) -> None:
        self._authority_key = authority_key
        self._authority_key_sha256 = hold_mod.authority_key_digest(authority_key)
        _require(
            all(callable(getattr(trusted_reader, m, None)) for m in ("read_hold_context", "read_live_context"))
            and all(callable(getattr(state_store, m, None)) for m in ("pin_hold", "read_hold", "bind_hold_receipt", "consume_live_challenge"))
            and all(callable(getattr(signer, m, None)) for m in ("sign_hold", "sign_live"))
            and not hasattr(signer, "private_bytes"),
            "invalid issuer dependencies",
        )
        self._trusted_reader, self._state_store, self._signer = trusted_reader, state_store, signer
        self._clocks = _Clocks()
        self._lock = threading.Lock()
        self._seen_challenges: set[str] = set()
        self._seen_decisions: set[str] = set()
        self._last_generation = 0

    def _start_budget(self, deadline: float, cap_seconds: float) -> float:
        now = self._clocks.mono()
        _require(_finite(deadline) and deadline > now, "issuer deadline exceeded")
        self._clocks.wall()
        return min(float(deadline), now + cap_seconds)

    def _step_bound(self, overall_bound: float, cap_seconds: float = MAX_CALL_SECONDS) -> float:
        now = self._clocks.mono()
        _require(now < overall_bound, "issuer deadline exceeded")
        self._clocks.wall()
        return min(overall_bound, now + cap_seconds)

    def _check_budget(self, bound: float) -> None:
        _require(self._clocks.mono() < bound, "issuer deadline exceeded")
        self._clocks.wall()

    def _sign(self, raw: bytes, sign_fn: Callable[[bytes, float], bytes], wall_before: float, overall_bound: float) -> tuple[bytes, float]:
        sign_bound = self._step_bound(overall_bound)
        sig = sign_fn(raw, sign_bound)
        self._check_budget(sign_bound)
        wall_after = self._clocks.wall()
        _require(wall_after - wall_before <= hold_mod.MAX_HOLD_CLOCK_SKEW_SECONDS, "signing clock skew")
        return sig, wall_after

    def _recheck_live(
        self, record: DurableHoldRecord, overall_bound: float, *, expected_request: hold_mod.HoldRequest | None = None,
        expected_reserved: admission.Reserved | None = None, min_generation: int = 1, require_receipt_bound: bool = False,
    ) -> None:
        read_bound = self._step_bound(overall_bound)
        current = self._state_store.read_hold(record.decision_id, read_bound)
        self._check_budget(read_bound)
        _require(current == record, "durable hold drifted")
        _validate_durable_hold(
            current, self._authority_key_sha256, expected_request=expected_request,
            min_generation=min_generation, require_receipt_bound=require_receipt_bound,
        )
        live_bound = self._step_bound(overall_bound)
        live = self._trusted_reader.read_live_context(record.request.reservation_sha256, record.request.ordinal, live_bound)
        self._check_budget(live_bound)
        _validate_live_snapshot(live, expected_reserved=expected_reserved, pinned=record.request)

    def _rebuild_expected(self, snapshot: object, challenge: str) -> tuple[hold_mod.HoldRequest, admission.Reserved, int]:
        _require(
            type(snapshot) is TrustedHoldSnapshot and snapshot.control_valid is True
            and snapshot.reservation_active is True and snapshot.identities_verified is True
            and type(snapshot.before) is gate.Fleet,
            "trusted hold state invalid",
        )
        before = deepcopy(snapshot.before)
        keep, selected, expected_digests = admission._bind(snapshot.reserved, before)
        admission._validate_untouched_fleet(before)
        _require(type(snapshot.affected_regions) is tuple and snapshot.affected_regions == tuple(sorted(keep)), "affected regions mismatch")
        hold_mod.validate_floor(snapshot.floor, set(expected_digests.values()))
        hold_mod.validate_predecessor(snapshot.predecessor)
        hold_mod.validate_outgoing_boots(snapshot.outgoing_boots, snapshot.affected_regions, snapshot.floor)
        expected_ids = [
            (selected[k].vm.zone, selected[k].vm.name, selected[k].vm.instance_id, expected_digests[admission._template(selected[k].template)])
            for k in sorted(selected)
        ]
        _require([(z, n, i, d) for z, n, i, _, d in snapshot.outgoing_boots] == expected_ids, "outgoing boots mismatch")
        expected = hold_mod.build_hold_request(
            reserved=snapshot.reserved, affected_regions=snapshot.affected_regions, outgoing_boots=snapshot.outgoing_boots,
            floor=snapshot.floor, predecessor=snapshot.predecessor, challenge=challenge, authority_signer=self._authority_key,
        )
        _require(hold_mod._int_in_range(snapshot.min_next_generation, expected.min_generation, hold_mod.MAX_GENERATION), "generation floor invalid")
        return expected, snapshot.reserved, snapshot.min_next_generation

    def request_boot_hold(self, request: hold_mod.HoldRequest, deadline: float) -> hold_mod.HoldReceipt:
        try:
            req = _validate_hold_request(request, self._authority_key_sha256)
            action_bound = self._start_budget(deadline, MAX_ACTION_BUDGET_SECONDS)
            challenge_sha = sha256(req.challenge.encode()).hexdigest()
            with self._lock:
                _require(challenge_sha not in self._seen_challenges, "replayed challenge")
                _require(len(self._seen_challenges) < MAX_LOCAL_CHALLENGES, "local challenge capacity reached")
                _require(len(self._seen_decisions) < MAX_LOCAL_DECISIONS, "local decision capacity reached")
            read_bound = self._step_bound(action_bound)
            snapshot = self._trusted_reader.read_hold_context(req.reservation_sha256, req.ordinal, read_bound)
            self._check_budget(read_bound)
            expected, reserved, min_gen = self._rebuild_expected(snapshot, req.challenge)
            _require(req == expected, "hold request context mismatch")
            with self._lock:
                _require(min_gen > self._last_generation, "stale holder generation")
                _require(challenge_sha not in self._seen_challenges, "replayed challenge")
                _require(len(self._seen_challenges) < MAX_LOCAL_CHALLENGES, "local challenge capacity reached")
                _require(len(self._seen_decisions) < MAX_LOCAL_DECISIONS, "local decision capacity reached")
                self._seen_challenges.add(challenge_sha)

            pin_bound = self._step_bound(action_bound, MAX_HOLD_PIN_SECONDS)
            raw_pinned = self._state_store.pin_hold(expected, min_gen, pin_bound)
            self._check_budget(pin_bound)
            pinned = _validate_durable_hold(raw_pinned, self._authority_key_sha256, expected_request=expected, min_generation=min_gen)
            with self._lock:
                _require(
                    pinned.generation > self._last_generation
                    and pinned.decision_id not in self._seen_decisions
                    and len(self._seen_decisions) < MAX_LOCAL_DECISIONS,
                    "stale generation or decision",
                )
                self._last_generation = pinned.generation
                self._seen_decisions.add(pinned.decision_id)

            self._recheck_live(pinned, action_bound, expected_request=expected, expected_reserved=reserved, min_generation=min_gen)
            wall_before = self._clocks.wall()
            issued_at = int(wall_before)
            _require(hold_mod._int_in_range(issued_at, 1), "invalid issuance time")
            raw = _canonical_json(
                {
                    "schema": hold_mod.HOLD_SCHEMA, "decision_id": pinned.decision_id, "action": "refuse_to_issue",
                    "durable": True, "until_reconciled": True, "challenge": expected.challenge,
                    "generation": pinned.generation, "issued_at": issued_at, "authority_key_sha256": self._authority_key_sha256,
                    "run": expected.run, "attempt": expected.attempt, "source": expected.source,
                    "reservation_sha256": expected.reservation_sha256, "ordinal": expected.ordinal,
                    "action_name": expected.action_name, "plan_sha256": expected.plan_sha256,
                    "transition_sha256": expected.transition_sha256, "floor_sha256": expected.floor_sha256,
                    "predecessor": asdict(expected.predecessor), "affected_regions": list(expected.affected_regions),
                    "successor_boots_held": True, "pending_permits_drained": True,
                    "outgoing": [
                        {"zone": z, "name": n, "instance_id": i, "boot_id": b, "image_digest": d}
                        for z, n, i, b, d in expected.outgoing_boots
                    ],
                },
                hold_mod.DOMAIN_HOLD,
            )
            signature, wall_after = self._sign(raw, self._signer.sign_hold, wall_before, action_bound)
            receipt = hold_mod.HoldReceipt(raw=raw, signature=signature)
            verified = hold_mod.verify_hold_receipt(expected, receipt, self._authority_key, wall_before=wall_before, wall_after=wall_after)
            _require(
                verified.decision_id == pinned.decision_id and verified.generation == pinned.generation
                and verified.receipt_sha256 == sha256(raw).hexdigest() and verified.issued_at == issued_at,
                "verified hold mismatch",
            )
            self._recheck_live(pinned, action_bound, expected_request=expected, expected_reserved=reserved, min_generation=min_gen)
            bind_bound = self._step_bound(action_bound)
            raw_bound = self._state_store.bind_hold_receipt(
                pinned.decision_id, verified.receipt_sha256, verified.signature_sha256, issued_at, bind_bound
            )
            self._check_budget(bind_bound)
            bound_rec = _validate_durable_hold(
                raw_bound, self._authority_key_sha256, expected_request=expected, min_generation=min_gen, require_receipt_bound=True,
            )
            _require(
                bound_rec.decision_id == pinned.decision_id and bound_rec.generation == pinned.generation
                and bound_rec.hold_receipt_sha256 == verified.receipt_sha256
                and bound_rec.hold_signature_sha256 == verified.signature_sha256 and bound_rec.issued_at == issued_at,
                "persisted receipt binding mismatch",
            )
            self._recheck_live(bound_rec, action_bound, expected_request=expected, expected_reserved=reserved, min_generation=min_gen, require_receipt_bound=True)
            return receipt
        except proof.Refused:
            raise
        except Exception:
            raise proof.Refused("boot hold issuance refused") from None

    def check_boot_hold(self, request: hold_mod.HoldLiveRequest, deadline: float) -> hold_mod.HoldLiveReceipt:
        try:
            _require(
                type(request) is hold_mod.HoldLiveRequest
                and type(request.decision_id) is str and bool(hold_mod._DECISION_ID.fullmatch(request.decision_id))
                and hold_mod._nonzero_hex(request.hold_receipt_sha256, hold_mod._HEX64)
                and hold_mod._int_in_range(request.generation, 1, hold_mod.MAX_GENERATION)
                and type(request.boundary) is str and request.boundary in hold_mod.VALID_LIVE_BOUNDARIES
                and hold_mod._nonzero_hex(request.challenge, hold_mod._HEX64)
                and request.authority_key_sha256 == self._authority_key_sha256,
                "invalid live hold request",
            )
            bound = self._start_budget(deadline, MAX_CALL_SECONDS)
            challenge_sha = sha256(request.challenge.encode()).hexdigest()
            with self._lock:
                _require(challenge_sha not in self._seen_challenges, "replayed live challenge")
                _require(len(self._seen_challenges) < MAX_LOCAL_CHALLENGES, "local challenge capacity reached")
                if request.decision_id not in self._seen_decisions:
                    _require(len(self._seen_decisions) < MAX_LOCAL_DECISIONS, "local decision capacity reached")

            raw_record = self._state_store.read_hold(request.decision_id, bound)
            self._check_budget(bound)
            record = _validate_durable_hold(raw_record, self._authority_key_sha256, require_receipt_bound=True)
            _require(
                record.decision_id == request.decision_id and record.hold_receipt_sha256 == request.hold_receipt_sha256
                and record.generation == request.generation and challenge_sha != record.challenge_sha256,
                "live hold request mismatch",
            )
            trusted_hold = _to_verified_hold(record)
            expected_live = hold_mod.build_live_request(trusted_hold, request.boundary, request.challenge)
            _require(request == expected_live, "live hold request context mismatch")
            pre_live = self._trusted_reader.read_live_context(record.request.reservation_sha256, record.request.ordinal, bound)
            self._check_budget(bound)
            _validate_live_snapshot(pre_live, pinned=record.request)

            with self._lock:
                _require(challenge_sha not in self._seen_challenges, "replayed live challenge")
                _require(len(self._seen_challenges) < MAX_LOCAL_CHALLENGES, "local challenge capacity reached")
                if record.decision_id not in self._seen_decisions:
                    _require(len(self._seen_decisions) < MAX_LOCAL_DECISIONS, "local decision capacity reached")
                    self._seen_decisions.add(record.decision_id)
                self._last_generation = max(self._last_generation, record.generation)
                self._seen_challenges.add(challenge_sha)
            consumed = self._state_store.consume_live_challenge(
                record.decision_id, record.hold_receipt_sha256, record.generation,
                expected_live.boundary, expected_live.challenge, bound,
            )
            self._check_budget(bound)
            _require(consumed == record, "durable hold changed on challenge consumption")
            self._recheck_live(record, bound, require_receipt_bound=True)

            wall_before = self._clocks.wall()
            issued_at = int(wall_before)
            _require(hold_mod._int_in_range(issued_at, record.issued_at), "live issuance predates hold")
            raw = _canonical_json(
                {
                    "schema": hold_mod.HOLD_LIVE_SCHEMA, "decision_id": record.decision_id,
                    "hold_receipt_sha256": record.hold_receipt_sha256, "generation": record.generation,
                    "state": "active", "durable": True, "until_reconciled": True, "refusing_to_issue": True,
                    "boundary": expected_live.boundary, "challenge": expected_live.challenge,
                    "issued_at": issued_at, "authority_key_sha256": self._authority_key_sha256,
                },
                hold_mod.DOMAIN_HOLD_LIVE,
            )
            signature, wall_after = self._sign(raw, self._signer.sign_live, wall_before, bound)
            receipt = hold_mod.HoldLiveReceipt(raw=raw, signature=signature)
            verified = hold_mod.verify_hold_live_receipt(
                expected_live, receipt, trusted_hold, self._authority_key, wall_before=wall_before, wall_after=wall_after
            )
            _require(verified.receipt_sha256 == sha256(raw).hexdigest(), "verified live hold mismatch")
            self._recheck_live(record, bound, require_receipt_bound=True)
            return receipt
        except proof.Refused:
            raise
        except Exception:
            raise proof.Refused("live hold confirmation refused") from None
