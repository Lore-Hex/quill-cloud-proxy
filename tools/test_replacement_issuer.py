"""Offline synthetic unit tests for independent boot-hold issuance."""
from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
import secrets
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools import release_possession as gate
from tools import replacement_admission as admission
from tools import replacement_final as final
from tools import replacement_hold as hold_mod
from tools import replacement_issuer as issuer_mod
from tools import replacement_journal as journal
from tools import replacement_proof as proof


CENTRAL = final.FORWARD[0]
WAVE = final.FORWARD[1]
WAVE_REGIONS = gate.ACTIONS[WAVE]
TPL_PREFIX = f"https://www.googleapis.com/compute/v1/projects/{gate.release.PROJECT}/global/instanceTemplates/"

DIGEST_PREV = "sha256:" + "1" * 64
DIGEST_INCOMING = "sha256:" + "2" * 64
DIGEST_EXTRA = "sha256:" + "3" * 64
INITIAL_EPOCHS = frozenset(("a" * 32, "b" * 32))


class _FakeTime:
    def __init__(self, wall: float = 1_700_000_000.0, mono: float = 100.0) -> None:
        self.wall = wall
        self.mono = mono

    def time(self) -> float:
        return self.wall

    def monotonic(self) -> float:
        return self.mono

    def sleep(self, seconds: float) -> None:
        raise AssertionError("issuer must never sleep")


def _challenge() -> str:
    return secrets.token_hex(32)


def _predecessor(generation: int = 0, interrupted: str = "") -> hold_mod.PredecessorEvidence:
    return hold_mod.PredecessorEvidence(
        generation=generation,
        settlement_sha256="4" * 64,
        audit_sha256="5" * 64,
        hold_sha256="6" * 64,
        interrupted_hold_sha256=interrupted,
    )


def _floor(min_generation: int = 1, digests: tuple[str, ...] | None = None) -> hold_mod.CompatibilityFloor:
    items = tuple(sorted((DIGEST_PREV, DIGEST_INCOMING, DIGEST_EXTRA))) if digests is None else tuple(sorted(set(digests)))
    return hold_mod.CompatibilityFloor(min_generation=min_generation, digests=items)


def _make_member(
    idx: int,
    region: str,
    template: str,
    *,
    name: str | None = None,
    instance_id: str | None = None,
) -> gate.Member:
    iid = str(idx) if instance_id is None else instance_id
    vm_name = f"quill-enclave-mig-test-{idx}" if name is None else name
    ip = f"198.51.{100 + idx // 250}.{idx % 250 + 1}"
    vm = gate.release.Instance(name=vm_name, ip=ip, instance_id=iid, zone=f"{region}-a")
    return gate.Member(vm=vm, region=region, template=template, action="NONE", drain=None)


def _build_scenario(
    action_name: str = CENTRAL,
    *,
    ordinal: int = 1,
    replacing: frozenset[str] = frozenset(),
    extra_central_vms: int = 0,
    opposite_names_in_wave: bool = False,
    long_central_names: bool = False,
    recovery_region: str | None = None,
) -> tuple[admission.Reserved, gate.Fleet, tuple[str, ...], tuple[tuple[str, str, str, str, str], ...]]:
    regions = sorted(gate.REGIONS)
    prev_tpls = {r: f"{TPL_PREFIX}prev-{r}" for r in regions}
    next_tpls = {r: f"{TPL_PREFIX}next-{r}" for r in regions}
    before_targets = dict(prev_tpls)
    if recovery_region is not None:
        before_targets[recovery_region] = next_tpls[recovery_region]

    members: dict[str, gate.Member] = {}
    digests_by_key: dict[str, str] = {}
    boots_by_key: dict[str, str] = {}
    idx = 1

    for region in regions:
        tpl = next_tpls[region] if region == recovery_region else prev_tpls[region]
        img = DIGEST_INCOMING if region == recovery_region else DIGEST_PREV
        if region == "us-central1" and extra_central_vms > 0:
            for _ in range(extra_central_vms + 1):
                cur = idx
                idx += 1
                iid = str(10**18 + cur) if long_central_names else str(cur)
                nm = f"quill-enclave-mig-{'a' * 41}-{cur:03d}" if long_central_names else f"quill-enclave-mig-c-{cur}"
                m = _make_member(cur, region, tpl, name=nm, instance_id=iid)
                members[m.key] = m
                digests_by_key[m.key] = img
                boots_by_key[m.key] = f"{cur:032x}"
        elif opposite_names_in_wave and region == WAVE_REGIONS[0]:
            for nm in ("quill-enclave-mig-zz", "quill-enclave-mig-aa"):
                cur = idx
                idx += 1
                m = _make_member(cur, region, tpl, name=nm)
                members[m.key] = m
                digests_by_key[m.key] = img
                boots_by_key[m.key] = f"{cur:032x}"
        else:
            cur = idx
            idx += 1
            m = _make_member(cur, region, tpl)
            members[m.key] = m
            digests_by_key[m.key] = img
            boots_by_key[m.key] = f"{cur:032x}"

    fleet = gate.Fleet(members=members, targets=before_targets, stable={r: True for r in regions})
    affected = (recovery_region,) if recovery_region is not None else gate.ACTIONS[action_name]
    keep = {r: (prev_tpls[r] if recovery_region is not None else next_tpls[r]) for r in affected}
    action = journal.Action.bind(
        42, 1, "a" * 40, "b" * 64, ordinal, action_name, fleet, keep, replacing
    )
    transition = final.Transition(
        run=42,
        attempt=1,
        source="a" * 40,
        incoming=DIGEST_INCOMING,
        targets=tuple((r, next_tpls[r]) for r in regions),
        initial_epochs=INITIAL_EPOCHS,
    )
    restoration = tuple((r, prev_tpls[r], DIGEST_PREV) for r in regions)
    reserved = admission.Reserved(
        action=action,
        transition=transition,
        restoration=restoration,
        extra_templates=(),
        replacing=replacing,
    )
    selected = proof.outgoing(action_name, fleet, keep, replacing)
    outgoing_boots = tuple(
        (fleet.members[k].vm.zone, fleet.members[k].vm.name, fleet.members[k].vm.instance_id, boots_by_key[k], digests_by_key[k])
        for k in sorted(selected)
    )
    return reserved, fleet, tuple(sorted(affected)), outgoing_boots


class _MockTrustedReader:
    def __init__(self, hold_snapshot: issuer_mod.TrustedHoldSnapshot, live_snapshot: issuer_mod.TrustedLiveSnapshot) -> None:
        self.hold_snapshot = hold_snapshot
        self.live_snapshot = live_snapshot
        self.hold_hook = None
        self.live_hook = None
        self.hold_reads: list[tuple[str, int, float]] = []
        self.live_reads: list[tuple[str, int, float]] = []

    def read_hold_context(self, reservation_sha256: str, ordinal: int, deadline: float) -> issuer_mod.TrustedHoldSnapshot:
        self.hold_reads.append((reservation_sha256, ordinal, deadline))
        if self.hold_hook is not None:
            return self.hold_hook(reservation_sha256, ordinal, deadline)
        return self.hold_snapshot

    def read_live_context(self, reservation_sha256: str, ordinal: int, deadline: float) -> issuer_mod.TrustedLiveSnapshot:
        self.live_reads.append((reservation_sha256, ordinal, deadline))
        if self.live_hook is not None:
            return self.live_hook(reservation_sha256, ordinal, deadline)
        return self.live_snapshot


class _MockStateStore:
    def __init__(self, start_generation: int = 0) -> None:
        self.generation = start_generation
        self.decision_seq = 0
        self.holds: dict[str, issuer_mod.DurableHoldRecord] = {}
        self.held_regions: set[str] = set()
        self.consumed_challenges: set[str] = set()
        self.pin_calls: list[tuple[hold_mod.HoldRequest, int, float]] = []
        self.read_calls: list[tuple[str, float]] = []
        self.bind_calls: list[tuple[str, str, str, int, float]] = []
        self.consume_calls: list[tuple[str, str, int, str, str, float]] = []
        self.pin_hook = None
        self.read_hook = None
        self.bind_hook = None
        self.consume_hook = None

    def _pin_impl(self, request: hold_mod.HoldRequest, min_generation: int) -> issuer_mod.DurableHoldRecord:
        challenge_sha = sha256(request.challenge.encode()).hexdigest()
        if challenge_sha in self.consumed_challenges:
            raise proof.Refused("durable challenge replay")
        self.consumed_challenges.add(challenge_sha)
        self.decision_seq += 1
        decision_id = f"hold-{self.decision_seq:04d}"
        self.generation = max(self.generation + 1, min_generation, request.min_generation)
        self.held_regions.update(request.affected_regions)
        record = issuer_mod.DurableHoldRecord(
            decision_id=decision_id,
            generation=self.generation,
            request=request,
            state="active",
            released=False,
            durable=True,
            until_reconciled=True,
            refusing_to_issue=True,
            successor_boots_held=True,
            pending_permits_drained=True,
            outstanding_permits=0,
            ambiguous_permits=0,
            late_issuance_possible=False,
            challenge_sha256=challenge_sha,
            challenge_consumed=True,
        )
        self.holds[decision_id] = record
        return record

    def pin_hold(self, request: hold_mod.HoldRequest, min_generation: int, deadline: float) -> issuer_mod.DurableHoldRecord:
        self.pin_calls.append((request, min_generation, deadline))
        if self.pin_hook is not None:
            return self.pin_hook(request, min_generation, deadline)
        return self._pin_impl(request, min_generation)

    def read_hold(self, decision_id: str, deadline: float) -> issuer_mod.DurableHoldRecord | None:
        self.read_calls.append((decision_id, deadline))
        if self.read_hook is not None:
            return self.read_hook(decision_id, deadline)
        return self.holds.get(decision_id)

    def bind_hold_receipt(
        self, decision_id: str, receipt_sha256: str, signature_sha256: str, issued_at: int, deadline: float
    ) -> issuer_mod.DurableHoldRecord:
        self.bind_calls.append((decision_id, receipt_sha256, signature_sha256, issued_at, deadline))
        if self.bind_hook is not None:
            return self.bind_hook(decision_id, receipt_sha256, signature_sha256, issued_at, deadline)
        existing = self.holds[decision_id]
        updated = replace(
            existing,
            hold_receipt_sha256=receipt_sha256,
            hold_signature_sha256=signature_sha256,
            issued_at=issued_at,
        )
        self.holds[decision_id] = updated
        return updated

    def consume_live_challenge(
        self, decision_id: str, hold_receipt_sha256: str, generation: int, boundary: str, challenge: str, deadline: float
    ) -> issuer_mod.DurableHoldRecord:
        self.consume_calls.append((decision_id, hold_receipt_sha256, generation, boundary, challenge, deadline))
        if self.consume_hook is not None:
            return self.consume_hook(decision_id, hold_receipt_sha256, generation, boundary, challenge, deadline)
        challenge_sha = sha256(challenge.encode()).hexdigest()
        if challenge_sha in self.consumed_challenges:
            raise proof.Refused("durable live challenge replay")
        record = self.holds[decision_id]
        if (
            record.state != "active"
            or record.released
            or record.hold_receipt_sha256 != hold_receipt_sha256
            or record.generation != generation
            or record.outstanding_permits != 0
            or record.ambiguous_permits != 0
            or record.late_issuance_possible
        ):
            raise proof.Refused("durable hold inactive")
        self.consumed_challenges.add(challenge_sha)
        return record


class _MockRemoteSigner:
    def __init__(self, key: Ed25519PrivateKey | None = None) -> None:
        self._key = Ed25519PrivateKey.generate() if key is None else key
        self.hold_sign_calls: list[tuple[bytes, float]] = []
        self.live_sign_calls: list[tuple[bytes, float]] = []
        self.sign_hold_hook = None
        self.sign_live_hook = None

    @property
    def public_key(self):
        return self._key.public_key()

    def sign_hold(self, payload: bytes, deadline: float) -> bytes:
        self.hold_sign_calls.append((payload, deadline))
        if self.sign_hold_hook is not None:
            return self.sign_hold_hook(payload, deadline)
        return self._key.sign(hold_mod.DOMAIN_HOLD + payload)

    def sign_live(self, payload: bytes, deadline: float) -> bytes:
        self.live_sign_calls.append((payload, deadline))
        if self.sign_live_hook is not None:
            return self.sign_live_hook(payload, deadline)
        return self._key.sign(hold_mod.DOMAIN_HOLD_LIVE + payload)


class BootHoldIssuerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = _FakeTime()
        self.enterContext(patch.object(issuer_mod, "time", self.clock))
        self.signer = _MockRemoteSigner()
        self.wrong_key = Ed25519PrivateKey.generate()
        self.store = _MockStateStore(start_generation=0)
        self.setup_scenario()

    def setup_scenario(
        self,
        action_name: str = CENTRAL,
        *,
        ordinal: int = 1,
        predecessor: hold_mod.PredecessorEvidence | None = None,
        floor: hold_mod.CompatibilityFloor | None = None,
        min_next_generation: int | None = None,
        replacing: frozenset[str] = frozenset(),
        extra_central_vms: int = 0,
        opposite_names_in_wave: bool = False,
        long_central_names: bool = False,
        recovery_region: str | None = None,
        reset_issuer: bool = True,
    ) -> None:
        self.reserved, self.fleet, self.regions, self.outgoing_boots = _build_scenario(
            action_name,
            ordinal=ordinal,
            replacing=replacing,
            extra_central_vms=extra_central_vms,
            opposite_names_in_wave=opposite_names_in_wave,
            long_central_names=long_central_names,
            recovery_region=recovery_region,
        )
        self.floor = _floor() if floor is None else floor
        self.predecessor = _predecessor(0) if predecessor is None else predecessor
        next_gen = (
            max(self.floor.min_generation, self.predecessor.generation + 1, self.store.generation + 1)
            if min_next_generation is None
            else min_next_generation
        )
        self.hold_snapshot = issuer_mod.TrustedHoldSnapshot(
            reserved=self.reserved,
            before=self.fleet,
            affected_regions=self.regions,
            floor=self.floor,
            predecessor=self.predecessor,
            outgoing_boots=self.outgoing_boots,
            control_valid=True,
            reservation_active=True,
            identities_verified=True,
            min_next_generation=next_gen,
        )
        self.live_snapshot = issuer_mod.TrustedLiveSnapshot(
            reserved=self.reserved,
            reservation_active=True,
            control_valid=True,
        )
        self.reader = _MockTrustedReader(self.hold_snapshot, self.live_snapshot)
        if reset_issuer:
            self.issuer = self.make_issuer()

    def make_issuer(self) -> issuer_mod.BootHoldIssuer:
        return issuer_mod.BootHoldIssuer(
            authority_key=self.signer.public_key,
            trusted_reader=self.reader,
            state_store=self.store,
            signer=self.signer,
        )

    def make_request(self, challenge: str | None = None) -> hold_mod.HoldRequest:
        return hold_mod.build_hold_request(
            reserved=self.reserved,
            affected_regions=self.regions,
            outgoing_boots=self.outgoing_boots,
            floor=self.floor,
            predecessor=self.predecessor,
            challenge=_challenge() if challenge is None else challenge,
            authority_signer=self.signer.public_key,
        )

    def issue_and_verify(self, challenge: str | None = None, *, budget: float = 30.0) -> tuple[hold_mod.HoldRequest, hold_mod.HoldReceipt, hold_mod.VerifiedHold]:
        req = self.make_request(challenge)
        wb = self.clock.time()
        rec = self.issuer.request_boot_hold(req, self.clock.monotonic() + budget)
        wa = self.clock.time()
        verified = hold_mod.verify_hold_receipt(req, rec, self.signer.public_key, wall_before=wb, wall_after=wa)
        return req, rec, verified

    def test_constructor_validation_and_no_release_or_raw_signing_api(self) -> None:
        with self.assertRaises(TypeError):
            issuer_mod.BootHoldIssuer()  # type: ignore[call-arg]
        with self.assertRaises(proof.Refused):
            issuer_mod.BootHoldIssuer(
                authority_key=self.wrong_key,  # type: ignore[arg-type]
                trusted_reader=self.reader,
                state_store=self.store,
                signer=self.signer,
            )
        with self.assertRaises(proof.Refused):
            issuer_mod.BootHoldIssuer(
                authority_key=self.signer.public_key,
                trusted_reader=self.reader,
                state_store=self.store,
                signer=self.wrong_key,  # type: ignore[arg-type]
            )
        with self.assertRaises(proof.Refused):
            issuer_mod.BootHoldIssuer(
                authority_key=self.signer.public_key,
                trusted_reader=object(),  # type: ignore[arg-type]
                state_store=self.store,
                signer=self.signer,
            )
        public_attrs = {a for a in dir(self.issuer) if not a.startswith("_")}
        self.assertEqual(public_attrs, {"request_boot_hold", "check_boot_hold"})
        for forbidden in ("release", "clear", "unlock", "reset", "sign", "sign_raw", "private_key"):
            self.assertFalse(hasattr(self.issuer, forbidden))

    def test_positive_roundtrip_single_joint_recovery_and_chained_generations(self) -> None:
        req1, rec1, v1 = self.issue_and_verify()
        self.assertEqual(v1.generation, 1)
        self.assertEqual(v1.decision_id, "hold-0001")
        self.assertEqual(self.store.holds[v1.decision_id].hold_receipt_sha256, v1.receipt_sha256)
        self.assertEqual(self.store.holds[v1.decision_id].hold_signature_sha256, v1.signature_sha256)

        live_req = hold_mod.build_live_request(v1, "preflight", _challenge())
        wb = self.clock.time()
        live_rec = self.issuer.check_boot_hold(live_req, self.clock.monotonic() + 20)
        wa = self.clock.time()
        v_live = hold_mod.verify_hold_live_receipt(live_req, live_rec, v1, self.signer.public_key, wall_before=wb, wall_after=wa)
        self.assertEqual(v_live.boundary, "preflight")
        self.assertEqual(v_live.hold_receipt_sha256, v1.receipt_sha256)

        # Delete outgoing Central VM from synthetic fleet and advance wall past receipt age.
        for z, _, iid, _, _ in req1.outgoing_boots:
            self.fleet.members.pop(f"{z}/{iid}")
        self.clock.wall += hold_mod.MAX_RECEIPT_AGE_SECONDS + 360
        self.clock.mono += 5

        for boundary in ("completion", "cancellation"):
            b_req = hold_mod.build_live_request(v1, boundary, _challenge())
            wb = self.clock.time()
            b_rec = self.issuer.check_boot_hold(b_req, self.clock.monotonic() + 20)
            wa = self.clock.time()
            vb = hold_mod.verify_hold_live_receipt(b_req, b_rec, v1, self.signer.public_key, wall_before=wb, wall_after=wa)
            self.assertEqual(vb.boundary, boundary)
            self.assertEqual(vb.generation, 1)

        # Joint two-region wave with opposite VM name ordering in one zone and chained predecessor.
        pred2 = hold_mod.PredecessorEvidence(
            generation=v1.generation,
            settlement_sha256="7" * 64,
            audit_sha256="8" * 64,
            hold_sha256=v1.receipt_sha256,
        )
        self.setup_scenario(WAVE, ordinal=2, predecessor=pred2, opposite_names_in_wave=True, reset_issuer=False)
        self.issuer._trusted_reader = self.reader
        req2, _, v2 = self.issue_and_verify()
        self.assertEqual(v2.generation, 2)
        self.assertEqual(v2.affected_regions, tuple(sorted(WAVE_REGIONS)))
        self.assertEqual(len(req2.outgoing_boots), 3)
        self.assertEqual([r[1] for r in req2.outgoing_boots[:2]], ["quill-enclave-mig-zz", "quill-enclave-mig-aa"])

        # Recovery action with chained predecessor and peer region exclusion.
        pred3 = hold_mod.PredecessorEvidence(
            generation=v2.generation,
            settlement_sha256="9" * 64,
            audit_sha256="a" * 64,
            hold_sha256=v2.receipt_sha256,
        )
        self.setup_scenario(
            "recovery:us-central1",
            ordinal=3,
            predecessor=pred3,
            replacing=frozenset({WAVE_REGIONS[0]}),
            recovery_region="us-central1",
            reset_issuer=False,
        )
        self.issuer._trusted_reader = self.reader
        _, _, v3 = self.issue_and_verify()
        self.assertEqual(v3.generation, 3)
        self.assertEqual(v3.affected_regions, ("us-central1",))

    def test_signed_payload_64kib_pure_ed25519_bound(self) -> None:
        # Exact boundary at 65536 bytes including domain succeeds and 65537 bytes fails.
        for domain in (hold_mod.DOMAIN_HOLD, hold_mod.DOMAIN_HOLD_LIVE):
            overhead = len(domain) + len(b'{"p":""}')
            exact = issuer_mod._canonical_json({"p": "x" * (issuer_mod.MAX_SIGNED_BYTES - overhead)}, domain)
            self.assertEqual(len(domain) + len(exact), issuer_mod.MAX_SIGNED_BYTES)
            with self.assertRaises(proof.Refused):
                issuer_mod._canonical_json({"p": "x" * (issuer_mod.MAX_SIGNED_BYTES - overhead + 1)}, domain)

        # End-to-end 230-VM cohort stays within 64 KiB and verifies.
        self.setup_scenario(CENTRAL, extra_central_vms=229, long_central_names=True)
        _, rec, verified = self.issue_and_verify()
        self.assertLessEqual(len(hold_mod.DOMAIN_HOLD) + len(rec.raw), issuer_mod.MAX_SIGNED_BYTES)
        self.assertEqual(len(verified.outgoing_boots), 230)

        # End-to-end 245-VM cohort exceeds 64 KiB and refuses before signing while retaining deny state.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL, extra_central_vms=244, long_central_names=True)
        req = self.make_request()
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(req, self.clock.monotonic() + 20)
        self.assertEqual(len(self.signer.hold_sign_calls), 0)
        self.assertIn("us-central1", self.store.held_regions)

    def test_refuses_wrong_context_before_any_side_effect(self) -> None:
        base = self.make_request()
        wrong_key_sha = hold_mod.authority_key_digest(self.wrong_key.public_key())
        bad_boot = (base.outgoing_boots[0][0], base.outgoing_boots[0][1], base.outgoing_boots[0][2], "f" * 32, base.outgoing_boots[0][4])
        bad_digest_boot = (base.outgoing_boots[0][0], base.outgoing_boots[0][1], base.outgoing_boots[0][2], base.outgoing_boots[0][3], DIGEST_INCOMING)
        cases = [
            ("run", replace(base, run=base.run + 1)),
            ("attempt", replace(base, attempt=base.attempt + 1)),
            ("bool_attempt", replace(base, attempt=True)),  # type: ignore[arg-type]
            ("source", replace(base, source="f" * 40)),
            ("reservation", replace(base, reservation_sha256="f" * 64)),
            ("ordinal", replace(base, ordinal=base.ordinal + 1)),
            ("bool_ordinal", replace(base, ordinal=True)),  # type: ignore[arg-type]
            ("action_name", replace(base, action_name=WAVE)),
            ("plan_sha", replace(base, plan_sha256="f" * 64)),
            ("transition_sha", replace(base, transition_sha256="f" * 64)),
            ("floor_sha", replace(base, floor_sha256="f" * 64)),
            ("min_gen", replace(base, min_generation=base.min_generation + 1)),
            ("predecessor", replace(base, predecessor=_predecessor(1))),
            ("regions", replace(base, affected_regions=(WAVE_REGIONS[0],))),
            ("boot_id", replace(base, outgoing_boots=(bad_boot,))),
            ("image_digest", replace(base, outgoing_boots=(bad_digest_boot,))),
            ("authority_key", replace(base, authority_key_sha256=wrong_key_sha)),
        ]
        for label, bad_req in cases:
            with self.subTest(wrong_context=label):
                with self.assertRaises(proof.Refused):
                    self.issuer.request_boot_hold(bad_req, self.clock.monotonic() + 20)
                self.assertEqual(len(self.store.pin_calls), 0)
                self.assertEqual(len(self.signer.hold_sign_calls), 0)

        # Invalid trusted snapshot flags and floor mismatch fail before any side effect.
        for label, mutated in (
            ("control_invalid", replace(self.hold_snapshot, control_valid=False)),
            ("reservation_inactive", replace(self.hold_snapshot, reservation_active=False)),
            ("identities_unverified", replace(self.hold_snapshot, identities_verified=False)),
            ("missing_floor_digest", replace(self.hold_snapshot, floor=_floor(digests=(DIGEST_PREV,)))),
        ):
            with self.subTest(bad_snapshot=label):
                self.reader.hold_snapshot = mutated
                with self.assertRaises(proof.Refused):
                    self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
                self.assertEqual(len(self.store.pin_calls), 0)
                self.assertEqual(len(self.signer.hold_sign_calls), 0)
        self.reader.hold_snapshot = self.hold_snapshot

        # Wrong context on check_boot_hold refuses before challenge consumption or signing.
        _, _, v1 = self.issue_and_verify()
        live_base = hold_mod.build_live_request(v1, "preflight", _challenge())
        for label, bad_live in (
            ("wrong_decision", replace(live_base, decision_id="hold-9999")),
            ("wrong_receipt", replace(live_base, hold_receipt_sha256="f" * 64)),
            ("wrong_generation", replace(live_base, generation=v1.generation + 1)),
            ("wrong_authority", replace(live_base, authority_key_sha256=wrong_key_sha)),
        ):
            with self.subTest(wrong_live=label):
                with self.assertRaises(proof.Refused):
                    self.issuer.check_boot_hold(bad_live, self.clock.monotonic() + 20)
                self.assertEqual(len(self.store.consume_calls), 0)
                self.assertEqual(len(self.signer.live_sign_calls), 0)

        for label, bad_live_snap in (
            ("live_reservation_inactive", replace(self.live_snapshot, reservation_active=False)),
            ("live_control_invalid", replace(self.live_snapshot, control_valid=False)),
            ("live_changed_plan", replace(self.live_snapshot, reserved=replace(self.reserved, replacing=frozenset({WAVE_REGIONS[0]})))),
        ):
            with self.subTest(bad_live_snap=label):
                self.reader.live_snapshot = bad_live_snap
                with self.assertRaises(proof.Refused):
                    self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", _challenge()), self.clock.monotonic() + 20)
                self.assertEqual(len(self.store.consume_calls), 0)
                self.assertEqual(len(self.signer.live_sign_calls), 0)

    def test_refuses_stale_holder_generation(self) -> None:
        # Trusted snapshot generation floor below predecessor + 1 fails before pin_hold.
        self.setup_scenario(CENTRAL, predecessor=_predecessor(5), min_next_generation=5)
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.pin_calls), 0)

        # Store returning stale, bool, or out-of-range generation refuses before signing.
        for label, bad_gen in (("stale", 5), ("bool_true", True), ("above_max", hold_mod.MAX_GENERATION + 1)):
            with self.subTest(store_gen=label):
                self.store = _MockStateStore(start_generation=5)
                self.signer = _MockRemoteSigner()
                self.setup_scenario(CENTRAL, predecessor=_predecessor(5), min_next_generation=6)

                def bad_pin(req, min_gen, deadline, gen=bad_gen):
                    rec = self.store._pin_impl(req, min_gen)
                    bad = replace(rec, generation=gen)  # type: ignore[arg-type]
                    self.store.holds[rec.decision_id] = bad
                    return bad

                self.store.pin_hook = bad_pin
                with self.assertRaises(proof.Refused):
                    self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
                self.assertEqual(len(self.signer.hold_sign_calls), 0)

        # Subsequent hold on same issuer cannot accept a non-advancing trusted generation.
        self.store = _MockStateStore(start_generation=10)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL, predecessor=_predecessor(1), min_next_generation=11)
        _, _, v1 = self.issue_and_verify()
        self.assertEqual(v1.generation, 11)
        self.reader.hold_snapshot = replace(self.hold_snapshot, min_next_generation=11)
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.pin_calls), 1)

        # Live check rejects bool generation.
        bad_live = replace(hold_mod.build_live_request(v1, "preflight", _challenge()), generation=True)  # type: ignore[arg-type]
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(bad_live, self.clock.monotonic() + 20)

    def test_refuses_replay_across_holds_live_checks_and_restarts(self) -> None:
        # Zero or malformed challenges fail before any store call.
        for bad_ch in ("0" * 64, "short", "G" * 64):
            req = replace(self.make_request(), challenge=bad_ch)
            with self.assertRaises(proof.Refused):
                self.issuer.request_boot_hold(req, self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.pin_calls), 0)

        hold_ch = _challenge()
        _, _, v1 = self.issue_and_verify(challenge=hold_ch)

        # Replaying hold challenge on same issuer or restarted issuer fails.
        self.reader.hold_snapshot = replace(self.hold_snapshot, min_next_generation=v1.generation + 1)
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(hold_ch), self.clock.monotonic() + 20)
        with self.assertRaises(proof.Refused):
            self.make_issuer().request_boot_hold(self.make_request(hold_ch), self.clock.monotonic() + 20)

        # Replaying original hold challenge into check_boot_hold fails on same and restarted issuer.
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", hold_ch), self.clock.monotonic() + 20)
        with self.assertRaises(proof.Refused):
            self.make_issuer().check_boot_hold(hold_mod.build_live_request(v1, "preflight", hold_ch), self.clock.monotonic() + 20)

        # Live challenge succeeds once, then fails replay on same and restarted issuer.
        live_ch = _challenge()
        self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", live_ch), self.clock.monotonic() + 20)
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "completion", live_ch), self.clock.monotonic() + 20)
        with self.assertRaises(proof.Refused):
            self.make_issuer().check_boot_hold(hold_mod.build_live_request(v1, "completion", live_ch), self.clock.monotonic() + 20)

        # Store returning pre-bound record or duplicate decision_id on pin_hold refuses before signing.
        existing = self.store.holds[v1.decision_id]
        self.store.pin_hook = lambda req, mg, dl: existing
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)

        def dup_decision(req, mg, dl):
            rec = self.store._pin_impl(req, mg)
            dup = replace(rec, decision_id=v1.decision_id)
            self.store.holds[dup.decision_id] = dup
            return dup

        self.store.pin_hook = dup_decision
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertEqual(len(self.signer.hold_sign_calls), 1)

    def test_refuses_missing_or_stale_durable_state(self) -> None:
        _, _, v1 = self.issue_and_verify()

        # Missing durable record on check_boot_hold.
        saved = self.store.holds.pop(v1.decision_id)
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", _challenge()), self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.consume_calls), 0)
        self.assertEqual(len(self.signer.live_sign_calls), 0)
        self.store.holds[v1.decision_id] = saved

        # Unbound, released, or unconsumed durable record refuses at first read before consume or signing.
        for label, bad in (
            ("unbound", replace(saved, hold_receipt_sha256="", hold_signature_sha256="", issued_at=0)),
            ("released_flag", replace(saved, released=True)),
            ("released_state", replace(saved, state="released")),
            ("not_durable", replace(saved, durable=False)),
            ("not_until_reconciled", replace(saved, until_reconciled=False)),
            ("not_refusing", replace(saved, refusing_to_issue=False)),
            ("challenge_not_consumed", replace(saved, challenge_consumed=False)),
        ):
            with self.subTest(live_state=label):
                self.store.holds[v1.decision_id] = bad
                with self.assertRaises(proof.Refused):
                    self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", _challenge()), self.clock.monotonic() + 20)
                self.assertEqual(len(self.store.consume_calls), 0)
                self.assertEqual(len(self.signer.live_sign_calls), 0)
        self.store.holds[v1.decision_id] = saved

        # Post-sign durable hold release during check_boot_hold refuses before return.
        def release_during_live_sign(payload, deadline):
            self.store.holds[v1.decision_id] = replace(self.store.holds[v1.decision_id], released=True, state="released")
            return self.signer._key.sign(hold_mod.DOMAIN_HOLD_LIVE + payload)

        self.signer.sign_live_hook = release_during_live_sign
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", _challenge()), self.clock.monotonic() + 20)
        self.signer.sign_live_hook = None
        self.store.holds[v1.decision_id] = saved

        # Pre-sign and post-sign drift during request_boot_hold refuse cleanly.
        for phase in ("pre_sign_read", "post_sign_read", "post_sign_reservation"):
            with self.subTest(hold_drift=phase):
                self.store = _MockStateStore(start_generation=0)
                self.signer = _MockRemoteSigner()
                self.setup_scenario(CENTRAL)
                if phase == "pre_sign_read":
                    self.store.read_hook = lambda did, dl: None
                elif phase == "post_sign_read":
                    def drift_on_sign(payload, deadline):
                        rec = next(iter(self.store.holds.values()))
                        self.store.holds[rec.decision_id] = replace(rec, released=True, state="released")
                        return self.signer._key.sign(hold_mod.DOMAIN_HOLD + payload)

                    self.signer.sign_hold_hook = drift_on_sign
                else:
                    def change_res_on_sign(payload, deadline):
                        self.reader.live_snapshot = replace(self.live_snapshot, reservation_active=False)
                        return self.signer._key.sign(hold_mod.DOMAIN_HOLD + payload)

                    self.signer.sign_hold_hook = change_res_on_sign
                with self.assertRaises(proof.Refused):
                    self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
                if phase == "pre_sign_read":
                    self.assertEqual(len(self.signer.hold_sign_calls), 0)
                self.assertEqual(len(self.store.bind_calls), 0)

    def test_refuses_pending_permits_and_late_lease(self) -> None:
        permit_cases = [
            ("outstanding_permits", dict(outstanding_permits=1)),
            ("bool_outstanding", dict(outstanding_permits=False)),
            ("ambiguous_permits", dict(ambiguous_permits=1)),
            ("permits_not_drained", dict(pending_permits_drained=False)),
            ("late_issuance_possible", dict(late_issuance_possible=True)),
            ("successors_not_held", dict(successor_boots_held=False)),
        ]
        for label, edits in permit_cases:
            with self.subTest(pin_case=label):
                self.store = _MockStateStore(start_generation=0)
                self.signer = _MockRemoteSigner()
                self.setup_scenario(CENTRAL)

                def bad_pin(req, mg, dl, changes=edits):
                    rec = self.store._pin_impl(req, mg)
                    bad = replace(rec, **changes)
                    self.store.holds[rec.decision_id] = bad
                    return bad

                self.store.pin_hook = bad_pin
                with self.assertRaises(proof.Refused):
                    self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
                self.assertEqual(len(self.signer.hold_sign_calls), 0)

        # Late issuance becoming possible during signing refuses before receipt persistence.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)

        def late_lease_on_sign(payload, deadline):
            rec = next(iter(self.store.holds.values()))
            self.store.holds[rec.decision_id] = replace(rec, late_issuance_possible=True)
            return self.signer._key.sign(hold_mod.DOMAIN_HOLD + payload)

        self.signer.sign_hold_hook = late_lease_on_sign
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.bind_calls), 0)

        # Pending permit during live check refuses before signing.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)
        _, _, v1 = self.issue_and_verify()
        self.store.holds[v1.decision_id] = replace(self.store.holds[v1.decision_id], outstanding_permits=1)
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", _challenge()), self.clock.monotonic() + 20)
        self.assertEqual(len(self.signer.live_sign_calls), 0)

    def test_refuses_failed_retention_and_retains_deny_state(self) -> None:
        # bind_hold_receipt raises error while deny state stays active and unbound.
        self.store.bind_hook = lambda *args: (_ for _ in ()).throw(OSError("storage write failed"))
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertIn("us-central1", self.store.held_regions)
        pinned = self.store.holds["hold-0001"]
        self.assertEqual(pinned.state, "active")
        self.assertFalse(pinned.released)
        self.assertEqual(pinned.hold_receipt_sha256, "")

        # Unbound hold cannot be confirmed live.
        fake_live = hold_mod.HoldLiveRequest(
            decision_id=pinned.decision_id,
            hold_receipt_sha256="a" * 64,
            generation=pinned.generation,
            boundary="preflight",
            challenge=_challenge(),
            authority_key_sha256=hold_mod.authority_key_digest(self.signer.public_key),
        )
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(fake_live, self.clock.monotonic() + 20)

        # bind_hold_receipt returns mismatched digest.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)
        self.store.bind_hook = lambda did, rsha, ssha, iat, dl: replace(
            self.store.holds[did], hold_receipt_sha256="f" * 64, hold_signature_sha256=ssha, issued_at=iat
        )
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)

        # bind_hold_receipt stores and returns the same wrong nonzero receipt digest with matching signature and time.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)
        stored_wrong_digest: list[str] = []

        def store_and_return_wrong_receipt_digest(did, rsha, ssha, iat, dl):
            wrong_digest = "e" * 64 if rsha == "f" * 64 else "f" * 64
            wrong = replace(
                self.store.holds[did],
                hold_receipt_sha256=wrong_digest,
                hold_signature_sha256=ssha,
                issued_at=iat,
            )
            self.store.holds[did] = wrong
            stored_wrong_digest.append(wrong_digest)
            return wrong

        self.store.bind_hook = store_and_return_wrong_receipt_digest
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertEqual(len(stored_wrong_digest), 1)
        self.assertEqual(self.store.holds["hold-0001"].hold_receipt_sha256, stored_wrong_digest[0])

        # bind_hold_receipt returns updated record without persisting it to store.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)
        self.store.bind_hook = lambda did, rsha, ssha, iat, dl: replace(
            self.store.holds[did], hold_receipt_sha256=rsha, hold_signature_sha256=ssha, issued_at=iat
        )
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertEqual(self.store.holds["hold-0001"].hold_receipt_sha256, "")

    def test_refuses_malformed_ack_and_signature(self) -> None:
        # Nominal booleans, receipts, or dicts are never accepted as requests.
        for bad_obj in (True, False, None, {}, hold_mod.HoldReceipt(b"{}", b"0" * 64)):
            with self.assertRaises(proof.Refused):
                self.issuer.request_boot_hold(bad_obj, self.clock.monotonic() + 20)  # type: ignore[arg-type]
            with self.assertRaises(proof.Refused):
                self.issuer.check_boot_hold(bad_obj, self.clock.monotonic() + 20)  # type: ignore[arg-type]
        self.assertEqual(len(self.store.pin_calls), 0)

        # Malformed store ack refuses before signing.
        self.store.pin_hook = lambda *args: True  # type: ignore[return-value]
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertEqual(len(self.signer.hold_sign_calls), 0)

        # Bad hold signatures refuse with zero retries and deny state retained.
        bad_sig_cases = [
            ("wrong_key", lambda p, dl: self.wrong_key.sign(hold_mod.DOMAIN_HOLD + p)),
            ("wrong_domain", lambda p, dl: self.signer._key.sign(hold_mod.DOMAIN_HOLD_LIVE + p)),
            ("corrupted_bit", lambda p, dl: bytes([self.signer._key.sign(hold_mod.DOMAIN_HOLD + p)[0] ^ 0xFF]) + self.signer._key.sign(hold_mod.DOMAIN_HOLD + p)[1:]),
            ("short_bytes", lambda p, dl: b"short"),
            ("nominal_true", lambda p, dl: True),
        ]
        for label, hook in bad_sig_cases:
            with self.subTest(bad_hold_sig=label):
                self.store = _MockStateStore(start_generation=0)
                self.signer = _MockRemoteSigner()
                self.setup_scenario(CENTRAL)
                self.signer.sign_hold_hook = hook
                with self.assertRaises(proof.Refused):
                    self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
                self.assertEqual(len(self.signer.hold_sign_calls), 1)
                self.assertIn("us-central1", self.store.held_regions)
                self.assertEqual(len(self.store.bind_calls), 0)

        # Bad live signatures refuse with zero retries.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)
        _, _, v1 = self.issue_and_verify()
        live_sig_cases = [
            ("wrong_key", lambda p, dl: self.wrong_key.sign(hold_mod.DOMAIN_HOLD_LIVE + p)),
            ("wrong_domain", lambda p, dl: self.signer._key.sign(hold_mod.DOMAIN_HOLD + p)),
            ("nominal_true", lambda p, dl: True),
        ]
        for label, hook in live_sig_cases:
            with self.subTest(bad_live_sig=label):
                self.signer.live_sign_calls.clear()
                self.signer.sign_live_hook = hook
                with self.assertRaises(proof.Refused):
                    self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", _challenge()), self.clock.monotonic() + 20)
                self.assertEqual(len(self.signer.live_sign_calls), 1)

    def test_refuses_ambiguity_with_zero_retries_and_retains_deny_state(self) -> None:
        # Ambiguous pin_hold timeout after durable mutation leaves deny state active and blocks replay.
        ch = _challenge()

        def timeout_after_pin(req, mg, dl):
            self.store._pin_impl(req, mg)
            raise TimeoutError("ambiguous pin response")

        self.store.pin_hook = timeout_after_pin
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(ch), self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.pin_calls), 1)
        self.assertEqual(len(self.signer.hold_sign_calls), 0)
        self.assertIn("us-central1", self.store.held_regions)
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(ch), self.clock.monotonic() + 20)

        # Ambiguous sign_hold timeout refuses with zero retries and retains deny state.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)
        self.signer.sign_hold_hook = lambda p, dl: (_ for _ in ()).throw(TimeoutError("signer timeout"))
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertEqual(len(self.signer.hold_sign_calls), 1)
        self.assertIn("us-central1", self.store.held_regions)

        # Ambiguous consume_live_challenge and sign_live timeouts refuse with zero retries.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)
        _, _, v1 = self.issue_and_verify()
        live_ch = _challenge()
        self.store.consume_hook = lambda *args: (_ for _ in ()).throw(TimeoutError("consume timeout"))
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", live_ch), self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.consume_calls), 1)
        self.store.consume_hook = None
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", live_ch), self.clock.monotonic() + 20)

        self.signer.sign_live_hook = lambda p, dl: (_ for _ in ()).throw(TimeoutError("live sign timeout"))
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", _challenge()), self.clock.monotonic() + 20)
        self.assertEqual(len(self.signer.live_sign_calls), 1)

    def test_live_boundaries_and_deleted_members_at_completion_and_cancellation(self) -> None:
        req, _, v1 = self.issue_and_verify()

        for bad_boundary in ("", "release", "clear", "final", "PREFLIGHT", None):
            bad_req = replace(hold_mod.build_live_request(v1, "preflight", _challenge()), boundary=bad_boundary)  # type: ignore[arg-type]
            with self.assertRaises(proof.Refused):
                self.issuer.check_boot_hold(bad_req, self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.consume_calls), 0)

        # Delete every outgoing VM from synthetic fleet before completion and cancellation checks.
        for z, _, iid, _, _ in req.outgoing_boots:
            self.fleet.members.pop(f"{z}/{iid}")
        self.assertFalse(any(m.region == "us-central1" for m in self.fleet.members.values()))
        for boundary in ("completion", "cancellation"):
            live_req = hold_mod.build_live_request(v1, boundary, _challenge())
            wb = self.clock.time()
            live_rec = self.issuer.check_boot_hold(live_req, self.clock.monotonic() + 20)
            wa = self.clock.time()
            verified = hold_mod.verify_hold_live_receipt(live_req, live_rec, v1, self.signer.public_key, wall_before=wb, wall_after=wa)
            self.assertEqual(verified.boundary, boundary)

        # Wall clock predating hold issuance refuses on a fresh issuer instance.
        self.clock.wall = v1.issued_at - 1
        fresh = self.make_issuer()
        with self.assertRaises(proof.Refused):
            fresh.check_boot_hold(hold_mod.build_live_request(v1, "completion", _challenge()), self.clock.monotonic() + 20)

    def test_refuses_partial_hold(self) -> None:
        self.setup_scenario(WAVE, opposite_names_in_wave=True)
        full_req = self.make_request()

        # Partial request missing one wave region refuses before any side effect.
        one_region = full_req.affected_regions[0]
        one_region_boots = tuple(r for r in full_req.outgoing_boots if r[0].startswith(one_region + "-"))
        partial_region_req = replace(full_req, affected_regions=(one_region,), outgoing_boots=one_region_boots)
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(partial_region_req, self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.pin_calls), 0)

        # Partial request omitting one VM from a multi-VM zone refuses before any side effect.
        partial_vm_req = replace(full_req, outgoing_boots=(full_req.outgoing_boots[0], full_req.outgoing_boots[2]))
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(partial_vm_req, self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.pin_calls), 0)

        # Trusted snapshot omitting a wave region refuses before any side effect.
        self.reader.hold_snapshot = replace(self.hold_snapshot, affected_regions=(one_region,), outgoing_boots=one_region_boots)
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(full_req, self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.pin_calls), 0)
        self.reader.hold_snapshot = self.hold_snapshot

        # Store pinning only a subset of outgoing boots refuses before signing.
        def partial_pin(req, mg, dl):
            rec = self.store._pin_impl(req, mg)
            partial_req = replace(req, outgoing_boots=(req.outgoing_boots[0], req.outgoing_boots[2]))
            partial = replace(rec, request=partial_req)
            self.store.holds[rec.decision_id] = partial
            return partial

        self.store.pin_hook = partial_pin
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertEqual(len(self.signer.hold_sign_calls), 0)

    def test_deadline_conservative_budget_and_clock_monotonicity(self) -> None:
        # Invalid or already expired deadlines refuse before any adapter call.
        for bad_dl in (self.clock.mono, self.clock.mono - 1, -5.0, float("nan"), float("inf"), float("-inf"), True):
            with self.assertRaises(proof.Refused):
                self.issuer.request_boot_hold(self.make_request(), bad_dl)  # type: ignore[arg-type]
        self.assertEqual(len(self.reader.hold_reads), 0)

        # Large caller deadline caps bounded reads, signing, binding, and live checks at MAX_CALL_SECONDS
        # while allowing MAX_HOLD_PIN_SECONDS (120s + gate.READ_SECONDS) for initial pin_hold only.
        start_mono = self.clock.mono
        _, _, v1 = self.issue_and_verify(budget=3600.0)
        expected_step_cap = start_mono + issuer_mod.MAX_CALL_SECONDS
        expected_pin_cap = start_mono + issuer_mod.MAX_HOLD_PIN_SECONDS
        self.assertEqual(self.reader.hold_reads[-1][2], expected_step_cap)
        self.assertEqual(self.store.pin_calls[-1][2], expected_pin_cap)
        self.assertEqual(self.signer.hold_sign_calls[-1][1], expected_step_cap)
        self.assertEqual(self.store.bind_calls[-1][4], expected_step_cap)

        # Live confirmation preserves the 20s ceiling even with a large caller deadline.
        live_start = self.clock.mono
        self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", _challenge()), live_start + 3600.0)
        self.assertEqual(self.store.consume_calls[-1][5], live_start + issuer_mod.MAX_CALL_SECONDS)
        self.assertEqual(self.signer.live_sign_calls[-1][1], live_start + issuer_mod.MAX_CALL_SECONDS)

        # Tight caller deadline is preserved and never extended.
        tight_dl = self.clock.mono + 3.0
        self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", _challenge()), tight_dl)
        self.assertEqual(self.store.consume_calls[-1][5], tight_dl)
        self.assertEqual(self.signer.live_sign_calls[-1][1], tight_dl)

        # Deadline expiring during pin_hold refuses before signing.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)

        def slow_pin(req, mg, dl):
            rec = self.store._pin_impl(req, mg)
            self.clock.mono = dl
            return rec

        self.store.pin_hook = slow_pin
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 5)
        self.assertEqual(len(self.signer.hold_sign_calls), 0)

        # Wall clock jump exceeding MAX_HOLD_CLOCK_SKEW_SECONDS during signing refuses.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)

        def skew_on_sign(payload, deadline):
            self.clock.wall += hold_mod.MAX_HOLD_CLOCK_SKEW_SECONDS + 1
            return self.signer._key.sign(hold_mod.DOMAIN_HOLD + payload)

        self.signer.sign_hold_hook = skew_on_sign
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
        self.assertEqual(len(self.store.bind_calls), 0)

        # Backward monotonic and wall clock jumps refuse.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)
        _, _, v2 = self.issue_and_verify()
        self.clock.mono -= 1.0
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v2, "preflight", _challenge()), self.clock.monotonic() + 20)
        self.clock.mono += 2.0
        self.clock.wall -= 1.0
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v2, "preflight", _challenge()), self.clock.monotonic() + 20)

    def test_hold_pin_121s_resolution_short_budget_and_pending_state(self) -> None:
        # Store taking 121s under original 240s deadline succeeds after affirmative durable resolution.
        start_mono = self.clock.mono
        action_deadline = start_mono + gate.GATE_SECONDS

        def resolve_in_121s(req, mg, dl):
            self.assertEqual(dl, start_mono + issuer_mod.MAX_HOLD_PIN_SECONDS)
            self.clock.mono += 121.0
            self.clock.wall += 121.0
            return self.store._pin_impl(req, mg)

        self.store.pin_hook = resolve_in_121s
        req = self.make_request()
        wb = self.clock.time()
        rec = self.issuer.request_boot_hold(req, action_deadline)
        wa = self.clock.time()
        v1 = hold_mod.verify_hold_receipt(req, rec, self.signer.public_key, wall_before=wb, wall_after=wa)
        self.assertEqual(v1.generation, 1)
        self.assertEqual(self.reader.hold_reads[-1][2], start_mono + issuer_mod.MAX_CALL_SECONDS)
        self.assertEqual(self.signer.hold_sign_calls[-1][1], start_mono + 121.0 + issuer_mod.MAX_CALL_SECONDS)
        self.assertEqual(self.store.bind_calls[-1][4], start_mono + 121.0 + issuer_mod.MAX_CALL_SECONDS)

        # Follow-up live check within remaining action deadline still enforces 20s cap.
        live_req = hold_mod.build_live_request(v1, "preflight", _challenge())
        live_wb = self.clock.time()
        live_rec = self.issuer.check_boot_hold(live_req, action_deadline)
        live_wa = self.clock.time()
        hold_mod.verify_hold_live_receipt(live_req, live_rec, v1, self.signer.public_key, wall_before=live_wb, wall_after=live_wa)
        self.assertEqual(self.signer.live_sign_calls[-1][1], self.clock.mono + issuer_mod.MAX_CALL_SECONDS)

        # Exceeding MAX_HOLD_PIN_SECONDS (140s) even under a 240s deadline refuses before signing.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)

        def pin_140s(req, mg, dl):
            self.clock.mono += issuer_mod.MAX_HOLD_PIN_SECONDS
            self.clock.wall += issuer_mod.MAX_HOLD_PIN_SECONDS
            return self.store._pin_impl(req, mg)

        self.store.pin_hook = pin_140s
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + gate.GATE_SECONDS)
        self.assertEqual(len(self.signer.hold_sign_calls), 0)
        self.assertIn("us-central1", self.store.held_regions)

        # Shorter caller budget (100s or 120s) clamps pin_hold and refuses before signing when store takes 121s.
        for short_budget in (100.0, 120.0):
            with self.subTest(short_budget=short_budget):
                self.store = _MockStateStore(start_generation=0)
                self.signer = _MockRemoteSigner()
                self.setup_scenario(CENTRAL)
                short_start = self.clock.mono
                short_dl = short_start + short_budget

                def slow_short(req, mg, dl):
                    self.clock.mono += 121.0
                    self.clock.wall += 121.0
                    return self.store._pin_impl(req, mg)

                self.store.pin_hook = slow_short
                with self.assertRaises(proof.Refused):
                    self.issuer.request_boot_hold(self.make_request(), short_dl)
                self.assertEqual(self.store.pin_calls[-1][2], short_dl)
                self.assertEqual(len(self.signer.hold_sign_calls), 0)
                self.assertIn("us-central1", self.store.held_regions)

        # Elapsed 121s alone never implies a hold when durable permit state remains unresolved.
        for label, edits in (
            ("outstanding_after_121s", dict(outstanding_permits=1)),
            ("ambiguous_after_121s", dict(ambiguous_permits=1)),
            ("undrained_after_121s", dict(pending_permits_drained=False)),
            ("late_lease_after_121s", dict(late_issuance_possible=True)),
        ):
            with self.subTest(pending_after_121s=label):
                self.store = _MockStateStore(start_generation=0)
                self.signer = _MockRemoteSigner()
                self.setup_scenario(CENTRAL)

                def pending_121s(req, mg, dl, changes=edits):
                    self.clock.mono += 121.0
                    self.clock.wall += 121.0
                    rec = self.store._pin_impl(req, mg)
                    bad = replace(rec, **changes)
                    self.store.holds[rec.decision_id] = bad
                    return bad

                self.store.pin_hook = pending_121s
                with self.assertRaises(proof.Refused):
                    self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + gate.GATE_SECONDS)
                self.assertEqual(len(self.signer.hold_sign_calls), 0)

        # Bounded read, signing, and live confirmation still enforce the 20s ceiling under a 240s deadline.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)

        def slow_read(rsha, ordinal, dl):
            self.clock.mono = dl
            return self.hold_snapshot

        self.reader.hold_hook = slow_read
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + gate.GATE_SECONDS)
        self.assertEqual(len(self.store.pin_calls), 0)

        self.reader.hold_hook = None
        def slow_sign(payload, dl):
            self.clock.mono = dl
            return self.signer._key.sign(hold_mod.DOMAIN_HOLD + payload)

        self.signer.sign_hold_hook = slow_sign
        with self.assertRaises(proof.Refused):
            self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + gate.GATE_SECONDS)
        self.assertEqual(len(self.store.bind_calls), 0)

        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)
        _, _, v2 = self.issue_and_verify()

        def slow_consume(did, rsha, gen, boundary, ch, dl):
            self.clock.mono = dl
            return self.store.holds[did]

        self.store.consume_hook = slow_consume
        with self.assertRaises(proof.Refused):
            self.issuer.check_boot_hold(hold_mod.build_live_request(v2, "preflight", _challenge()), self.clock.monotonic() + gate.GATE_SECONDS)
        self.assertEqual(len(self.signer.live_sign_calls), 0)

    def test_local_challenge_and_decision_bounds_fail_closed_no_eviction(self) -> None:
        # Local challenge bound fails closed without discarding old entries while durable dedup survives restart.
        with patch.object(issuer_mod, "MAX_LOCAL_CHALLENGES", 2):
            ch1, ch2, ch3 = _challenge(), _challenge(), _challenge()
            _, _, v1 = self.issue_and_verify(challenge=ch1)
            self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "preflight", ch2), self.clock.monotonic() + 20)
            self.assertEqual(len(self.issuer._seen_challenges), 2)

            with self.assertRaises(proof.Refused):
                self.issuer.check_boot_hold(hold_mod.build_live_request(v1, "completion", ch3), self.clock.monotonic() + 20)
            self.assertEqual(len(self.store.consume_calls), 1)
            self.assertEqual(len(self.signer.live_sign_calls), 1)
            self.assertIn(sha256(ch1.encode()).hexdigest(), self.issuer._seen_challenges)
            self.assertIn(sha256(ch2.encode()).hexdigest(), self.issuer._seen_challenges)

            # Old challenges remain blocked on both the saturated instance and a fresh restarted instance.
            restarted = self.make_issuer()
            with self.assertRaises(proof.Refused):
                restarted.check_boot_hold(hold_mod.build_live_request(v1, "completion", ch1), self.clock.monotonic() + 20)
            with self.assertRaises(proof.Refused):
                restarted.check_boot_hold(hold_mod.build_live_request(v1, "completion", ch2), self.clock.monotonic() + 20)
            # Fresh challenge succeeds on the restarted instance.
            rec3 = restarted.check_boot_hold(hold_mod.build_live_request(v1, "completion", ch3), self.clock.monotonic() + 20)
            hold_mod.verify_hold_live_receipt(
                hold_mod.build_live_request(v1, "completion", ch3),
                rec3,
                v1,
                self.signer.public_key,
                wall_before=self.clock.time(),
                wall_after=self.clock.time(),
            )

        # Local decision bound fails closed without discarding old decisions while allowing live checks on seen ones.
        self.store = _MockStateStore(start_generation=0)
        self.signer = _MockRemoteSigner()
        self.setup_scenario(CENTRAL)
        with patch.object(issuer_mod, "MAX_LOCAL_DECISIONS", 1):
            hold_ch1 = _challenge()
            _, _, d1 = self.issue_and_verify(challenge=hold_ch1)
            self.assertEqual(self.issuer._seen_decisions, {d1.decision_id})

            # Live check on already-tracked decision succeeds.
            self.issuer.check_boot_hold(hold_mod.build_live_request(d1, "preflight", _challenge()), self.clock.monotonic() + 20)

            # New hold fails closed before pin_hold and retains the earlier decision in memory.
            self.reader.hold_snapshot = replace(self.hold_snapshot, min_next_generation=d1.generation + 1)
            with self.assertRaises(proof.Refused):
                self.issuer.request_boot_hold(self.make_request(), self.clock.monotonic() + 20)
            self.assertEqual(len(self.store.pin_calls), 1)
            self.assertEqual(self.issuer._seen_decisions, {d1.decision_id})

            # Fresh restarted instance can issue hold 2, while saturated instance refuses live check for unseen hold 2.
            restarted = self.make_issuer()
            req2 = self.make_request()
            wb = self.clock.time()
            rec2 = restarted.request_boot_hold(req2, self.clock.monotonic() + 20)
            wa = self.clock.time()
            d2 = hold_mod.verify_hold_receipt(req2, rec2, self.signer.public_key, wall_before=wb, wall_after=wa)
            self.assertEqual(d2.generation, 2)
            with self.assertRaises(proof.Refused):
                self.issuer.check_boot_hold(hold_mod.build_live_request(d2, "preflight", _challenge()), self.clock.monotonic() + 20)
            self.assertEqual(self.issuer._seen_decisions, {d1.decision_id})
            # Restarted instance still refuses replaying hold 1 challenge via durable store.
            self.reader.hold_snapshot = replace(self.hold_snapshot, min_next_generation=d2.generation + 1)
            with self.assertRaises(proof.Refused):
                self.make_issuer().request_boot_hold(self.make_request(hold_ch1), self.clock.monotonic() + 20)


if __name__ == "__main__":
    unittest.main()
