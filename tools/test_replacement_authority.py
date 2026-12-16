"""Offline synthetic tests for independent replacement authority decisions."""
from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools import deployment_interlock as interlock
from tools import release_possession as gate
from tools import replacement_action as action
from tools import replacement_admission as admission
from tools import replacement_authority as authority
from tools import replacement_final as final
from tools import replacement_hold as hold
from tools import replacement_journal as journal
from tools import replacement_proof as proof


DIGEST_OLD = "sha256:" + "a" * 64
DIGEST_NEW = "sha256:" + "b" * 64
DIGEST_OTHER = "sha256:" + "c" * 64
BOOT_ID = bytes(range(0x30, 0x40)).hex()
BOOT_EU = "31" * 16
BOOT_EAST = "32" * 16
BOOT_WEST = "33" * 16
CHALLENGE_NONCE = bytes(range(0x40, 0x60)).hex()
RESERVATION_SHA = "11" * 32
PRIOR_ACTIONS_SHA = "22" * 32
CUSTODY_LIST_SHA = "33" * 32
EPOCHS = ("01" * 16, "02" * 16)
EXTRA_EPOCH = "03" * 16
VM_ID = "12345"
ZONE = "us-central1-a"
VM_NAME = "quill-enclave-mig-test-1"
VM_IP = "192.0.2.10"


def _tpl(kind: str, region: str) -> str:
    return (
        f"https://www.googleapis.com/compute/v1/projects/{gate.release.PROJECT}"
        f"/global/instanceTemplates/quill-enclave-{kind}-{region}"
    )


def _ed25519(seed_byte: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([seed_byte]) * 32)


class FakeClock:
    def __init__(self, wall: float = 1800000000.0, mono: float = 1000.0) -> None:
        self.wall = wall
        self.mono = mono

    def time(self) -> float:
        return self.wall

    def time_ns(self) -> int:
        return int(self.wall * 10**9)

    def monotonic(self) -> float:
        return self.mono

    def sleep(self, seconds: float) -> None:
        self.advance(seconds)

    def advance(self, seconds: float) -> None:
        self.wall += seconds
        self.mono += seconds


class FakeAdapter:
    def __init__(self, challenge: authority.BootChallenge | None = None,
                 snapshot: authority.ReleaseSnapshot | None = None,
                 audit_slot: authority.AuditSlotRecord | None = None) -> None:
        self.challenge = challenge
        self.snapshot = snapshot
        self.audit_slot = audit_slot
        self.challenge_reads = 0
        self.snapshot_reads = 0
        self.audit_reads = 0
        self.on_challenge_read = None
        self.on_snapshot_read = None
        self.on_audit_read = None

    def read_boot_challenge(self, target: authority.TargetVM, seconds: float) -> authority.BootChallenge:
        self.challenge_reads += 1
        if self.on_challenge_read is not None:
            return self.on_challenge_read(self.challenge_reads, target, seconds)
        return self.challenge

    def read_release_snapshot(self, target: authority.TargetVM, seconds: float) -> authority.ReleaseSnapshot:
        self.snapshot_reads += 1
        if self.on_snapshot_read is not None:
            return self.on_snapshot_read(self.snapshot_reads, target, seconds)
        return self.snapshot

    def read_audit_slot(self, slot_id: str, seconds: float) -> authority.AuditSlotRecord:
        self.audit_reads += 1
        if self.on_audit_read is not None:
            return self.on_audit_read(self.audit_reads, slot_id, seconds)
        return self.audit_slot


class FakeStore:
    def __init__(self, events: list[str], clock: FakeClock | None = None) -> None:
        self.events = events
        self._clock = clock
        self.consumed_challenges: set[str] = set()
        self.positively_consumed: set[str] = set()
        self.consumed_slots: set[str] = set()
        self.committed_clearances: list[authority.ClearanceCommitment] = []
        self.committed_audits: list[authority.AuditCommitment] = []
        self.outstanding_clearances: dict[str, tuple[int, float]] = {}
        self.hold_active = False
        self.max_generation = 0
        self.allow_consume_clearance = True
        self.allow_confirm_unheld = True
        self.allow_consume_audit = True
        self.on_consume_clearance = None

    def consume_clearance(self, commitment: authority.ClearanceCommitment, seconds: float) -> bool:
        self.events.append("consume_clearance")
        if self.on_consume_clearance is not None:
            return self.on_consume_clearance(commitment, seconds)
        if not self.allow_consume_clearance or self.hold_active:
            return False
        if commitment.permit.challenge in self.consumed_challenges:
            return False
        if commitment.permit.generation < self.max_generation:
            return False
        consumed_mono = self._clock.mono if self._clock is not None else 0.0
        self.consumed_challenges.add(commitment.permit.challenge)
        self.max_generation = commitment.permit.generation
        self.committed_clearances.append(commitment)
        self.outstanding_clearances[commitment.permit.challenge] = (
            commitment.permit.expires_at,
            consumed_mono + commitment.max_lease_seconds,
        )
        return True

    def confirm_clearance_unheld(self, commitment: authority.ClearanceCommitment, seconds: float) -> bool:
        self.events.append("confirm_clearance_unheld")
        return self.allow_confirm_unheld and not self.hold_active and commitment in self.committed_clearances

    def mark_positively_consumed(self, challenge: str) -> None:
        self.positively_consumed.add(challenge)

    def can_acknowledge_hold(self, wall_now: float, mono_now: float) -> bool:
        return all(
            wall_now >= wall_exp and mono_now >= mono_exp
            for challenge, (wall_exp, mono_exp) in self.outstanding_clearances.items()
            if challenge not in self.positively_consumed
        )

    def consume_audit_slot(self, commitment: authority.AuditCommitment, seconds: float) -> bool:
        self.events.append("consume_audit_slot")
        if not self.allow_consume_audit or commitment.slot_id in self.consumed_slots:
            return False
        self.consumed_slots.add(commitment.slot_id)
        self.committed_audits.append(commitment)
        return True


class FakeSigner:
    def __init__(self, clearance_priv: Ed25519PrivateKey, audit_priv: Ed25519PrivateKey,
                 events: list[str]) -> None:
        self.clearance_priv = clearance_priv
        self.audit_priv = audit_priv
        self.events = events
        self.clearance_calls: list[bytes] = []
        self.audit_calls: list[bytes] = []
        self.on_sign_clearance = None
        self.on_sign_audit = None

    def sign_boot_hold_permit(self, signing_input: bytes, seconds: float) -> bytes:
        self.events.append("sign_boot_hold_permit")
        self.clearance_calls.append(signing_input)
        if self.on_sign_clearance is not None:
            return self.on_sign_clearance(signing_input, seconds)
        return self.clearance_priv.sign(signing_input)

    def sign_audit_journal(self, signing_input: bytes, seconds: float) -> bytes:
        self.events.append("sign_audit_journal")
        self.audit_calls.append(signing_input)
        if self.on_sign_audit is not None:
            return self.on_sign_audit(signing_input, seconds)
        return self.audit_priv.sign(signing_input)


def _build_protected_audit(
    scope: journal.Action,
    vh: hold.VerifiedHold,
    decision_digest: str,
    recheck_nonce_sha: str,
    live_receipt_sha: str,
    recheck_sha: str,
) -> tuple[bytes, str, str, str]:
    hold_line = journal._line([
        "hold", vh.receipt_sha256, vh.decision_id, vh.generation, vh.floor_sha256, vh.authority_key_sha256,
    ])
    proved_line = journal._line(["proved", decision_digest])
    proved_bytes = scope.header(protected=True) + hold_line + proved_line
    proved_prefix = sha256(proved_bytes).hexdigest()
    rechecked_line = journal._line(["rechecked", recheck_nonce_sha, live_receipt_sha, recheck_sha])
    submitted_bytes = proved_bytes + rechecked_line
    submitted_prefix = sha256(submitted_bytes).hexdigest()
    raw = submitted_bytes + journal._line(["submitted", decision_digest, submitted_prefix])
    return raw, sha256(raw).hexdigest(), proved_prefix, submitted_prefix


class PermitInteropTests(unittest.TestCase):
    def test_go_interop_vector_numeric_vm_12345(self) -> None:
        priv = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
        pub = priv.public_key()
        permit = authority.BootHoldPermit(
            generation=7,
            reservation_sha256=RESERVATION_SHA,
            prior_actions_sha256=PRIOR_ACTIONS_SHA,
            instance_id=VM_ID,
            zone=ZONE,
            image_digest=DIGEST_OLD,
            boot_id=BOOT_ID,
            challenge=CHALLENGE_NONCE,
            required_epochs=EPOCHS,
            not_before=1800000000,
            expires_at=1800000120,
        )
        want_canonical = (
            b"trustedrouter-sealed-v1/boot-hold-permit\x00"
            + b"\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x01"
            + b"\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x07"
            + b"\x00\x00\x00\x20" + b"\x11" * 32
            + b"\x00\x00\x00\x20" + b"\x22" * 32
            + b"\x00\x00\x00\x05" + b"12345"
            + b"\x00\x00\x00\x0d" + b"us-central1-a"
            + b"\x00\x00\x00\x47" + DIGEST_OLD.encode("ascii")
            + b"\x00\x00\x00\x10" + bytes(range(0x30, 0x40))
            + b"\x00\x00\x00\x20" + bytes(range(0x40, 0x60))
            + b"\x00\x00\x00\x02"
            + b"\x00\x00\x00\x10" + b"\x01" * 16
            + b"\x00\x00\x00\x10" + b"\x02" * 16
            + b"\x00\x00\x00\x08\x00\x00\x00\x00\x6b\x49\xd2\x00"
            + b"\x00\x00\x00\x08\x00\x00\x00\x00\x6b\x49\xd2\x78"
        )
        self.assertEqual(authority.boot_hold_permit_signing_input(permit), want_canonical)

        sig = priv.sign(want_canonical)
        want_wire = (
            '{"v":1,"generation":7,"reservation_sha256":"' + RESERVATION_SHA
            + '","prior_actions_sha256":"' + PRIOR_ACTIONS_SHA
            + '","instance_id":"12345","zone":"us-central1-a","image_digest":"' + DIGEST_OLD
            + '","boot_id":"303132333435363738393a3b3c3d3e3f","challenge":"' + CHALLENGE_NONCE
            + '","required_epochs":["' + EPOCHS[0] + '","' + EPOCHS[1]
            + '"],"not_before":1800000000,"expires_at":1800000120,"sig":"'
            + base64.b64encode(sig).decode("ascii") + '"}'
        ).encode("ascii")
        self.assertEqual(authority.encode_boot_hold_permit(permit, sig), want_wire)
        self.assertEqual(authority.verify_boot_hold_permit(pub, want_wire), permit)
        self.assertEqual(authority.verify_boot_hold_permit(pub.public_bytes_raw(), want_wire), permit)

        mutations = {
            "generation": dict(generation=8),
            "reservation": dict(reservation_sha256="11" * 31 + "10"),
            "prior_actions": dict(prior_actions_sha256="22" * 31 + "23"),
            "instance_id": dict(instance_id="12346"),
            "zone": dict(zone="us-central1-b"),
            "image_digest": dict(image_digest=DIGEST_OTHER),
            "boot_id": dict(boot_id=BOOT_ID[:-2] + "3e"),
            "challenge": dict(challenge=CHALLENGE_NONCE[:-2] + "5e"),
            "required_epochs": dict(required_epochs=(EPOCHS[0],)),
            "not_before": dict(not_before=1800000001),
            "expires_at": dict(expires_at=1800000119),
        }
        for name, change in mutations.items():
            with self.subTest(field=name):
                altered = authority.encode_boot_hold_permit(replace(permit, **change), sig)
                with self.assertRaises(proof.Refused):
                    authority.verify_boot_hold_permit(pub, altered)

    def test_numeric_instance_id_only_nonzero_challenge_and_bounds(self) -> None:
        priv = _ed25519(1)
        pub = priv.public_key()
        base = authority.BootHoldPermit(
            generation=7, reservation_sha256=RESERVATION_SHA, prior_actions_sha256=PRIOR_ACTIONS_SHA,
            instance_id=VM_ID, zone=ZONE, image_digest=DIGEST_OLD, boot_id=BOOT_ID,
            challenge=CHALLENGE_NONCE, required_epochs=EPOCHS, not_before=1800000000, expires_at=1800000120,
        )
        for good_id in ("1", "12345", str((1 << 64) - 1)):
            p = replace(base, instance_id=good_id)
            wire = authority.encode_boot_hold_permit(p, priv.sign(authority.boot_hold_permit_signing_input(p)))
            self.assertEqual(authority.verify_boot_hold_permit(pub, wire), p)
        for bad_id in ("vm-interlock-1", "0", "012345", "-1", str(1 << 64), "", "12345 "):
            with self.subTest(bad_id=bad_id), self.assertRaises(proof.Refused):
                authority.boot_hold_permit_signing_input(replace(base, instance_id=bad_id))

        good_wire = authority.encode_boot_hold_permit(base, priv.sign(authority.boot_hold_permit_signing_input(base)))
        parsed = json.loads(good_wire)
        reordered = dict(reversed(list(parsed.items())))
        bad_wires = (
            good_wire + b"\n",
            good_wire.replace(b'"v":1', b'"v": 1'),
            json.dumps(reordered, separators=(",", ":")).encode("ascii"),
            good_wire.replace(b'"v":1', b'"v":2'),
            good_wire.replace(b'"v":1', b'"v":true'),
            good_wire.replace(b'"12345"', b'"vm-interlock-1"'),
            good_wire.replace(CHALLENGE_NONCE.encode(), b"0" * 64),
            good_wire.replace(b"1800000120", b"1800000121"),
            good_wire.replace(b'"sig":"' + parsed["sig"].encode(), b'"sig":"' + parsed["sig"].rstrip("=").encode()),
            b"a" * (authority.MAX_BOOT_HOLD_PERMIT_BYTES + 1),
        )
        for idx, bad in enumerate(bad_wires):
            with self.subTest(variant=idx), self.assertRaises(proof.Refused):
                authority.verify_boot_hold_permit(pub, bad)

        for bad_field in (
            dict(generation=0), dict(generation=True), dict(generation=authority.MAX_SAFE_INT + 1),
            dict(reservation_sha256="0" * 64), dict(prior_actions_sha256="0" * 64),
            dict(boot_id="0" * 32), dict(challenge="0" * 64), dict(zone="us-central1"),
            dict(required_epochs=()), dict(required_epochs=(EPOCHS[0], EPOCHS[0])),
            dict(required_epochs=(EPOCHS[1], EPOCHS[0])),
            dict(not_before=1800000120, expires_at=1800000120),
            dict(not_before=1800000000, expires_at=1800000121),
        ):
            with self.subTest(bad_field=bad_field), self.assertRaises(proof.Refused):
                authority.validate_boot_hold_permit(replace(base, **bad_field))

    def test_max_256_epochs_fits_16kib_and_verifies(self) -> None:
        priv = _ed25519(2)
        pub = priv.public_key()
        epochs = tuple(f"{i + 1:032x}" for i in range(authority.MAX_BOOT_HOLD_EPOCHS))
        permit = authority.BootHoldPermit(
            generation=authority.MAX_SAFE_INT, reservation_sha256=RESERVATION_SHA,
            prior_actions_sha256=PRIOR_ACTIONS_SHA, instance_id=str((1 << 64) - 1),
            zone=ZONE, image_digest=DIGEST_OLD, boot_id=BOOT_ID, challenge=CHALLENGE_NONCE,
            required_epochs=epochs, not_before=1800000000, expires_at=1800000120,
        )
        wire = authority.encode_boot_hold_permit(permit, priv.sign(authority.boot_hold_permit_signing_input(permit)))
        self.assertLessEqual(len(wire), authority.MAX_BOOT_HOLD_PERMIT_BYTES)
        self.assertEqual(authority.verify_boot_hold_permit(pub, wire), permit)
        with self.assertRaises(proof.Refused):
            authority.validate_boot_hold_permit(replace(permit, required_epochs=epochs + (f"{257:032x}",)))


class AuthorityDecisionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.enterContext(patch.object(authority, "time", self.clock))
        self.events: list[str] = []
        self.clearance_priv = _ed25519(0x31)
        self.audit_priv = _ed25519(0x41)
        self.clearance_pub = self.clearance_priv.public_key()
        self.audit_pub = self.audit_priv.public_key()

        self.target = authority.TargetVM(zone=ZONE, instance_id=VM_ID)
        self.member = gate.Member(
            vm=gate.release.Instance(VM_NAME, VM_IP, VM_ID, ZONE),
            region="us-central1",
            template=_tpl("old", "us-central1"),
            action="NONE",
            drain=None,
        )
        self.floor = hold.CompatibilityFloor(min_generation=1, digests=(DIGEST_OLD, DIGEST_NEW))
        self.challenge = authority.BootChallenge(
            instance_id=VM_ID, zone=ZONE, boot_id=BOOT_ID, generation=7,
            nonce=CHALLENGE_NONCE, issued_at=1800000000, expires_at=1800000120,
        )
        self.snapshot = authority.ReleaseSnapshot(
            member=self.member, expected_boot_id=BOOT_ID, expected_image_digest=DIGEST_OLD,
            floor=self.floor, generation=7, reservation_sha256=RESERVATION_SHA,
            prior_actions_sha256=PRIOR_ACTIONS_SHA, custody_list_sha256=CUSTODY_LIST_SHA,
            required_epochs=EPOCHS, operator_drain=False, durable_hold_active=False,
            successor_group_hold_active=False, pending_mutation=False,
            unreconciled_mutation=False, rollback_regression=False,
        )
        self.adapter = FakeAdapter(challenge=self.challenge, snapshot=self.snapshot)
        self.store = FakeStore(self.events, clock=self.clock)
        self.signer = FakeSigner(self.clearance_priv, self.audit_priv, self.events)
        self.svc = authority.ReplacementAuthority(
            clearance_public_key=self.clearance_pub,
            audit_public_key=self.audit_pub,
            adapter=self.adapter,
            store=self.store,
            signer=self.signer,
        )

        self.proof_calls: list[dict[str, object]] = []
        self.proof_draining = 1
        self.proof_override = None

        outer = self

        class FakeProofReader:
            def collect(self, members, nonce, seconds, *, include_boot_id=False):
                outer.proof_calls.append(dict(
                    members=dict(members), nonce=nonce, seconds=seconds, include_boot_id=include_boot_id,
                ))
                if outer.proof_override is not None:
                    return outer.proof_override(members, nonce, seconds, include_boot_id)
                answer = {
                    "verification": "ok",
                    "draining": outer.proof_draining,
                    "epochs": list(EPOCHS),
                    "image_digest": DIGEST_OLD,
                    "answer_sha256": sha256(nonce.encode("ascii")).hexdigest(),
                    "collected_at": outer.clock.wall,
                }
                if include_boot_id:
                    answer["boot_id"] = BOOT_ID
                return {outer.member.key: answer}, CUSTODY_LIST_SHA

        self.enterContext(patch.object(gate, "ProofReader", FakeProofReader))

    def _make_audit_record(
        self,
        *,
        slot_id: str = "slot-1",
        step: str | None = None,
        replacing: frozenset[str] = frozenset(),
        reconciled_ok: bool = True,
    ) -> authority.AuditSlotRecord:
        regions = tuple(sorted(gate.REGIONS))
        action_name = step or gate.release.CENTRAL_STEP
        is_recovery = action_name.startswith("recovery:") or action_name in gate.RECOVERY_STEPS
        affected = (action_name.removeprefix("recovery:"),) if action_name.startswith("recovery:") else gate.ACTIONS[action_name]
        scope = journal.Action(
            run=42, attempt=1, source="a" * 40, reservation_sha256=RESERVATION_SHA,
            ordinal=1, name=action_name, targets=((ZONE, VM_NAME, VM_ID, False),), plan_sha256="44" * 32,
        )
        transition = final.Transition(
            run=42, attempt=1, source="a" * 40, incoming=DIGEST_NEW,
            targets=tuple((r, _tpl("in", r)) for r in regions), initial_epochs=frozenset((EPOCHS[0],)),
        )
        reserved = admission.Reserved(
            action=scope, transition=transition,
            restoration=tuple((r, _tpl("old", r), DIGEST_OLD) for r in regions),
            extra_templates=(), replacing=replacing,
        )
        all_boots = tuple(sorted((
            (f"{ZONE}/{VM_ID}", BOOT_ID),
            ("europe-west4-b/20001", BOOT_EU),
            ("us-east4-a/20002", BOOT_EAST),
            ("us-west1-a/20003", BOOT_WEST),
        )))
        outside = tuple(sorted(
            k for k, _ in all_boots
            if k != f"{ZONE}/{VM_ID}" and k.split("/", 1)[0].rsplit("-", 1)[0] not in (set(affected) | set(replacing))
        ))
        ev_proofs = tuple((k, DIGEST_OLD, sha256(f"ev:{k}".encode()).hexdigest()) for k, _ in all_boots)
        rch_proofs = tuple((k, DIGEST_OLD, sha256(f"rch:{k}".encode()).hexdigest()) for k, _ in all_boots)
        holders = tuple((ep, outside) for ep in EPOCHS)
        keep_tpl = _tpl("old", "us-central1") if is_recovery else _tpl("in", "us-central1")
        evidence = proof.Evidence(
            action=action_name, kept_templates=(("us-central1", keep_tpl),),
            nonce_sha256="55" * 32, custody_list_sha256=CUSTODY_LIST_SHA,
            outgoing=(f"{ZONE}/{VM_ID}",), proofs=ev_proofs, holders=holders,
        )
        pred = hold.PredecessorEvidence(
            generation=6, settlement_sha256="77" * 32, audit_sha256="88" * 32, hold_sha256="99" * 32,
        )
        vh = hold.VerifiedHold(
            receipt_sha256="aa" * 32, signature_sha256="bb" * 32, decision_id="hold-decision-1",
            generation=7, issued_at=1800000000, challenge_sha256="cc" * 32,
            authority_key_sha256=self.svc.clearance_key_sha256, floor_sha256=self.floor.sha256,
            predecessor=pred, affected_regions=tuple(sorted(affected)),
            outgoing_boots=((ZONE, VM_NAME, VM_ID, BOOT_ID, DIGEST_OLD),),
            transition_sha256=hold.transition_digest(reserved),
        )
        binding = hold.HoldBinding(
            hold=vh, proof_boots=all_boots, pre_nonce_sha256="dd" * 32,
            pre_epochs=EPOCHS, fleet_epochs=EPOCHS,
        )
        decision = admission.Admission(
            reserved=reserved, evidence=evidence, issued_at=1800000000, expires_at=1800086400,
            deadline=1100.0, hold=binding,
        )
        recheck = hold.RecheckEvidence(
            nonce_sha256="12" * 32, custody_list_sha256=CUSTODY_LIST_SHA,
            proof_boots=all_boots, proofs=rch_proofs, holders=holders, fleet_epochs=EPOCHS,
        )
        live_hold = hold.VerifiedHoldLive(
            receipt_sha256="13" * 32, signature_sha256="14" * 32, decision_id=vh.decision_id,
            hold_receipt_sha256=vh.receipt_sha256, generation=vh.generation, boundary="preflight",
            issued_at=1800000001, challenge_sha256="15" * 32,
        )
        recheck_sha = hold.recheck_digest(recheck, live_hold)
        raw, audit_sha, proved_pfx, _ = _build_protected_audit(
            scope, vh, action._digest(decision), recheck.nonce_sha256, live_hold.receipt_sha256, recheck_sha,
        )
        return authority.AuditSlotRecord(
            slot_id=slot_id, plan=reserved, decision=decision, floor=self.floor,
            recheck=recheck, live_hold=live_hold, raw_audit=raw,
            pinned_proved_prefix_sha256=proved_pfx, expected_audit_sha256=audit_sha,
            expected_recheck_sha256=recheck_sha, reconciled_submission_ok=reconciled_ok,
            reconciliation_sha256="ee" * 32,
        )

    def test_construction_pins_distinct_keys_and_no_raw_sign_entry(self) -> None:
        self.assertEqual(self.svc.clearance_key_sha256, hold.authority_key_digest(self.clearance_pub))
        self.assertEqual(self.svc.audit_key_sha256, hold.authority_key_digest(self.audit_pub))
        public_members = {n for n in dir(self.svc) if not n.startswith("_")}
        self.assertEqual(public_members, {
            "clearance_key_sha256", "audit_key_sha256", "issue_clearance", "issue_audit_receipt",
        })
        raw_svc = authority.ReplacementAuthority(
            clearance_public_key=self.clearance_pub.public_bytes_raw(),
            audit_public_key=self.audit_pub.public_bytes_raw(),
            adapter=self.adapter, store=self.store, signer=self.signer,
        )
        self.assertEqual(raw_svc.clearance_key_sha256, self.svc.clearance_key_sha256)

        for kwargs in (
            dict(clearance_public_key=self.clearance_pub, audit_public_key=self.clearance_pub),
            dict(clearance_public_key=b"\x00" * 32, audit_public_key=self.audit_pub),
            dict(clearance_public_key=b"\x01" * 31, audit_public_key=self.audit_pub),
            dict(clearance_public_key=self.clearance_priv, audit_public_key=self.audit_pub),
            dict(clearance_public_key=self.clearance_pub, audit_public_key=None),
            dict(clearance_public_key=self.clearance_pub, audit_public_key=self.audit_pub, adapter=None),
            dict(clearance_public_key=self.clearance_pub, audit_public_key=self.audit_pub, store=object()),
            dict(clearance_public_key=self.clearance_pub, audit_public_key=self.audit_pub, signer=object()),
        ):
            params = dict(adapter=self.adapter, store=self.store, signer=self.signer)
            params.update(kwargs)
            with self.subTest(kwargs=list(kwargs)), self.assertRaises(proof.Refused):
                authority.ReplacementAuthority(**params)

    def test_clearance_success_draining_one_and_zero_and_fresh_nonce(self) -> None:
        self.proof_draining = 1
        res1 = self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(self.events, ["consume_clearance", "sign_boot_hold_permit", "confirm_clearance_unheld"])
        self.assertEqual(authority.verify_boot_hold_permit(self.clearance_pub, res1.wire), res1.permit)
        with self.assertRaises(proof.Refused):
            authority.verify_boot_hold_permit(self.audit_pub, res1.wire)
        self.assertEqual(len(self.proof_calls), 1)
        self.assertTrue(self.proof_calls[0]["include_boot_id"])
        self.assertEqual(self.proof_calls[0]["members"], {self.member.key: self.member})
        nonce1 = self.proof_calls[0]["nonce"]
        self.assertNotEqual(nonce1, CHALLENGE_NONCE)
        self.assertGreaterEqual(res1.permit.not_before, self.challenge.issued_at)
        self.assertLessEqual(res1.permit.expires_at, self.challenge.expires_at)
        self.assertLessEqual(res1.permit.expires_at - res1.permit.not_before, 120)

        self.proof_draining = 0
        self.adapter.challenge = replace(self.challenge, nonce="ab" * 32, expires_at=1800000045)
        res2 = self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(res2.permit.expires_at, 1800000045)
        self.assertNotEqual(self.proof_calls[1]["nonce"], nonce1)
        self.assertNotEqual(self.proof_calls[1]["nonce"], "ab" * 32)
        self.assertNotIn(VM_NAME, repr(res2))

    def test_clearance_refuses_bad_target_deadline_or_snapshot_guards(self) -> None:
        for bad_target in (
            authority.TargetVM(ZONE, "vm-1"), authority.TargetVM(ZONE, "0"),
            authority.TargetVM(ZONE, "012345"), authority.TargetVM("mars-west1-a", VM_ID),
            authority.TargetVM("us-central1", VM_ID),
        ):
            with self.subTest(target=bad_target), self.assertRaises(proof.Refused):
                self.svc.issue_clearance(bad_target, self.clock.mono + 30)
        for bad_deadline in (self.clock.mono, self.clock.mono - 1, self.clock.mono + gate.GATE_SECONDS + 1,
                             float("nan"), float("inf"), True):
            with self.subTest(deadline=bad_deadline), self.assertRaises(proof.Refused):
                self.svc.issue_clearance(self.target, bad_deadline)

        snapshot_cases = (
            dict(operator_drain=True), dict(member=replace(self.member, drain="release:42")),
            dict(member=replace(self.member, action="DELETING")), dict(durable_hold_active=True),
            dict(successor_group_hold_active=True), dict(pending_mutation=True),
            dict(unreconciled_mutation=True), dict(rollback_regression=True),
            dict(expected_image_digest=DIGEST_OTHER),
            dict(floor=hold.CompatibilityFloor(min_generation=8, digests=(DIGEST_OLD, DIGEST_NEW))),
            dict(generation=8), dict(expected_boot_id="ff" * 16), dict(expected_boot_id="0" * 32),
            dict(required_epochs=()), dict(required_epochs=(EPOCHS[1], EPOCHS[0])),
            dict(reservation_sha256="0" * 64), dict(prior_actions_sha256="0" * 64),
            dict(custody_list_sha256="0" * 64),
        )
        for change in snapshot_cases:
            self.adapter.snapshot = replace(self.snapshot, **change)
            with self.subTest(snapshot_change=list(change)), self.assertRaises(proof.Refused):
                self.svc.issue_clearance(self.target, self.clock.mono + 30)
        self.adapter.snapshot = self.snapshot

        for ch_change in (
            dict(issued_at=1800000001), dict(expires_at=1800000000), dict(expires_at=1800000121),
            dict(boot_id="0" * 32), dict(nonce="0" * 64), dict(instance_id="99999"),
        ):
            self.adapter.challenge = replace(self.challenge, **ch_change)
            with self.subTest(ch_change=ch_change), self.assertRaises(proof.Refused):
                self.svc.issue_clearance(self.target, self.clock.mono + 30)
        self.assertEqual(self.signer.clearance_calls, [])
        self.assertEqual(self.store.committed_clearances, [])

    def test_clearance_refuses_weak_proof_and_enforces_exact_epoch_equality(self) -> None:
        base_ans = {
            "verification": "ok", "draining": 1, "epochs": list(EPOCHS),
            "image_digest": DIGEST_OLD, "boot_id": BOOT_ID,
            "answer_sha256": "aa" * 32, "collected_at": self.clock.wall,
        }
        cases = (
            ("wrong_list", lambda *_: ({self.member.key: dict(base_ans)}, "99" * 32)),
            ("wrong_image", lambda *_: ({self.member.key: {**base_ans, "image_digest": DIGEST_NEW}}, CUSTODY_LIST_SHA)),
            ("wrong_boot", lambda *_: ({self.member.key: {**base_ans, "boot_id": "ff" * 16}}, CUSTODY_LIST_SHA)),
            ("missing_epoch", lambda *_: ({self.member.key: {**base_ans, "epochs": [EPOCHS[0]]}}, CUSTODY_LIST_SHA)),
            ("unexpected_extra_epoch",
             lambda *_: ({self.member.key: {**base_ans, "epochs": [*EPOCHS, EXTRA_EPOCH]}}, CUSTODY_LIST_SHA)),
            ("unsorted_epochs",
             lambda *_: ({self.member.key: {**base_ans, "epochs": [EPOCHS[1], EPOCHS[0]]}}, CUSTODY_LIST_SHA)),
            ("duplicate_epoch",
             lambda *_: ({self.member.key: {**base_ans, "epochs": [EPOCHS[0], EPOCHS[0]]}}, CUSTODY_LIST_SHA)),
            ("bad_draining", lambda *_: ({self.member.key: {**base_ans, "draining": 2}}, CUSTODY_LIST_SHA)),
            ("unverified", lambda *_: ({self.member.key: {**base_ans, "verification": "fail"}}, CUSTODY_LIST_SHA)),
            ("stale_time", lambda *_: ({self.member.key: {**base_ans, "collected_at": self.clock.wall - 5}},
                                       CUSTODY_LIST_SHA)),
            ("extra_member", lambda *_: ({self.member.key: dict(base_ans), "us-central1-a/999": dict(base_ans)},
                                         CUSTODY_LIST_SHA)),
        )
        for name, fn in cases:
            self.proof_override = fn
            with self.subTest(case=name), self.assertRaises(proof.Refused):
                self.svc.issue_clearance(self.target, self.clock.mono + 60)

        def slow_collect(*_):
            self.clock.advance(gate.ROUND_SECONDS + 1)
            return {self.member.key: {**base_ans, "collected_at": self.clock.wall}}, CUSTODY_LIST_SHA

        self.proof_override = slow_collect
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(self.store.committed_clearances, [])
        self.assertEqual(self.signer.clearance_calls, [])

        # Exact matching epoch tuple succeeds once proof matches snapshot.required_epochs.
        self.clock.wall, self.clock.mono = 1800000000.0, 1000.0
        self.proof_override = lambda *_: ({self.member.key: {**base_ans, "collected_at": self.clock.wall}},
                                          CUSTODY_LIST_SHA)
        issued = self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(issued.permit.required_epochs, EPOCHS)

    def test_clearance_duplicate_state_change_hold_ambiguity_and_bad_sig(self) -> None:
        self.svc.issue_clearance(self.target, self.clock.mono + 60)
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(len(self.signer.clearance_calls), 1)

        self.adapter.challenge = replace(self.challenge, nonce="cd" * 32)
        self.adapter.snapshot_reads = 0
        self.adapter.on_snapshot_read = lambda n, *_: (
            replace(self.snapshot, durable_hold_active=True) if n == 2 else self.snapshot
        )
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(len(self.signer.clearance_calls), 1)
        self.adapter.on_snapshot_read = None

        self.store.outstanding_clearances.clear()
        prior_committed = len(self.store.committed_clearances)
        self.adapter.challenge = replace(self.challenge, nonce="de" * 32)
        self.signer.on_sign_clearance = lambda *_: (_ for _ in ()).throw(TimeoutError("network timeout"))
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(len(self.store.committed_clearances), prior_committed + 1)
        self.assertEqual(self.store.committed_clearances[-1].max_lease_seconds, 120)
        self.assertFalse(self.store.can_acknowledge_hold(1800000119, 1120.0))
        self.assertFalse(self.store.can_acknowledge_hold(1800000120, 1119.0))
        self.assertTrue(self.store.can_acknowledge_hold(1800000120, 1120.0))
        self.signer.on_sign_clearance = None

        self.adapter.challenge = replace(self.challenge, nonce="ef" * 32)
        def sign_while_hold_commits(payload: bytes, seconds: float) -> bytes:
            self.store.hold_active = True
            return self.clearance_priv.sign(payload)
        self.signer.on_sign_clearance = sign_while_hold_commits
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.store.hold_active = False
        self.signer.on_sign_clearance = None

        self.adapter.challenge = replace(self.challenge, nonce="f0" * 32)
        self.signer.on_sign_clearance = lambda payload, _: self.audit_priv.sign(payload)
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)

    def test_clearance_dual_clock_frozen_wall_and_rollback_refusal(self) -> None:
        def slow_sign_frozen_wall(payload: bytes, seconds: float) -> bytes:
            self.clock.mono += 120.0
            return self.clearance_priv.sign(payload)
        self.signer.on_sign_clearance = slow_sign_frozen_wall
        with self.assertRaises(proof.Refused) as err:
            self.svc.issue_clearance(self.target, self.clock.mono + 180)
        self.assertIn("expired", str(err.exception))
        self.signer.on_sign_clearance = None

        self.adapter.challenge = replace(self.challenge, nonce="f1" * 32)
        def rollback_wall(payload: bytes, seconds: float) -> bytes:
            self.clock.wall -= 1.0
            return self.clearance_priv.sign(payload)
        self.signer.on_sign_clearance = rollback_wall
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)

        self.clock.wall = 1800000000.0
        self.adapter.challenge = replace(self.challenge, nonce="f2" * 32)
        def rollback_mono(payload: bytes, seconds: float) -> bytes:
            self.clock.mono -= 1.0
            return self.clearance_priv.sign(payload)
        self.signer.on_sign_clearance = rollback_mono
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)

    def test_clearance_cross_clock_offset_full_challenge_lease_and_single_use(self) -> None:
        # Authority wall clock is 110s ahead of challenge issue time; permit interval is only 10s,
        # but max_lease_seconds conservatively binds the full 120s challenge lifetime from consume.
        self.clock.wall, self.clock.mono = 1800000110.0, 2000.0
        ch1 = replace(self.challenge, nonce="a1" * 32, issued_at=1800000000, expires_at=1800000120)
        self.adapter.challenge = ch1

        def delayed_sign(payload: bytes, seconds: float) -> bytes:
            self.clock.advance(2.0)
            return self.clearance_priv.sign(payload)

        self.signer.on_sign_clearance = delayed_sign
        res = self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(res.permit.not_before, 1800000110)
        self.assertEqual(res.permit.expires_at, 1800000120)
        self.assertEqual(res.permit.expires_at - res.permit.not_before, 10)
        self.assertEqual(res.commitment.max_lease_seconds, 120)
        # Wall expiry alone (10s after consume) does not end the deny conflict.
        self.assertFalse(self.store.can_acknowledge_hold(1800000120.0, 2010.0))
        self.assertFalse(self.store.can_acknowledge_hold(1800000229.0, 2119.0))
        # Elapsed time alone without wall expiry also does not end the deny conflict.
        self.assertFalse(self.store.can_acknowledge_hold(1800000119.0, 2120.0))
        # Both wall expiry AND full 120s trustworthy elapsed time since consume clear the conflict.
        self.assertTrue(self.store.can_acknowledge_hold(1800000120.0, 2120.0))

        # Issuance remains single-use: replaying ch1 refuses before calling remote signer.
        calls_before = len(self.signer.clearance_calls)
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(len(self.signer.clearance_calls), calls_before)

        # Delayed ambiguous sign timeout with 95s clock offset on a 100s challenge retains full 100s lease.
        self.clock.wall, self.clock.mono = 1800000295.0, 3000.0
        ch2 = replace(self.challenge, nonce="a2" * 32, issued_at=1800000200, expires_at=1800000300)
        self.adapter.challenge = ch2

        def delayed_timeout(payload: bytes, seconds: float) -> bytes:
            self.clock.advance(1.0)
            raise TimeoutError("ambiguous sign timeout")

        self.signer.on_sign_clearance = delayed_timeout
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)
        committed = self.store.committed_clearances[-1]
        self.assertEqual(committed.permit.expires_at - committed.permit.not_before, 5)
        self.assertEqual(committed.max_lease_seconds, 100)
        self.assertFalse(self.store.can_acknowledge_hold(1800000300.0, 3005.0))
        self.assertFalse(self.store.can_acknowledge_hold(1800000399.0, 3099.0))
        self.assertTrue(self.store.can_acknowledge_hold(1800000300.0, 3100.0))

        # Retrying ch2 after ambiguous timeout still refuses before remote signing.
        calls_before = len(self.signer.clearance_calls)
        self.signer.on_sign_clearance = None
        with self.assertRaises(proof.Refused):
            self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(len(self.signer.clearance_calls), calls_before)

        # Positive consumption ends the deny conflict early even while elapsed lease remains.
        self.clock.wall, self.clock.mono = 1800000495.0, 4000.0
        ch3 = replace(self.challenge, nonce="a3" * 32, issued_at=1800000400, expires_at=1800000500)
        self.adapter.challenge = ch3
        res3 = self.svc.issue_clearance(self.target, self.clock.mono + 60)
        self.assertEqual(res3.commitment.max_lease_seconds, 100)
        self.assertFalse(self.store.can_acknowledge_hold(1800000500.0, 4005.0))
        self.store.mark_positively_consumed(ch3.nonce)
        self.assertTrue(self.store.can_acknowledge_hold(1800000500.0, 4005.0))

    def test_protected_audit_receipt_success_forward_recovery_and_single_consumption(self) -> None:
        for slot, step, replacing in (
            ("slot-fwd-1", gate.release.CENTRAL_STEP, frozenset()),
            ("slot-rec-1", "recovery:us-central1", frozenset({"us-east4"})),
        ):
            with self.subTest(slot=slot):
                rec = self._make_audit_record(slot_id=slot, step=step, replacing=replacing)
                self.adapter.audit_slot = rec
                self.events.clear()
                receipt = self.svc.issue_audit_receipt(slot, self.clock.mono + 30)
                self.assertEqual(self.events, ["consume_audit_slot", "sign_audit_journal"])
                self.assertEqual(self.signer.audit_calls[-1], journal.PROTECTED_DOMAIN + rec.raw_audit)
                self.assertNotEqual(
                    receipt.commitment.proved_prefix_sha256, receipt.commitment.submitted_prefix_sha256,
                )
                self.assertTrue(action.verify_submission(
                    rec.plan, rec.decision, receipt.raw, receipt.signature, self.audit_pub,
                    rec.expected_audit_sha256, protected=True,
                    expected_recheck_sha256=rec.expected_recheck_sha256,
                ))
                self.assertFalse(action.verify_submission(
                    rec.plan, rec.decision, receipt.raw, receipt.signature, self.clearance_pub,
                    rec.expected_audit_sha256, protected=True,
                    expected_recheck_sha256=rec.expected_recheck_sha256,
                ))
                self.assertFalse(journal.verify_audit(
                    rec.plan.action, receipt.raw, receipt.signature, self.audit_pub,
                    rec.expected_audit_sha256, protected=False,
                ))
                before = len(self.signer.audit_calls)
                with self.assertRaises(proof.Refused):
                    self.svc.issue_audit_receipt(slot, self.clock.mono + 30)
                self.assertEqual(len(self.signer.audit_calls), before)

    def test_protected_audit_64kib_cap_and_oversize_refusal(self) -> None:
        rec = self._make_audit_record(slot_id="slot-cap-ok")
        exact_len = len(journal.PROTECTED_DOMAIN) + len(rec.raw_audit)
        self.adapter.audit_slot = rec
        with patch.object(authority, "MAX_AUDIT_SIGNING_BYTES", exact_len):
            receipt = self.svc.issue_audit_receipt("slot-cap-ok", self.clock.mono + 30)
            self.assertTrue(action.verify_submission(
                rec.plan, rec.decision, receipt.raw, receipt.signature, self.audit_pub,
                rec.expected_audit_sha256, protected=True, expected_recheck_sha256=rec.expected_recheck_sha256,
            ))

        over_rec = self._make_audit_record(slot_id="slot-cap-over")
        self.adapter.audit_slot = over_rec
        before = len(self.signer.audit_calls)
        with patch.object(authority, "MAX_AUDIT_SIGNING_BYTES", exact_len - 1):
            with self.assertRaises(proof.Refused):
                self.svc.issue_audit_receipt("slot-cap-over", self.clock.mono + 30)
        self.assertEqual(len(self.signer.audit_calls), before)

        oversized_raw = over_rec.raw_audit + b"x" * (authority.MAX_AUDIT_SIGNING_BYTES + 1 - exact_len)
        self.adapter.audit_slot = replace(
            over_rec, slot_id="slot-64k-over", raw_audit=oversized_raw,
            expected_audit_sha256=sha256(oversized_raw).hexdigest(),
        )
        with self.assertRaises(proof.Refused):
            self.svc.issue_audit_receipt("slot-64k-over", self.clock.mono + 30)
        self.assertEqual(len(self.signer.audit_calls), before)

    def test_protected_audit_prevalidation_legacy_equivocation_and_signer_refusals(self) -> None:
        for bad_slot in ("", "../slot", "slot with space", "a" * 129):
            with self.subTest(bad_slot=bad_slot), self.assertRaises(proof.Refused):
                self.svc.issue_audit_receipt(bad_slot, self.clock.mono + 30)

        good = self._make_audit_record(slot_id="slot-bad")
        sc = good.plan.action
        vh = good.decision.hold.hold
        dig = action._digest(good.decision)
        _, _, proved_pfx, submitted_pfx = _build_protected_audit(
            sc, vh, dig, good.recheck.nonce_sha256, good.live_hold.receipt_sha256, good.expected_recheck_sha256,
        )

        # Legacy begin-v1 journal must be rejected even with valid legacy structure.
        leg_pfx_bytes = sc.header(protected=False) + journal._line(["kept", 0, "", "", ""]) + journal._line(["proved", dig])
        leg_pfx = sha256(leg_pfx_bytes).hexdigest()
        leg_raw = leg_pfx_bytes + journal._line(["submitted", dig, leg_pfx])
        # Protected header with legacy event must be rejected.
        mixed_raw = sc.header(protected=True) + journal._line(["kept", 0, "", "", ""])
        # Non-canonical JSON and incomplete/trailing journals.
        non_canon = good.raw_audit.replace(b'"proved"', b'"proved" ')
        missing_sub = b"".join(good.raw_audit.splitlines(keepends=True)[:-1])
        extra_tail = good.raw_audit + journal._line(["proved", dig])
        # Submitted line committing proved prefix instead of rechecked prefix.
        wrong_sub_pfx_raw = (
            b"".join(good.raw_audit.splitlines(keepends=True)[:-1])
            + journal._line(["submitted", dig, proved_pfx])
        )
        # Wrong hold authority in decision & journal (full hold identity check).
        wk_vh = replace(vh, authority_key_sha256=self.svc.audit_key_sha256)
        wk_dec = replace(good.decision, hold=replace(good.decision.hold, hold=wk_vh))
        wk_raw, wk_sha, wk_pfx, _ = _build_protected_audit(
            sc, wk_vh, action._digest(wk_dec), good.recheck.nonce_sha256,
            good.live_hold.receipt_sha256, good.expected_recheck_sha256,
        )
        # Wrong hold generation (does not advance past predecessor).
        bad_gen_vh = replace(vh, generation=vh.predecessor.generation)
        bad_gen_dec = replace(good.decision, hold=replace(good.decision.hold, hold=bad_gen_vh))
        bad_gen_live = replace(good.live_hold, generation=bad_gen_vh.generation)
        bad_gen_rsha = hold.recheck_digest(good.recheck, bad_gen_live)
        bg_raw, bg_sha, bg_pfx, _ = _build_protected_audit(
            sc, bad_gen_vh, action._digest(bad_gen_dec), good.recheck.nonce_sha256,
            bad_gen_live.receipt_sha256, bad_gen_rsha,
        )
        # Wrong live hold boundary ("completion" instead of "preflight").
        comp_live = replace(good.live_hold, boundary="completion")
        comp_rsha = hold.recheck_digest(good.recheck, comp_live)
        cp_raw, cp_sha, cp_pfx, _ = _build_protected_audit(
            sc, vh, dig, good.recheck.nonce_sha256, comp_live.receipt_sha256, comp_rsha,
        )
        # Mismatched boot in preflight recheck vs post-hold proof.
        bad_boots_rch = replace(
            good.recheck, proof_boots=((good.recheck.proof_boots[0][0], "ff" * 16), *good.recheck.proof_boots[1:]),
        )
        bb_rsha = hold.recheck_digest(bad_boots_rch, good.live_hold)
        bb_raw, bb_sha, bb_pfx, _ = _build_protected_audit(
            sc, vh, dig, bad_boots_rch.nonce_sha256, good.live_hold.receipt_sha256, bb_rsha,
        )
        # Epoch loss in preflight recheck.
        lost_ep_rch = replace(good.recheck, fleet_epochs=(EPOCHS[0],))
        le_rsha = hold.recheck_digest(lost_ep_rch, good.live_hold)
        le_raw, le_sha, le_pfx, _ = _build_protected_audit(
            sc, vh, dig, lost_ep_rch.nonce_sha256, good.live_hold.receipt_sha256, le_rsha,
        )
        # Replayed nonce between evidence and recheck.
        replay_rch = replace(good.recheck, nonce_sha256=good.decision.evidence.nonce_sha256)
        rp_rsha = hold.recheck_digest(replay_rch, good.live_hold)
        rp_raw, rp_sha, rp_pfx, _ = _build_protected_audit(
            sc, vh, dig, replay_rch.nonce_sha256, good.live_hold.receipt_sha256, rp_rsha,
        )
        # Wrong plan ordinal mismatching decision.reserved.
        wrong_plan = replace(good.plan, action=replace(sc, ordinal=2))
        # Wrong recheck hash inside journal.
        wrong_j_raw, wrong_j_sha, wrong_j_pfx, _ = _build_protected_audit(
            sc, vh, dig, good.recheck.nonce_sha256, good.live_hold.receipt_sha256, "ff" * 32,
        )

        cases = (
            ("not_reconciled", replace(good, reconciled_submission_ok=False)),
            ("legacy_begin_v1", replace(
                good, raw_audit=leg_raw, expected_audit_sha256=sha256(leg_raw).hexdigest(),
                pinned_proved_prefix_sha256=leg_pfx,
            )),
            ("legacy_event_in_protected", replace(
                good, raw_audit=mixed_raw, expected_audit_sha256=sha256(mixed_raw).hexdigest(),
            )),
            ("legacy_admission_without_hold", replace(good, decision=replace(good.decision, hold=None))),
            ("plan_decision_mismatch", replace(good, plan=wrong_plan)),
            ("audit_sha_mismatch", replace(good, expected_audit_sha256="ff" * 32)),
            ("proved_prefix_mismatch", replace(good, pinned_proved_prefix_sha256="ff" * 32)),
            ("submitted_prefix_passed_as_proved", replace(good, pinned_proved_prefix_sha256=submitted_pfx)),
            ("submitted_line_uses_proved_prefix", replace(
                good, raw_audit=wrong_sub_pfx_raw, expected_audit_sha256=sha256(wrong_sub_pfx_raw).hexdigest(),
            )),
            ("expected_recheck_mismatch", replace(good, expected_recheck_sha256="ff" * 32)),
            ("journal_recheck_mismatch", replace(
                good, raw_audit=wrong_j_raw, expected_audit_sha256=wrong_j_sha, pinned_proved_prefix_sha256=wrong_j_pfx,
            )),
            ("wrong_hold_authority", replace(
                good, decision=wk_dec, raw_audit=wk_raw, expected_audit_sha256=wk_sha, pinned_proved_prefix_sha256=wk_pfx,
            )),
            ("non_advancing_hold_generation", replace(
                good, decision=bad_gen_dec, live_hold=bad_gen_live, expected_recheck_sha256=bad_gen_rsha,
                raw_audit=bg_raw, expected_audit_sha256=bg_sha, pinned_proved_prefix_sha256=bg_pfx,
            )),
            ("wrong_live_boundary", replace(
                good, live_hold=comp_live, expected_recheck_sha256=comp_rsha,
                raw_audit=cp_raw, expected_audit_sha256=cp_sha, pinned_proved_prefix_sha256=cp_pfx,
            )),
            ("recheck_boot_mismatch", replace(
                good, recheck=bad_boots_rch, expected_recheck_sha256=bb_rsha,
                raw_audit=bb_raw, expected_audit_sha256=bb_sha, pinned_proved_prefix_sha256=bb_pfx,
            )),
            ("recheck_epoch_loss", replace(
                good, recheck=lost_ep_rch, expected_recheck_sha256=le_rsha,
                raw_audit=le_raw, expected_audit_sha256=le_sha, pinned_proved_prefix_sha256=le_pfx,
            )),
            ("replayed_recheck_nonce", replace(
                good, recheck=replay_rch, expected_recheck_sha256=rp_rsha,
                raw_audit=rp_raw, expected_audit_sha256=rp_sha, pinned_proved_prefix_sha256=rp_pfx,
            )),
            ("non_canonical_json", replace(
                good, raw_audit=non_canon, expected_audit_sha256=sha256(non_canon).hexdigest(),
            )),
            ("incomplete_journal", replace(
                good, raw_audit=missing_sub, expected_audit_sha256=sha256(missing_sub).hexdigest(),
            )),
            ("extra_trailing_event", replace(
                good, raw_audit=extra_tail, expected_audit_sha256=sha256(extra_tail).hexdigest(),
            )),
        )
        for name, bad_rec in cases:
            self.adapter.audit_slot = bad_rec
            with self.subTest(case=name), self.assertRaises(proof.Refused):
                self.svc.issue_audit_receipt("slot-bad", self.clock.mono + 30)
        self.assertEqual(self.signer.audit_calls, [])

        # Reconciliation drift before consume refuses before signing.
        self.adapter.audit_reads = 0
        self.adapter.on_audit_read = lambda n, *_: (
            replace(good, reconciliation_sha256="23" * 32) if n == 2 else good
        )
        with self.assertRaises(proof.Refused):
            self.svc.issue_audit_receipt("slot-bad", self.clock.mono + 30)
        self.assertEqual(self.signer.audit_calls, [])

        # Reconciliation drift after sign refuses before returning.
        rec2 = self._make_audit_record(slot_id="slot-drift")
        self.adapter.audit_reads = 0
        self.adapter.on_audit_read = lambda n, *_: (
            replace(rec2, reconciliation_sha256="24" * 32) if n == 3 else rec2
        )
        with self.assertRaises(proof.Refused):
            self.svc.issue_audit_receipt("slot-drift", self.clock.mono + 30)
        self.adapter.on_audit_read = None

        # Wrong signing key (clearance key used instead of audit key) refuses.
        self.adapter.audit_slot = self._make_audit_record(slot_id="slot-wrong-signer")
        self.signer.on_sign_audit = lambda payload, _: self.clearance_priv.sign(payload)
        with self.assertRaises(proof.Refused):
            self.svc.issue_audit_receipt("slot-wrong-signer", self.clock.mono + 30)

        # Signer returning legacy DOMAIN signature instead of PROTECTED_DOMAIN refuses.
        legacy_sig_rec = self._make_audit_record(slot_id="slot-legacy-sig")
        self.adapter.audit_slot = legacy_sig_rec
        self.signer.on_sign_audit = lambda payload, _: self.audit_priv.sign(journal.DOMAIN + legacy_sig_rec.raw_audit)
        with self.assertRaises(proof.Refused):
            self.svc.issue_audit_receipt("slot-legacy-sig", self.clock.mono + 30)


class ProtectedInterlockRoundTripTests(unittest.TestCase):
    def test_deployment_interlock_protected_round_trip_with_authority_issuer(self) -> None:
        clock = FakeClock(wall=1800000000.0, mono=1000.0)
        for mod in (authority, interlock, action, admission, journal, gate, gate.release, proof):
            self.enterContext(patch.object(mod, "time", clock))

        hold_priv = _ed25519(0x51)
        audit_priv = _ed25519(0x61)
        hold_pub = hold_priv.public_key()
        audit_pub = audit_priv.public_key()

        regions = tuple(sorted(gate.REGIONS))
        members: dict[str, gate.Member] = {}
        member_images: dict[str, str] = {}
        boot_ids: dict[str, str] = {}
        for idx, region in enumerate(regions, 1):
            zone = f"{region}-a"
            inst_id = str(1000 + idx)
            m = gate.Member(
                vm=gate.release.Instance(f"quill-enclave-mig-{idx}", f"192.0.2.{idx}", inst_id, zone),
                region=region,
                template=_tpl("old", region),
                action="NONE",
                drain=None,
            )
            members[m.key] = m
            member_images[m.key] = DIGEST_OLD
            boot_ids[m.key] = f"{1000 + idx:032x}"

        live_fleet = gate.Fleet(
            members=members,
            targets={r: _tpl("old", r) for r in regions},
            stable={r: True for r in regions},
        )
        custody_raw = b'{"synthetic":"custody-list-v1"}'
        custody_sha = sha256(custody_raw).hexdigest()
        verified_list = gate.release.VerifiedList(
            raw=custody_raw,
            integrated_time=int(clock.wall),
            parsed=gate.check.CustodyList(
                schema="tr.custody/1", plane="gcp",
                issued_at=int(clock.wall), expires_at=int(clock.wall) + 3600,
                image_digests=(DIGEST_OLD, DIGEST_NEW), sha256=bytes.fromhex(custody_sha),
            ),
        )
        held_regions: set[str] = set()
        retained: dict[str, object] = {}
        issued_receipts: list[authority.IssuedAuditReceipt] = []
        events: list[str] = []

        auth_adapter = FakeAdapter()
        auth_store = FakeStore(events, clock=clock)
        auth_signer = FakeSigner(hold_priv, audit_priv, events)
        auth_svc = authority.ReplacementAuthority(
            clearance_public_key=hold_pub,
            audit_public_key=audit_pub,
            adapter=auth_adapter,
            store=auth_store,
            signer=auth_signer,
        )

        class SyntheticProofReader:
            def collect(self, target_members, nonce, seconds, *, include_boot_id=False):
                out = {}
                for k, m in target_members.items():
                    ans = {
                        "verification": "ok",
                        "draining": int(m.region in held_regions),
                        "epochs": list(EPOCHS),
                        "image_digest": member_images[k],
                        "answer_sha256": sha256(f"{k}:{nonce}".encode()).hexdigest(),
                        "collected_at": clock.wall,
                    }
                    if include_boot_id:
                        ans["boot_id"] = boot_ids[k]
                    out[k] = ans
                return out, custody_sha

        real_recheck = admission._recheck_protected

        def capture_recheck(*args, **kwargs):
            rec = real_recheck(*args, **kwargs)
            retained["recheck"] = rec
            return rec

        self.enterContext(patch.object(gate, "inventory", side_effect=lambda *, strict=True: deepcopy(live_fleet)))
        self.enterContext(patch.object(gate, "ProofReader", SyntheticProofReader))
        self.enterContext(patch.object(gate.release, "list_attempt", side_effect=lambda _host: verified_list))
        self.enterContext(patch.object(admission, "_recheck_protected", side_effect=capture_recheck))

        floor = hold.CompatibilityFloor(min_generation=1, digests=(DIGEST_OLD, DIGEST_NEW))
        predecessor = hold.PredecessorEvidence(
            generation=5, settlement_sha256="11" * 32, audit_sha256="22" * 32, hold_sha256="33" * 32,
        )
        plan = interlock.ReleasePlan(
            transition=final.Transition(
                42, 1, "a" * 40, DIGEST_NEW, tuple((r, _tpl("in", r)) for r in regions), frozenset(EPOCHS),
            ),
            reservation_sha256=RESERVATION_SHA,
            restoration=tuple((r, _tpl("old", r), DIGEST_OLD) for r in regions),
            extra_templates=(),
        )

        class RoundTripProtectedAdapter:
            def __init__(self) -> None:
                self.generation = 10
                self.deletions: list[interlock.DeletionRecord] = []
                self.template_changes: list[interlock.TemplateChangeRecord] = []
                self.active_holds: dict[str, dict] = {}
                self.reconciled_holds: dict[str, hold.PredecessorEvidence] = {}
                self.reconcile_calls: list[tuple[str, float]] = []
                self._dispatch_by_hold_sha: dict[str, dict[str, str]] = {}
                self._audit_by_decision: dict[str, str] = {}
                self._consumed_op_ids: set[str] = set()

            def request_boot_hold(self, req: hold.HoldRequest, deadline: float) -> hold.HoldReceipt:
                self.generation = max(self.generation + 1, req.min_generation)
                payload = {
                    "schema": hold.HOLD_SCHEMA, "decision_id": "hold-0001", "action": "refuse_to_issue",
                    "durable": True, "until_reconciled": True, "challenge": req.challenge,
                    "generation": self.generation, "issued_at": int(clock.wall),
                    "authority_key_sha256": req.authority_key_sha256, "run": req.run, "attempt": req.attempt,
                    "source": req.source, "reservation_sha256": req.reservation_sha256, "ordinal": req.ordinal,
                    "action_name": req.action_name, "plan_sha256": req.plan_sha256,
                    "transition_sha256": req.transition_sha256, "floor_sha256": req.floor_sha256,
                    "predecessor": {
                        "generation": req.predecessor.generation,
                        "settlement_sha256": req.predecessor.settlement_sha256,
                        "audit_sha256": req.predecessor.audit_sha256,
                        "hold_sha256": req.predecessor.hold_sha256,
                        "interrupted_hold_sha256": req.predecessor.interrupted_hold_sha256,
                    },
                    "affected_regions": list(req.affected_regions),
                    "successor_boots_held": True, "pending_permits_drained": True,
                    "outgoing": [
                        {"zone": z, "name": n, "instance_id": i, "boot_id": b, "image_digest": d}
                        for z, n, i, b, d in req.outgoing_boots
                    ],
                }
                raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("ascii")
                rec = hold.HoldReceipt(raw=raw, signature=hold_priv.sign(hold.DOMAIN_HOLD + raw))
                retained["verified_hold"] = hold.verify_hold_receipt(
                    req, rec, hold_pub, wall_before=clock.wall, wall_after=clock.wall,
                )
                self.active_holds[payload["decision_id"]] = {
                    "generation": self.generation,
                    "ordinal": req.ordinal,
                    "action_name": req.action_name,
                    "affected_regions": tuple(req.affected_regions),
                    "outgoing_keys": tuple(sorted(f"{z}/{i}" for z, _, i, _, _ in req.outgoing_boots)),
                    "outgoing_tuples": tuple((z, n, i) for z, n, i, _, _ in req.outgoing_boots),
                    "hold_receipt_sha256": sha256(raw).hexdigest(),
                }
                held_regions.update(req.affected_regions)
                return rec

            def check_boot_hold(self, req: hold.HoldLiveRequest, deadline: float) -> hold.HoldLiveReceipt:
                payload = {
                    "schema": hold.HOLD_LIVE_SCHEMA, "decision_id": req.decision_id,
                    "hold_receipt_sha256": req.hold_receipt_sha256, "generation": req.generation,
                    "state": "active", "durable": True, "until_reconciled": True, "refusing_to_issue": True,
                    "boundary": req.boundary, "challenge": req.challenge, "issued_at": int(clock.wall),
                    "authority_key_sha256": req.authority_key_sha256,
                }
                raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("ascii")
                rec = hold.HoldLiveReceipt(raw=raw, signature=hold_priv.sign(hold.DOMAIN_HOLD_LIVE + raw))
                if req.boundary == "preflight":
                    retained["preflight_live"] = hold.verify_hold_live_receipt(
                        req, rec, retained["verified_hold"], hold_pub, wall_before=clock.wall, wall_after=clock.wall,
                    )
                return rec

            def reconcile_forward(self, decision_id: str, deadline: float) -> hold.PredecessorEvidence:
                self.reconcile_calls.append((decision_id, deadline))
                record = self.active_holds.get(decision_id)
                if record is None or decision_id in self.reconciled_holds:
                    raise proof.Refused("unknown or already reconciled hold")
                if record["action_name"] not in final.FORWARD:
                    raise proof.Refused("non-forward hold cannot reconcile forward")
                audit_sha = self._audit_by_decision.get(decision_id)
                target_map = self._dispatch_by_hold_sha.get(record["hold_receipt_sha256"])
                if audit_sha is None or target_map is None:
                    raise proof.Refused("incomplete forward settlement evidence")
                affected = set(record["affected_regions"])
                outgoing_keys = set(record["outgoing_keys"])
                outgoing_tuples = set(record["outgoing_tuples"])
                if not outgoing_keys.isdisjoint(live_fleet.members.keys()):
                    raise proof.Refused("outgoing member still present")
                for region in affected:
                    if live_fleet.targets.get(region) != target_map.get(region) or live_fleet.stable.get(region) is not True:
                        raise proof.Refused("affected region unsettled")
                settled = sorted(k for k, m in live_fleet.members.items() if m.region in affected)
                del_ops = {
                    rec.operation_id
                    for rec in self.deletions
                    if rec.operation_id not in self._consumed_op_ids
                    and rec.status == "DONE"
                    and rec.error is None
                    and (rec.zone, rec.name, rec.instance_id) in outgoing_tuples
                }
                tpl_ops = {
                    rec.operation_id
                    for rec in self.template_changes
                    if rec.operation_id not in self._consumed_op_ids
                    and rec.status == "DONE"
                    and rec.error is None
                    and rec.region in affected
                    and rec.template == target_map[rec.region]
                }
                if len(del_ops) != len(outgoing_tuples) or len(tpl_ops) != len(affected):
                    raise proof.Refused("incomplete operation history")
                op_ids = sorted(del_ops | tpl_ops)
                settled_sha = hold.settlement_digest(
                    ordinal=record["ordinal"],
                    action_name=record["action_name"],
                    outgoing=record["outgoing_keys"],
                    settled=settled,
                    operation_ids=op_ids,
                    hold_receipt_sha256=record["hold_receipt_sha256"],
                    audit_sha256=audit_sha,
                )
                committed = hold.PredecessorEvidence(
                    generation=record["generation"],
                    settlement_sha256=settled_sha,
                    audit_sha256=audit_sha,
                    hold_sha256=record["hold_receipt_sha256"],
                    interrupted_hold_sha256="",
                )
                self.active_holds.pop(decision_id, None)
                self.reconciled_holds[decision_id] = committed
                self._consumed_op_ids.update(op_ids)
                return committed

            def reserve_action(self, expected: admission.Reserved, deadline: float) -> bool:
                retained["plan"] = expected
                return True

            def read_reserved(self, deadline: float) -> admission.Reserved:
                return retained["plan"]

            def check_control(self, scope, deadline: float) -> bool:
                return True

            def retain_audit_prefix(self, decision: admission.Admission, digest: str, prefix: str,
                                    deadline: float) -> str:
                retained["decision"] = decision
                retained["proved_prefix"] = prefix
                return prefix

            def dispatch_replacement(self, scope: interlock.MutationScope, preflight, deadline: float) -> bool:
                preflight()
                retained["reconciled_ok"] = True
                retained["reconciliation_sha"] = sha256(
                    f"reconciled:{scope.ordinal}:{scope.decision_sha256}".encode()
                ).hexdigest()
                target_map = dict(scope.region_targets)
                if scope.hold_receipt_sha256 is not None:
                    self._dispatch_by_hold_sha[scope.hold_receipt_sha256] = dict(target_map)
                for region, tpl in target_map.items():
                    live_fleet.targets[region] = tpl
                    live_fleet.stable[region] = True
                    held_regions.discard(region)
                    self.template_changes.append(interlock.TemplateChangeRecord(
                        region=region, template=tpl, inserted_at=clock.wall, operation_id=f"tpl-{region}",
                    ))
                for idx_out, (z, n, inst) in enumerate(scope.outgoing, 1):
                    old_key = f"{z}/{inst}"
                    old_m = live_fleet.members.pop(old_key)
                    self.deletions.append(interlock.DeletionRecord(
                        zone=z, name=n, instance_id=inst, inserted_at=clock.wall, operation_id=f"del-{idx_out}",
                    ))
                    new_id = str(2000 + idx_out)
                    new_m = gate.Member(
                        vm=gate.release.Instance(f"quill-enclave-mig-new-{idx_out}", "192.0.2.101", new_id, z),
                        region=old_m.region, template=target_map[old_m.region], action="NONE", drain=None,
                    )
                    live_fleet.members[new_m.key] = new_m
                    member_images[new_m.key] = DIGEST_NEW
                    boot_ids[new_m.key] = f"{2000 + idx_out:032x}"
                return True

            def fetch_audit_receipt(self, submitted: action.Submitted, raw_audit: bytes,
                                    deadline: float) -> interlock.AuditReceipt:
                slot_id = f"slot-{retained['plan'].action.ordinal:03d}"
                recheck = retained["recheck"]
                live_hold = retained["preflight_live"]
                auth_adapter.audit_slot = authority.AuditSlotRecord(
                    slot_id=slot_id,
                    plan=retained["plan"],
                    decision=retained["decision"],
                    floor=floor,
                    recheck=recheck,
                    live_hold=live_hold,
                    raw_audit=raw_audit,
                    pinned_proved_prefix_sha256=retained["proved_prefix"],
                    expected_audit_sha256=sha256(raw_audit).hexdigest(),
                    expected_recheck_sha256=hold.recheck_digest(recheck, live_hold),
                    reconciled_submission_ok=retained["reconciled_ok"],
                    reconciliation_sha256=retained["reconciliation_sha"],
                )
                issued = auth_svc.issue_audit_receipt(slot_id, deadline)
                issued_receipts.append(issued)
                if submitted.decision.hold is not None:
                    self._audit_by_decision[submitted.decision.hold.hold.decision_id] = issued.commitment.audit_sha256
                return interlock.AuditReceipt(
                    raw=issued.raw, signature=issued.signature, sha256=issued.commitment.audit_sha256,
                )

            def read_deletions(self, since_wall, zones, deadline):
                return tuple(self.deletions)

            def read_template_changes(self, since_wall, regions_arg, deadline):
                return tuple(self.template_changes)

            def check_final_reservation(self, plan_arg, deadline):
                return True

            def retain_final_coverage(self, coverage, deadline):
                return True

            def narrow_custody_list(self, scope, preflight, deadline):
                preflight()
                return True

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        os.chmod(root, 0o700)
        il = interlock.DeploymentInterlock.protected(
            plan,
            root,
            RoundTripProtectedAdapter(),
            audit_signer=audit_pub,
            hold_authority=hold_pub,
            compatibility_floor=floor,
            predecessor=predecessor,
        )
        submitted = il.submit_forward(final.FORWARD[0])
        confirmed = il.confirm_completion()

        self.assertFalse(il.poisoned)
        self.assertEqual(submitted.ordinal, 1)
        self.assertEqual(confirmed.ordinal, 1)
        self.assertEqual(len(issued_receipts), 1)
        issued = issued_receipts[0]
        self.assertEqual(issued.commitment.proved_prefix_sha256, retained["proved_prefix"])
        self.assertNotEqual(issued.commitment.proved_prefix_sha256, issued.commitment.submitted_prefix_sha256)
        self.assertEqual(auth_signer.audit_calls, [journal.PROTECTED_DOMAIN + issued.raw])
        self.assertEqual(events, ["consume_audit_slot", "sign_audit_journal"])
        self.assertTrue(action.verify_submission(
            retained["plan"], retained["decision"], issued.raw, issued.signature, audit_pub,
            issued.commitment.audit_sha256, protected=True,
            expected_recheck_sha256=issued.commitment.recheck_sha256,
        ))
        self.assertFalse(action.verify_submission(
            retained["plan"], retained["decision"], issued.raw, issued.signature, audit_pub,
            issued.commitment.audit_sha256, protected=False,
        ))
        with self.assertRaises(proof.Refused):
            auth_svc.issue_audit_receipt("slot-001", clock.mono + 30)


if __name__ == "__main__":
    unittest.main()
