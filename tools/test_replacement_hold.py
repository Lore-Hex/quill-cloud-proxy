"""Synthetic integration and refusal tests for protected boot-hold replacements."""
from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools import deployment_interlock as interlock
from tools import release_possession as gate
from tools import replacement_action as action
from tools import replacement_admission as admission
from tools import replacement_drain as drain
from tools import replacement_final as final
from tools import replacement_hold as hold_mod
from tools import replacement_journal as journal
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof
from tools import test_replacement_admission as signed
from tools.test_release_possession import member


CENTRAL = final.FORWARD[0]
WAVE = final.FORWARD[1]
WEST_STEP = final.FORWARD[2]
WAVE_REGIONS = gate.ACTIONS[WAVE]


def _initial_predecessor(generation: int = 1) -> hold_mod.PredecessorEvidence:
    return hold_mod.PredecessorEvidence(
        generation=generation,
        settlement_sha256="1" * 64,
        audit_sha256="2" * 64,
        hold_sha256="3" * 64,
    )


class ProtectedBackend:
    """Synthetic ProtectedHostAdapter without metadata_request or fence_identity."""

    def __init__(self, harness: ProtectedInterlockTests) -> None:
        self.h = harness
        self.reserved_plan: admission.Reserved | None = None
        self.aborted = False
        self.final_reserved_ok = True
        self.retain_final_ok = True
        self.mode = ""
        self.hold_mutator = None
        self.live_mutator = None
        self.hold_hook = None
        self.live_hook = None
        self.control_hook = None
        self.dispatch_hook = None
        self.preflight_hook = None
        self.narrow_hook = None
        self.reconcile_hook = None
        self.reserve_calls: list[admission.Reserved] = []
        self.hold_requests: list[hold_mod.HoldRequest] = []
        self.issued_holds: list[tuple[dict, hold_mod.HoldReceipt]] = []
        self.live_checks: list[hold_mod.HoldLiveRequest] = []
        self.active_holds: dict[str, dict] = {}
        self.reconcile_calls: list[tuple[str, float]] = []
        self.reconciled_holds: dict[str, hold_mod.PredecessorEvidence] = {}
        self._hold_records: dict[str, dict] = {}
        self._dispatch_by_hold_sha: dict[str, tuple[interlock.MutationScope, float]] = {}
        self._audit_by_decision: dict[str, str] = {}
        self._consumed_op_ids: set[str] = set()
        self.dispatches: list[interlock.MutationScope] = []
        self.narrows: list[interlock.NarrowScope] = []
        self.pinned_prefixes: list[tuple[admission.Admission, str, str]] = []
        self.audit_receipts: list[interlock.AuditReceipt] = []
        self.submitted_records: list[action.Submitted] = []
        self.final_coverages: list[final.Coverage] = []
        self.deletions: list[interlock.DeletionRecord] = []
        self.template_changes: list[interlock.TemplateChangeRecord] = []
        self.op_seq = 0
        self.decision_seq = 0
        self.generation = 10
        self.auto_settle = True
        self.auto_apply_hold_drain = True
        self.after_pin = False
        self.audit_signer = Ed25519PrivateKey.generate()
        self.hold_authority = Ed25519PrivateKey.generate()
        self.wrong_signer = Ed25519PrivateKey.generate()

    def _next_op(self, prefix: str) -> str:
        self.op_seq += 1
        return f"{prefix}-{self.op_seq}"

    def request_boot_hold(self, req: hold_mod.HoldRequest, deadline: float) -> hold_mod.HoldReceipt:
        self.hold_requests.append(req)
        if self.hold_hook is not None:
            return self.hold_hook(req, deadline)
        if self.mode == "lost hold response":
            raise TimeoutError("simulated timeout")
        if self.mode == "nominal hold ack":
            return True  # type: ignore[return-value]
        self.decision_seq += 1
        decision_id = f"hold-{self.decision_seq:04d}"
        gen = max(self.generation + 1, req.min_generation)
        self.generation = gen
        payload = {
            "schema": hold_mod.HOLD_SCHEMA,
            "decision_id": decision_id,
            "action": "refuse_to_issue",
            "durable": True,
            "until_reconciled": True,
            "challenge": req.challenge,
            "generation": gen,
            "issued_at": int(self.h.f.wall),
            "authority_key_sha256": req.authority_key_sha256,
            "run": req.run,
            "attempt": req.attempt,
            "source": req.source,
            "reservation_sha256": req.reservation_sha256,
            "ordinal": req.ordinal,
            "action_name": req.action_name,
            "plan_sha256": req.plan_sha256,
            "transition_sha256": req.transition_sha256,
            "floor_sha256": req.floor_sha256,
            "predecessor": {
                "generation": req.predecessor.generation,
                "settlement_sha256": req.predecessor.settlement_sha256,
                "audit_sha256": req.predecessor.audit_sha256,
                "hold_sha256": req.predecessor.hold_sha256,
                "interrupted_hold_sha256": req.predecessor.interrupted_hold_sha256,
            },
            "affected_regions": list(req.affected_regions),
            "successor_boots_held": True,
            "pending_permits_drained": True,
            "outgoing": [
                {
                    "zone": z,
                    "name": n,
                    "instance_id": i,
                    "boot_id": b,
                    "image_digest": d,
                }
                for z, n, i, b, d in req.outgoing_boots
            ],
        }
        signer = self.hold_authority
        if self.hold_mutator is not None:
            payload, signer = self.hold_mutator(payload, req, signer)
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        sig = signer.sign(hold_mod.DOMAIN_HOLD + raw)
        if self.mode == "bad hold signature":
            sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        receipt = hold_mod.HoldReceipt(raw=raw, signature=sig)
        self.issued_holds.append((payload, receipt))
        recorded_id = payload.get("decision_id", decision_id)
        self.active_holds[recorded_id] = dict(payload)
        self._hold_records[recorded_id] = {
            "decision_id": recorded_id,
            "generation": payload.get("generation", gen),
            "ordinal": req.ordinal,
            "action_name": req.action_name,
            "affected_regions": tuple(req.affected_regions),
            "outgoing_keys": tuple(sorted(f"{z}/{i}" for z, _, i, _, _ in req.outgoing_boots)),
            "outgoing_tuples": tuple((z, n, i) for z, n, i, _, _ in req.outgoing_boots),
            "hold_receipt_sha256": sha256(raw).hexdigest(),
        }
        if self.auto_apply_hold_drain:
            self.h.held_regions.update(req.affected_regions)
        return receipt

    def check_boot_hold(self, req: hold_mod.HoldLiveRequest, deadline: float) -> hold_mod.HoldLiveReceipt:
        self.live_checks.append(req)
        if self.live_hook is not None:
            return self.live_hook(req, deadline)
        if self.mode == "nominal live ack":
            return True  # type: ignore[return-value]
        if self.mode == "lost live hold":
            raise TimeoutError("simulated timeout")
        payload = {
            "schema": hold_mod.HOLD_LIVE_SCHEMA,
            "decision_id": req.decision_id,
            "hold_receipt_sha256": req.hold_receipt_sha256,
            "generation": req.generation,
            "state": "active",
            "durable": True,
            "until_reconciled": True,
            "refusing_to_issue": True,
            "boundary": req.boundary,
            "challenge": req.challenge,
            "issued_at": int(self.h.f.wall),
            "authority_key_sha256": req.authority_key_sha256,
        }
        signer = self.hold_authority
        if self.live_mutator is not None:
            payload, signer = self.live_mutator(payload, req, signer)
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        sig = signer.sign(hold_mod.DOMAIN_HOLD_LIVE + raw)
        if self.mode == "bad live signature":
            sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        return hold_mod.HoldLiveReceipt(raw=raw, signature=sig)

    def reconcile_forward(self, decision_id: str, deadline: float) -> hold_mod.PredecessorEvidence:
        self.reconcile_calls.append((decision_id, deadline))
        if self.reconcile_hook is not None:
            return self.reconcile_hook(decision_id, deadline)
        return self._reconcile_forward_default(decision_id, deadline)

    def _reconcile_forward_default(self, decision_id: str, deadline: float) -> hold_mod.PredecessorEvidence:
        if decision_id not in self.active_holds or decision_id in self.reconciled_holds:
            raise proof.Refused("unknown or already reconciled hold")
        record = self._hold_records.get(decision_id)
        if record is None or record["action_name"] not in final.FORWARD:
            raise proof.Refused("non-forward hold cannot reconcile forward")
        audit_sha = self._audit_by_decision.get(decision_id)
        dispatch_info = self._dispatch_by_hold_sha.get(record["hold_receipt_sha256"])
        if audit_sha is None or dispatch_info is None:
            raise proof.Refused("incomplete forward settlement evidence")
        scope, dispatch_wall = dispatch_info
        target_map = dict(scope.region_targets)
        affected_regions = set(record["affected_regions"])
        outgoing_keys = set(record["outgoing_keys"])
        outgoing_tuples = set(record["outgoing_tuples"])

        fleet = self.h.live
        if not outgoing_keys.isdisjoint(fleet.members.keys()):
            raise proof.Refused("outgoing member still present")
        for region in affected_regions:
            if fleet.targets.get(region) != target_map.get(region) or fleet.stable.get(region) is not True:
                raise proof.Refused("affected region unsettled")
        settled = sorted(k for k, m in fleet.members.items() if m.region in affected_regions)
        if not settled:
            raise proof.Refused("no settled members")

        del_ops: set[str] = set()
        accounted_out: set[tuple[str, str, str]] = set()
        for rec in self.deletions:
            if rec.operation_id in self._consumed_op_ids or rec.inserted_at < dispatch_wall:
                continue
            if rec.status != "DONE" or rec.error is not None:
                continue
            ident = (rec.zone, rec.name, rec.instance_id)
            if ident in outgoing_tuples and ident not in accounted_out:
                accounted_out.add(ident)
                del_ops.add(rec.operation_id)
        if accounted_out != outgoing_tuples:
            raise proof.Refused("missing deletion records")

        tpl_ops: set[str] = set()
        accounted_regions: set[str] = set()
        for rec in self.template_changes:
            if rec.operation_id in self._consumed_op_ids or rec.inserted_at < dispatch_wall:
                continue
            if rec.status != "DONE" or rec.error is not None:
                continue
            if (
                rec.region in affected_regions
                and rec.template == target_map[rec.region]
                and rec.region not in accounted_regions
            ):
                accounted_regions.add(rec.region)
                tpl_ops.add(rec.operation_id)
        if accounted_regions != affected_regions:
            raise proof.Refused("missing template change records")

        op_ids = sorted(del_ops | tpl_ops)
        settled_sha = hold_mod.settlement_digest(
            ordinal=record["ordinal"],
            action_name=record["action_name"],
            outgoing=record["outgoing_keys"],
            settled=settled,
            operation_ids=op_ids,
            hold_receipt_sha256=record["hold_receipt_sha256"],
            audit_sha256=audit_sha,
        )
        committed = hold_mod.PredecessorEvidence(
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
        self.reserve_calls.append(expected)
        if self.mode == "reserve fail":
            return False
        self.reserved_plan = expected
        self.after_pin = False
        return True

    def read_reserved(self, deadline: float):
        if self.mode == "abort reserved" or (self.mode == "changed plan after pin" and self.after_pin):
            return replace(self.reserved_plan, replacing=frozenset({signed.WEST}))
        if self.mode == "lost reservation" and self.after_pin:
            return None
        return self.reserved_plan

    def check_control(self, scope, deadline: float) -> bool:
        if self.control_hook is not None:
            return self.control_hook(scope, deadline)
        return not self.aborted

    def retain_audit_prefix(self, decision: admission.Admission, digest: str, prefix: str, deadline: float) -> str:
        self.pinned_prefixes.append((decision, digest, prefix))
        self.after_pin = True
        if self.mode == "wrong pin":
            return "0" * 64
        if self.mode == "expired after pin":
            self.h.f.wall = decision.expires_at
        if self.mode == "late after pin":
            self.h.f.tick = decision.deadline
        return prefix

    def dispatch_replacement(self, scope: interlock.MutationScope, preflight, deadline: float) -> bool:
        if self.dispatch_hook is not None:
            return self.dispatch_hook(scope, preflight, deadline)
        if self.mode == "early dispatch":
            self.h.apply_targets_only(scope)
            preflight()
            return True
        if self.mode == "missing preflight":
            return True
        if self.mode == "abort at preflight":
            self.aborted = True
        if self.preflight_hook is not None:
            self.preflight_hook(scope, preflight, deadline)
        else:
            preflight()
        self.dispatches.append(scope)
        if scope.hold_receipt_sha256 is not None:
            self._dispatch_by_hold_sha[scope.hold_receipt_sha256] = (scope, self.h.f.wall)
        if self.mode == "lost dispatch ack":
            raise TimeoutError("simulated timeout")
        if self.auto_settle:
            self.h.settle_scope(scope)
        return True

    def fetch_audit_receipt(self, submitted: action.Submitted, raw_audit: bytes, deadline: float) -> interlock.AuditReceipt:
        if self.mode == "lost audit receipt":
            raise TimeoutError("simulated timeout")
        signer = self.wrong_signer if self.mode == "wrong audit signer" else self.audit_signer
        domain = journal.DOMAIN if self.mode == "legacy audit domain" else journal.PROTECTED_DOMAIN
        payload = raw_audit + b"x" if self.mode == "altered audit bytes" else raw_audit
        digest = "0" * 64 if self.mode == "wrong audit digest" else submitted.audit_sha256
        sig = signer.sign(domain + payload)
        receipt = interlock.AuditReceipt(raw=payload, signature=sig, sha256=digest)
        self.audit_receipts.append(receipt)
        self.submitted_records.append(submitted)
        if submitted.decision.hold is not None:
            self._audit_by_decision[submitted.decision.hold.hold.decision_id] = sha256(payload).hexdigest()
        return receipt

    def read_deletions(self, since_wall: float, zones: tuple[str, ...], deadline: float):
        return tuple(self.deletions)

    def read_template_changes(self, since_wall: float, regions: tuple[str, ...], deadline: float):
        return tuple(self.template_changes)

    def check_final_reservation(self, plan: interlock.ReleasePlan, deadline: float) -> bool:
        return self.final_reserved_ok and not self.aborted

    def retain_final_coverage(self, coverage: final.Coverage, deadline: float) -> bool:
        self.final_coverages.append(coverage)
        return self.retain_final_ok

    def narrow_custody_list(self, scope: interlock.NarrowScope, preflight, deadline: float) -> bool:
        if self.narrow_hook is not None:
            return self.narrow_hook(scope, preflight, deadline)
        preflight()
        self.narrows.append(scope)
        if self.mode == "lost narrow ack":
            raise TimeoutError("simulated timeout")
        return True


class MetadataGuardedProtectedBackend(ProtectedBackend):
    """Protected adapter that fails loudly if any metadata or fence call is attempted."""

    def metadata_request(self, *args, **kwargs):
        raise AssertionError("protected path must never call metadata_request")

    def fence_identity(self, *args, **kwargs):
        raise AssertionError("protected path must never call fence_identity")


class ProtectedInterlockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.f = signed.RequiredList()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.allow_sleep = False
        self.sleep_step = None
        clock = admission.time
        clock.time_ns = lambda: self.f.wall * 10**9
        clock.sleep = self._sleep
        for module in (action, journal, metadata, drain, final, gate, gate.release, interlock):
            self.enterContext(patch.object(module, "time", clock))
        old = self.enterContext(patch.object(proof, "with_proof", side_effect=AssertionError("second proof")))
        self.addCleanup(old.assert_not_called)
        self.enterContext(patch.object(gate, "metadata", side_effect=AssertionError("unexpected metadata write")))
        self.enterContext(patch.object(gate, "current_drain", side_effect=AssertionError("unexpected drain read")))
        self.f.inventory.side_effect = self._inventory
        self.enterContext(patch.object(gate.check, "fetch_possession", side_effect=self._answer))
        self.all_epochs = frozenset(p["epoch_id"] for p in self.f.fixture.obj["proofs"])
        self._sign_lock = threading.Lock()
        self.reset()

    def reset(self, *, backend_cls=ProtectedBackend) -> None:
        self.allow_sleep = False
        self.sleep_step = None
        self.inventory_hook = None
        self.f.wall, self.f.tick = self.f.fixture.now, 1
        self.f.reads = {h: 0 for h in gate.release.TRUST_HOSTS}
        self.f.challenges.clear()
        self.f.proofs.clear()
        self.f.documents.clear()
        self.f.vms = [
            member(i, r, signed.PREFIX + "third" if r == signed.WEST else self.f.names[r])
            for i, r in enumerate(gate.REGIONS, 1)
        ]
        self.f.images = {
            vm.key: signed.THIRD if vm.region == signed.WEST else self.f.fixture.digest
            for vm in self.f.vms
        }
        self.boot_ids = {vm.key: f"{int(vm.vm.instance_id):032x}" for vm in self.f.vms}
        self.held_regions: set[str] = set()
        self.empty_regions: set[str] = set()
        self.skip_regions: set[str] = set()
        self.unapplied_drain_regions: set[str] = set()
        self.proof_rounds: list[str] = []
        self.round_overrides: dict[tuple[int, str], dict] = {}
        self.region_overrides: dict[str, dict] = {}
        self.f.raw = self.f.list_bytes()
        self.allow_trust_reads(120)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.backend = backend_cls(self)
        self.next_vm_num = 10
        self.live = signed.fleet(*self.f.vms, targets=dict(self.f.names))
        self.sync_documents()
        self.plan = self.make_plan(initial_epochs=self.all_epochs)
        self.floor = self.make_floor()
        self.predecessor = _initial_predecessor()
        self.interlock = self.make_protected_interlock()

    def _sleep(self, seconds: float) -> None:
        if not self.allow_sleep:
            self.fail("unexpected retry")
        self.f.tick += seconds if self.sleep_step is None else self.sleep_step

    def allow_trust_reads(self, count: int = 120, raw: bytes | None = None) -> None:
        payload = self.f.raw if raw is None else raw
        for host in gate.release.TRUST_HOSTS:
            for n in range(1, count + 1):
                self.f.pairs[host, n] = self.f.signed(payload)

    def make_plan(self, *, initial_epochs=None, extra_templates=None, attempt: int = 1, reservation_sha256="b" * 64):
        epochs = self.all_epochs if initial_epochs is None else frozenset(initial_epochs)
        transition = final.Transition(
            42,
            attempt,
            "a" * 40,
            signed.INCOMING,
            tuple(self.f.targets.items()),
            epochs,
        )
        restoration = tuple(
            (r, t, signed.RESTORE if r == signed.WEST else self.f.fixture.digest)
            for r, t in self.f.names.items()
        )
        extras = ((signed.PREFIX + "third", signed.THIRD),) if extra_templates is None else extra_templates
        return interlock.ReleasePlan(
            transition=transition,
            reservation_sha256=reservation_sha256,
            restoration=restoration,
            extra_templates=extras,
        )

    def make_floor(self, *, digests=None, min_generation: int = 1) -> hold_mod.CompatibilityFloor:
        items = (
            tuple(sorted({self.f.fixture.digest, signed.INCOMING, signed.RESTORE, signed.THIRD}))
            if digests is None
            else tuple(sorted(set(digests)))
        )
        return hold_mod.CompatibilityFloor(min_generation=min_generation, digests=items)

    def make_protected_interlock(
        self,
        *,
        plan=None,
        root=None,
        backend=None,
        floor=None,
        predecessor=None,
        hold_authority=None,
        audit_signer=None,
        settlement_seconds: float = interlock.DEFAULT_SETTLEMENT_SECONDS,
    ) -> interlock.DeploymentInterlock:
        b = backend or self.backend
        return interlock.DeploymentInterlock.protected(
            plan or self.plan,
            root or self.root,
            b,
            audit_signer=audit_signer or self.backend.audit_signer.public_key(),
            hold_authority=hold_authority or self.backend.hold_authority.public_key(),
            compatibility_floor=floor or self.floor,
            predecessor=predecessor or self.predecessor,
            settlement_seconds=settlement_seconds,
            poll_seconds=5,
        )

    def _sign_one(
        self,
        vm: gate.Member,
        nonce: str,
        *,
        draining: int = 0,
        empty: bool = False,
        boot_id: str | None = None,
        image: str | None = None,
        identity: str | None = None,
        drop_epoch: str | None = None,
        update_doc: bool = False,
    ) -> bytes:
        with self._sign_lock:
            f = self.f.fixture
            orig_proofs = list(f.obj["proofs"])
            try:
                if drop_epoch is not None:
                    f.obj["proofs"] = [p for p in orig_proofs if p["epoch_id"] != drop_epoch]
                f.nonce = f.obj["nonce"] = nonce
                f.obj["card"]["boot_id"] = boot_id or self.boot_ids[vm.key]
                f.obj["draining"] = draining
                fields = dict(
                    zone=vm.vm.zone,
                    instance_id=identity or vm.vm.instance_id,
                    image_digest=image or self.f.images[vm.key],
                )
                if update_doc and not empty:
                    with patch.object(f, "verify_doc", wraps=f.verify_doc) as verify:
                        raw, _ = f.signed_answer(f.now, empty=empty, **fields)
                    document = base64.b64decode(json.loads(verify.call_args.args[0])["document"])
                    self.f.documents[vm.vm.ip] = f.envelope_for(document, **fields)
                else:
                    raw, _ = f.signed_answer(f.now, empty=empty, **fields)
                return raw
            finally:
                f.obj["proofs"] = orig_proofs

    def sync_documents(self) -> None:
        for vm in self.live.members.values():
            self.boot_ids.setdefault(vm.key, f"{int(vm.vm.instance_id):032x}")
            self._sign_one(vm, "0" * 64, draining=0, empty=False, update_doc=True)

    def _answer(self, ip: str, host: str, nonce: str) -> gate.check.FetchResponse:
        self.assertEqual(host, gate.release.HOST)
        vm = next(m for m in self.live.members.values() if m.vm.ip == ip)
        with self._sign_lock:
            if nonce not in self.proof_rounds:
                self.proof_rounds.append(nonce)
            round_idx = self.proof_rounds.index(nonce) + 1
        ov = dict(self.region_overrides.get(vm.region, {}))
        ov.update(self.round_overrides.get((round_idx, vm.region), {}))
        if ov.get("skip") or vm.region in self.skip_regions:
            return gate.check.FetchResponse(503, b"")
        if "draining" in ov:
            draining = ov["draining"]
        elif vm.region in self.unapplied_drain_regions:
            draining = 0
        else:
            draining = int(vm.region in self.held_regions or vm.drain is not None)
        empty = ov.get("empty", vm.region in self.empty_regions)
        raw = self._sign_one(
            vm,
            nonce,
            draining=draining,
            empty=empty,
            boot_id=ov.get("boot_id"),
            image=ov.get("image"),
            identity=ov.get("identity"),
            drop_epoch=ov.get("drop_epoch"),
        )
        if "tamper_boot_id" in ov:
            parsed = json.loads(raw)
            parsed["card"]["boot_id"] = ov["tamper_boot_id"]
            raw = json.dumps(parsed).encode()
        return gate.check.FetchResponse(200, raw)

    def _inventory(self, *, strict: bool) -> gate.Fleet:
        self.assertIs(strict, True)
        if self.inventory_hook is not None:
            return self.inventory_hook(deepcopy(self.live))
        return deepcopy(self.live)

    def apply_targets_only(self, scope: interlock.MutationScope) -> None:
        for region, template in scope.region_targets:
            self.live.targets[region] = template

    def settle_scope(
        self,
        scope: interlock.MutationScope,
        *,
        regions_to_settle=None,
        record_history: bool = True,
    ) -> None:
        targets = dict(scope.region_targets)
        active = set(targets) if regions_to_settle is None else set(regions_to_settle)
        outgoing_map = {f"{z}/{i}": (z, n, i) for z, n, i in scope.outgoing}
        now_wall = self.f.wall

        for region in sorted(active):
            template = targets[region]
            self.live.targets[region] = template
            self.live.stable[region] = True
            self.held_regions.discard(region)
            if record_history:
                self.backend.template_changes.append(
                    interlock.TemplateChangeRecord(
                        region=region,
                        template=template,
                        inserted_at=now_wall,
                        operation_id=self.backend._next_op("tpl"),
                    )
                )

        new_members = {}
        for key, m in self.live.members.items():
            if m.region in active and key in outgoing_map:
                z, n, i = outgoing_map[key]
                if record_history:
                    self.backend.deletions.append(
                        interlock.DeletionRecord(
                            zone=z,
                            name=n,
                            instance_id=i,
                            inserted_at=now_wall,
                            operation_id=self.backend._next_op("del"),
                        )
                    )
                self.next_vm_num += 1
                replacement = member(self.next_vm_num, m.region, targets[m.region])
                image = (
                    signed.INCOMING
                    if targets[m.region] == self.f.targets[m.region]
                    else (signed.RESTORE if m.region == signed.WEST else self.f.fixture.digest)
                )
                self.f.images[replacement.key] = image
                self.boot_ids[replacement.key] = f"{int(replacement.vm.instance_id):032x}"
                new_members[replacement.key] = replacement
            else:
                new_members[key] = m

        self.live = gate.Fleet(new_members, dict(self.live.targets), dict(self.live.stable))
        self.sync_documents()

    def test_proof_reader_boot_id_narrow_exposure_and_legacy_preservation(self):
        reader = gate.ProofReader()
        nonce1 = self.f.challenge(32)
        legacy_answers, digest1 = reader.collect(self.live.members, nonce1, 30)
        self.assertEqual(digest1, sha256(self.f.raw).hexdigest())
        self.assertEqual(legacy_answers.keys(), self.live.members.keys())
        for ans in legacy_answers.values():
            self.assertEqual(ans["verification"], "ok")
            self.assertNotIn("boot_id", ans)

        nonce2 = self.f.challenge(32)
        boot_answers, digest2 = reader.collect(self.live.members, nonce2, 30, include_boot_id=True)
        self.assertEqual(digest2, digest1)
        for key, ans in boot_answers.items():
            self.assertEqual(ans["verification"], "ok")
            self.assertEqual(ans["boot_id"], self.boot_ids[key])

        # Tampered card.boot_id fails signature verification before extraction.
        self.region_overrides["us-central1"] = {"tamper_boot_id": "f" * 32}
        nonce3 = self.f.challenge(32)
        tampered, _ = reader.collect(self.live.members, nonce3, 30, include_boot_id=True)
        central_key = next(k for k, m in self.live.members.items() if m.region == "us-central1")
        self.assertIsNone(tampered[central_key])

    def test_protected_construction_requirements_and_no_legacy_fallback(self):
        # Protected adapter deliberately omits metadata_request and fence_identity.
        self.assertFalse(hasattr(self.backend, "metadata_request"))
        self.assertFalse(hasattr(self.backend, "fence_identity"))
        self.assertTrue(self.interlock.protected_mode)

        # Authority must be distinct from audit signer.
        with self.assertRaises(proof.Refused):
            self.make_protected_interlock(
                root=Path(self.enterContext(tempfile.TemporaryDirectory())),
                hold_authority=self.backend.audit_signer.public_key(),
            )

        # Compatibility floor must cover incoming, restoration, and extra digests.
        for missing in (signed.INCOMING, signed.RESTORE, signed.THIRD, self.f.fixture.digest):
            partial = {self.f.fixture.digest, signed.INCOMING, signed.RESTORE, signed.THIRD} - {missing}
            with self.assertRaises(proof.Refused):
                self.make_protected_interlock(
                    root=Path(self.enterContext(tempfile.TemporaryDirectory())),
                    floor=self.make_floor(digests=partial),
                )

        # Unsorted or duplicate floor digests, zero or >2^53 min_generation are refused.
        with self.assertRaises(proof.Refused):
            hold_mod.CompatibilityFloor(min_generation=0, digests=(signed.INCOMING,))
        with self.assertRaises(proof.Refused):
            hold_mod.CompatibilityFloor(min_generation=hold_mod.MAX_GENERATION + 1, digests=(signed.INCOMING,))
        with self.assertRaises(proof.Refused):
            hold_mod.CompatibilityFloor(min_generation=1, digests=(signed.THIRD, signed.INCOMING))
        with self.assertRaises(proof.Refused):
            hold_mod.CompatibilityFloor(min_generation=1, digests=(signed.INCOMING, signed.INCOMING))

        # Invalid, zero, non-distinct, or out-of-range predecessors refused; documented bootstrap gen=0 accepted.
        with self.assertRaises(proof.Refused):
            hold_mod.PredecessorEvidence(generation=1, settlement_sha256="bad", audit_sha256="2" * 64, hold_sha256="3" * 64)
        with self.assertRaises(proof.Refused):
            hold_mod.PredecessorEvidence(generation=1, settlement_sha256="0" * 64, audit_sha256="2" * 64, hold_sha256="3" * 64)
        with self.assertRaises(proof.Refused):
            hold_mod.PredecessorEvidence(generation=1, settlement_sha256="1" * 64, audit_sha256="1" * 64, hold_sha256="3" * 64)
        with self.assertRaises(proof.Refused):
            hold_mod.PredecessorEvidence(generation=hold_mod.MAX_GENERATION + 1, settlement_sha256="1" * 64, audit_sha256="2" * 64, hold_sha256="3" * 64)
        with self.assertRaises(proof.Refused):
            hold_mod.PredecessorEvidence(
                generation=0,
                settlement_sha256="1" * 64,
                audit_sha256="2" * 64,
                hold_sha256="3" * 64,
                interrupted_hold_sha256="4" * 64,
            )
        bootstrap = hold_mod.PredecessorEvidence(
            generation=0, settlement_sha256="1" * 64, audit_sha256="2" * 64, hold_sha256="3" * 64
        )
        self.assertEqual(bootstrap.generation, 0)

        # Zero reservation or source digest refused in protected mode.
        with self.assertRaises(proof.Refused):
            self.make_protected_interlock(
                root=Path(self.enterContext(tempfile.TemporaryDirectory())),
                plan=self.make_plan(reservation_sha256="0" * 64),
            )

        # Adapter missing protected hold methods is refused (explicit valid signers reach adapter check).
        class IncompleteAdapter:
            pass

        with self.assertRaises(proof.Refused):
            self.make_protected_interlock(
                root=Path(self.enterContext(tempfile.TemporaryDirectory())),
                backend=IncompleteAdapter(),
                audit_signer=self.backend.audit_signer.public_key(),
                hold_authority=self.backend.hold_authority.public_key(),
            )

        # Reusing an existing slots root is refused.
        with self.assertRaises(proof.Refused):
            self.make_protected_interlock(root=self.root)

    def test_full_three_wave_protected_release_and_final_narrowing(self):
        epochs_list = sorted(self.all_epochs)
        self.plan = self.make_plan(initial_epochs=frozenset(epochs_list[:2]))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.interlock = self.make_protected_interlock(root=root)

        c1 = self.interlock.run_forward(CENTRAL)
        c2 = self.interlock.run_forward(WAVE)
        c3 = self.interlock.run_forward(WEST_STEP)
        result = self.interlock.finalize()

        self.assertTrue(self.interlock.protected_mode)
        self.assertEqual(self.interlock.completed_forward_steps, final.FORWARD)
        self.assertTrue(self.interlock.finalized)
        self.assertFalse(self.interlock.poisoned)
        self.assertFalse(self.interlock.recovered)
        self.assertEqual(len(self.backend.dispatches), 3)
        self.assertEqual(len(self.backend.narrows), 1)
        self.assertEqual(set(result.epochs), self.all_epochs)
        self.assertEqual(result.holder_count, 4)

        # Strictly advancing generations and chained predecessor settlements.
        self.assertIsNotNone(c1.hold_generation)
        self.assertIsNotNone(c2.hold_generation)
        self.assertIsNotNone(c3.hold_generation)
        self.assertLess(self.predecessor.generation, c1.hold_generation)
        self.assertLess(c1.hold_generation, c2.hold_generation)
        self.assertLess(c2.hold_generation, c3.hold_generation)
        self.assertEqual(self.interlock.last_generation, c3.hold_generation)
        self.assertEqual(len(self.backend.hold_requests), 3)
        self.assertEqual(self.backend.hold_requests[0].predecessor, self.predecessor)
        self.assertEqual(self.backend.hold_requests[1].predecessor.hold_sha256, c1.hold_receipt_sha256)
        self.assertEqual(self.backend.hold_requests[1].predecessor.audit_sha256, c1.audit_sha256)
        self.assertEqual(self.backend.hold_requests[2].predecessor.hold_sha256, c2.hold_receipt_sha256)
        self.assertEqual(self.backend.hold_requests[2].predecessor.audit_sha256, c2.audit_sha256)
        self.assertEqual(self.interlock.predecessor.hold_sha256, c3.hold_receipt_sha256)

        # Wave 2 is a single joint outgoing cohort covering Europe + US East with exact boots.
        wave_scope = self.backend.dispatches[1]
        self.assertEqual(wave_scope.action, WAVE)
        self.assertEqual({r for r, _ in wave_scope.region_targets}, set(WAVE_REGIONS))
        self.assertEqual(len(wave_scope.outgoing), 2)
        self.assertEqual(len(wave_scope.outgoing_boots), 2)
        self.assertEqual(wave_scope.hold_receipt_sha256, c2.hold_receipt_sha256)
        self.assertEqual(wave_scope.hold_generation, c2.hold_generation)

        # Live hold checks ran once at preflight (inside checked_preflight) and once at completion per wave.
        boundaries = [req.boundary for req in self.backend.live_checks]
        self.assertEqual(boundaries, ["preflight", "completion"] * 3)

        # Every challenge across proofs, holds, live checks, and finalize is unique.
        self.assertEqual(len(self.f.challenges), len(set(self.f.challenges)))

        # Protected journals record protected grammar with pinned recheck digest and verify exact hold event.
        for idx, confirmed in enumerate((c1, c2, c3), 1):
            raw = (root / f"slot-{idx:03d}/action/events").read_bytes()
            self.assertTrue(raw.startswith(b'["begin-protected-v1"'))
            lines = [json.loads(line) for line in raw.splitlines()[1:]]
            self.assertEqual([ev[0] for ev in lines], ["hold", "proved", "rechecked", "submitted"])
            self.assertEqual(len(lines[2]), 4)
            for legacy_event in (b'"pending"', b'"tracking"', b'"applied"', b'"seen"', b'"kept"', b'"conflict"'):
                self.assertNotIn(legacy_event, raw)
            receipt = self.backend.audit_receipts[idx - 1]
            expected_plan = self.backend.reserve_calls[idx - 1]
            pinned_decision = self.backend.pinned_prefixes[idx - 1][0]
            sub_record = self.backend.submitted_records[idx - 1]
            self.assertEqual(lines[2][3], sub_record.recheck_sha256)
            self.assertTrue(
                action.verify_submission(
                    expected_plan,
                    pinned_decision,
                    receipt.raw,
                    receipt.signature,
                    self.backend.audit_signer.public_key(),
                    confirmed.audit_sha256,
                    protected=True,
                    expected_recheck_sha256=sub_record.recheck_sha256,
                )
            )
            # Missing or wrong recheck digest fails protected submission verification.
            self.assertFalse(
                action.verify_submission(
                    expected_plan,
                    pinned_decision,
                    receipt.raw,
                    receipt.signature,
                    self.backend.audit_signer.public_key(),
                    confirmed.audit_sha256,
                    protected=True,
                )
            )
            self.assertFalse(
                action.verify_submission(
                    expected_plan,
                    pinned_decision,
                    receipt.raw,
                    receipt.signature,
                    self.backend.audit_signer.public_key(),
                    confirmed.audit_sha256,
                    protected=True,
                    expected_recheck_sha256="1" * 64,
                )
            )
            # Exact hold event fields (not just receipt_sha256) are checked against decision.
            altered_hold = replace(pinned_decision.hold.hold, decision_id="different-decision")
            altered_decision = replace(pinned_decision, hold=replace(pinned_decision.hold, hold=altered_hold))
            self.assertFalse(
                action.verify_submission(
                    expected_plan,
                    altered_decision,
                    receipt.raw,
                    receipt.signature,
                    self.backend.audit_signer.public_key(),
                    confirmed.audit_sha256,
                    protected=True,
                    expected_recheck_sha256=sub_record.recheck_sha256,
                )
            )
            # Protected audit never verifies as legacy audit.
            self.assertFalse(
                action.verify_submission(
                    expected_plan,
                    pinned_decision,
                    receipt.raw,
                    receipt.signature,
                    self.backend.audit_signer.public_key(),
                    confirmed.audit_sha256,
                    protected=False,
                )
            )
            # Legacy-domain signature over protected bytes never verifies as protected,
            # even with the exact full valid hold tuple and recheck digest.
            vhold = pinned_decision.hold.hold
            expected_hold = (
                vhold.receipt_sha256,
                vhold.decision_id,
                vhold.generation,
                vhold.floor_sha256,
                vhold.authority_key_sha256,
            )
            self.assertTrue(
                journal.verify_audit(
                    expected_plan.action,
                    receipt.raw,
                    receipt.signature,
                    self.backend.audit_signer.public_key(),
                    confirmed.audit_sha256,
                    protected=True,
                    expected_hold=expected_hold,
                    expected_recheck_sha256=sub_record.recheck_sha256,
                )
            )
            legacy_sig = self.backend.audit_signer.sign(journal.DOMAIN + receipt.raw)
            self.assertFalse(
                journal.verify_audit(
                    expected_plan.action,
                    receipt.raw,
                    legacy_sig,
                    self.backend.audit_signer.public_key(),
                    confirmed.audit_sha256,
                    protected=True,
                    expected_hold=expected_hold,
                    expected_recheck_sha256=sub_record.recheck_sha256,
                )
            )

        # Duplicate finalize or forward after completion is refused.
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)

    def test_verify_audit_protected_strict_bindings(self):
        # Use bootstrap generation=0 so the first hold has generation==1 (tests bool True != int 1).
        self.backend.generation = 0
        bootstrap = hold_mod.PredecessorEvidence(
            generation=0, settlement_sha256="1" * 64, audit_sha256="2" * 64, hold_sha256="3" * 64
        )
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.interlock = self.make_protected_interlock(root=root, predecessor=bootstrap)
        confirmed = self.interlock.run_forward(CENTRAL)
        self.assertEqual(confirmed.hold_generation, 1)

        receipt = self.backend.audit_receipts[0]
        expected_plan = self.backend.reserve_calls[0]
        pinned_decision = self.backend.pinned_prefixes[0][0]
        sub_record = self.backend.submitted_records[0]
        pub = self.backend.audit_signer.public_key()
        vhold = pinned_decision.hold.hold
        expected_hold = (
            vhold.receipt_sha256,
            vhold.decision_id,
            vhold.generation,
            vhold.floor_sha256,
            vhold.authority_key_sha256,
        )

        # Positive match with exact full hold tuple, recheck digest, and protected=True.
        self.assertTrue(
            journal.verify_audit(
                expected_plan.action,
                receipt.raw,
                receipt.signature,
                pub,
                confirmed.audit_sha256,
                protected=True,
                expected_hold=expected_hold,
                expected_recheck_sha256=sub_record.recheck_sha256,
            )
        )

        # Legacy-domain signature with exact full valid bindings is rejected.
        legacy_sig = self.backend.audit_signer.sign(journal.DOMAIN + receipt.raw)
        self.assertFalse(
            journal.verify_audit(
                expected_plan.action,
                receipt.raw,
                legacy_sig,
                pub,
                confirmed.audit_sha256,
                protected=True,
                expected_hold=expected_hold,
                expected_recheck_sha256=sub_record.recheck_sha256,
            )
        )

        # Negative cases: wrong authority, wrong generation, bool generation, wrong hold/floor/decision,
        # missing or wrong recheck/audit digest, non-bool protected, and legacy mode with bindings.
        negative_cases = [
            ("wrong_authority", dict(protected=True, expected_hold=(*expected_hold[:4], "9" * 64), expected_recheck_sha256=sub_record.recheck_sha256)),
            ("wrong_generation", dict(protected=True, expected_hold=(expected_hold[0], expected_hold[1], 2, expected_hold[3], expected_hold[4]), expected_recheck_sha256=sub_record.recheck_sha256)),
            ("bool_generation", dict(protected=True, expected_hold=(expected_hold[0], expected_hold[1], True, expected_hold[3], expected_hold[4]), expected_recheck_sha256=sub_record.recheck_sha256)),
            ("wrong_floor", dict(protected=True, expected_hold=(expected_hold[0], expected_hold[1], expected_hold[2], "9" * 64, expected_hold[4]), expected_recheck_sha256=sub_record.recheck_sha256)),
            ("wrong_decision_id", dict(protected=True, expected_hold=(expected_hold[0], "other-decision", expected_hold[2], expected_hold[3], expected_hold[4]), expected_recheck_sha256=sub_record.recheck_sha256)),
            ("wrong_hold_digest", dict(protected=True, expected_hold=("9" * 64, *expected_hold[1:]), expected_recheck_sha256=sub_record.recheck_sha256)),
            ("missing_hold", dict(protected=True, expected_hold=None, expected_recheck_sha256=sub_record.recheck_sha256)),
            ("missing_recheck", dict(protected=True, expected_hold=expected_hold, expected_recheck_sha256=None)),
            ("wrong_recheck_digest", dict(protected=True, expected_hold=expected_hold, expected_recheck_sha256="9" * 64)),
            ("non_bool_protected_1", dict(protected=1, expected_hold=expected_hold, expected_recheck_sha256=sub_record.recheck_sha256)),
            ("non_bool_protected_0", dict(protected=0)),
            ("legacy_with_bindings", dict(protected=False, expected_hold=expected_hold, expected_recheck_sha256=sub_record.recheck_sha256)),
        ]
        for label, kwargs in negative_cases:
            with self.subTest(verify_audit_case=label):
                self.assertFalse(
                    journal.verify_audit(
                        expected_plan.action,
                        receipt.raw,
                        receipt.signature,
                        pub,
                        confirmed.audit_sha256,
                        **kwargs,
                    )
                )

        # Wrong audit expected_sha256 fails even with valid protected bindings.
        self.assertFalse(
            journal.verify_audit(
                expected_plan.action,
                receipt.raw,
                receipt.signature,
                pub,
                "9" * 64,
                protected=True,
                expected_hold=expected_hold,
                expected_recheck_sha256=sub_record.recheck_sha256,
            )
        )

        # Permissive expected_hold_sha256 keyword argument does not exist.
        with self.assertRaises(TypeError):
            journal.verify_audit(
                expected_plan.action,
                receipt.raw,
                receipt.signature,
                pub,
                confirmed.audit_sha256,
                protected=True,
                expected_hold_sha256=confirmed.hold_receipt_sha256,
            )

    def test_multi_vm_per_zone_opposite_name_sort_order(self):
        # Two VMs in one zone whose names sort opposite to zone/instance_id key order.
        base_first = member(1, "us-central1", self.f.names["us-central1"])
        base_second = member(2, "us-central1", self.f.names["us-central1"])
        vm_first = replace(base_first, vm=replace(base_first.vm, name="quill-enclave-mig-zz"))
        vm_second = replace(base_second, vm=replace(base_second.vm, name="quill-enclave-mig-aa"))
        others = [
            member(i, r, signed.PREFIX + "third" if r == signed.WEST else self.f.names[r])
            for i, r in enumerate([r for r in gate.REGIONS if r != "us-central1"], 3)
        ]
        self.f.vms = [vm_first, vm_second, *others]
        self.f.images = {
            vm.key: signed.THIRD if vm.region == signed.WEST else self.f.fixture.digest
            for vm in self.f.vms
        }
        self.boot_ids = {vm.key: f"{int(vm.vm.instance_id):032x}" for vm in self.f.vms}
        self.live = signed.fleet(*self.f.vms, targets=dict(self.f.names))
        self.sync_documents()
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.interlock = self.make_protected_interlock(root=root)

        confirmed = self.interlock.run_forward(CENTRAL)
        self.assertEqual(len(self.backend.dispatches), 1)
        expected_keys = (vm_first.key, vm_second.key)
        self.assertEqual(confirmed.outgoing, expected_keys)
        expected_identities = (
            (vm_first.vm.zone, "quill-enclave-mig-zz", "1"),
            (vm_second.vm.zone, "quill-enclave-mig-aa", "2"),
        )
        scope = self.backend.dispatches[0]
        self.assertEqual(scope.outgoing, expected_identities)
        self.assertEqual(tuple(row[:3] for row in scope.outgoing_boots), expected_identities)
        hold_payload, _ = self.backend.issued_holds[0]
        self.assertEqual(
            tuple((row["zone"], row["name"], row["instance_id"]) for row in hold_payload["outgoing"]),
            expected_identities,
        )
        self.assertEqual(
            tuple((row["zone"], row["name"], row["instance_id"], row["boot_id"]) for row in hold_payload["outgoing"]),
            scope.outgoing_boots,
        )

    def test_boot_change_inside_adapter_preparation_zero_setter_calls(self):
        central_key = next(k for k, m in self.live.members.items() if m.region == "us-central1")

        def reboot_during_blocking_prep(scope, preflight, deadline):
            # Same VM name, zone, and numeric instance_id, unchanged inventory, only boot_id changes.
            self.boot_ids[central_key] = "d" * 32
            preflight()

        self.backend.preflight_hook = reboot_during_blocking_prep
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)
        raw = (self.root / "slot-001/action/events").read_bytes()
        self.assertNotIn(b'"rechecked"', raw)
        self.assertNotIn(b'"submitted"', raw)

    def test_applied_drain_required_and_single_outside_holder_zero_setter_calls_and_retry(self):
        self.interlock.run_forward(CENTRAL)
        self.f.tick = 10

        # Attempt 1: outgoing VM reports draining == 0 -> refused, 0 dispatches, hold retained.
        self.unapplied_drain_regions.add(WAVE_REGIONS[0])
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.dispatches), 1)
        self.assertFalse(self.interlock.poisoned)
        self.assertFalse(self.interlock.has_inflight)
        hold_after_drain_refusal = self.interlock.active_holds[-1]
        self.assertIn(hold_after_drain_refusal.decision_id, self.backend.active_holds)
        self.assertEqual(self.interlock.predecessor.interrupted_hold_sha256, hold_after_drain_refusal.receipt_sha256)

        # Attempt 2: draining == 1 applied, but only 1 outside holder (West empty) -> 0 setter calls.
        self.unapplied_drain_regions.clear()
        self.empty_regions.add(signed.WEST)
        self.f.tick = 40
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.dispatches), 1)
        self.assertFalse(self.interlock.poisoned)
        hold_after_holder_refusal = self.interlock.active_holds[-1]
        self.assertGreater(hold_after_holder_refusal.generation, hold_after_drain_refusal.generation)
        self.assertEqual(
            self.backend.hold_requests[-1].predecessor.interrupted_hold_sha256,
            hold_after_drain_refusal.receipt_sha256,
        )
        # Cannot skip to West or finalize after refusal.
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WEST_STEP)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()

        # Attempt 3: 2 outside holders within original 240s budget succeeds without renewing deadline.
        self.empty_regions.clear()
        self.f.tick = 100
        submitted = self.interlock.submit_forward(WAVE)
        self.assertEqual(submitted.ordinal, 4)
        self.assertEqual(self.backend.pinned_prefixes[-1][0].deadline, 10 + gate.GATE_SECONDS)
        self.assertGreater(submitted.hold_generation, hold_after_holder_refusal.generation)
        self.interlock.confirm_completion()

        self.interlock.run_forward(WEST_STEP)
        finalized = self.interlock.finalize()
        self.assertEqual(set(finalized.epochs), self.all_epochs)

    def test_budget_exhaustion_after_refusal_never_renews_240s(self):
        self.interlock.run_forward(CENTRAL)
        self.f.tick = 20
        self.empty_regions.add(signed.WEST)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.dispatches), 1)

        # Even after 2 outside holders become ready, advancing past 240s permanently blocks retry.
        self.empty_regions.clear()
        self.f.tick = 20 + gate.GATE_SECONDS
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.dispatches), 1)

    def test_independent_recovery_partial_wave_peer_exclusion_cancellation_and_abort(self):
        # Part A: direct recovery succeeds without any prior forward wave.
        self.live.targets["us-central1"] = self.f.targets["us-central1"]
        central_key = next(k for k, m in self.live.members.items() if m.region == "us-central1")
        self.live.members[central_key] = replace(
            self.live.members[central_key], template=self.f.targets["us-central1"]
        )
        self.f.images[central_key] = signed.INCOMING
        self.sync_documents()
        direct = self.interlock.run_recovery("us-central1")
        self.assertIsInstance(direct, interlock.ConfirmedAction)
        self.assertEqual(direct.ordinal, 1)
        self.assertTrue(self.interlock.recovered)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()

        # Part B: partial Wave 2 -> recovery verifies interrupted hold at cancellation and excludes peer.
        self.reset()
        self.interlock.run_forward(CENTRAL)
        self.backend.auto_settle = False
        wave_sub = self.interlock.submit_forward(WAVE)
        region, peer = WAVE_REGIONS
        self.settle_scope(self.backend.dispatches[-1], regions_to_settle=(region,))
        self.f.wall += 1

        # Withholding West leaves only Central (peer us-east4 is excluded) -> refused with 0 dispatches.
        self.empty_regions.add(signed.WEST)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_recovery(region)
        self.assertTrue(self.interlock.recovered)
        self.assertEqual(len(self.backend.dispatches), 2)
        self.assertEqual(self.backend.live_checks[-1].boundary, "cancellation")
        self.assertEqual(self.backend.live_checks[-1].hold_receipt_sha256, wave_sub.hold_receipt_sha256)
        self.assertEqual(self.backend.hold_requests[-1].predecessor.interrupted_hold_sha256, wave_sub.hold_receipt_sha256)

        # Cannot silently switch to a different recovery region after clean refusal.
        with self.assertRaises(proof.Refused):
            self.interlock.submit_recovery("us-central1")
        self.assertFalse(self.interlock.poisoned)

        # With Central + West ready, recovery verifies previous refused hold still active and completes.
        prev_rec_hold = self.interlock.active_holds[-1]
        self.empty_regions.clear()
        self.backend.auto_settle = True
        confirmed = self.interlock.run_recovery(region)
        self.assertIsInstance(confirmed, interlock.ConfirmedAction)
        self.assertEqual(self.backend.reserve_calls[-1].replacing, frozenset({peer}))
        self.assertEqual(
            self.backend.hold_requests[-1].predecessor.interrupted_hold_sha256,
            prev_rec_hold.receipt_sha256,
        )
        self.assertIn(self.interlock.active_holds[1].decision_id, self.backend.active_holds)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()

        # Part E: recovery after clean forward refusal requires previous hold still active at cancellation.
        self.reset()
        self.interlock.run_forward(CENTRAL)
        self.empty_regions.add(signed.WEST)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertFalse(self.interlock.poisoned)
        self.empty_regions.clear()
        self.backend.live_mutator = lambda p, r, s: ({**p, "state": "released"}, s)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_recovery("us-central1")
        self.assertTrue(self.interlock.poisoned)

        # Part C: explicit confirm_cancellation verifies hold live at cancellation and blocks forward.
        self.reset()
        self.backend.auto_settle = False
        sub = self.interlock.submit_forward(CENTRAL)
        live_cancel = self.interlock.confirm_cancellation()
        self.assertEqual(live_cancel.boundary, "cancellation")
        self.assertEqual(live_cancel.hold_receipt_sha256, sub.hold_receipt_sha256)
        self.assertTrue(self.interlock.recovered)
        self.assertFalse(self.interlock.poisoned)
        self.assertIn(live_cancel.decision_id, self.backend.active_holds)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)

        # Failed cancellation live check poisons.
        self.backend.live_mutator = lambda p, r, s: ({**p, "state": "released"}, s)
        with self.assertRaises(proof.Refused):
            self.interlock.confirm_cancellation()
        self.assertTrue(self.interlock.poisoned)

        # Part D: abort before hold, at preflight, and during settlement all poison with holds retained.
        self.reset()
        self.backend.aborted = True
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

        self.reset()
        self.backend.mode = "abort at preflight"
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)
        self.assertEqual(len(self.interlock.active_holds), 1)

        self.reset()
        self.backend.auto_settle = False
        self.interlock.submit_forward(CENTRAL)
        self.backend.aborted = True
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion()
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.interlock.active_holds), 1)

    def test_signed_hold_receipt_mismatches_refused(self):
        cases = [
            ("wrong_signer", lambda p, r, s: (p, self.backend.wrong_signer)),
            ("audit_signer_used", lambda p, r, s: (p, self.backend.audit_signer)),
            ("wrong_schema", lambda p, r, s: ({**p, "schema": "tr.other/1"}, s)),
            ("wrong_action", lambda p, r, s: ({**p, "action": "allow"}, s)),
            ("not_durable", lambda p, r, s: ({**p, "durable": False}, s)),
            ("not_until_reconciled", lambda p, r, s: ({**p, "until_reconciled": False}, s)),
            ("successor_not_held", lambda p, r, s: ({**p, "successor_boots_held": False}, s)),
            ("pending_permits_not_drained", lambda p, r, s: ({**p, "pending_permits_drained": False}, s)),
            ("wrong_challenge", lambda p, r, s: ({**p, "challenge": "0" * 64}, s)),
            ("wrong_authority_digest", lambda p, r, s: ({**p, "authority_key_sha256": "0" * 64}, s)),
            ("non_advancing_generation", lambda p, r, s: ({**p, "generation": r.predecessor.generation}, s)),
            ("generation_above_2_53", lambda p, r, s: ({**p, "generation": hold_mod.MAX_GENERATION + 1}, s)),
            ("stale_issued_at", lambda p, r, s: ({**p, "issued_at": int(self.f.wall) - hold_mod.MAX_HOLD_CLOCK_SKEW_SECONDS - 1}, s)),
            ("future_issued_at", lambda p, r, s: ({**p, "issued_at": int(self.f.wall) + hold_mod.MAX_HOLD_CLOCK_SKEW_SECONDS + 1}, s)),
            ("wrong_run", lambda p, r, s: ({**p, "run": r.run + 1}, s)),
            ("wrong_attempt", lambda p, r, s: ({**p, "attempt": r.attempt + 1}, s)),
            ("wrong_source", lambda p, r, s: ({**p, "source": "f" * 40}, s)),
            ("wrong_reservation", lambda p, r, s: ({**p, "reservation_sha256": "f" * 64}, s)),
            ("wrong_ordinal", lambda p, r, s: ({**p, "ordinal": r.ordinal + 1}, s)),
            ("wrong_action_name", lambda p, r, s: ({**p, "action_name": WAVE}, s)),
            ("wrong_plan_sha", lambda p, r, s: ({**p, "plan_sha256": "f" * 64}, s)),
            ("wrong_transition_sha", lambda p, r, s: ({**p, "transition_sha256": "f" * 64}, s)),
            ("wrong_floor_sha", lambda p, r, s: ({**p, "floor_sha256": "f" * 64}, s)),
            ("wrong_predecessor_hold", lambda p, r, s: ({**p, "predecessor": {**p["predecessor"], "hold_sha256": "f" * 64}}, s)),
            ("wrong_affected_regions", lambda p, r, s: ({**p, "affected_regions": list(WAVE_REGIONS)}, s)),
            ("wrong_outgoing_boot", lambda p, r, s: ({**p, "outgoing": [{**p["outgoing"][0], "boot_id": "f" * 32}]}, s)),
            ("wrong_outgoing_digest", lambda p, r, s: ({**p, "outgoing": [{**p["outgoing"][0], "image_digest": signed.INCOMING}]}, s)),
            ("empty_outgoing", lambda p, r, s: ({**p, "outgoing": []}, s)),
        ]
        for label, mutator in cases:
            with self.subTest(case=label):
                self.reset()
                self.backend.hold_mutator = mutator
                with self.assertRaises(proof.Refused):
                    self.interlock.submit_forward(CENTRAL)
                self.assertTrue(self.interlock.poisoned)
                self.assertEqual(len(self.backend.dispatches), 0)

        for mode in ("bad hold signature", "nominal hold ack"):
            with self.subTest(mode=mode):
                self.reset()
                self.backend.mode = mode
                with self.assertRaises(proof.Refused):
                    self.interlock.submit_forward(CENTRAL)
                self.assertTrue(self.interlock.poisoned)
                self.assertEqual(len(self.backend.dispatches), 0)

    def test_live_hold_receipt_mismatches_at_preflight_and_completion(self):
        live_cases = [
            ("wrong_signer", lambda p, r, s: (p, self.backend.wrong_signer)),
            ("wrong_schema", lambda p, r, s: ({**p, "schema": "tr.other/1"}, s)),
            ("wrong_decision", lambda p, r, s: ({**p, "decision_id": "other-decision"}, s)),
            ("wrong_hold_digest", lambda p, r, s: ({**p, "hold_receipt_sha256": "0" * 64}, s)),
            ("wrong_generation", lambda p, r, s: ({**p, "generation": r.generation + 1}, s)),
            ("generation_above_2_53", lambda p, r, s: ({**p, "generation": hold_mod.MAX_GENERATION + 1}, s)),
            ("inactive_state", lambda p, r, s: ({**p, "state": "released"}, s)),
            ("not_refusing", lambda p, r, s: ({**p, "refusing_to_issue": False}, s)),
            ("wrong_boundary", lambda p, r, s: ({**p, "boundary": "completion"}, s)),
            ("wrong_challenge", lambda p, r, s: ({**p, "challenge": "0" * 64}, s)),
            ("predates_hold", lambda p, r, s: ({**p, "issued_at": int(self.f.wall) - 1}, s)),
            ("stale_time", lambda p, r, s: ({**p, "issued_at": int(self.f.wall) - hold_mod.MAX_HOLD_CLOCK_SKEW_SECONDS - 1}, s)),
        ]
        for label, mutator in live_cases:
            with self.subTest(preflight_case=label):
                self.reset()
                self.backend.live_mutator = mutator
                with self.assertRaises(action.Uncertain):
                    self.interlock.submit_forward(CENTRAL)
                self.assertTrue(self.interlock.poisoned)
                self.assertEqual(len(self.backend.dispatches), 0)

        for mode in ("bad live signature", "nominal live ack", "lost live hold"):
            with self.subTest(preflight_mode=mode):
                self.reset()
                self.backend.mode = mode
                with self.assertRaises(action.Uncertain):
                    self.interlock.submit_forward(CENTRAL)
                self.assertTrue(self.interlock.poisoned)
                self.assertEqual(len(self.backend.dispatches), 0)

        # Completion live check mismatch poisons and raises Uncertain.
        self.reset()
        self.backend.auto_settle = False
        self.interlock.submit_forward(CENTRAL)
        self.settle_scope(self.backend.dispatches[-1])
        self.backend.live_mutator = lambda p, r, s: ({**p, "state": "cleared"}, s)
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion()
        self.assertTrue(self.interlock.poisoned)

    def test_wrong_boot_and_changed_boot_between_checks(self):
        # Outgoing VM changes boot_id between pre-hold (round 1) and post-hold proof (round 2).
        self.round_overrides[(2, "us-central1")] = {"boot_id": "a" * 32}
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Outgoing VM changes boot_id between post-hold proof (round 2) and preflight recheck (round 3).
        self.reset()
        self.round_overrides[(3, "us-central1")] = {"boot_id": "b" * 32}
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Outside VM changes boot_id between post-hold proof (round 2) and preflight recheck (round 3).
        self.reset()
        self.round_overrides[(3, signed.WEST)] = {"boot_id": "c" * 32}
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Zero boot_id is refused in pre-hold observation.
        self.reset()
        self.region_overrides["us-central1"] = {"boot_id": "0" * 32}
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Duplicate boot_id across two VMs in pre-hold observation is refused.
        self.reset()
        central_key = next(k for k, m in self.live.members.items() if m.region == "us-central1")
        west_key = next(k for k, m in self.live.members.items() if m.region == signed.WEST)
        self.boot_ids[west_key] = self.boot_ids[central_key]
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

    def test_compatibility_floor_trust_disagreement_expiry_and_no_epoch_loss(self):
        # Trust-host disagreement stops start before hold.
        other = self.f.list_bytes(issued=-10)
        self.f.pairs[gate.release.TRUST_HOSTS[1], 1] = self.f.signed(other)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertEqual(len(self.backend.hold_requests), 0)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Custody list expiry after pin poisons with zero setter calls.
        self.reset()
        self.backend.mode = "expired after pin"
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Epoch loss on an outside-only VM between pre-hold (round 1) and post-hold (round 2) refused.
        self.reset()
        dropped = sorted(self.all_epochs)[0]
        for r in gate.REGIONS:
            if r != signed.WEST:
                self.round_overrides[(1, r)] = {"drop_epoch": dropped}
            self.round_overrides[(2, r)] = {"drop_epoch": dropped}
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Live VM presenting a digest outside the compatibility floor / template binding refused.
        self.reset()
        unknown_digest = "sha256:" + "9" * 64
        self.f.raw = self.f.list_bytes(
            images=[self.f.fixture.digest, signed.INCOMING, signed.RESTORE, signed.THIRD, unknown_digest]
        )
        self.allow_trust_reads(120)
        self.region_overrides[signed.WEST] = {"image": unknown_digest}
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Epoch loss between post-hold (round 2) and preflight recheck (round 3) refused and poisoned.
        self.reset()
        for r in gate.REGIONS:
            self.round_overrides[(3, r)] = {"drop_epoch": dropped}
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Failed partial observation during post-hold proof poisons (never treated as clean retry).
        self.reset()
        self.round_overrides[(2, WAVE_REGIONS[1])] = {"skip": True}
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Epoch newly observed during a cleanly refused post-hold proof cannot disappear on retry.
        self.reset()
        epochs_list = sorted(self.all_epochs)
        extra_epoch = epochs_list[2]
        self.plan = self.make_plan(initial_epochs=frozenset(epochs_list[:2]))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.interlock = self.make_protected_interlock(root=root)
        # Wave 1 (rounds 1..3) and Wave 2 attempt 1 pre-hold (round 4) omit extra_epoch.
        for rnd in (1, 2, 3, 4):
            for r in gate.REGIONS:
                self.round_overrides[(rnd, r)] = {"drop_epoch": extra_epoch}
        self.interlock.run_forward(CENTRAL)
        # Wave 2 attempt 1 post-hold (round 5) observes extra_epoch but cleanly refuses (West empty).
        self.empty_regions.add(signed.WEST)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertFalse(self.interlock.poisoned)
        # Wave 2 attempt 2 retry (round 6) drops extra_epoch -> refused and poisoned.
        self.empty_regions.clear()
        for r in gate.REGIONS:
            self.round_overrides[(6, r)] = {"drop_epoch": extra_epoch}
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 1)

        # Epoch observed during waves cannot be forgotten at finalization.
        self.reset()
        epochs_list = sorted(self.all_epochs)
        self.plan = self.make_plan(initial_epochs=frozenset(epochs_list[:2]))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.interlock = self.make_protected_interlock(root=root)
        self.interlock.run_forward(CENTRAL)
        self.interlock.run_forward(WAVE)
        self.interlock.run_forward(WEST_STEP)
        # Drop the 3rd epoch on all incoming VMs during finalization.
        self.allow_sleep = True
        self.sleep_step = gate.GATE_SECONDS
        for r in gate.REGIONS:
            self.region_overrides[r] = {"drop_epoch": epochs_list[2]}
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()
        self.assertEqual(len(self.backend.narrows), 0)

    def test_replay_protection_and_poison_on_ambiguity(self):
        # Replayed hold decision_id across Wave 2 refused and poisons.
        self.interlock.run_forward(CENTRAL)
        first_decision = self.interlock.active_holds[0].decision_id
        self.backend.hold_mutator = lambda p, r, s: ({**p, "decision_id": first_decision}, s)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 1)

        # Replayed live hold receipt across waves refused and poisons.
        self.reset()
        saved_live = []

        def replay_on_wave_two(req, deadline):
            if len(saved_live) >= 2:
                return saved_live[0]
            self.backend.live_hook = None
            rec = self.backend.check_boot_hold(req, deadline)
            self.backend.live_hook = replay_on_wave_two
            saved_live.append(rec)
            return rec

        self.backend.live_hook = replay_on_wave_two
        self.interlock.run_forward(CENTRAL)
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(WAVE)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 1)

        # Ambiguous hold, dispatch, preflight, and audit responses all poison permanently.
        for mode, exc_type in (
            ("lost hold response", proof.Refused),
            ("early dispatch", action.Uncertain),
            ("missing preflight", action.Uncertain),
            ("lost dispatch ack", action.Uncertain),
            ("lost audit receipt", action.Uncertain),
            ("legacy audit domain", action.Uncertain),
            ("wrong audit signer", action.Uncertain),
            ("altered audit bytes", action.Uncertain),
        ):
            with self.subTest(ambiguity=mode):
                self.reset()
                self.backend.mode = mode
                with self.assertRaises(exc_type):
                    self.interlock.submit_forward(CENTRAL)
                self.assertTrue(self.interlock.poisoned)
                with self.assertRaises(proof.Refused):
                    self.interlock.submit_forward(CENTRAL)

        # Off-thread preflight poisons with 0 dispatches.
        self.reset()

        def off_thread_preflight(scope, preflight, deadline):
            err = []
            t = threading.Thread(target=lambda: err.append(self._call_capture(preflight)))
            t.start()
            t.join(timeout=3)
            raise err[0]

        self.backend.preflight_hook = off_thread_preflight
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 0)

    def _call_capture(self, fn):
        try:
            fn()
            return None
        except BaseException as exc:
            return exc

    def test_operator_drain_preservation_and_zero_metadata_requests_even_on_refusal(self):
        self.reset(backend_cls=MetadataGuardedProtectedBackend)
        central_key = next(k for k, m in self.live.members.items() if m.region == "us-central1")
        west_key = next(k for k, m in self.live.members.items() if m.region == signed.WEST)
        europe_key = next(k for k, m in self.live.members.items() if m.region == WAVE_REGIONS[0])
        east_key = next(k for k, m in self.live.members.items() if m.region == WAVE_REGIONS[1])

        # Pre-existing operator drains on outgoing Central and nonparticipant West; None on Wave peers.
        self.live.members[central_key] = replace(self.live.members[central_key], drain="operator:maint")
        self.live.members[west_key] = replace(self.live.members[west_key], drain="")
        self.sync_documents()

        # First force a refusal (only 1 outside holder): zero metadata requests, drains untouched.
        self.empty_regions.update({WAVE_REGIONS[0], WAVE_REGIONS[1]})
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertFalse(self.interlock.poisoned)
        self.assertEqual(self.live.members[central_key].drain, "operator:maint")
        self.assertEqual(self.live.members[west_key].drain, "")
        self.assertIsNone(self.live.members[europe_key].drain)
        self.assertIsNone(self.live.members[east_key].drain)
        self.assertEqual(len(self.backend.dispatches), 0)

        # Now run Wave 1 cleanly: operator drains preserved, un-drained VMs never synthesized.
        self.empty_regions.clear()
        self.interlock.run_forward(CENTRAL)
        self.assertEqual(self.live.members[west_key].drain, "")
        self.assertIsNone(self.live.members[europe_key].drain)
        self.assertIsNone(self.live.members[east_key].drain)
        self.assertEqual(len(self.backend.dispatches), 1)

        # Altering/clearing an operator drain mid-action is detected and refused with 0 dispatches.
        def clear_operator_drain_after_hold(req, deadline):
            self.backend.hold_hook = None
            rec = self.backend.request_boot_hold(req, deadline)
            self.live.members[west_key] = replace(self.live.members[west_key], drain=None)
            return rec

        self.backend.hold_hook = clear_operator_drain_after_hold
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.backend.dispatches), 1)


if __name__ == "__main__":
    unittest.main()
