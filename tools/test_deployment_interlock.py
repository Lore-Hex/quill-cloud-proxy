"""End-to-end signed tests for the synchronous release-wide deployment interlock."""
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
from tools import replacement_journal as journal
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof
from tools import test_replacement_admission as signed
from tools import test_replacement_metadata as fake
from tools.test_release_possession import member


CENTRAL = final.FORWARD[0]
WAVE = final.FORWARD[1]
WEST_STEP = final.FORWARD[2]
WAVE_REGIONS = gate.ACTIONS[WAVE]


class SyntheticBackend:
    """Simulated authenticated host adapter with persistent VM drains and history."""

    def __init__(self, harness):
        self.h = harness
        self.reserved_plan = None
        self.aborted = False
        self.fenced_ok = True
        self.final_reserved_ok = True
        self.retain_final_ok = True
        self.mode = ""
        self.preflight_hook = None
        self.control_hook = None
        self.dispatch_hook = None
        self.narrow_hook = None
        self.reserve_calls = []
        self.dispatches = []
        self.narrows = []
        self.drain_posts = []
        self.pinned_prefixes = []
        self.audit_receipts = []
        self.final_coverages = []
        self.deletions = []
        self.template_changes = []
        self.op_seq = 0
        self.auto_settle = True
        self.settle_delay_polls = 0
        self.pending_settlement = None
        self.after_pin = False
        self.audit_signer = Ed25519PrivateKey.generate()
        self.wrong_signer = Ed25519PrivateKey.generate()

    def _next_op(self, prefix):
        self.op_seq += 1
        return f"{prefix}-{self.op_seq}"

    def metadata_request(self, method, path, body, seconds, limit):
        name, _, request_id = path.partition("/setMetadata?requestId=")
        vm = self.h.routes[name.split("?")[0]]
        live_vm = self.h.live.members[vm.key]
        marker = live_vm.drain
        items = [fake.ATTR, fake.EMPTY]
        if marker is not None:
            items.append({"key": gate.DRAIN, "value": marker})
        zone = metadata._zone(vm)
        if method == "GET":
            fp = "YWJj" if marker is None else "ZGVm"
            return fake.response(
                200,
                dict(
                    name=vm.vm.name,
                    id=vm.vm.instance_id,
                    zone=fake.ORIGIN + zone,
                    metadata=dict(items=items, fingerprint=fp),
                ),
            )
        self.drain_posts.append(vm.key)
        self.h.assertEqual(method, "POST")
        self.h.assertEqual(json.loads(body), dict(fingerprint="YWJj", items=items + [fake.MARK]))
        # Persistent drain remains set even on timeout or later refusal.
        self.h.live.members[vm.key] = replace(live_vm, drain=fake.OWNER)
        if self.mode == "lost metadata":
            raise TimeoutError("simulated timeout")
        return fake.response(200, fake.operation(zone, vm.vm.name, vm.vm.instance_id, request_id))

    def fence_identity(self, attempt, seconds):
        if self.mode == "no fence":
            return False
        return self.fenced_ok

    def reserve_action(self, expected, deadline):
        self.reserve_calls.append(expected)
        if self.mode == "reserve fail":
            return False
        self.reserved_plan = expected
        self.after_pin = False
        return True

    def read_reserved(self, deadline):
        if self.mode == "abort reserved" or (self.mode == "changed plan after pin" and self.after_pin):
            return replace(self.reserved_plan, replacing=frozenset({signed.WEST}))
        if self.mode == "lost reservation" and self.after_pin:
            return None
        return self.reserved_plan

    def check_control(self, scope, deadline):
        if self.control_hook is not None:
            return self.control_hook(scope, deadline)
        return not self.aborted

    def retain_audit_prefix(self, decision, digest, prefix, deadline):
        self.pinned_prefixes.append((decision, digest, prefix))
        self.after_pin = True
        if self.mode == "wrong pin":
            return "0" * 64
        if self.mode == "drift after pin":
            self.h.live.members.pop(next(iter(self.h.live.members)))
        if self.mode == "expired after pin":
            self.h.f.wall = decision.expires_at
        if self.mode == "clock reversal after pin":
            self.h.f.wall -= 1
        if self.mode == "late after pin":
            self.h.f.tick = decision.deadline
        return prefix

    def dispatch_replacement(self, scope, preflight, deadline):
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
        if self.mode == "lost dispatch ack":
            raise TimeoutError("simulated timeout")
        if self.mode == "invalid dispatch ack":
            return 1
        if self.mode == "late dispatch ack":
            self.h.f.tick = deadline
        if self.auto_settle:
            if self.settle_delay_polls > 0:
                self.pending_settlement = (scope, self.settle_delay_polls)
                self.h.mark_recreating(scope)
            else:
                self.h.settle_scope(scope)
        return True

    def fetch_audit_receipt(self, submitted, raw_audit, deadline):
        if self.mode == "lost audit receipt":
            raise TimeoutError("simulated timeout")
        signer = self.wrong_signer if self.mode == "wrong audit signer" else self.audit_signer
        payload = raw_audit + b"x" if self.mode == "altered audit bytes" else raw_audit
        digest = "0" * 64 if self.mode == "wrong audit digest" else submitted.audit_sha256
        sig = signer.sign(journal.DOMAIN + payload)
        receipt = interlock.AuditReceipt(raw=payload, signature=sig, sha256=digest)
        self.audit_receipts.append(receipt)
        return receipt

    def read_deletions(self, since_wall, zones, deadline):
        return tuple(self.deletions)

    def read_template_changes(self, since_wall, regions, deadline):
        return tuple(self.template_changes)

    def check_final_reservation(self, plan, deadline):
        return self.final_reserved_ok and not self.aborted

    def retain_final_coverage(self, coverage, deadline):
        self.final_coverages.append(coverage)
        return self.retain_final_ok

    def narrow_custody_list(self, scope, preflight, deadline):
        if self.narrow_hook is not None:
            return self.narrow_hook(scope, preflight, deadline)
        preflight()
        self.narrows.append(scope)
        if self.mode == "lost narrow ack":
            raise TimeoutError("simulated timeout")
        return True


class DeploymentInterlockTests(unittest.TestCase):
    def setUp(self):
        self.f = signed.RequiredList()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.allow_sleep = False
        clock = admission.time
        clock.time_ns = lambda: self.f.wall * 10**9
        clock.sleep = self._sleep
        for module in (action, journal, metadata, drain, final, gate, gate.release, interlock):
            self.enterContext(patch.object(module, "time", clock))
        old = self.enterContext(patch.object(proof, "with_proof", side_effect=AssertionError("second proof")))
        self.addCleanup(old.assert_not_called)
        self.f.inventory.side_effect = self._inventory
        self.all_epochs = frozenset(p["epoch_id"] for p in self.f.fixture.obj["proofs"])
        self.reset()

    def reset(self):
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
        self.f.raw = self.f.list_bytes()
        self.allow_trust_reads(40)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.backend = SyntheticBackend(self)
        self.next_vm_num = 10
        self.live = signed.fleet(*self.f.vms, targets=dict(self.f.names))
        self.routes = {}
        self._sync_routes()
        self.plan = self.make_plan(initial_epochs=self.all_epochs)
        self.interlock = self.make_interlock()
        self.record_round(1, draining_regions=("us-central1",))

    def _sleep(self, seconds):
        if not self.allow_sleep:
            self.fail("unexpected retry")
        self.f.tick += seconds if self.sleep_step is None else self.sleep_step

    def _sync_routes(self):
        self.routes = {metadata._instance(m): m for m in self.live.members.values()}

    def allow_trust_reads(self, count=40, raw=None):
        payload = self.f.raw if raw is None else raw
        for host in gate.release.TRUST_HOSTS:
            for n in range(1, count + 1):
                self.f.pairs[host, n] = self.f.signed(payload)

    def make_plan(self, *, initial_epochs=None, extra_templates=None, attempt=1, reservation_sha256="b" * 64):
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

    def make_interlock(self, *, plan=None, root=None, settlement_seconds=interlock.DEFAULT_SETTLEMENT_SECONDS):
        return interlock.DeploymentInterlock(
            plan or self.plan,
            root or self.root,
            self.backend,
            audit_signer=self.backend.audit_signer.public_key(),
            settlement_seconds=settlement_seconds,
            poll_seconds=5,
        )

    def _inventory(self, *, strict):
        self.assertIs(strict, True)
        if self.backend.pending_settlement is not None:
            scope, remaining = self.backend.pending_settlement
            if remaining <= 1:
                self.backend.pending_settlement = None
                self.settle_scope(scope)
            else:
                self.backend.pending_settlement = (scope, remaining - 1)
        if self.inventory_hook is not None:
            return self.inventory_hook(deepcopy(self.live))
        return deepcopy(self.live)

    def record_round(
        self,
        number,
        *,
        draining_regions=(),
        empty_regions=(),
        skip_regions=(),
        overrides=None,
    ):
        overrides = overrides or {}
        for m in self.live.members.values():
            if m.region in skip_regions:
                continue
            ov = overrides.get(m.region, {})
            is_draining = ov.get("draining", int(m.drain is not None or m.region in draining_regions))
            is_empty = ov.get("empty", m.region in empty_regions)
            image = ov.get("image")
            identity = ov.get("identity")
            if is_empty and m.vm.ip not in self.f.documents:
                self.f.record(m, draining=is_draining, empty=False, number=number, image=image, identity=identity)
            self.f.record(m, draining=is_draining, empty=is_empty, number=number, image=image, identity=identity)

    def apply_targets_only(self, scope):
        for region, template in scope.region_targets:
            self.live.targets[region] = template

    def mark_recreating(self, scope):
        targets = dict(scope.region_targets)
        for region, template in targets.items():
            self.live.targets[region] = template
            self.live.stable[region] = False
        outgoing_keys = {f"{z}/{i}" for z, _, i in scope.outgoing}
        for key in outgoing_keys:
            if key in self.live.members:
                self.live.members[key] = replace(self.live.members[key], action="RECREATING")

    def settle_scope(
        self,
        scope,
        *,
        regions_to_settle=None,
        drop_replacement=False,
        drop_one=False,
        record_history=True,
    ):
        targets = dict(scope.region_targets)
        active = set(targets) if regions_to_settle is None else set(regions_to_settle)
        outgoing_map = {f"{z}/{i}": (z, n, i) for z, n, i in scope.outgoing}
        now_wall = self.f.wall

        for region in sorted(active):
            template = targets[region]
            self.live.targets[region] = template
            self.live.stable[region] = True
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
        dropped = False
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
                skip = drop_replacement or (drop_one and not dropped)
                if skip:
                    dropped = True
                else:
                    self.next_vm_num += 1
                    replacement = member(self.next_vm_num, m.region, targets[m.region])
                    image = (
                        signed.INCOMING
                        if targets[m.region] == self.f.targets[m.region]
                        else (signed.RESTORE if m.region == signed.WEST else self.f.fixture.digest)
                    )
                    self.f.images[replacement.key] = image
                    new_members[replacement.key] = replacement
            else:
                new_members[key] = m

        self.live = gate.Fleet(new_members, dict(self.live.targets), dict(self.live.stable))
        self._sync_routes()

    def run_all_three_waves(self):
        c1 = self.interlock.run_forward(CENTRAL)
        self.record_round(2, draining_regions=WAVE_REGIONS)
        c2 = self.interlock.run_forward(WAVE)
        self.record_round(3, draining_regions=(signed.WEST,))
        c3 = self.interlock.run_forward(WEST_STEP)
        return c1, c2, c3

    def test_full_three_wave_rollout_and_final_narrowing(self):
        # Test full union: initial_epochs holds 2 epochs; Wave 2 proves the 3rd.
        epochs_list = sorted(self.all_epochs)
        self.plan = self.make_plan(initial_epochs=frozenset(epochs_list[:2]))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.interlock = self.make_interlock(root=root)

        c1, c2, c3 = self.run_all_three_waves()
        self.record_round(4)
        result = self.interlock.finalize()

        self.assertEqual(self.interlock.completed_forward_steps, final.FORWARD)
        self.assertTrue(self.interlock.finalized)
        self.assertFalse(self.interlock.poisoned)
        self.assertFalse(self.interlock.recovered)
        self.assertEqual(len(self.backend.dispatches), 3)
        self.assertEqual(len(self.backend.narrows), 1)
        # Joint wave uses one nonce and the union of both regions.
        wave_scope = self.backend.dispatches[1]
        self.assertEqual(wave_scope.action, WAVE)
        self.assertEqual({r for r, _ in wave_scope.region_targets}, set(WAVE_REGIONS))
        self.assertEqual(len(wave_scope.outgoing), 2)
        self.assertEqual(len(set(self.f.challenges)), 4)
        self.assertEqual(set(result.epochs), self.all_epochs)
        self.assertEqual(result.holder_count, 4)
        self.assertEqual(self.backend.narrows[0].incoming, signed.INCOMING)
        self.assertNotIn(signed.INCOMING, repr(c1))
        self.assertNotIn(signed.INCOMING, repr(c2))
        self.assertNotIn(signed.INCOMING, repr(c3))
        self.assertNotIn(signed.INCOMING, repr(result))
        # No duplicate finalization or duplicate forward wave after completion.
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertEqual(len(self.backend.narrows), 1)

    def test_one_holder_refusal_stops_dispatch_and_two_holders_permit_only_fresh_complete_round(self):
        self.interlock.run_forward(CENTRAL)
        # Start Wave 2 at tick=10 with only Central (1 outside holder) holding epochs.
        self.f.tick = 10
        self.record_round(2, draining_regions=WAVE_REGIONS, empty_regions=(signed.WEST,))
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)

        self.assertEqual(len(self.backend.dispatches), 1)
        self.assertFalse(self.interlock.poisoned)
        self.assertFalse(self.interlock.has_inflight)
        # Persistent drains remain set on both wave VMs; never cleared.
        wave_vms = [m for m in self.live.members.values() if m.region in WAVE_REGIONS]
        self.assertEqual(len(wave_vms), 2)
        self.assertTrue(all(m.drain == fake.OWNER for m in wave_vms))
        # Slot 2 was consumed and recorded both drains cleanly.
        slot2 = (self.root / "slot-002/action/events").read_bytes()
        self.assertEqual(slot2.count(b'"seen"'), 2)
        self.assertNotIn(b'"submitted"', slot2)
        # Cannot skip to West or finalize after refusal.
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WEST_STEP)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()

        # Now West has the epochs (2 outside holders) within the original 240s budget.
        # A fresh complete round consumes slot 3, keeps existing drains without
        # rewriting, does NOT renew the original deadline, and succeeds.
        self.f.tick = 100
        posts_before = len(self.backend.drain_posts)
        self.record_round(3, draining_regions=WAVE_REGIONS)
        submitted = self.interlock.submit_forward(WAVE)
        self.assertEqual(submitted.ordinal, 3)
        self.assertEqual(len(self.backend.drain_posts), posts_before)
        self.assertEqual(self.backend.pinned_prefixes[-1][0].deadline, 10 + gate.GATE_SECONDS)
        slot3 = (self.root / "slot-003/action/events").read_bytes()
        self.assertEqual(slot3.count(b'"kept"'), 2)
        self.assertIn(b'"submitted"', slot3)
        self.interlock.confirm_completion()

        self.record_round(4, draining_regions=(signed.WEST,))
        self.interlock.run_forward(WEST_STEP)
        self.record_round(5)
        finalized = self.interlock.finalize()
        self.assertEqual(set(finalized.epochs), self.all_epochs)
        self.assertEqual(len(set(self.f.challenges)), 5)

    def test_action_ordering_duplicate_calls_and_submitted_not_completed(self):
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WEST_STEP)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()
        with self.assertRaises(proof.Refused):
            self.interlock.confirm_completion()

        self.backend.auto_settle = False
        submitted = self.interlock.submit_forward(CENTRAL)
        self.assertEqual(submitted.ordinal, 1)
        self.assertTrue(self.interlock.has_inflight)
        self.assertEqual(self.interlock.completed_forward_steps, ())

        # Submitted is NOT confirmed completed: cannot advance, repeat, or narrow.
        for call in (
            lambda: self.interlock.submit_forward(CENTRAL),
            lambda: self.interlock.submit_forward(WAVE),
            lambda: self.interlock.submit_forward(WEST_STEP),
            lambda: self.interlock.finalize(),
        ):
            with self.assertRaises(proof.Refused):
                call()

        self.settle_scope(self.backend.dispatches[-1])
        confirmed = self.interlock.confirm_completion()
        self.assertEqual(confirmed.ordinal, 1)
        self.assertFalse(self.interlock.has_inflight)
        self.assertEqual(self.interlock.completed_forward_steps, (CENTRAL,))
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)

    def test_concurrent_callers_serialized_and_rejected(self):
        entered = threading.Event()
        release_thread = threading.Event()
        results = {}

        def pause(scope, deadline):
            if not entered.is_set():
                entered.set()
                release_thread.wait(timeout=3)
            return True

        self.backend.control_hook = pause

        def run_primary():
            results["primary"] = self.interlock.submit_forward(CENTRAL)

        primary = threading.Thread(target=run_primary)
        primary.start()
        self.assertTrue(entered.wait(timeout=3))

        for label, fn in (
            ("dup", lambda: self.interlock.submit_forward(CENTRAL)),
            ("early_wave", lambda: self.interlock.submit_forward(WAVE)),
            ("early_final", lambda: self.interlock.finalize()),
            ("concurrent_recovery", lambda: self.interlock.submit_recovery("us-central1")),
        ):
            with self.assertRaisesRegex(proof.Refused, "concurrent interlock call"):
                fn()

        release_thread.set()
        primary.join(timeout=5)
        self.assertFalse(primary.is_alive())
        self.assertIsInstance(results.get("primary"), interlock.SubmittedAction)
        self.assertEqual(len(self.backend.dispatches), 1)

    def test_peer_exclusion_and_missing_peer_refused(self):
        self.interlock.run_forward(CENTRAL)
        # Missing one peer answer stops the joint wave even with 2 outside holders.
        self.record_round(2, draining_regions=WAVE_REGIONS, skip_regions=(WAVE_REGIONS[1],))
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.dispatches), 1)

        # Submit Wave 2 without settling peer us-east4; only europe-west4 settles.
        self.backend.auto_settle = False
        self.record_round(3, draining_regions=WAVE_REGIONS)
        self.interlock.submit_forward(WAVE)
        region, peer = WAVE_REGIONS
        self.settle_scope(self.backend.dispatches[-1], regions_to_settle=(region,))
        # Advance wall time after Wave 2's partial settlement so recovery starts later.
        self.f.wall += 1

        # Recover europe-west4: peer us-east4 is automatically excluded from outside
        # credit. Withholding West leaves only Central (1 outside holder) -> refused.
        self.record_round(4, draining_regions=(region,), empty_regions=(signed.WEST,))
        with self.assertRaises(proof.Refused):
            self.interlock.submit_recovery(region)
        self.assertTrue(self.interlock.recovered)
        self.assertEqual(len(self.backend.dispatches), 2)

        # With both Central and West holding epochs, recovery succeeds with fresh
        # challenge over actual current cohort and peer excluded in reserved.replacing.
        self.backend.auto_settle = True
        self.record_round(5, draining_regions=(region,))
        confirmed = self.interlock.run_recovery(region)
        self.assertIsInstance(confirmed, interlock.ConfirmedAction)
        self.assertEqual(self.backend.reserve_calls[-1].replacing, frozenset({peer}))
        self.assertEqual(len(set(self.f.challenges)), 5)
        # Recovery permanently prevents forward continuation and finalization.
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WEST_STEP)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()
        self.assertEqual(self.backend.narrows, [])

    def test_recovery_bounds_noop_and_never_finalizes(self):
        self.interlock.run_forward(CENTRAL)
        # europe-west4 is already settled on its restoration template: same-target no-op.
        noop = self.interlock.run_recovery("europe-west4")
        self.assertIsInstance(noop, interlock.RecoveryNoOp)
        self.assertEqual(noop.region, "europe-west4")
        self.assertEqual(len(self.backend.dispatches), 1)
        self.assertEqual(len(self.f.challenges), 1)
        self.assertTrue(self.interlock.recovered)

        # Even a no-op recovery permanently blocks forward steps and finalization.
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()

        # Perform actual recovery of Central, then fill up to MAX_RECOVERIES.
        self.record_round(2, draining_regions=("us-central1",))
        rec = self.interlock.run_recovery("us-central1")
        self.assertIsInstance(rec, interlock.ConfirmedAction)
        self.assertEqual(rec.action, gate.PRIMARY_RECOVERY)
        self.assertIsInstance(self.interlock.run_recovery("us-east4"), interlock.RecoveryNoOp)
        # Central is now settled on its restoration template: repeating is a no-op.
        self.assertIsInstance(self.interlock.run_recovery("us-central1"), interlock.RecoveryNoOp)

        # 5th recovery exceeds MAX_RECOVERIES -> refused.
        with self.assertRaisesRegex(proof.Refused, "recovery bound reached"):
            self.interlock.run_recovery("europe-west4")

    def test_recovery_with_third_template_is_not_noop(self):
        # West's target equals restoration, but its live VM is on a third template:
        # recovery must run a real replacement round rather than returning no-op.
        self.record_round(1, draining_regions=(signed.WEST,))
        outcome = self.interlock.run_recovery(signed.WEST)
        self.assertIsInstance(outcome, interlock.ConfirmedAction)
        self.assertEqual(outcome.action, "recovery:" + signed.WEST)
        self.assertEqual(len(self.backend.dispatches), 1)

    def test_recovery_after_three_waves_blocks_finalization(self):
        self.run_all_three_waves()
        self.record_round(4, draining_regions=(signed.WEST,))
        rec = self.interlock.run_recovery(signed.WEST)
        self.assertIsInstance(rec, interlock.ConfirmedAction)
        self.record_round(5)
        with self.assertRaisesRegex(proof.Refused, "after recovery"):
            self.interlock.finalize()
        self.assertEqual(self.backend.narrows, [])

    def test_abort_fence_and_control_loss_poison_run(self):
        # Abort before dispatch poisons the run.
        self.backend.aborted = True
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(self.backend.dispatches, [])
        self.backend.aborted = False
        with self.assertRaisesRegex(proof.Refused, "poisoned"):
            self.interlock.submit_forward(CENTRAL)
        with self.assertRaisesRegex(proof.Refused, "poisoned"):
            self.interlock.submit_recovery("us-central1")

        # Lost VM identity fence poisons the run before any drain POST.
        self.reset()
        self.backend.mode = "no fence"
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(self.backend.drain_posts, [])

        # Abort inside dispatch right before preflight raises Uncertain and poisons.
        self.reset()
        self.backend.mode = "abort at preflight"
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(self.backend.dispatches, [])
        self.assertEqual(self.live.members[self.f.vms[0].key].drain, fake.OWNER)

    def test_abort_during_async_settlement_poisons_run(self):
        self.allow_sleep = True
        self.backend.settle_delay_polls = 2
        self.interlock.submit_forward(CENTRAL)
        self.backend.aborted = True
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion()
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(self.interlock.completed_forward_steps, ())

    def test_multi_poll_async_settlement_succeeds(self):
        self.allow_sleep = True
        self.backend.settle_delay_polls = 2
        self.interlock.submit_forward(CENTRAL)
        confirmed = self.interlock.confirm_completion()
        self.assertEqual(confirmed.action, CENTRAL)
        self.assertEqual(self.interlock.completed_forward_steps, (CENTRAL,))
        self.assertGreater(self.f.tick, 1)

    def test_early_dispatch_before_preflight_caught_and_poisoned(self):
        self.backend.mode = "early dispatch"
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(self.backend.dispatches, [])

    def test_drift_and_shrink_stockout_refused_and_poisoned(self):
        # Drift after pin before dispatch poisons with 0 dispatches.
        self.backend.mode = "drift after pin"
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(self.backend.dispatches, [])

        # Stockout during settlement (outgoing deleted, no replacement created).
        self.reset()
        self.backend.auto_settle = False
        self.interlock.submit_forward(CENTRAL)
        self.settle_scope(self.backend.dispatches[-1], drop_replacement=True)
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion(settlement_seconds=5, poll_seconds=5)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(self.interlock.completed_forward_steps, ())

        # Partial shrink during settlement (2 VMs in Central reduced to 1).
        self.reset()
        extra_central = member(9, "us-central1", self.f.names["us-central1"])
        self.f.vms.append(extra_central)
        self.f.images[extra_central.key] = self.f.fixture.digest
        self.live = signed.fleet(*self.f.vms, targets=dict(self.f.names))
        self._sync_routes()
        self.record_round(1, draining_regions=("us-central1",))
        self.backend.auto_settle = False
        self.interlock.submit_forward(CENTRAL)
        self.settle_scope(self.backend.dispatches[-1], drop_one=True)
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion()
        self.assertTrue(self.interlock.poisoned)

        # Nonparticipant drift during settlement poisons immediately.
        self.reset()
        self.backend.auto_settle = False
        self.interlock.submit_forward(CENTRAL)
        self.settle_scope(self.backend.dispatches[-1])
        west_vm = next(m for m in self.live.members.values() if m.region == signed.WEST)
        self.live.members[west_vm.key] = replace(west_vm, drain="unexpected")
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion()
        self.assertTrue(self.interlock.poisoned)

    def test_replay_non_reusable_slots_and_prior_success_not_permission(self):
        # Complete a full rollout cleanly.
        self.run_all_three_waves()
        self.record_round(4)
        self.interlock.finalize()

        # Re-creating a second interlock on the same slots_root is refused even
        # after a prior success; prior success never grants permission.
        with self.assertRaises(proof.Refused):
            self.make_interlock(root=self.root)

        # Replaying an earlier wave's signed answer on a later wave is refused.
        self.reset()
        self.interlock.run_forward(CENTRAL)
        self.record_round(2, draining_regions=WAVE_REGIONS)
        west_vm = next(m for m in self.live.members.values() if m.region == signed.WEST)
        self.f.proofs[west_vm.vm.ip, f"{2:064x}"] = self.f.proofs[west_vm.vm.ip, f"{1:064x}"]
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.dispatches), 1)

        # Replaying a wave challenge during finalization is refused.
        self.reset()
        self.run_all_three_waves()
        self.record_round(3)
        self.f.challenges.pop()  # Next challenge repeats wave 3's nonce.
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()
        self.assertEqual(self.backend.narrows, [])

    def test_broken_history_and_missed_recovery_poison_run(self):
        cases = (
            "missing_deletion",
            "early_deletion",
            "unapproved_deletion",
            "missed_recovery",
            "wrong_template_history",
            "nonparticipant_template_change",
        )
        for case in cases:
            with self.subTest(case=case):
                self.reset()
                self.backend.auto_settle = False
                self.interlock.submit_forward(CENTRAL)
                scope = self.backend.dispatches[-1]
                self.settle_scope(scope, record_history=(case != "missing_deletion"))
                if case == "missing_deletion":
                    self.backend.template_changes.append(
                        interlock.TemplateChangeRecord(
                            region="us-central1",
                            template=self.f.targets["us-central1"],
                            inserted_at=self.f.wall,
                            operation_id="tpl-only",
                        )
                    )
                elif case == "early_deletion":
                    rec = self.backend.deletions[-1]
                    self.backend.deletions[-1] = replace(rec, inserted_at=self.f.wall - 1)
                elif case == "unapproved_deletion":
                    east = next(m for m in self.live.members.values() if m.region == "us-east4")
                    self.backend.deletions.append(
                        interlock.DeletionRecord(
                            zone=east.vm.zone,
                            name=east.vm.name,
                            instance_id=east.vm.instance_id,
                            inserted_at=self.f.wall,
                            operation_id="del-extra",
                        )
                    )
                elif case == "missed_recovery":
                    # Two template changes in the affected region during one action.
                    self.backend.template_changes.append(
                        interlock.TemplateChangeRecord(
                            region="us-central1",
                            template=self.f.names["us-central1"],
                            inserted_at=self.f.wall,
                            operation_id="tpl-recovery",
                        )
                    )
                elif case == "wrong_template_history":
                    rec = self.backend.template_changes[-1]
                    self.backend.template_changes[-1] = replace(rec, template=self.f.names["us-central1"])
                elif case == "nonparticipant_template_change":
                    self.backend.template_changes.append(
                        interlock.TemplateChangeRecord(
                            region=signed.WEST,
                            template=self.f.targets[signed.WEST],
                            inserted_at=self.f.wall,
                            operation_id="tpl-west",
                        )
                    )

                with self.assertRaises(action.Uncertain):
                    self.interlock.confirm_completion()
                self.assertTrue(self.interlock.poisoned)
                self.assertEqual(self.interlock.completed_forward_steps, ())

        # Replaying a previously accepted template operation ID in Wave 2 fails.
        self.reset()
        self.interlock.run_forward(CENTRAL)
        prior_tpl_op = self.backend.template_changes[-1].operation_id
        self.backend.auto_settle = False
        self.record_round(2, draining_regions=WAVE_REGIONS)
        self.interlock.submit_forward(WAVE)
        self.settle_scope(self.backend.dispatches[-1])
        self.backend.template_changes[-1] = replace(
            self.backend.template_changes[-1], operation_id=prior_tpl_op
        )
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion()
        self.assertTrue(self.interlock.poisoned)

    def test_late_timing_fresh_deadlines_and_clock_regression(self):
        # Fresh deadlines per wave: Wave 1 starts at tick=200, Wave 2 starts at tick=235
        # and gets its own fresh 240s deadline.
        self.f.tick = 200
        self.interlock.run_forward(CENTRAL)
        self.f.tick = 235
        self.record_round(2, draining_regions=WAVE_REGIONS)
        self.interlock.run_forward(WAVE)
        self.f.tick = 460
        self.record_round(3, draining_regions=(signed.WEST,))
        self.interlock.run_forward(WEST_STEP)
        self.f.tick = 680
        self.record_round(4)
        self.interlock.finalize()
        self.assertTrue(self.interlock.finalized)

        # Late timing and expiry after pin refuse and poison.
        for mode in ("late after pin", "expired after pin", "clock reversal after pin"):
            with self.subTest(mode=mode):
                self.reset()
                self.backend.mode = mode
                with self.assertRaises(proof.Refused):
                    self.interlock.submit_forward(CENTRAL)
                self.assertTrue(self.interlock.poisoned)
                self.assertEqual(self.backend.dispatches, [])

        # Settlement timeout poisons the run.
        self.reset()
        self.allow_sleep = True
        self.backend.settle_delay_polls = 10
        self.interlock.submit_forward(CENTRAL)
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion(settlement_seconds=10, poll_seconds=5)
        self.assertTrue(self.interlock.poisoned)

    def test_lost_acknowledgment_preflight_rules_and_bad_audit_receipt_poison_run(self):
        # Lost metadata POST ack poisons the run, retains drain, prevents second attempt.
        self.backend.mode = "lost metadata"
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(self.live.members[self.f.vms[0].key].drain, fake.OWNER)
        self.backend.mode = ""
        with self.assertRaisesRegex(proof.Refused, "poisoned"):
            self.interlock.submit_forward(CENTRAL)

        # Lost dispatch ack, invalid ack, missing preflight, bad external audit receipts.
        for mode in (
            "lost dispatch ack",
            "invalid dispatch ack",
            "late dispatch ack",
            "missing preflight",
            "lost audit receipt",
            "wrong audit signer",
            "wrong audit digest",
            "altered audit bytes",
        ):
            with self.subTest(mode=mode):
                self.reset()
                self.backend.mode = mode
                with self.assertRaises(action.Uncertain):
                    self.interlock.submit_forward(CENTRAL)
                self.assertTrue(self.interlock.poisoned)
                self.assertFalse(self.interlock.has_inflight)
                self.assertEqual(self.interlock.completed_forward_steps, ())

        # Caught repeated preflight and off-thread preflight must still poison.
        for kind in ("repeated", "off_thread"):
            with self.subTest(kind=kind):
                self.reset()
                caught = []

                def bad_preflight(scope, preflight, deadline):
                    if kind == "repeated":
                        preflight()
                        try:
                            preflight()
                        except proof.Refused:
                            caught.append(True)
                    else:
                        def worker():
                            try:
                                preflight()
                            except proof.Refused:
                                caught.append(True)
                        t = threading.Thread(target=worker)
                        t.start()
                        t.join()

                self.backend.preflight_hook = bad_preflight
                with self.assertRaises(action.Uncertain):
                    self.interlock.submit_forward(CENTRAL)
                self.assertEqual(caught, [True])
                self.assertTrue(self.interlock.poisoned)

    def test_final_evidence_loss_and_incomplete_final_coverage(self):
        # Loss of a completed wave's local journal file before finalize.
        self.run_all_three_waves()
        (self.root / "slot-001/action/events").unlink()
        self.record_round(4)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(self.backend.narrows, [])

        # Failure to retain final coverage evidence refuses and poisons.
        self.reset()
        self.run_all_three_waves()
        self.backend.retain_final_ok = False
        self.record_round(4)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(self.backend.narrows, [])

        # Missing epoch from initial_epochs or draining=1 on incoming VM refuses narrowing.
        for kind in ("missing_initial", "draining_incoming", "wrong_image"):
            with self.subTest(kind=kind):
                self.reset()
                if kind == "missing_initial":
                    self.plan = self.make_plan(initial_epochs=self.all_epochs | {"cc" * 16})
                    root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                    self.interlock = self.make_interlock(root=root)
                self.run_all_three_waves()
                overrides = {}
                if kind == "draining_incoming":
                    overrides[signed.WEST] = {"draining": 1}
                elif kind == "wrong_image":
                    overrides[signed.WEST] = {"image": signed.RESTORE}
                self.record_round(4, overrides=overrides)
                self.allow_sleep = True
                self.sleep_step = gate.GATE_SECONDS
                with self.assertRaises(proof.Refused):
                    self.interlock.finalize()
                self.assertEqual(self.backend.narrows, [])

        # Lost narrow acknowledgment raises Uncertain and poisons; no second narrow.
        self.reset()
        self.run_all_three_waves()
        self.record_round(4)
        self.backend.mode = "lost narrow ack"
        with self.assertRaises(action.Uncertain):
            self.interlock.finalize()
        self.assertTrue(self.interlock.poisoned)
        self.assertFalse(self.interlock.finalized)
        self.backend.mode = ""
        with self.assertRaisesRegex(proof.Refused, "poisoned"):
            self.interlock.finalize()
        self.assertEqual(len(self.backend.narrows), 1)

        # Missing or repeated narrow preflight raises Uncertain and poisons.
        for kind in ("missing", "repeated"):
            with self.subTest(narrow_preflight=kind):
                self.reset()
                self.run_all_three_waves()
                self.record_round(4)

                def bad_narrow(scope, preflight, deadline):
                    if kind == "repeated":
                        preflight()
                        try:
                            preflight()
                        except proof.Refused:
                            pass
                    return True

                self.backend.narrow_hook = bad_narrow
                with self.assertRaises(action.Uncertain):
                    self.interlock.finalize()
                self.assertTrue(self.interlock.poisoned)

    def test_plan_adapter_and_directory_validation(self):
        with self.assertRaises(proof.Refused):
            interlock.ReleasePlan(
                transition=replace(self.plan.transition, run=True),
                reservation_sha256="b" * 64,
                restoration=self.plan.restoration,
            )
        with self.assertRaises(proof.Refused):
            interlock.ReleasePlan(
                transition=replace(self.plan.transition, initial_epochs=frozenset()),
                reservation_sha256="b" * 64,
                restoration=self.plan.restoration,
            )
        with self.assertRaises(proof.Refused):
            interlock.ReleasePlan(
                transition=self.plan.transition,
                reservation_sha256="bad",
                restoration=self.plan.restoration,
            )
        # Restoration matching target is refused.
        bad_rest = ((signed.WEST, self.f.targets[signed.WEST], signed.INCOMING),) + tuple(
            r for r in self.plan.restoration if r[0] != signed.WEST
        )
        with self.assertRaises(proof.Refused):
            interlock.ReleasePlan(
                transition=self.plan.transition,
                reservation_sha256="b" * 64,
                restoration=bad_rest,
            )
        # Insecure directory permissions or symlink refused without exposing paths.
        insecure = Path(self.enterContext(tempfile.TemporaryDirectory()))
        insecure.chmod(0o755)
        with self.assertRaises(proof.Refused) as caught_perm:
            self.make_interlock(root=insecure)
        self.assertNotIn(str(insecure), str(caught_perm.exception))
        insecure.chmod(0o700)
        alias = insecure / "alias"
        alias.symlink_to(insecure)
        with self.assertRaises(proof.Refused) as caught_alias:
            self.make_interlock(root=alias)
        self.assertNotIn(str(alias), str(caught_alias.exception))
        self.assertNotIn(str(insecure), str(caught_alias.exception))
        # Non-Ed25519 signer and incomplete adapter refused.
        fresh_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with self.assertRaises(proof.Refused):
            interlock.DeploymentInterlock(self.plan, fresh_dir, self.backend, audit_signer="not-a-key")
        with self.assertRaises(proof.Refused):
            interlock.DeploymentInterlock(
                self.plan,
                fresh_dir,
                object(),
                audit_signer=self.backend.audit_signer.public_key(),
            )

    def test_operation_history_strict_identity_uniqueness_and_terminal_status(self):
        # Changed fields on a previously accepted deletion or template op id are refused.
        for kind in ("changed_del_field", "changed_tpl_field", "prior_del_reused_as_tpl"):
            with self.subTest(case=kind):
                self.reset()
                self.interlock.run_forward(CENTRAL)
                self.backend.auto_settle = False
                self.record_round(2, draining_regions=WAVE_REGIONS)
                self.interlock.submit_forward(WAVE)
                self.settle_scope(self.backend.dispatches[-1])
                if kind == "changed_del_field":
                    self.backend.deletions[0] = replace(
                        self.backend.deletions[0], inserted_at=self.f.wall - 0.5
                    )
                elif kind == "changed_tpl_field":
                    self.backend.template_changes[0] = replace(
                        self.backend.template_changes[0], template=self.f.names["us-central1"]
                    )
                elif kind == "prior_del_reused_as_tpl":
                    prior_del_id = self.backend.deletions[0].operation_id
                    self.backend.template_changes[-1] = replace(
                        self.backend.template_changes[-1], operation_id=prior_del_id
                    )
                with self.assertRaises(action.Uncertain):
                    self.interlock.confirm_completion()
                self.assertTrue(self.interlock.poisoned)

        # Duplicate op ids, two deletions for one VM, reused op across wave peers or
        # kinds, and non-terminal/error operations are all refused.
        single_cases = (
            "dup_del_op_id",
            "two_deletions_one_vm",
            "reused_op_across_kinds",
            "pending_deletion",
            "error_deletion",
            "running_template",
            "error_template",
        )
        for case in single_cases:
            with self.subTest(case=case):
                self.reset()
                self.backend.auto_settle = False
                self.interlock.submit_forward(CENTRAL)
                self.settle_scope(self.backend.dispatches[-1])
                if case == "dup_del_op_id":
                    self.backend.deletions.append(self.backend.deletions[-1])
                elif case == "two_deletions_one_vm":
                    self.backend.deletions.append(
                        replace(self.backend.deletions[-1], operation_id="del-second")
                    )
                elif case == "reused_op_across_kinds":
                    del_op = self.backend.deletions[-1].operation_id
                    self.backend.template_changes[-1] = replace(
                        self.backend.template_changes[-1], operation_id=del_op
                    )
                elif case == "pending_deletion":
                    self.backend.deletions[-1] = replace(self.backend.deletions[-1], status="PENDING")
                elif case == "error_deletion":
                    self.backend.deletions[-1] = replace(self.backend.deletions[-1], error="failed")
                elif case == "running_template":
                    self.backend.template_changes[-1] = replace(
                        self.backend.template_changes[-1], status="RUNNING"
                    )
                elif case == "error_template":
                    self.backend.template_changes[-1] = replace(
                        self.backend.template_changes[-1], error="partial"
                    )
                with self.assertRaises(action.Uncertain):
                    self.interlock.confirm_completion()
                self.assertTrue(self.interlock.poisoned)

        # Reused op id across wave peers (both deletions and template changes).
        for peer_case in ("shared_peer_del_op", "shared_peer_tpl_op"):
            with self.subTest(case=peer_case):
                self.reset()
                self.interlock.run_forward(CENTRAL)
                self.backend.auto_settle = False
                self.record_round(2, draining_regions=WAVE_REGIONS)
                self.interlock.submit_forward(WAVE)
                self.settle_scope(self.backend.dispatches[-1])
                if peer_case == "shared_peer_del_op":
                    self.backend.deletions[-1] = replace(
                        self.backend.deletions[-1], operation_id=self.backend.deletions[-2].operation_id
                    )
                else:
                    self.backend.template_changes[-1] = replace(
                        self.backend.template_changes[-1],
                        operation_id=self.backend.template_changes[-2].operation_id,
                    )
                with self.assertRaises(action.Uncertain):
                    self.interlock.confirm_completion()
                self.assertTrue(self.interlock.poisoned)

    def test_one_holder_through_full_deadline_stops_action_and_fresh_transaction_succeeds(self):
        self.interlock.run_forward(CENTRAL)
        # Wave 2 begins at tick=10 with only 1 outside holder across multiple retries.
        self.f.tick = 10
        self.record_round(2, draining_regions=WAVE_REGIONS, empty_regions=(signed.WEST,))
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.dispatches), 1)

        self.f.tick = 150
        self.record_round(3, draining_regions=WAVE_REGIONS, empty_regions=(signed.WEST,))
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.dispatches), 1)

        # Once the original 240s budget expires (tick=250), even with 2 outside holders
        # the timed-out forward action cannot be reused, and narrowing is refused.
        self.f.tick = 10 + gate.GATE_SECONDS
        self.record_round(4, draining_regions=WAVE_REGIONS)
        with self.assertRaisesRegex(proof.Refused, "budget exhausted"):
            self.interlock.submit_forward(WAVE)
        with self.assertRaisesRegex(proof.Refused, "budget exhausted"):
            self.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.dispatches), 1)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()
        self.assertEqual(self.backend.narrows, [])

        # A fresh new transaction with two outside holders completes cleanly end-to-end.
        self.reset()
        self.plan = self.make_plan(attempt=2, reservation_sha256="c" * 64)
        fresh_root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.interlock = self.make_interlock(root=fresh_root)
        self.run_all_three_waves()
        self.record_round(4)
        finalized = self.interlock.finalize()
        self.assertTrue(self.interlock.finalized)
        self.assertEqual(finalized.attempt, 2)
        self.assertEqual(set(finalized.epochs), self.all_epochs)

    def test_recovery_retry_budget_and_active_participant_noop_refused(self):
        self.interlock.run_forward(CENTRAL)
        self.backend.auto_settle = False
        self.record_round(2, draining_regions=WAVE_REGIONS)
        self.interlock.submit_forward(WAVE)
        region, peer = WAVE_REGIONS
        # Only europe-west4 settles to incoming; peer us-east4 still looks old & stable.
        self.settle_scope(self.backend.dispatches[-1], regions_to_settle=(region,))
        self.f.wall += 1

        # Active participant us-east4 cannot be silently finished via same-target no-op.
        with self.assertRaisesRegex(proof.Refused, "active participant"):
            self.interlock.submit_recovery(peer)

        # Start recovery of europe-west4 at tick=20 with 1 outside holder -> refused,
        # and peer us-east4 is STILL excluded from outside credit.
        self.f.tick = 20
        self.record_round(3, draining_regions=(region,), empty_regions=(signed.WEST,))
        with self.assertRaises(proof.Refused):
            self.interlock.submit_recovery(region)
        self.assertEqual(self.backend.reserve_calls[-1].replacing, frozenset({peer}))

        # After the original 240s recovery budget for europe-west4 expires, even with
        # 2 outside holders the recovery cannot renew its budget or repeat.
        self.f.tick = 20 + gate.GATE_SECONDS
        self.record_round(4, draining_regions=(region,))
        with self.assertRaisesRegex(proof.Refused, "budget exhausted"):
            self.interlock.submit_recovery(region)
        with self.assertRaisesRegex(proof.Refused, "budget exhausted"):
            self.interlock.submit_recovery(region)
        self.assertEqual(len(self.backend.dispatches), 2)

    def test_cross_wave_retired_identity_and_unrolled_drift_block_later_clean_finalization(self):
        # Recycled/duplicate machine identity across consecutive waves is refused & poisoned.
        self.interlock.run_forward(CENTRAL)
        retired_central_id = self.f.vms[0].vm.instance_id
        self.backend.auto_settle = False
        self.record_round(2, draining_regions=WAVE_REGIONS)
        self.interlock.submit_forward(WAVE)
        self.settle_scope(self.backend.dispatches[-1])
        eu_vm = next(m for m in self.live.members.values() if m.region == WAVE_REGIONS[0])
        reused = replace(eu_vm, vm=replace(eu_vm.vm, instance_id=retired_central_id))
        del self.live.members[eu_vm.key]
        self.live.members[reused.key] = reused
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion()
        self.assertTrue(self.interlock.poisoned)

        # Drift in an unrolled nonparticipant (West) before Wave 2 poisons the run so
        # even a later clean sample cannot advance or reach finalization.
        self.reset()
        self.interlock.run_forward(CENTRAL)
        west_vm = next(m for m in self.live.members.values() if m.region == signed.WEST)
        self.live.members[west_vm.key] = replace(west_vm, drain="unexpected")
        self.record_round(2, draining_regions=WAVE_REGIONS)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertTrue(self.interlock.poisoned)
        # Restore a clean sample: run must stay permanently poisoned.
        self.live.members[west_vm.key] = west_vm
        with self.assertRaisesRegex(proof.Refused, "poisoned"):
            self.interlock.submit_forward(WAVE)
        with self.assertRaisesRegex(proof.Refused, "poisoned"):
            self.interlock.finalize()

        # Lost control between completed waves poisons so a later clean sample fails.
        self.reset()
        self.interlock.run_forward(CENTRAL)
        self.backend.aborted = True
        self.record_round(2, draining_regions=WAVE_REGIONS)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(WAVE)
        self.assertTrue(self.interlock.poisoned)
        self.backend.aborted = False
        with self.assertRaisesRegex(proof.Refused, "poisoned"):
            self.interlock.submit_forward(WAVE)

        # Unaccounted drift between Wave 3 and finalize poisons so a later clean sample fails.
        self.reset()
        self.run_all_three_waves()
        west_vm = next(m for m in self.live.members.values() if m.region == signed.WEST)
        self.live.members[west_vm.key] = replace(west_vm, drain="unexpected")
        self.record_round(4)
        with self.assertRaises(proof.Refused):
            self.interlock.finalize()
        self.assertTrue(self.interlock.poisoned)
        self.live.members[west_vm.key] = west_vm
        with self.assertRaisesRegex(proof.Refused, "poisoned"):
            self.interlock.finalize()
        self.assertEqual(self.backend.narrows, [])

    def test_final_accepted_list_verification_and_expiry_at_narrowing(self):
        # Missing donor or restoration digest in the final accepted list refuses narrowing.
        for missing_label, digests in (
            ("missing_donor", [signed.INCOMING, signed.RESTORE, signed.THIRD]),
            ("missing_restoration", [self.f.fixture.digest, signed.INCOMING, signed.THIRD]),
            ("missing_extra_donor", [self.f.fixture.digest, signed.INCOMING, signed.RESTORE]),
        ):
            with self.subTest(case=missing_label):
                self.reset()
                self.run_all_three_waves()
                narrowed_list = self.f.list_bytes(images=digests)
                # Serve the incomplete list for the finalization reads (reads 7, 8, 9).
                for host in gate.release.TRUST_HOSTS:
                    for n in (7, 8, 9):
                        self.f.pairs[host, n] = self.f.signed(narrowed_list)
                self.record_round(4)
                with self.assertRaises(proof.Refused):
                    self.interlock.finalize()
                self.assertTrue(self.interlock.poisoned)
                self.assertEqual(self.backend.narrows, [])

        # Host disagreement or list reissue right at narrow preflight (read 9) poisons.
        for change in ("host_disagree_at_preflight", "reissue_at_preflight"):
            with self.subTest(case=change):
                self.reset()
                self.run_all_three_waves()
                reissued = self.f.list_bytes(issued=-10)
                if change == "host_disagree_at_preflight":
                    self.f.pairs[gate.release.TRUST_HOSTS[1], 9] = self.f.signed(reissued)
                else:
                    for host in gate.release.TRUST_HOSTS:
                        self.f.pairs[host, 9] = self.f.signed(reissued)
                self.record_round(4)
                with self.assertRaises(action.Uncertain):
                    self.interlock.finalize()
                self.assertTrue(self.interlock.poisoned)
                self.assertEqual(self.backend.narrows, [])

        # Final accepted-list wall expiry and monotonic expiry inside narrow preflight.
        for expiry_mode in ("wall_expired", "monotonic_elapsed"):
            with self.subTest(case=expiry_mode):
                self.reset()
                self.run_all_three_waves()
                short_list = self.f.list_bytes(expires=10)
                for host in gate.release.TRUST_HOSTS:
                    for n in (7, 8, 9):
                        self.f.pairs[host, n] = self.f.signed(short_list)
                self.record_round(4)

                def expire_before_preflight(scope, preflight, deadline):
                    if expiry_mode == "wall_expired":
                        self.f.wall += 10
                    else:
                        self.f.tick += 10
                    preflight()
                    self.backend.narrows.append(scope)
                    return True

                self.backend.narrow_hook = expire_before_preflight
                with self.assertRaises(action.Uncertain):
                    self.interlock.finalize()
                self.assertTrue(self.interlock.poisoned)
                self.assertEqual(self.backend.narrows, [])
