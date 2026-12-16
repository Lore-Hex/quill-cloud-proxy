"""Deterministic unit tests for protected forward settlement reconciliation.

Assumptions and scope:
- Offline synthetic fixtures only: reuses ProtectedInterlockTests and
  ProtectedBackend without network access, subprocesses, cloud calls, or
  real sleeps.
- Temporary directories are used for every release slot root.
- ProtectedBackend models the independent external boot authority using only
  evidence observed through adapter calls and synthetic cloud state, never
  reading private interlock state.
- Regression cases also verify canonical boolean stability flags, exact
  canonical reservation types, and slot-root/reservation/control/clock
  revalidation around both pre-reconciliation and post-reconciliation final
  inventory reads.
"""
from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import tempfile
import threading
import unittest

from tools import deployment_interlock as interlock
from tools import release_possession as gate
from tools import replacement_action as action
from tools import replacement_admission as admission
from tools import replacement_final as final
from tools import replacement_hold as hold_mod
from tools import replacement_proof as proof
from tools import test_replacement_admission as signed
from tools import test_replacement_hold as hold_tests


CENTRAL = final.FORWARD[0]
WAVE = final.FORWARD[1]
WEST_STEP = final.FORWARD[2]
WAVE_REGIONS = gate.ACTIONS[WAVE]


def _new_fixture() -> hold_tests.ProtectedInterlockTests:
    class _Fixture(hold_tests.ProtectedInterlockTests):
        def runTest(self) -> None:
            pass

    return _Fixture()


class _PredecessorSubclass(hold_mod.PredecessorEvidence):
    def __post_init__(self) -> None:
        pass


class _ReservedSubclass(admission.Reserved):
    def __eq__(self, other: object) -> bool:
        if isinstance(other, admission.Reserved):
            return (
                self.action == other.action
                and self.transition == other.transition
                and self.restoration == other.restoration
                and self.extra_templates == other.extra_templates
                and self.replacing == other.replacing
            )
        return NotImplemented


class ForwardReconciliationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _new_fixture()
        self.addCleanup(self.h.doCleanups)
        self.h.setUp()

    def _assert_poisoned_and_blocked(
        self,
        *,
        expected_completed: tuple[str, ...],
        expected_predecessor: hold_mod.PredecessorEvidence,
        expected_holds: int,
        expected_dispatches: int,
        expected_reconciles: int,
        next_step: str,
        recovery_region: str = "us-central1",
    ) -> None:
        il = self.h.interlock
        b = self.h.backend
        self.assertTrue(il.poisoned)
        self.assertTrue(il.has_inflight)
        self.assertFalse(il.finalized)
        self.assertIsNone(il.next_forward_step)
        self.assertEqual(il.completed_forward_steps, expected_completed)
        self.assertEqual(il.predecessor, expected_predecessor)
        self.assertEqual(len(il.active_holds), expected_holds)
        self.assertEqual(len(b.dispatches), expected_dispatches)
        self.assertEqual(len(b.reconcile_calls), expected_reconciles)
        self.assertEqual(len(b.narrows), 0)

        with self.assertRaises(proof.Refused):
            il.confirm_completion()
        with self.assertRaises(proof.Refused):
            il.submit_forward(next_step)
        with self.assertRaises(proof.Refused):
            il.submit_recovery(recovery_region)
        with self.assertRaises(proof.Refused):
            il.confirm_cancellation()
        with self.assertRaises(proof.Refused):
            il.finalize()

        self.assertEqual(len(b.reconcile_calls), expected_reconciles)
        self.assertEqual(len(b.dispatches), expected_dispatches)
        self.assertEqual(len(b.narrows), 0)

    def test_three_wave_reconciliation_order_deadlines_and_final_narrow(self) -> None:
        owner = threading.current_thread()
        observed: list[dict[str, object]] = []

        def spy_reconcile(decision_id: str, deadline: float) -> hold_mod.PredecessorEvidence:
            il = self.h.interlock
            b = self.h.backend
            observed.append({
                "thread": threading.current_thread(),
                "decision_id": decision_id,
                "deadline": deadline,
                "now": float(self.h.f.tick),
                "has_inflight": il.has_inflight,
                "completed_before": il.completed_forward_steps,
                "predecessor_before": il.predecessor,
                "live_boundaries_before": [req.boundary for req in b.live_checks],
            })
            return b._reconcile_forward_default(decision_id, deadline)

        self.h.backend.reconcile_hook = spy_reconcile

        # Wave 1: default 240s settlement budget caps reconcile_forward deadline to now + READ_SECONDS.
        self.h.f.tick = 10
        c1 = self.h.interlock.run_forward(CENTRAL)
        self.assertEqual(len(observed), 1)
        self.assertIs(observed[0]["thread"], owner)
        self.assertEqual(observed[0]["decision_id"], self.h.interlock.active_holds[0].decision_id)
        self.assertEqual(observed[0]["deadline"], 10.0 + gate.READ_SECONDS)
        self.assertTrue(observed[0]["has_inflight"])
        self.assertEqual(observed[0]["completed_before"], ())
        self.assertEqual(observed[0]["predecessor_before"], self.h.predecessor)
        self.assertEqual(observed[0]["live_boundaries_before"], ["preflight", "completion"])
        self.assertEqual([req.boundary for req in self.h.backend.live_checks], ["preflight", "completion"])
        self.assertFalse(self.h.interlock.has_inflight)
        self.assertEqual(self.h.interlock.completed_forward_steps, (CENTRAL,))
        pred1 = self.h.interlock.predecessor
        self.assertIsNotNone(pred1)
        self.assertEqual(pred1.generation, c1.hold_generation)
        self.assertEqual(pred1.hold_sha256, c1.hold_receipt_sha256)
        self.assertEqual(pred1.audit_sha256, c1.audit_sha256)
        self.assertEqual(pred1.interrupted_hold_sha256, "")

        # Cannot narrow after wave 1.
        with self.assertRaises(proof.Refused):
            self.h.interlock.finalize()
        self.assertEqual(len(self.h.backend.narrows), 0)

        # Wave 2: tight 5s settlement budget caps reconcile_forward deadline to remaining settlement deadline.
        self.h.f.tick = 40
        c2 = self.h.interlock.run_forward(WAVE, settlement_seconds=5)
        self.assertEqual(len(observed), 2)
        self.assertIs(observed[1]["thread"], owner)
        self.assertEqual(observed[1]["decision_id"], self.h.interlock.active_holds[1].decision_id)
        self.assertEqual(observed[1]["deadline"], 45.0)
        self.assertTrue(observed[1]["has_inflight"])
        self.assertEqual(observed[1]["completed_before"], (CENTRAL,))
        self.assertEqual(observed[1]["predecessor_before"], pred1)
        self.assertEqual(observed[1]["live_boundaries_before"], ["preflight", "completion"] * 2)
        pred2 = self.h.interlock.predecessor
        self.assertEqual(pred2.hold_sha256, c2.hold_receipt_sha256)

        # Cannot narrow after wave 2.
        with self.assertRaises(proof.Refused):
            self.h.interlock.finalize()
        self.assertEqual(len(self.h.backend.narrows), 0)

        # Wave 3: final wave completes and unlocks narrowing.
        self.h.f.tick = 60
        c3 = self.h.interlock.run_forward(WEST_STEP)
        self.assertEqual(len(observed), 3)
        self.assertEqual(observed[2]["decision_id"], self.h.interlock.active_holds[2].decision_id)
        self.assertEqual(observed[2]["deadline"], 60.0 + gate.READ_SECONDS)
        self.assertEqual(observed[2]["completed_before"], (CENTRAL, WAVE))
        self.assertEqual(observed[2]["predecessor_before"], pred2)
        self.assertEqual(self.h.interlock.completed_forward_steps, final.FORWARD)
        self.assertEqual(self.h.interlock.predecessor.hold_sha256, c3.hold_receipt_sha256)
        self.assertEqual(len(self.h.backend.reconcile_calls), 3)
        self.assertEqual([req.boundary for req in self.h.backend.live_checks], ["preflight", "completion"] * 3)
        self.assertEqual(len(self.h.interlock.active_holds), 3)

        finalized = self.h.interlock.finalize()
        self.assertTrue(self.h.interlock.finalized)
        self.assertEqual(len(self.h.backend.dispatches), 3)
        self.assertEqual(len(self.h.backend.narrows), 1)
        self.assertEqual(len(self.h.backend.reconcile_calls), 3)
        self.assertEqual(finalized.holder_count, 4)

    def test_missing_or_noncallable_reconcile_forward_refused_with_zero_writes(self) -> None:
        cases = (
            ("missing", None, False),
            ("none_attr", None, True),
            ("string_attr", "not-callable", True),
            ("int_attr", 123, True),
            ("bool_attr", True, True),
        )
        for label, value, set_attr in cases:
            with self.subTest(case=label):
                class _Adapter:
                    pass

                adapter = _Adapter()
                for name in interlock._REQUIRED_PROTECTED_ADAPTER_METHODS:
                    if name != "reconcile_forward":
                        setattr(adapter, name, getattr(self.h.backend, name))
                if set_attr:
                    setattr(adapter, "reconcile_forward", value)

                root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                os.chmod(root, 0o700)
                with self.assertRaises(proof.Refused):
                    self.h.make_protected_interlock(root=root, backend=adapter)

                # Early refusal at construction must write zero files and invoke zero backend calls.
                self.assertEqual(list(root.iterdir()), [])
                self.assertEqual(len(self.h.backend.hold_requests), 0)
                self.assertEqual(len(self.h.backend.reserve_calls), 0)
                self.assertEqual(len(self.h.backend.dispatches), 0)
                self.assertEqual(len(self.h.backend.reconcile_calls), 0)
                self.assertEqual(len(self.h.backend.narrows), 0)

        # Unprotected mode does not require reconcile_forward.
        self.assertNotIn("reconcile_forward", interlock._REQUIRED_ADAPTER_METHODS)
        class _UnprotectedAdapter:
            pass

        unprotected_adapter = _UnprotectedAdapter()
        for name in interlock._REQUIRED_ADAPTER_METHODS:
            setattr(unprotected_adapter, name, lambda *args, **kwargs: None)
        unprotected_root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        os.chmod(unprotected_root, 0o700)
        plain = interlock.DeploymentInterlock(
            self.h.plan,
            unprotected_root,
            unprotected_adapter,
            audit_signer=self.h.backend.audit_signer.public_key(),
        )
        self.assertFalse(plain.protected_mode)

    def test_wrong_return_type_and_bool_generation_poison_and_retain_inflight(self) -> None:
        def _bool_gen(valid: hold_mod.PredecessorEvidence) -> hold_mod.PredecessorEvidence:
            altered = hold_mod.PredecessorEvidence(
                generation=valid.generation,
                settlement_sha256=valid.settlement_sha256,
                audit_sha256=valid.audit_sha256,
                hold_sha256=valid.hold_sha256,
                interrupted_hold_sha256=valid.interrupted_hold_sha256,
            )
            object.__setattr__(altered, "generation", True)
            return altered

        cases = (
            ("none", lambda v: None),
            ("bool_true", lambda v: True),
            ("bool_false", lambda v: False),
            ("dict", lambda v: {
                "generation": v.generation,
                "settlement_sha256": v.settlement_sha256,
                "audit_sha256": v.audit_sha256,
                "hold_sha256": v.hold_sha256,
                "interrupted_hold_sha256": v.interrupted_hold_sha256,
            }),
            ("tuple", lambda v: (
                v.generation, v.settlement_sha256, v.audit_sha256, v.hold_sha256, v.interrupted_hold_sha256,
            )),
            ("subclass", lambda v: _PredecessorSubclass(
                generation=v.generation,
                settlement_sha256=v.settlement_sha256,
                audit_sha256=v.audit_sha256,
                hold_sha256=v.hold_sha256,
                interrupted_hold_sha256=v.interrupted_hold_sha256,
            )),
            ("bool_generation_eq_1", _bool_gen),
        )
        for label, transform in cases:
            with self.subTest(case=label):
                self.h.reset()
                # Bootstrap generation=0 ensures Wave 1 has generation==1, exercising bool True != int 1.
                self.h.backend.generation = 0
                bootstrap = hold_mod.PredecessorEvidence(
                    generation=0,
                    settlement_sha256="1" * 64,
                    audit_sha256="2" * 64,
                    hold_sha256="3" * 64,
                )
                root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                os.chmod(root, 0o700)
                self.h.interlock = self.h.make_protected_interlock(root=root, predecessor=bootstrap)

                self.h.backend.reconcile_hook = (
                    lambda did, dl, fn=transform: fn(self.h.backend._reconcile_forward_default(did, dl))
                )
                sub = self.h.interlock.submit_forward(CENTRAL)
                self.assertEqual(sub.hold_generation, 1)

                with self.assertRaises(action.Uncertain) as err:
                    self.h.interlock.confirm_completion()
                self.assertEqual(str(err.exception), "action settlement unconfirmed")
                self._assert_poisoned_and_blocked(
                    expected_completed=(),
                    expected_predecessor=bootstrap,
                    expected_holds=1,
                    expected_dispatches=1,
                    expected_reconciles=1,
                    next_step=CENTRAL,
                )

    def test_each_mismatched_predecessor_anchor_poisons_and_blocks_progress(self) -> None:
        cases = (
            ("generation_plus_one", lambda v: replace(v, generation=v.generation + 1)),
            ("generation_minus_one", lambda v: replace(v, generation=v.generation - 1)),
            ("generation_zero", lambda v: replace(v, generation=0)),
            ("settlement_sha256", lambda v: replace(v, settlement_sha256="e" * 64)),
            ("audit_sha256", lambda v: replace(v, audit_sha256="e" * 64)),
            ("hold_sha256", lambda v: replace(v, hold_sha256="e" * 64)),
            ("interrupted_hold_sha256", lambda v: replace(v, interrupted_hold_sha256="f" * 64)),
        )
        for label, mutate in cases:
            with self.subTest(anchor=label):
                self.h.reset()
                self.h.backend.reconcile_hook = (
                    lambda did, dl, fn=mutate: fn(self.h.backend._reconcile_forward_default(did, dl))
                )
                self.h.interlock.submit_forward(CENTRAL)
                with self.assertRaises(action.Uncertain) as err:
                    self.h.interlock.confirm_completion()
                self.assertEqual(str(err.exception), "action settlement unconfirmed")
                self._assert_poisoned_and_blocked(
                    expected_completed=(),
                    expected_predecessor=self.h.predecessor,
                    expected_holds=1,
                    expected_dispatches=1,
                    expected_reconciles=1,
                    next_step=CENTRAL,
                )

    def test_exceptions_lost_reply_and_late_or_regressing_clocks(self) -> None:
        def _raise_timeout(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            raise TimeoutError("lost reply from synthetic-node-9.internal")

        def _raise_refused(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            raise proof.Refused("denied synthetic-node-9.internal")

        def _raise_runtime(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            raise RuntimeError("transport error synthetic-node-9.internal")

        def _late_read_window(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            res = self.h.backend._reconcile_forward_default(did, dl)
            self.h.f.tick = dl
            return res

        def _late_tight_settlement(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            self.assertEqual(dl, 15.0)
            res = self.h.backend._reconcile_forward_default(did, dl)
            self.h.f.tick = 15.0
            return res

        def _mono_regress_during(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            res = self.h.backend._reconcile_forward_default(did, dl)
            self.h.f.tick -= 1
            return res

        def _wall_regress_during(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            res = self.h.backend._reconcile_forward_default(did, dl)
            self.h.f.wall -= 1
            return res

        def _mono_regress_postcall(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            self.h.f.tick += 2
            res = self.h.backend._reconcile_forward_default(did, dl)

            def _regress_on_post_inv(fleet):
                self.h.f.tick -= 1
                return fleet

            self.h.inventory_hook = _regress_on_post_inv
            return res

        def _wall_regress_postcall(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            self.h.f.wall += 2
            res = self.h.backend._reconcile_forward_default(did, dl)

            def _regress_on_post_inv(fleet):
                self.h.f.wall -= 1
                return fleet

            self.h.inventory_hook = _regress_on_post_inv
            return res

        cases = (
            ("lost_reply_timeout", _raise_timeout, None),
            ("authority_refused", _raise_refused, None),
            ("transport_runtime_error", _raise_runtime, None),
            ("late_past_read_deadline", _late_read_window, None),
            ("late_past_settlement_deadline", _late_tight_settlement, 5.0),
            ("monotonic_regression_during", _mono_regress_during, None),
            ("wall_regression_during", _wall_regress_during, None),
            ("monotonic_regression_postcall", _mono_regress_postcall, None),
            ("wall_regression_postcall", _wall_regress_postcall, None),
        )
        for label, hook, budget in cases:
            with self.subTest(case=label):
                self.h.reset()
                self.h.f.tick = 10
                self.h.backend.reconcile_hook = hook
                self.h.interlock.submit_forward(CENTRAL)
                with self.assertRaises(action.Uncertain) as err:
                    self.h.interlock.confirm_completion(settlement_seconds=budget)
                self.assertEqual(str(err.exception), "action settlement unconfirmed")
                self.assertNotIn("synthetic-node-9", str(err.exception))
                self._assert_poisoned_and_blocked(
                    expected_completed=(),
                    expected_predecessor=self.h.predecessor,
                    expected_holds=1,
                    expected_dispatches=1,
                    expected_reconciles=1,
                    next_step=CENTRAL,
                )

        # Monotonic regression before reconcile_forward refuses before invoking the adapter.
        self.h.reset()
        self.h.f.tick = 10
        self.h.interlock.submit_forward(CENTRAL)
        inv_calls = 0

        def _regress_before_reconcile(fleet):
            nonlocal inv_calls
            inv_calls += 1
            if inv_calls == 2:
                self.h.f.tick -= 1
            return fleet

        self.h.inventory_hook = _regress_before_reconcile
        with self.assertRaises(action.Uncertain):
            self.h.interlock.confirm_completion()
        self._assert_poisoned_and_blocked(
            expected_completed=(),
            expected_predecessor=self.h.predecessor,
            expected_holds=1,
            expected_dispatches=1,
            expected_reconciles=0,
            next_step=CENTRAL,
        )

    def test_post_reconcile_control_reservation_root_and_fleet_drift(self) -> None:
        def _lose_control(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            res = self.h.backend._reconcile_forward_default(did, dl)
            self.h.backend.aborted = True
            return res

        def _lose_reservation(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            res = self.h.backend._reconcile_forward_default(did, dl)
            self.h.backend.reserved_plan = None
            return res

        def _alter_release_root(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            res = self.h.backend._reconcile_forward_default(did, dl)
            (self.h.root / "release").write_bytes(b"altered")
            return res

        def _drift_fleet(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            res = self.h.backend._reconcile_forward_default(did, dl)
            west_key = next(k for k, m in self.h.live.members.items() if m.region == signed.WEST)
            self.h.live.members[west_key] = replace(self.h.live.members[west_key], drain="operator:drift")
            return res

        for label, hook in (
            ("lost_control", _lose_control),
            ("lost_reservation", _lose_reservation),
            ("release_root_altered", _alter_release_root),
            ("fleet_drift", _drift_fleet),
        ):
            with self.subTest(case=label):
                self.h.reset()
                self.h.backend.reconcile_hook = hook
                self.h.interlock.submit_forward(CENTRAL)
                with self.assertRaises(action.Uncertain) as err:
                    self.h.interlock.confirm_completion()
                self.assertEqual(str(err.exception), "action settlement unconfirmed")
                # No live hold re-check after remote reconciliation commit.
                self.assertEqual([req.boundary for req in self.h.backend.live_checks], ["preflight", "completion"])
                self._assert_poisoned_and_blocked(
                    expected_completed=(),
                    expected_predecessor=self.h.predecessor,
                    expected_holds=1,
                    expected_dispatches=1,
                    expected_reconciles=1,
                    next_step=CENTRAL,
                )

    def test_failing_last_wave_poisons_retains_inflight_and_forbids_second_dispatch_or_narrow(self) -> None:
        def _fail_lost(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            raise TimeoutError("lost final wave reply")

        def _fail_mismatch(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            res = self.h.backend._reconcile_forward_default(did, dl)
            return replace(res, settlement_sha256="d" * 64)

        for label, last_hook in (("lost_reply", _fail_lost), ("mismatched_settlement", _fail_mismatch)):
            with self.subTest(case=label):
                self.h.reset()
                self.h.interlock.run_forward(CENTRAL)
                self.h.interlock.run_forward(WAVE)
                pred_after_wave2 = self.h.interlock.predecessor
                self.assertEqual(len(self.h.backend.reconcile_calls), 2)
                self.assertEqual(len(self.h.backend.dispatches), 2)

                self.h.backend.reconcile_hook = last_hook
                self.h.interlock.submit_forward(WEST_STEP)
                with self.assertRaises(action.Uncertain):
                    self.h.interlock.confirm_completion()

                self._assert_poisoned_and_blocked(
                    expected_completed=(CENTRAL, WAVE),
                    expected_predecessor=pred_after_wave2,
                    expected_holds=3,
                    expected_dispatches=3,
                    expected_reconciles=3,
                    next_step=WEST_STEP,
                    recovery_region=signed.WEST,
                )

    def test_recovery_and_cancellation_never_invoke_forward_reconciliation(self) -> None:
        # Direct recovery never calls reconcile_forward.
        central_key = next(k for k, m in self.h.live.members.items() if m.region == "us-central1")
        self.h.live.targets["us-central1"] = self.h.f.targets["us-central1"]
        self.h.live.members[central_key] = replace(
            self.h.live.members[central_key], template=self.h.f.targets["us-central1"]
        )
        self.h.f.images[central_key] = signed.INCOMING
        self.h.sync_documents()
        rec = self.h.interlock.run_recovery("us-central1")
        self.assertIsInstance(rec, interlock.ConfirmedAction)
        self.assertEqual(len(self.h.backend.reconcile_calls), 0)

        # Same-target recovery no-op never calls reconcile_forward.
        self.h.reset()
        noop = self.h.interlock.run_recovery("us-central1")
        self.assertIsInstance(noop, interlock.RecoveryNoOp)
        self.assertEqual(len(self.h.backend.reconcile_calls), 0)

        # Recovery after partial Wave 2 invokes reconcile_forward only for completed Wave 1.
        self.h.reset()
        self.h.interlock.run_forward(CENTRAL)
        self.assertEqual(len(self.h.backend.reconcile_calls), 1)
        self.h.backend.auto_settle = False
        self.h.interlock.submit_forward(WAVE)
        region, _ = WAVE_REGIONS
        self.h.settle_scope(self.h.backend.dispatches[-1], regions_to_settle=(region,))
        self.h.f.wall += 1
        self.h.backend.auto_settle = True
        rec2 = self.h.interlock.run_recovery(region)
        self.assertIsInstance(rec2, interlock.ConfirmedAction)
        self.assertEqual(len(self.h.backend.reconcile_calls), 1)

        # Explicit cancellation never invokes reconcile_forward.
        self.h.reset()
        self.h.backend.auto_settle = False
        self.h.interlock.submit_forward(CENTRAL)
        live = self.h.interlock.confirm_cancellation()
        self.assertEqual(live.boundary, "cancellation")
        self.assertEqual(len(self.h.backend.reconcile_calls), 0)

        # Early pre-dispatch refusal leaves zero dispatches and zero reconciliations.
        self.h.reset()
        self.h.empty_regions.update({WAVE_REGIONS[0], WAVE_REGIONS[1]})
        with self.assertRaises(proof.Refused):
            self.h.interlock.submit_forward(CENTRAL)
        self.assertFalse(self.h.interlock.poisoned)
        self.assertEqual(len(self.h.backend.dispatches), 0)
        self.assertEqual(len(self.h.backend.reconcile_calls), 0)

    def test_exclusivity_during_reconcile_and_no_caller_predecessor_argument(self) -> None:
        reentrant_errors: list[type[BaseException]] = []

        def _reentrant_check(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            for call in (
                lambda: self.h.interlock.confirm_completion(),
                lambda: self.h.interlock.submit_forward(WAVE),
                lambda: self.h.interlock.submit_recovery("us-central1"),
                lambda: self.h.interlock.confirm_cancellation(),
                lambda: self.h.interlock.finalize(),
            ):
                try:
                    call()
                except BaseException as exc:
                    reentrant_errors.append(type(exc))
            return self.h.backend._reconcile_forward_default(did, dl)

        self.h.backend.reconcile_hook = _reentrant_check
        self.h.interlock.run_forward(CENTRAL)
        self.assertEqual(reentrant_errors, [proof.Refused] * 5)
        self.assertFalse(self.h.interlock.poisoned)

        # Interlock never accepts a caller-provided predecessor for forward progress.
        with self.assertRaises(TypeError):
            self.h.interlock.confirm_completion(predecessor=self.h.predecessor)  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            self.h.interlock.run_forward(WAVE, predecessor=self.h.predecessor)  # type: ignore[call-arg]

    def test_final_read_before_reconcile_abort_reservation_root_and_bool_confusion(self) -> None:
        def _abort(fleet: gate.Fleet) -> None:
            self.h.backend.aborted = True

        def _lose_reservation(fleet: gate.Fleet) -> None:
            self.h.backend.reserved_plan = None

        def _alter_root(fleet: gate.Fleet) -> None:
            (self.h.root / "release").write_bytes(b"altered")

        def _stable_int_affected(fleet: gate.Fleet) -> None:
            fleet.stable["us-central1"] = 1  # type: ignore[assignment]

        def _stable_int_nonparticipant(fleet: gate.Fleet) -> None:
            fleet.stable[signed.WEST] = 1  # type: ignore[assignment]

        def _stable_zero_nonparticipant(fleet: gate.Fleet) -> None:
            fleet.stable[signed.WEST] = 0  # type: ignore[assignment]

        def _slow_read_deadline(fleet: gate.Fleet) -> None:
            self.h.f.tick = 15.0

        def _wall_regress(fleet: gate.Fleet) -> None:
            self.h.f.wall -= 1

        def _control_int_one(fleet: gate.Fleet) -> None:
            self.h.backend.control_hook = lambda scope, dl: 1  # type: ignore[return-value]

        cases = (
            ("aborted", _abort, None),
            ("lost_reservation", _lose_reservation, None),
            ("changed_release_root", _alter_root, None),
            ("stable_int_affected", _stable_int_affected, None),
            ("stable_int_nonparticipant", _stable_int_nonparticipant, None),
            ("stable_zero_nonparticipant", _stable_zero_nonparticipant, None),
            ("slow_read_deadline", _slow_read_deadline, 5.0),
            ("wall_regression", _wall_regress, None),
            ("control_returns_int_one", _control_int_one, None),
        )
        for label, mutate, budget in cases:
            with self.subTest(case=label):
                self.h.reset()
                self.h.f.tick = 10
                self.h.interlock.submit_forward(CENTRAL)
                inv_calls = 0

                def _hook(fleet: gate.Fleet, fn=mutate) -> gate.Fleet:
                    nonlocal inv_calls
                    inv_calls += 1
                    if inv_calls == 2:
                        fn(fleet)
                    return fleet

                self.h.inventory_hook = _hook
                with self.assertRaises(action.Uncertain) as err:
                    self.h.interlock.confirm_completion(settlement_seconds=budget)
                self.assertEqual(str(err.exception), "action settlement unconfirmed")
                self.assertEqual(self.h.backend.reconciled_holds, {})
                self._assert_poisoned_and_blocked(
                    expected_completed=(),
                    expected_predecessor=self.h.predecessor,
                    expected_holds=1,
                    expected_dispatches=1,
                    expected_reconciles=0,
                    next_step=CENTRAL,
                )

        # Poll-loop non-bool stability flags also refuse immediately before reconciliation.
        for region in ("us-central1", signed.WEST):
            with self.subTest(poll_stable_int=region):
                self.h.reset()
                self.h.interlock.submit_forward(CENTRAL)

                def _poll_bool_hook(fleet: gate.Fleet, target_region: str = region) -> gate.Fleet:
                    fleet.stable[target_region] = 1  # type: ignore[assignment]
                    return fleet

                self.h.inventory_hook = _poll_bool_hook
                with self.assertRaises(action.Uncertain) as err:
                    self.h.interlock.confirm_completion()
                self.assertEqual(str(err.exception), "action settlement unconfirmed")
                self.assertEqual(self.h.backend.reconciled_holds, {})
                self._assert_poisoned_and_blocked(
                    expected_completed=(),
                    expected_predecessor=self.h.predecessor,
                    expected_holds=1,
                    expected_dispatches=1,
                    expected_reconciles=0,
                    next_step=CENTRAL,
                )

    def test_final_read_after_reconcile_abort_reservation_root_bool_and_slow_read(self) -> None:
        def _abort(fleet: gate.Fleet) -> None:
            self.h.backend.aborted = True

        def _lose_reservation(fleet: gate.Fleet) -> None:
            self.h.backend.reserved_plan = None

        def _alter_root(fleet: gate.Fleet) -> None:
            (self.h.root / "release").write_bytes(b"altered")

        def _stable_int_affected(fleet: gate.Fleet) -> None:
            fleet.stable["us-central1"] = 1  # type: ignore[assignment]

        def _stable_int_nonparticipant(fleet: gate.Fleet) -> None:
            fleet.stable[signed.WEST] = 1  # type: ignore[assignment]

        def _slow_last_read(fleet: gate.Fleet) -> None:
            self.h.f.tick = 15.0

        def _slow_final_control(fleet: gate.Fleet) -> None:
            def _late_control(scope: object, dl: float) -> bool:
                self.h.f.tick = 15.0
                return True

            self.h.backend.control_hook = _late_control

        def _final_control_wall_regress(fleet: gate.Fleet) -> None:
            def _regress_control(scope: object, dl: float) -> bool:
                self.h.f.wall -= 1
                return True

            self.h.backend.control_hook = _regress_control

        def _final_control_int_one(fleet: gate.Fleet) -> None:
            self.h.backend.control_hook = lambda scope, dl: 1  # type: ignore[return-value]

        cases = (
            ("aborted", _abort, None),
            ("lost_reservation", _lose_reservation, None),
            ("changed_release_root", _alter_root, None),
            ("stable_int_affected", _stable_int_affected, None),
            ("stable_int_nonparticipant", _stable_int_nonparticipant, None),
            ("slow_last_read_deadline", _slow_last_read, 5.0),
            ("slow_final_control_deadline", _slow_final_control, 5.0),
            ("final_control_wall_regression", _final_control_wall_regress, None),
            ("final_control_returns_int_one", _final_control_int_one, None),
        )
        for label, mutate, budget in cases:
            with self.subTest(case=label):
                self.h.reset()
                self.h.f.tick = 10
                self.h.interlock.submit_forward(CENTRAL)

                def _hook(fleet: gate.Fleet, fn=mutate) -> gate.Fleet:
                    if self.h.backend.reconciled_holds:
                        fn(fleet)
                    return fleet

                self.h.inventory_hook = _hook
                with self.assertRaises(action.Uncertain) as err:
                    self.h.interlock.confirm_completion(settlement_seconds=budget)
                self.assertEqual(str(err.exception), "action settlement unconfirmed")
                self.assertEqual(len(self.h.backend.reconciled_holds), 1)
                self.assertEqual([req.boundary for req in self.h.backend.live_checks], ["preflight", "completion"])
                self._assert_poisoned_and_blocked(
                    expected_completed=(),
                    expected_predecessor=self.h.predecessor,
                    expected_holds=1,
                    expected_dispatches=1,
                    expected_reconciles=1,
                    next_step=CENTRAL,
                )

    def test_reservation_canonical_types_before_and_after_reconcile(self) -> None:
        mutations = (
            (
                "action_run_bool",
                lambda r: replace(r, action=replace(r.action, run=True)),  # type: ignore[arg-type]
            ),
            (
                "action_attempt_bool",
                lambda r: replace(r, action=replace(r.action, attempt=True)),  # type: ignore[arg-type]
            ),
            (
                "action_ordinal_bool",
                lambda r: replace(r, action=replace(r.action, ordinal=True)),  # type: ignore[arg-type]
            ),
            (
                "transition_run_bool",
                lambda r: replace(r, transition=replace(r.transition, run=True)),  # type: ignore[arg-type]
            ),
            (
                "transition_attempt_bool",
                lambda r: replace(r, transition=replace(r.transition, attempt=True)),  # type: ignore[arg-type]
            ),
            (
                "target_drain_int",
                lambda r: replace(
                    r,
                    action=replace(
                        r.action,
                        targets=tuple((z, n, i, int(d)) for z, n, i, d in r.action.targets),  # type: ignore[arg-type]
                    ),
                ),
            ),
            (
                "replacing_set",
                lambda r: replace(r, replacing=set(r.replacing)),  # type: ignore[arg-type]
            ),
            (
                "reserved_subclass",
                lambda r: _ReservedSubclass(
                    r.action, r.transition, r.restoration, r.extra_templates, r.replacing
                ),
            ),
        )
        for phase in ("before_reconcile", "after_reconcile"):
            for label, mutate in mutations:
                with self.subTest(phase=phase, case=label):
                    self.h.reset()
                    plan = replace(
                        self.h.plan,
                        transition=replace(self.h.plan.transition, run=1, attempt=1),
                    )
                    root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                    os.chmod(root, 0o700)
                    self.h.root = root
                    self.h.plan = plan
                    self.h.interlock = self.h.make_protected_interlock(root=root, plan=plan)

                    sub = self.h.interlock.submit_forward(CENTRAL)
                    self.assertEqual(sub.ordinal, 1)
                    original = self.h.backend.reserved_plan
                    self.assertIsNotNone(original)
                    mutated = mutate(original)
                    self.assertEqual(mutated, original)

                    inv_calls = 0

                    def _hook(fleet: gate.Fleet, target_phase: str = phase, alt=mutated) -> gate.Fleet:
                        nonlocal inv_calls
                        inv_calls += 1
                        if (target_phase == "before_reconcile" and inv_calls == 2) or (
                            target_phase == "after_reconcile" and self.h.backend.reconciled_holds
                        ):
                            self.h.backend.reserved_plan = alt
                        return fleet

                    self.h.inventory_hook = _hook
                    with self.assertRaises(action.Uncertain) as err:
                        self.h.interlock.confirm_completion()
                    self.assertEqual(str(err.exception), "action settlement unconfirmed")
                    expected_reconciles = 0 if phase == "before_reconcile" else 1
                    self.assertEqual(len(self.h.backend.reconciled_holds), expected_reconciles)
                    self._assert_poisoned_and_blocked(
                        expected_completed=(),
                        expected_predecessor=self.h.predecessor,
                        expected_holds=1,
                        expected_dispatches=1,
                        expected_reconciles=expected_reconciles,
                        next_step=CENTRAL,
                    )

    def test_no_slow_work_after_final_control_check_in_protected_confirmation(self) -> None:
        self.h.interlock.submit_forward(CENTRAL)
        events: list[str] = []

        def _trace_inventory(fleet: gate.Fleet) -> gate.Fleet:
            events.append("inventory")
            return fleet

        def _trace_control(scope: object, dl: float) -> bool:
            events.append("control")
            return not self.h.backend.aborted

        def _trace_reconcile(did: str, dl: float) -> hold_mod.PredecessorEvidence:
            events.append("reconcile")
            return self.h.backend._reconcile_forward_default(did, dl)

        self.h.inventory_hook = _trace_inventory
        self.h.backend.control_hook = _trace_control
        self.h.backend.reconcile_hook = _trace_reconcile

        confirmed = self.h.interlock.confirm_completion()
        self.assertEqual(confirmed.action, CENTRAL)
        self.assertFalse(self.h.interlock.poisoned)
        self.assertFalse(self.h.interlock.has_inflight)
        self.assertEqual(len(self.h.backend.reconcile_calls), 1)
        self.assertEqual(
            events,
            [
                "control",
                "inventory",
                "control",
                "inventory",
                "control",
                "reconcile",
                "control",
                "inventory",
                "control",
            ],
        )
        self.assertEqual(events[-1], "control")


if __name__ == "__main__":
    unittest.main()
