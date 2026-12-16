"""Unit and protected-interlock integration tests for replacement_dispatch.

Exercises one-shot protected regional MIG template switch dispatch using
in-memory fake Compute transports, synthetic clocks, and the real
DeploymentInterlock.protected fixture (including forward hold reconciliation),
without subprocesses, network calls, or sleeps.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import uuid

from tools import deployment_interlock as interlock
from tools import release_custody as release
from tools import release_possession as gate
from tools import replacement_action as action
from tools import replacement_admission as admission
from tools import replacement_dispatch as dispatch_mod
from tools import replacement_hold as hold_mod
from tools import replacement_proof as proof
from tools import test_replacement_admission as signed
from tools import test_replacement_hold as hold_tests


CENTRAL = hold_tests.CENTRAL
WAVE = hold_tests.WAVE
WEST_STEP = hold_tests.WEST_STEP
WAVE_REGIONS = hold_tests.WAVE_REGIONS


def _parse_set_template_path(path: str) -> tuple[str, str, str]:
    prefix = f"/compute/v1/projects/{release.PROJECT}/regions/"
    assert path.startswith(prefix), path
    rest = path[len(prefix):]
    region, sep1, tail = rest.partition("/instanceGroupManagers/")
    assert sep1, path
    group, sep2, suffix = tail.partition("/setInstanceTemplate?requestId=")
    assert sep2, path
    return region, group, suffix


class FakeComputeTransport:
    """In-memory ComputeTransport recording requests with zero fleet side effects."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.op_seq = 100
        self.origins = ("https://www.googleapis.com", "https://compute.googleapis.com")
        self.status_seq = ("PENDING", "RUNNING", "DONE")
        self.handler = None
        self.responses: list = []

    def make_operation(
        self,
        region: str,
        group: str,
        request_id: str,
        *,
        origin: str | None = None,
        op_id: str | None = None,
        status: str | None = None,
        include_optional: bool = True,
    ) -> dict:
        if op_id is None:
            self.op_seq += 1
            op_id = str(self.op_seq)
        if origin is None:
            origin = self.origins[(len(self.calls) - 1) % len(self.origins)]
        if status is None:
            status = self.status_seq[(len(self.calls) - 1) % len(self.status_seq)]
        region_path = f"/compute/v1/projects/{release.PROJECT}/regions/{region}"
        manager_path = f"{region_path}/instanceGroupManagers/{group}"
        op_name = f"operation-set-template-{op_id}"
        row = {
            "clientOperationId": request_id,
            "operationType": "setInstanceTemplate",
            "targetLink": origin + manager_path,
            "id": op_id,
            "status": status,
        }
        if include_optional:
            row["kind"] = "compute#operation"
            row["region"] = origin + region_path
            row["name"] = op_name
            row["selfLink"] = f"{origin}{region_path}/operations/{op_name}"
            row["progress"] = 100 if status == "DONE" else 0
        return row

    def request(
        self,
        method: str,
        path: str,
        body: bytes,
        seconds: float,
        limit: int,
    ) -> tuple[int, bytes]:
        rec = {
            "method": method,
            "path": path,
            "body": body,
            "seconds": seconds,
            "limit": limit,
            "thread": threading.current_thread(),
        }
        self.calls.append(rec)
        if self.responses:
            nxt = self.responses.pop(0)
            return nxt(rec) if callable(nxt) else nxt
        if self.handler is not None:
            return self.handler(rec)
        region, group, request_id = _parse_set_template_path(path)
        op = self.make_operation(region, group, request_id)
        return 200, json.dumps(op, separators=(",", ":")).encode("utf-8")


class DispatchingProtectedBackend(hold_tests.ProtectedBackend):
    """ProtectedBackend wiring ProtectedDispatcher from retained admissions."""

    def __init__(self, harness: hold_tests.ProtectedInterlockTests) -> None:
        super().__init__(harness)
        self.transport = FakeComputeTransport()
        self.active_dispatcher: dispatch_mod.ProtectedDispatcher | None = None
        self.created_dispatchers: list[dispatch_mod.ProtectedDispatcher] = []
        self.dispatch_control_calls: list[tuple[admission.Reserved, float]] = []
        self.dispatch_control_hook = None
        self.capture_only = False
        self.captured_handoffs: list[tuple[dispatch_mod.ProtectedDispatcher, interlock.MutationScope, object, float]] = []

    def dispatch_check_control(self, scope: admission.Reserved, deadline: float) -> bool:
        self.dispatch_control_calls.append((scope, deadline))
        if self.dispatch_control_hook is not None:
            return self.dispatch_control_hook(scope, deadline)
        return self.check_control(scope, deadline)

    def retain_audit_prefix(
        self,
        decision: admission.Admission,
        digest: str,
        prefix: str,
        deadline: float,
    ) -> str:
        pinned = super().retain_audit_prefix(decision, digest, prefix, deadline)
        if pinned == prefix and self.mode not in ("expired after pin", "late after pin"):
            dispatcher = dispatch_mod.ProtectedDispatcher(
                decision,
                digest,
                self.transport,
                self.dispatch_check_control,
            )
            self.active_dispatcher = dispatcher
            self.created_dispatchers.append(dispatcher)
        return pinned

    def dispatch_replacement(self, scope: interlock.MutationScope, preflight, deadline: float) -> bool:
        if self.dispatch_hook is not None:
            return self.dispatch_hook(scope, preflight, deadline)
        dispatcher, self.active_dispatcher = self.active_dispatcher, None
        if dispatcher is None:
            raise proof.Refused("missing retained dispatcher")
        if self.capture_only:
            self.captured_handoffs.append((dispatcher, scope, preflight, deadline))
            raise RuntimeError("captured handoff")
        if self.mode == "abort at preflight":
            self.aborted = True
        if self.preflight_hook is not None:
            def wrapped_preflight() -> None:
                self.preflight_hook(scope, preflight, deadline)
            ok = dispatcher.dispatch_replacement(scope, wrapped_preflight, deadline)
        else:
            ok = dispatcher.dispatch_replacement(scope, preflight, deadline)
        self.dispatches.append(scope)
        if ok and scope.hold_receipt_sha256 is not None:
            self._dispatch_by_hold_sha[scope.hold_receipt_sha256] = (scope, self.h.f.wall)
        if self.auto_settle:
            self.h.settle_scope(scope)
        return ok


class ProtectedDispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = hold_tests.ProtectedInterlockTests()
        self.addCleanup(self.h.doCleanups)
        self.h.setUp()
        self.enterContext(patch.object(dispatch_mod, "time", admission.time))
        self.reset_harness()

    def reset_harness(self, *, auto_settle: bool = False, bootstrap: bool = False) -> None:
        self.h.reset(backend_cls=DispatchingProtectedBackend)
        self.backend: DispatchingProtectedBackend = self.h.backend
        self.backend.auto_settle = auto_settle
        if bootstrap:
            self.backend.generation = 0
            pred = hold_mod.PredecessorEvidence(
                generation=0,
                settlement_sha256="1" * 64,
                audit_sha256="2" * 64,
                hold_sha256="3" * 64,
            )
            root = Path(self.enterContext(tempfile.TemporaryDirectory()))
            self.h.interlock = self.h.make_protected_interlock(root=root, predecessor=pred)

    def _capture_retained(
        self,
        *,
        step: str = CENTRAL,
        recovery_region: str | None = None,
        bootstrap: bool = False,
        run_central_first: bool = False,
    ) -> tuple[
        admission.Admission,
        str,
        interlock.MutationScope,
        float,
        FakeComputeTransport,
    ]:
        self.reset_harness(auto_settle=True, bootstrap=bootstrap)
        if run_central_first:
            self.h.interlock.run_forward(CENTRAL)
        if recovery_region is not None:
            self.h.live.targets[recovery_region] = self.h.f.targets[recovery_region]
            rkey = next(k for k, m in self.h.live.members.items() if m.region == recovery_region)
            self.h.live.members[rkey] = replace(
                self.h.live.members[rkey], template=self.h.f.targets[recovery_region]
            )
            self.h.f.images[rkey] = signed.INCOMING
            self.h.sync_documents()
        self.backend.auto_settle = False
        self.backend.capture_only = True
        with self.assertRaises(action.Uncertain):
            if recovery_region is not None:
                self.h.interlock.submit_recovery(recovery_region)
            else:
                self.h.interlock.submit_forward(step)
        decision, digest, _ = self.backend.pinned_prefixes[-1]
        _, scope, _, deadline = self.backend.captured_handoffs[-1]
        return decision, digest, scope, deadline, FakeComputeTransport()

    def _fresh_dispatcher(
        self,
        decision: admission.Admission,
        digest: str,
        transport: FakeComputeTransport | None = None,
        check_control=None,
    ) -> tuple[dispatch_mod.ProtectedDispatcher, FakeComputeTransport]:
        tr = FakeComputeTransport() if transport is None else transport
        ctl = (lambda reserved, deadline: True) if check_control is None else check_control
        return dispatch_mod.ProtectedDispatcher(decision, digest, tr, ctl), tr

    def test_end_to_end_forward_central_joint_two_region_wave_and_west(self) -> None:
        self.reset_harness(auto_settle=False)
        before_central = self.h.live.targets.copy()

        # Wave 1: us-central1 submitted to fake transport without fleet side effects.
        sub1 = self.h.interlock.submit_forward(CENTRAL)
        self.assertEqual(self.h.live.targets, before_central)
        self.assertEqual(len(self.backend.transport.calls), 1)
        call1 = self.backend.transport.calls[0]
        self.assertEqual(call1["method"], "POST")
        reg1, grp1, req1 = _parse_set_template_path(call1["path"])
        self.assertEqual((reg1, grp1), ("us-central1", gate.REGIONS["us-central1"]))
        self.assertEqual(uuid.UUID(req1).version, 4)
        self.assertEqual(json.loads(call1["body"]), {"instanceTemplate": self.h.f.targets["us-central1"]})
        self.assertEqual(call1["limit"], dispatch_mod.MAX_RESPONSE_BYTES)
        self.assertGreater(call1["seconds"], 0)
        self.assertLessEqual(call1["seconds"], dispatch_mod.MAX_REQUEST_SECONDS)
        self.assertIs(call1["thread"], threading.current_thread())
        disp1 = self.backend.created_dispatchers[0]
        self.assertTrue(disp1.consumed)
        self.assertEqual(len(disp1.accepted_operations), 1)
        op1 = disp1.accepted_operations[0]
        self.assertEqual((op1.region, op1.group, op1.request_id), ("us-central1", grp1, req1))
        self.assertIn(op1.status, ("PENDING", "RUNNING", "DONE"))
        # Accepted submission is distinct from completed settlement; repr leaks no details.
        self.assertNotIn(req1, repr(op1))
        self.assertNotIn(op1.template, repr(op1))
        self.assertNotIn(self.h.f.targets["us-central1"], repr(disp1))
        self.assertTrue(self.h.interlock.has_inflight)
        # Re-using the consumed dispatcher is refused with zero extra sends.
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            disp1.dispatch_replacement(self.backend.dispatches[-1], lambda: None, sub1.ordinal + 200)
        self.assertEqual(len(self.backend.transport.calls), 1)

        # Explicitly settle Wave 1 and confirm completion.
        self.h.settle_scope(self.backend.dispatches[-1])
        self.h.interlock.confirm_completion()
        self.assertEqual(len(self.backend.reconciled_holds), 1)

        # Wave 2: 2-region joint wave (europe-west4 + us-east4) with distinct origins & op IDs.
        self.backend.dispatch_control_calls.clear()
        self.h.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.transport.calls), 3)
        wave_calls = self.backend.transport.calls[1:]
        self.assertEqual(len(self.backend.dispatch_control_calls), 2)
        seen_req_ids = set()
        for expected_region, call in zip(sorted(WAVE_REGIONS), wave_calls):
            self.assertEqual(call["method"], "POST")
            reg, grp, req_id = _parse_set_template_path(call["path"])
            self.assertEqual((reg, grp), (expected_region, gate.REGIONS[expected_region]))
            self.assertEqual(uuid.UUID(req_id).version, 4)
            seen_req_ids.add(req_id)
            self.assertEqual(json.loads(call["body"]), {"instanceTemplate": self.h.f.targets[expected_region]})
            self.assertEqual(call["limit"], dispatch_mod.MAX_RESPONSE_BYTES)
            self.assertIs(call["thread"], threading.current_thread())
        self.assertEqual(len(seen_req_ids), 2)
        disp2 = self.backend.created_dispatchers[1]
        self.assertTrue(disp2.consumed)
        self.assertEqual(tuple(op.region for op in disp2.accepted_operations), tuple(sorted(WAVE_REGIONS)))
        self.assertEqual(len({op.operation_id for op in disp2.accepted_operations}), 2)
        self.assertTrue(self.h.interlock.has_inflight)

        self.h.settle_scope(self.backend.dispatches[-1])
        self.h.interlock.confirm_completion()
        self.assertEqual(len(self.backend.reconciled_holds), 2)

        # Wave 3: us-west1 and finalize.
        self.h.interlock.submit_forward(WEST_STEP)
        self.assertEqual(len(self.backend.transport.calls), 4)
        reg3, grp3, _ = _parse_set_template_path(self.backend.transport.calls[3]["path"])
        self.assertEqual((reg3, grp3), (signed.WEST, gate.REGIONS[signed.WEST]))
        self.h.settle_scope(self.backend.dispatches[-1])
        self.h.interlock.confirm_completion()
        self.assertEqual(len(self.backend.reconciled_holds), 3)
        finalized = self.h.interlock.finalize()
        self.assertEqual(set(finalized.epochs), self.h.all_epochs)

    def test_recovery_primary_and_regional_dispatch(self) -> None:
        # Part A: primary recovery for us-central1 restores prior template, not forward target.
        self.reset_harness(auto_settle=False)
        self.h.live.targets["us-central1"] = self.h.f.targets["us-central1"]
        ckey = next(k for k, m in self.h.live.members.items() if m.region == "us-central1")
        self.h.live.members[ckey] = replace(self.h.live.members[ckey], template=self.h.f.targets["us-central1"])
        self.h.f.images[ckey] = signed.INCOMING
        self.h.sync_documents()

        self.h.interlock.submit_recovery("us-central1")
        self.assertEqual(len(self.backend.transport.calls), 1)
        call = self.backend.transport.calls[0]
        reg, grp, req_id = _parse_set_template_path(call["path"])
        self.assertEqual((reg, grp), ("us-central1", gate.REGIONS["us-central1"]))
        self.assertEqual(json.loads(call["body"]), {"instanceTemplate": self.h.f.names["us-central1"]})
        self.assertEqual(self.backend.dispatches[-1].action, gate.PRIMARY_RECOVERY)
        self.assertEqual(self.backend.created_dispatchers[0].accepted_operations[0].request_id, req_id)
        self.h.settle_scope(self.backend.dispatches[-1])
        confirmed = self.h.interlock.confirm_completion()
        self.assertEqual(confirmed.regions, ("us-central1",))

        # Part B: regional recovery (recovery:europe-west4) after partial Wave 2 touches only europe-west4.
        self.reset_harness(auto_settle=True)
        self.h.interlock.run_forward(CENTRAL)
        self.backend.auto_settle = False
        self.h.interlock.submit_forward(WAVE)
        region, _ = WAVE_REGIONS
        self.h.settle_scope(self.backend.dispatches[-1], regions_to_settle=(region,))
        self.h.f.wall += 1
        calls_before = len(self.backend.transport.calls)

        self.h.interlock.submit_recovery(region)
        self.assertEqual(len(self.backend.transport.calls), calls_before + 1)
        rec_call = self.backend.transport.calls[-1]
        reg_r, grp_r, _ = _parse_set_template_path(rec_call["path"])
        self.assertEqual((reg_r, grp_r), (region, gate.REGIONS[region]))
        self.assertEqual(json.loads(rec_call["body"]), {"instanceTemplate": self.h.f.names[region]})
        self.assertEqual(self.backend.dispatches[-1].action, f"recovery:{region}")
        self.h.settle_scope(self.backend.dispatches[-1])
        self.h.interlock.confirm_completion()

    def test_zero_sends_on_failed_preflight_and_exact_execution_order(self) -> None:
        decision, digest, scope, deadline, _ = self._capture_retained(step=WAVE, run_central_first=True)

        # Failed preflight (both Refused and RuntimeError) never leaks text and performs zero sends.
        for err in (proof.Refused("private-preflight-token"), RuntimeError("private-runtime-token")):
            with self.subTest(error=type(err).__name__):
                control_calls = []
                disp, tr = self._fresh_dispatcher(
                    decision,
                    digest,
                    check_control=lambda r, d: (control_calls.append(r), True)[1],
                )
                def bad_preflight() -> None:
                    raise err
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$") as caught:
                    disp.dispatch_replacement(scope, bad_preflight, deadline)
                self.assertNotIn("private-", str(caught.exception))
                self.assertEqual(tr.calls, [])
                self.assertEqual(control_calls, [])
                self.assertTrue(disp.consumed)
                # Consumed even on refusal: cannot succeed with a valid preflight afterwards.
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    disp.dispatch_replacement(scope, lambda: None, deadline)
                self.assertEqual(tr.calls, [])

        # Verify exact synchronous ordering for 2-region joint wave: preflight once before control+send per region.
        events: list[str] = []
        tr = FakeComputeTransport()
        def record_send(rec: dict) -> tuple[int, bytes]:
            reg, grp, req_id = _parse_set_template_path(rec["path"])
            events.append(f"send:{reg}")
            return 200, json.dumps(tr.make_operation(reg, grp, req_id)).encode("utf-8")
        tr.handler = record_send
        def record_control(reserved: admission.Reserved, ctl_deadline: float) -> bool:
            events.append(f"control:{len([e for e in events if e.startswith('control:')]) + 1}")
            return True
        disp = dispatch_mod.ProtectedDispatcher(decision, digest, tr, record_control)
        self.assertTrue(disp.dispatch_replacement(scope, lambda: events.append("preflight"), deadline))
        self.assertEqual(
            events,
            ["preflight", "control:1", f"send:{sorted(WAVE_REGIONS)[0]}", "control:2", f"send:{sorted(WAVE_REGIONS)[1]}"],
        )

        # Real interlock preflight failure (boot_id changed during preparation) -> 0 transport sends.
        self.reset_harness(auto_settle=False)
        ckey = next(k for k, m in self.h.live.members.items() if m.region == "us-central1")
        def reboot_during_prep(sc, preflight, dl):
            self.h.boot_ids[ckey] = "d" * 32
            preflight()
        self.backend.preflight_hook = reboot_during_prep
        with self.assertRaises(action.Uncertain):
            self.h.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.h.interlock.poisoned)
        self.assertEqual(self.backend.transport.calls, [])

    def test_invalid_and_drifted_scope_refused_with_zero_sends(self) -> None:
        # Use bootstrap generation=0 so ordinal=1, attempt=1, hold_generation=1 test bool/int strictness!
        decision1, digest1, scope1, deadline1, _ = self._capture_retained(step=CENTRAL, bootstrap=True)
        self.assertEqual((scope1.attempt, scope1.ordinal, scope1.hold_generation), (1, 1, 1))
        decision_w, digest_w, scope_w, deadline_w, _ = self._capture_retained(step=WAVE, run_central_first=True)

        # Also check run=1 bool confusion directly by constructing a decision with run=1 if needed;
        # here attempt=1, ordinal=1, hold_generation=1 all match True numerically in Python!
        single_cases = [
            ("none_scope", None),
            ("dict_scope", {"action": scope1.action}),
            ("wrong_run", replace(scope1, run=scope1.run + 1)),
            ("bool_run", replace(scope1, run=True)),
            ("wrong_attempt", replace(scope1, attempt=scope1.attempt + 1)),
            ("bool_attempt", replace(scope1, attempt=True)),
            ("wrong_ordinal", replace(scope1, ordinal=scope1.ordinal + 1)),
            ("bool_ordinal", replace(scope1, ordinal=True)),
            ("wrong_source", replace(scope1, source="f" * 40)),
            ("wrong_reservation", replace(scope1, reservation_sha256="f" * 64)),
            ("wrong_action", replace(scope1, action=WAVE)),
            ("wrong_template", replace(scope1, region_targets=(("us-central1", self.h.f.names["us-central1"]),))),
            ("unknown_region_target", replace(scope1, region_targets=(("mars-west1", self.h.f.targets["us-central1"]),))),
            ("list_region_targets", replace(scope1, region_targets=list(scope1.region_targets))),
            ("wrong_outgoing_zone", replace(scope1, outgoing=(("us-central1-z", scope1.outgoing[0][1], scope1.outgoing[0][2]),))),
            ("wrong_outgoing_name", replace(scope1, outgoing=((scope1.outgoing[0][0], "quill-enclave-mig-other", scope1.outgoing[0][2]),))),
            ("wrong_outgoing_id", replace(scope1, outgoing=((scope1.outgoing[0][0], scope1.outgoing[0][1], "999"),))),
            ("duplicate_outgoing", replace(scope1, outgoing=scope1.outgoing + scope1.outgoing)),
            ("wrong_boot_id", replace(scope1, outgoing_boots=((*scope1.outgoing_boots[0][:3], "f" * 32),))),
            ("empty_outgoing_boots", replace(scope1, outgoing_boots=())),
            ("wrong_nonce", replace(scope1, nonce_sha256="f" * 64)),
            ("wrong_decision_sha", replace(scope1, decision_sha256="f" * 64)),
            ("wrong_hold_receipt", replace(scope1, hold_receipt_sha256="f" * 64)),
            ("none_hold_receipt", replace(scope1, hold_receipt_sha256=None)),
            ("wrong_hold_generation", replace(scope1, hold_generation=scope1.hold_generation + 1)),
            ("bool_hold_generation", replace(scope1, hold_generation=True)),
            ("none_hold_generation", replace(scope1, hold_generation=None)),
        ]
        for label, bad_scope in single_cases:
            with self.subTest(scope_case=label):
                preflight_called = False
                def mark_preflight() -> None:
                    nonlocal preflight_called
                    preflight_called = True
                disp, tr = self._fresh_dispatcher(decision1, digest1)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    disp.dispatch_replacement(bad_scope, mark_preflight, deadline1)
                self.assertFalse(preflight_called)
                self.assertEqual(tr.calls, [])
                self.assertTrue(disp.consumed)
                # Cannot reuse with the valid scope after a refused call.
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    disp.dispatch_replacement(scope1, mark_preflight, deadline1)
                self.assertEqual(tr.calls, [])

        # Also verify exact bool/int rejection when run == 1 (True == 1 in Python).
        act_run1 = replace(decision1.reserved.action, run=1)
        trans_run1 = replace(decision1.reserved.transition, run=1)
        res_run1 = replace(decision1.reserved, action=act_run1, transition=trans_run1)
        vhold_run1 = replace(decision1.hold.hold, transition_sha256=hold_mod.transition_digest(res_run1))
        dec_run1 = replace(decision1, reserved=res_run1, hold=replace(decision1.hold, hold=vhold_run1))
        dig_run1 = action._digest(dec_run1)
        scope_run1 = replace(scope1, run=1, decision_sha256=dig_run1)
        disp_run1, tr_run1 = self._fresh_dispatcher(dec_run1, dig_run1)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            disp_run1.dispatch_replacement(replace(scope_run1, run=True), lambda: None, deadline1)
        self.assertEqual(tr_run1.calls, [])
        self.assertTrue(disp_run1.consumed)

        # Partial or reordered joint wave scope refused with 0 sends.
        wave_cases = [
            ("partial_joint_wave_first", replace(scope_w, region_targets=scope_w.region_targets[:1])),
            ("partial_joint_wave_second", replace(scope_w, region_targets=scope_w.region_targets[1:])),
            ("unsorted_joint_wave", replace(scope_w, region_targets=tuple(reversed(scope_w.region_targets)))),
            ("reordered_outgoing", replace(scope_w, outgoing=tuple(reversed(scope_w.outgoing)))),
            ("reordered_outgoing_boots", replace(scope_w, outgoing_boots=tuple(reversed(scope_w.outgoing_boots)))),
            ("partial_outgoing", replace(scope_w, outgoing=scope_w.outgoing[:1])),
        ]
        for label, bad_scope in wave_cases:
            with self.subTest(wave_scope_case=label):
                disp, tr = self._fresh_dispatcher(decision_w, digest_w)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    disp.dispatch_replacement(bad_scope, lambda: None, deadline_w)
                self.assertEqual(tr.calls, [])
                self.assertTrue(disp.consumed)

    def test_construction_refuses_non_protected_drift_invalid_shapes_and_duplicates(self) -> None:
        decision, digest, _, _, tr = self._capture_retained(step=CENTRAL)
        decision_w, _, _, _, _ = self._capture_retained(step=WAVE, run_central_first=True)
        ctl = lambda r, d: True

        # Non-protected decision (hold=None) refused.
        non_protected = replace(decision, hold=None)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            dispatch_mod.ProtectedDispatcher(non_protected, action._digest(non_protected), tr, ctl)

        # Digest mismatch or zero digest refused.
        for bad_digest in ("1" * 64, "0" * 64, "", None, 123):
            with self.subTest(bad_digest=bad_digest):
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    dispatch_mod.ProtectedDispatcher(decision, bad_digest, tr, ctl)

        # Invalid transport or control callback refused.
        for bad_tr, bad_ctl in ((object(), ctl), (None, ctl), (tr, None), (tr, "not-callable")):
            with self.subTest(bad_tr=type(bad_tr).__name__, bad_ctl=type(bad_ctl).__name__):
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    dispatch_mod.ProtectedDispatcher(decision, digest, bad_tr, bad_ctl)

        # Unknown action name and malformed recovery shapes refused.
        for bad_action in ("unknown-action", "recovery:mars-west1", "recovery:", "Recover us-west1"):
            with self.subTest(bad_action=bad_action):
                bad_act = replace(decision.reserved.action, name=bad_action)
                bad_ev = replace(decision.evidence, action=bad_action)
                bad_dec = replace(decision, reserved=replace(decision.reserved, action=bad_act), evidence=bad_ev)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    dispatch_mod.ProtectedDispatcher(bad_dec, action._digest(bad_dec), tr, ctl)

        # Partial joint wave in retained decision (missing second region in kept_templates / targets) refused.
        partial_ev = replace(decision_w.evidence, kept_templates=decision_w.evidence.kept_templates[:1])
        partial_dec = replace(decision_w, evidence=partial_ev)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            dispatch_mod.ProtectedDispatcher(partial_dec, action._digest(partial_dec), tr, ctl)

        # Joint wave with outgoing VMs only in 1 of the 2 regions refused.
        one_target = decision_w.reserved.action.targets[:1]
        one_boot = decision_w.hold.hold.outgoing_boots[:1]
        one_ev = replace(decision_w.evidence, outgoing=decision_w.evidence.outgoing[:1])
        one_hold = replace(decision_w.hold, hold=replace(decision_w.hold.hold, outgoing_boots=one_boot))
        one_dec = replace(
            decision_w,
            reserved=replace(decision_w.reserved, action=replace(decision_w.reserved.action, targets=one_target)),
            evidence=one_ev,
            hold=one_hold,
        )
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            dispatch_mod.ProtectedDispatcher(one_dec, action._digest(one_dec), tr, ctl)

        # Duplicate outgoing identity / boot_id refused.
        dup_t = decision.reserved.action.targets * 2
        dup_b = decision.hold.hold.outgoing_boots * 2
        dup_ev = replace(decision.evidence, outgoing=decision.evidence.outgoing * 2)
        dup_hold = replace(decision.hold, hold=replace(decision.hold.hold, outgoing_boots=dup_b))
        dup_dec = replace(
            decision,
            reserved=replace(decision.reserved, action=replace(decision.reserved.action, targets=dup_t)),
            evidence=dup_ev,
            hold=dup_hold,
        )
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            dispatch_mod.ProtectedDispatcher(dup_dec, action._digest(dup_dec), tr, ctl)

        # Invalid template URL (wrong project / non-canonical host) refused.
        bad_tpl = "https://example.com/compute/v1/projects/" + release.PROJECT + "/global/instanceTemplates/bad"
        bad_targets = tuple((r, bad_tpl if r == "us-central1" else t) for r, t in decision.reserved.transition.targets)
        bad_trans = replace(decision.reserved.transition, targets=bad_targets)
        bad_res = replace(decision.reserved, transition=bad_trans)
        bad_ev = replace(decision.evidence, kept_templates=(("us-central1", bad_tpl),))
        bad_hold = replace(
            decision.hold,
            hold=replace(decision.hold.hold, transition_sha256=hold_mod.transition_digest(bad_res)),
        )
        bad_tpl_dec = replace(decision, reserved=bad_res, evidence=bad_ev, hold=bad_hold)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            dispatch_mod.ProtectedDispatcher(bad_tpl_dec, action._digest(bad_tpl_dec), tr, ctl)

        # Invalid group name in gate.REGIONS refused.
        with patch.dict(gate.REGIONS, {"us-central1": "../bad-group"}):
            with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                dispatch_mod.ProtectedDispatcher(decision, digest, tr, ctl)

        # Already expired or past-deadline decision refused at construction.
        expired_dec = replace(decision, expires_at=int(self.h.f.wall))
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            dispatch_mod.ProtectedDispatcher(expired_dec, action._digest(expired_dec), tr, ctl)
        late_dec = replace(decision, deadline=float(self.h.f.tick))
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            dispatch_mod.ProtectedDispatcher(late_dec, action._digest(late_dec), tr, ctl)
        huge_dl_dec = replace(decision, deadline=float(self.h.f.tick + gate.GATE_SECONDS + 10))
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            dispatch_mod.ProtectedDispatcher(huge_dl_dec, action._digest(huge_dl_dec), tr, ctl)

    def test_deadlines_wall_expiry_and_monotonic_non_regression(self) -> None:
        decision, digest, scope, deadline, _ = self._capture_retained(step=WAVE, run_central_first=True)
        base_wall, base_tick = self.h.f.wall, self.h.f.tick

        # Invalid caller deadlines -> Refused with 0 sends.
        for bad_dl in (0, -5, self.h.f.tick, True, float("nan"), float("inf"), None, "240"):
            with self.subTest(bad_deadline=bad_dl):
                self.h.f.wall, self.h.f.tick = base_wall, base_tick
                disp, tr = self._fresh_dispatcher(decision, digest)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    disp.dispatch_replacement(scope, lambda: None, bad_dl)
                self.assertEqual(tr.calls, [])

        # Tighter caller deadline bounds transport seconds.
        self.h.f.wall, self.h.f.tick = base_wall, base_tick
        disp, tr = self._fresh_dispatcher(decision, digest)
        tight = self.h.f.tick + 7.5
        self.assertTrue(disp.dispatch_replacement(scope, lambda: None, tight))
        self.assertEqual(len(tr.calls), 2)
        self.assertEqual(tr.calls[0]["seconds"], 7.5)

        # Pre-send expiry/regression during preflight or before first control -> Refused, 0 sends.
        def mutate_wall_expire() -> None:
            self.h.f.wall = decision.expires_at
        def mutate_tick_expire() -> None:
            self.h.f.tick = deadline
        def mutate_tick_regress() -> None:
            self.h.f.tick -= 1
        def mutate_wall_regress() -> None:
            self.h.f.wall -= 1

        for label, mut in (
            ("wall_expired", mutate_wall_expire),
            ("deadline_expired", mutate_tick_expire),
            ("mono_regressed", mutate_tick_regress),
            ("wall_regressed", mutate_wall_regress),
        ):
            with self.subTest(before_send=label):
                self.h.f.wall, self.h.f.tick = base_wall, base_tick
                disp, tr = self._fresh_dispatcher(decision, digest)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    disp.dispatch_replacement(scope, mut, deadline)
                self.assertEqual(tr.calls, [])

        # Expiry or clock regression DURING/AFTER first send -> Uncertain, no 2nd region sent!
        for label, mut in (
            ("wall_expired_after_send1", mutate_wall_expire),
            ("deadline_expired_after_send1", mutate_tick_expire),
            ("mono_regressed_after_send1", mutate_tick_regress),
            ("wall_regressed_after_send1", mutate_wall_regress),
        ):
            with self.subTest(during_send=label):
                self.h.f.wall, self.h.f.tick = base_wall, base_tick
                tr = FakeComputeTransport()
                def late_send(rec: dict) -> tuple[int, bytes]:
                    reg, grp, req_id = _parse_set_template_path(rec["path"])
                    mut()
                    return 200, json.dumps(tr.make_operation(reg, grp, req_id)).encode("utf-8")
                tr.handler = late_send
                disp = dispatch_mod.ProtectedDispatcher(decision, digest, tr, lambda r, d: True)
                with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$"):
                    disp.dispatch_replacement(scope, lambda: None, deadline)
                self.assertEqual(len(tr.calls), 1)
                self.assertTrue(disp.consumed)

    def test_per_request_cutoff_overrun_in_joint_wave(self) -> None:
        decision, digest, scope, deadline, _ = self._capture_retained(step=WAVE, run_central_first=True)
        base_wall, base_tick = self.h.f.wall, self.h.f.tick
        first_region = sorted(WAVE_REGIONS)[0]

        # First transport overrun in a joint wave: valid reply, caller deadline and wall expiry still good.
        first_cases = [
            ("patched_mono_exact", 5, 5, 0),
            ("patched_mono_over", 5, 6, 0),
            ("patched_wall_exact", 5, 0, 5),
            ("patched_wall_over", 5, 0, 6),
            ("patched_both_over", 5, 6, 6),
            ("default_mono_over", dispatch_mod.MAX_REQUEST_SECONDS, dispatch_mod.MAX_REQUEST_SECONDS + 1, 0),
            ("default_wall_over", dispatch_mod.MAX_REQUEST_SECONDS, 0, dispatch_mod.MAX_REQUEST_SECONDS + 1),
        ]
        for label, cap, dtick, dwall in first_cases:
            with self.subTest(first_overrun=label):
                self.h.f.wall, self.h.f.tick = base_wall, base_tick
                tr = FakeComputeTransport()
                def late_first(rec: dict, dt=dtick, dw=dwall, transport=tr) -> tuple[int, bytes]:
                    reg, grp, req_id = _parse_set_template_path(rec["path"])
                    self.h.f.tick += dt
                    self.h.f.wall += dw
                    return 200, json.dumps(transport.make_operation(reg, grp, req_id)).encode("utf-8")
                tr.handler = late_first
                with patch.object(dispatch_mod, "MAX_REQUEST_SECONDS", cap):
                    disp = dispatch_mod.ProtectedDispatcher(decision, digest, tr, lambda r, d: True)
                    with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$"):
                        disp.dispatch_replacement(scope, lambda: None, deadline)
                    self.assertLess(self.h.f.tick, deadline)
                    self.assertLess(self.h.f.wall, decision.expires_at)
                    self.assertEqual(len(tr.calls), 1)
                    self.assertEqual(tr.calls[0]["seconds"], float(cap))
                    self.assertEqual(disp.accepted_operations, ())
                    self.assertTrue(disp.consumed)
                    with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                        disp.dispatch_replacement(scope, lambda: None, deadline)
                    self.assertEqual(len(tr.calls), 1)

        # Second transport overrun in a joint wave: first succeeds within cap, second overruns with valid reply.
        second_cases = [
            ("patched_mono_exact", 5, 2, 5, 0),
            ("patched_mono_over", 5, 2, 6, 0),
            ("patched_wall_exact", 5, 2, 0, 5),
            ("patched_wall_over", 5, 2, 0, 6),
            ("patched_both_over", 5, 2, 6, 6),
            ("default_mono_over", dispatch_mod.MAX_REQUEST_SECONDS, 3, dispatch_mod.MAX_REQUEST_SECONDS + 1, 0),
            ("default_wall_over", dispatch_mod.MAX_REQUEST_SECONDS, 3, 0, dispatch_mod.MAX_REQUEST_SECONDS + 1),
        ]
        for label, cap, first_dur, dtick2, dwall2 in second_cases:
            with self.subTest(second_overrun=label):
                self.h.f.wall, self.h.f.tick = base_wall, base_tick
                tr = FakeComputeTransport()
                def late_second(
                    rec: dict,
                    d1=first_dur,
                    dt2=dtick2,
                    dw2=dwall2,
                    transport=tr,
                ) -> tuple[int, bytes]:
                    reg, grp, req_id = _parse_set_template_path(rec["path"])
                    if len(transport.calls) == 1:
                        self.h.f.tick += d1
                        self.h.f.wall += d1
                    else:
                        self.h.f.tick += dt2
                        self.h.f.wall += dw2
                    return 200, json.dumps(transport.make_operation(reg, grp, req_id)).encode("utf-8")
                tr.handler = late_second
                with patch.object(dispatch_mod, "MAX_REQUEST_SECONDS", cap):
                    disp = dispatch_mod.ProtectedDispatcher(decision, digest, tr, lambda r, d: True)
                    with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$"):
                        disp.dispatch_replacement(scope, lambda: None, deadline)
                    self.assertLess(self.h.f.tick, deadline)
                    self.assertLess(self.h.f.wall, decision.expires_at)
                    self.assertEqual(len(tr.calls), 2)
                    self.assertEqual(tr.calls[0]["seconds"], float(cap))
                    self.assertEqual(tr.calls[1]["seconds"], float(cap))
                    self.assertEqual(len(disp.accepted_operations), 1)
                    self.assertEqual(disp.accepted_operations[0].region, first_region)
                    self.assertTrue(disp.consumed)
                    with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                        disp.dispatch_replacement(scope, lambda: None, deadline)
                    self.assertEqual(len(tr.calls), 2)
                    self.assertEqual(len(disp.accepted_operations), 1)

        # Post-parse overrun: transport returns within cap, reply parsing crosses per-request cutoff.
        orig_loads = gate.check._loads_strict_object
        for label, parse_dtick, parse_dwall in (("parse_mono_over", 1, 0), ("parse_wall_over", 0, 1)):
            with self.subTest(post_parse=label):
                self.h.f.wall, self.h.f.tick = base_wall, base_tick
                tr = FakeComputeTransport()
                def almost_late(rec: dict, transport=tr) -> tuple[int, bytes]:
                    reg, grp, req_id = _parse_set_template_path(rec["path"])
                    self.h.f.tick += 4
                    self.h.f.wall += 4
                    return 200, json.dumps(transport.make_operation(reg, grp, req_id)).encode("utf-8")
                tr.handler = almost_late
                def slow_loads(raw, *args, dt=parse_dtick, dw=parse_dwall, **kwargs):
                    self.h.f.tick += dt
                    self.h.f.wall += dw
                    return orig_loads(raw, *args, **kwargs)
                with (
                    patch.object(dispatch_mod, "MAX_REQUEST_SECONDS", 5),
                    patch.object(gate.check, "_loads_strict_object", side_effect=slow_loads),
                ):
                    disp = dispatch_mod.ProtectedDispatcher(decision, digest, tr, lambda r, d: True)
                    with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$"):
                        disp.dispatch_replacement(scope, lambda: None, deadline)
                    self.assertLess(self.h.f.tick, deadline)
                    self.assertLess(self.h.f.wall, decision.expires_at)
                    self.assertEqual(len(tr.calls), 1)
                    self.assertEqual(disp.accepted_operations, ())
                    self.assertTrue(disp.consumed)
                    with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                        disp.dispatch_replacement(scope, lambda: None, deadline)
                    self.assertEqual(len(tr.calls), 1)

        # Control duration and per-request cutoff pinning: each send gets its own fresh cap after control.
        self.h.f.wall, self.h.f.tick = base_wall, base_tick
        tr_ok = FakeComputeTransport()
        def slow_ctl(reserved: admission.Reserved, ctl_deadline: float) -> bool:
            self.h.f.tick += 3
            self.h.f.wall += 3
            return True
        def within_each_cap(rec: dict) -> tuple[int, bytes]:
            reg, grp, req_id = _parse_set_template_path(rec["path"])
            self.h.f.tick += 4
            self.h.f.wall += 4
            return 200, json.dumps(tr_ok.make_operation(reg, grp, req_id)).encode("utf-8")
        tr_ok.handler = within_each_cap
        with patch.object(dispatch_mod, "MAX_REQUEST_SECONDS", 5):
            disp_ok = dispatch_mod.ProtectedDispatcher(decision, digest, tr_ok, slow_ctl)
            self.assertTrue(disp_ok.dispatch_replacement(scope, lambda: None, deadline))
            self.assertEqual(len(tr_ok.calls), 2)
            self.assertEqual(tuple(op.region for op in disp_ok.accepted_operations), tuple(sorted(WAVE_REGIONS)))

        # Invalid MAX_REQUEST_SECONDS refused with zero sends.
        for bad_cap in (0, -1, True, float("nan"), float("inf")):
            with self.subTest(bad_cap=bad_cap):
                self.h.f.wall, self.h.f.tick = base_wall, base_tick
                with patch.object(dispatch_mod, "MAX_REQUEST_SECONDS", bad_cap):
                    disp_bad, tr_bad = self._fresh_dispatcher(decision, digest)
                    with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                        disp_bad.dispatch_replacement(scope, lambda: None, deadline)
                    self.assertEqual(tr_bad.calls, [])
                    self.assertTrue(disp_bad.consumed)

    def test_lost_control_before_first_send_and_no_writes_after_partial_success(self) -> None:
        decision, digest, scope, deadline, _ = self._capture_retained(step=WAVE, run_central_first=True)

        # Lost control before first send: False, truthy non-bool 1, None, or exception -> Refused, 0 sends.
        for label, ctl in (
            ("false", lambda r, d: False),
            ("int_one_not_bool", lambda r, d: 1),
            ("none", lambda r, d: None),
            ("raises", lambda r, d: (_ for _ in ()).throw(RuntimeError("secret-lock-lost"))),
        ):
            with self.subTest(control_before_first=label):
                disp, tr = self._fresh_dispatcher(decision, digest, check_control=ctl)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$") as caught:
                    disp.dispatch_replacement(scope, lambda: None, deadline)
                self.assertNotIn("secret-lock-lost", str(caught.exception))
                self.assertEqual(tr.calls, [])
                self.assertTrue(disp.consumed)

        # Lost control before 2nd region of joint wave -> 1 send only, Uncertain, never resumes!
        calls = 0
        def lose_on_second(reserved: admission.Reserved, ctl_deadline: float) -> bool:
            nonlocal calls
            calls += 1
            return calls == 1

        disp, tr = self._fresh_dispatcher(decision, digest, check_control=lose_on_second)
        with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$"):
            disp.dispatch_replacement(scope, lambda: None, deadline)
        self.assertEqual(len(tr.calls), 1)
        self.assertEqual(len(disp.accepted_operations), 1)
        self.assertEqual(disp.accepted_operations[0].region, sorted(WAVE_REGIONS)[0])
        self.assertTrue(disp.consumed)
        # Attempting to resume after partial success is refused with zero additional writes.
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            disp.dispatch_replacement(scope, lambda: None, deadline)
        self.assertEqual(len(tr.calls), 1)

        # Same scenario inside real DeploymentInterlock: poisons release so no further writes allowed.
        self.reset_harness(auto_settle=True)
        self.h.interlock.run_forward(CENTRAL)
        self.backend.auto_settle = False
        ctl_count = 0
        def lose_second_in_interlock(reserved: admission.Reserved, ctl_deadline: float) -> bool:
            nonlocal ctl_count
            ctl_count += 1
            return ctl_count == 1
        self.backend.dispatch_control_hook = lose_second_in_interlock
        calls_before = len(self.backend.transport.calls)
        with self.assertRaises(action.Uncertain):
            self.h.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.transport.calls), calls_before + 1)
        self.assertTrue(self.h.interlock.poisoned)
        with self.assertRaises(proof.Refused):
            self.h.interlock.submit_forward(WAVE)
        with self.assertRaises(proof.Refused):
            self.h.interlock.finalize()
        self.assertEqual(len(self.backend.transport.calls), calls_before + 1)

    def test_invalid_partial_ambiguous_api_replies_and_no_retry(self) -> None:
        decision, digest, scope, deadline, _ = self._capture_retained(step=CENTRAL)
        decision_w, digest_w, scope_w, deadline_w, _ = self._capture_retained(step=WAVE, run_central_first=True)

        def make_bad(mutator):
            def handler(rec: dict) -> tuple[int, bytes]:
                reg, grp, req_id = _parse_set_template_path(rec["path"])
                op = FakeComputeTransport().make_operation(reg, grp, req_id)
                return mutator(op, reg, grp, req_id)
            return handler

        bad_reply_cases = [
            ("transport_timeout", lambda op, r, g, q: (_ for _ in ()).throw(TimeoutError("secret-net"))),
            ("transport_oserror", lambda op, r, g, q: (_ for _ in ()).throw(OSError("secret-sock"))),
            ("status_500", lambda op, r, g, q: (500, json.dumps(op).encode())),
            ("status_503", lambda op, r, g, q: (503, json.dumps(op).encode())),
            ("status_409", lambda op, r, g, q: (409, json.dumps(op).encode())),
            ("status_302_redirect", lambda op, r, g, q: (302, json.dumps(op).encode())),
            ("status_202", lambda op, r, g, q: (202, json.dumps(op).encode())),
            ("bool_status", lambda op, r, g, q: (True, json.dumps(op).encode())),
            ("float_status", lambda op, r, g, q: (200.0, json.dumps(op).encode())),
            ("str_status_code", lambda op, r, g, q: ("200", json.dumps(op).encode())),
            ("not_tuple", lambda op, r, g, q: "bad"),
            ("str_body", lambda op, r, g, q: (200, json.dumps(op))),
            ("empty_body", lambda op, r, g, q: (200, b"")),
            ("oversized_body", lambda op, r, g, q: (200, b" " * (dispatch_mod.MAX_RESPONSE_BYTES + 1))),
            ("invalid_utf8", lambda op, r, g, q: (200, b"\xff\xfe")),
            ("truncated_json", lambda op, r, g, q: (200, b'{"id":"101"')),
            ("json_array", lambda op, r, g, q: (200, b"[]")),
            ("nan_constant", lambda op, r, g, q: (200, b'{"id":"101","x":NaN}')),
            (
                "duplicate_json_key",
                lambda op, r, g, q: (
                    200,
                    (
                        '{"id":"101","id":"102",'
                        f'"clientOperationId":"{q}","operationType":"setInstanceTemplate",'
                        f'"targetLink":"{op["targetLink"]}","status":"RUNNING"}}'
                    ).encode("utf-8"),
                ),
            ),
            ("wrong_client_op_id", lambda op, r, g, q: (200, json.dumps(op | {"clientOperationId": str(uuid.uuid4())}).encode())),
            ("missing_client_op_id", lambda op, r, g, q: (200, json.dumps({k: v for k, v in op.items() if k != "clientOperationId"}).encode())),
            ("wrong_op_type", lambda op, r, g, q: (200, json.dumps(op | {"operationType": "resize"}).encode())),
            ("relative_target_link", lambda op, r, g, q: (200, json.dumps(op | {"targetLink": f"projects/{release.PROJECT}/regions/{r}/instanceGroupManagers/{g}"}).encode())),
            ("http_target_link", lambda op, r, g, q: (200, json.dumps(op | {"targetLink": op["targetLink"].replace("https://", "http://")}).encode())),
            ("other_host_target_link", lambda op, r, g, q: (200, json.dumps(op | {"targetLink": op["targetLink"].replace("googleapis.com", "example.com")}).encode())),
            ("wrong_group_target_link", lambda op, r, g, q: (200, json.dumps(op | {"targetLink": op["targetLink"] + "-other"}).encode())),
            ("non_numeric_op_id", lambda op, r, g, q: (200, json.dumps(op | {"id": "op-1"}).encode())),
            ("zero_op_id", lambda op, r, g, q: (200, json.dumps(op | {"id": "0"}).encode())),
            ("int_op_id", lambda op, r, g, q: (200, json.dumps(op | {"id": 101}).encode())),
            ("overflow_op_id", lambda op, r, g, q: (200, json.dumps(op | {"id": str(1 << 64)}).encode())),
            ("unknown_status", lambda op, r, g, q: (200, json.dumps(op | {"status": "CANCELLED"}).encode())),
            ("missing_status", lambda op, r, g, q: (200, json.dumps({k: v for k, v in op.items() if k != "status"}).encode())),
            ("none_status", lambda op, r, g, q: (200, json.dumps(op | {"status": None}).encode())),
            ("int_status", lambda op, r, g, q: (200, json.dumps(op | {"status": 200}).encode())),
            ("lowercase_status", lambda op, r, g, q: (200, json.dumps(op | {"status": "done"}).encode())),
            ("error_dict", lambda op, r, g, q: (200, json.dumps(op | {"error": {"errors": [{"code": "FAILED"}]}}).encode())),
            ("error_none", lambda op, r, g, q: (200, json.dumps(op | {"error": None}).encode())),
            ("errors_empty_list", lambda op, r, g, q: (200, json.dumps(op | {"errors": []}).encode())),
            ("http_error_code", lambda op, r, g, q: (200, json.dumps(op | {"httpErrorStatusCode": 500}).encode())),
            ("http_error_code_zero", lambda op, r, g, q: (200, json.dumps(op | {"httpErrorStatusCode": 0}).encode())),
            ("http_error_msg", lambda op, r, g, q: (200, json.dumps(op | {"httpErrorMessage": "secret-api-err"}).encode())),
            ("wrong_kind", lambda op, r, g, q: (200, json.dumps(op | {"kind": "compute#instance"}).encode())),
            ("wrong_region", lambda op, r, g, q: (200, json.dumps(op | {"region": f"https://compute.googleapis.com/compute/v1/projects/{release.PROJECT}/regions/us-west1"}).encode())),
            ("unexpected_zone", lambda op, r, g, q: (200, json.dumps(op | {"zone": f"https://compute.googleapis.com/compute/v1/projects/{release.PROJECT}/zones/{r}-a"}).encode())),
            ("bool_progress", lambda op, r, g, q: (200, json.dumps(op | {"progress": True}).encode())),
            ("negative_progress", lambda op, r, g, q: (200, json.dumps(op | {"status": "RUNNING", "progress": -1}).encode())),
            ("overflow_progress", lambda op, r, g, q: (200, json.dumps(op | {"status": "RUNNING", "progress": 101}).encode())),
            ("done_partial_progress", lambda op, r, g, q: (200, json.dumps(op | {"status": "DONE", "progress": 50}).encode())),
            ("mismatched_self_link", lambda op, r, g, q: (200, json.dumps(op | {"selfLink": op["selfLink"] + "-other"}).encode())),
        ]
        for label, mut in bad_reply_cases:
            with self.subTest(reply_case=label):
                tr = FakeComputeTransport()
                tr.handler = make_bad(mut)
                disp = dispatch_mod.ProtectedDispatcher(decision, digest, tr, lambda r, d: True)
                with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$") as caught:
                    disp.dispatch_replacement(scope, lambda: None, deadline)
                self.assertNotIn("secret-", str(caught.exception))
                # Strictly single bounded call, zero retries.
                self.assertEqual(len(tr.calls), 1)
                self.assertEqual(disp.accepted_operations, ())
                self.assertTrue(disp.consumed)

        # Minimal valid replies (no optional fields) across PENDING/RUNNING/DONE and both canonical origins.
        for origin, status in (
            ("https://www.googleapis.com", "PENDING"),
            ("https://compute.googleapis.com", "RUNNING"),
            ("https://compute.googleapis.com", "DONE"),
        ):
            with self.subTest(minimal_origin=origin, minimal_status=status):
                tr_min = FakeComputeTransport()
                tr_min.handler = lambda rec, o=origin, st=status: (
                    200,
                    json.dumps(
                        tr_min.make_operation(
                            *_parse_set_template_path(rec["path"]),
                            origin=o,
                            status=st,
                            include_optional=False,
                        )
                    ).encode("utf-8"),
                )
                disp_min = dispatch_mod.ProtectedDispatcher(decision, digest, tr_min, lambda r, d: True)
                self.assertTrue(disp_min.dispatch_replacement(scope, lambda: None, deadline))
                self.assertEqual(len(disp_min.accepted_operations), 1)
                self.assertEqual(disp_min.accepted_operations[0].status, status)

        # Joint wave: failure on region 1 stops before region 2 (1 send total, no retry).
        tr1 = FakeComputeTransport()
        tr1.responses = [(503, b"{}")]
        disp1 = dispatch_mod.ProtectedDispatcher(decision_w, digest_w, tr1, lambda r, d: True)
        with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$"):
            disp1.dispatch_replacement(scope_w, lambda: None, deadline_w)
        self.assertEqual(len(tr1.calls), 1)
        self.assertEqual(disp1.accepted_operations, ())

        # Joint wave: duplicate op ID on region 2 refused as Uncertain, no retry, cannot resume.
        tr2 = FakeComputeTransport()
        def same_op_id(rec: dict) -> tuple[int, bytes]:
            reg, grp, req_id = _parse_set_template_path(rec["path"])
            op = tr2.make_operation(reg, grp, req_id, op_id="777")
            return 200, json.dumps(op).encode("utf-8")
        tr2.handler = same_op_id
        disp2 = dispatch_mod.ProtectedDispatcher(decision_w, digest_w, tr2, lambda r, d: True)
        with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$"):
            disp2.dispatch_replacement(scope_w, lambda: None, deadline_w)
        self.assertEqual(len(tr2.calls), 2)
        self.assertEqual(len(disp2.accepted_operations), 1)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            disp2.dispatch_replacement(scope_w, lambda: None, deadline_w)
        self.assertEqual(len(tr2.calls), 2)

    def test_one_shot_off_thread_reentrant_and_concurrent_use(self) -> None:
        decision, digest, scope, deadline, _ = self._capture_retained(step=CENTRAL)

        # Off-thread call refused and consumes the one-shot dispatcher.
        disp_off, tr_off = self._fresh_dispatcher(decision, digest)
        off_errors: list[BaseException] = []
        def run_off() -> None:
            try:
                disp_off.dispatch_replacement(scope, lambda: None, deadline)
            except BaseException as exc:
                off_errors.append(exc)
        t = threading.Thread(target=run_off)
        t.start()
        t.join(timeout=3)
        self.assertEqual(len(off_errors), 1)
        self.assertIsInstance(off_errors[0], proof.Refused)
        self.assertEqual(tr_off.calls, [])
        self.assertTrue(disp_off.consumed)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            disp_off.dispatch_replacement(scope, lambda: None, deadline)
        self.assertEqual(tr_off.calls, [])

        # Re-entrant call from inside preflight refused with 0 sends.
        disp_re, tr_re = self._fresh_dispatcher(decision, digest)
        def reenter() -> None:
            disp_re.dispatch_replacement(scope, lambda: None, deadline)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            disp_re.dispatch_replacement(scope, reenter, deadline)
        self.assertEqual(tr_re.calls, [])
        self.assertTrue(disp_re.consumed)

        # Concurrent call from another thread: one-shot enforced, at most one dispatch.
        disp_cc, tr_cc = self._fresh_dispatcher(decision, digest)
        barrier = threading.Barrier(2)
        peer_outcomes: list[object] = []
        def peer_call() -> None:
            barrier.wait(timeout=3)
            try:
                peer_outcomes.append(disp_cc.dispatch_replacement(scope, lambda: None, deadline))
            except BaseException as exc:
                peer_outcomes.append(exc)
        worker = threading.Thread(target=peer_call)
        worker.start()
        barrier.wait(timeout=3)
        main_outcome: object
        try:
            main_outcome = disp_cc.dispatch_replacement(scope, lambda: None, deadline)
        except BaseException as exc:
            main_outcome = exc
        worker.join(timeout=3)
        self.assertEqual(len(peer_outcomes), 1)
        self.assertIsInstance(peer_outcomes[0], proof.Refused)
        self.assertTrue(main_outcome is True or isinstance(main_outcome, proof.Refused))
        self.assertLessEqual(len(tr_cc.calls), 1)
        self.assertTrue(disp_cc.consumed)


if __name__ == "__main__":
    unittest.main()
