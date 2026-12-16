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


def _parse_beta_group_path(path: str) -> tuple[str, str]:
    prefix = f"/compute/beta/projects/{release.PROJECT}/regions/"
    assert path.startswith(prefix), path
    rest = path[len(prefix):]
    region, sep, group = rest.partition("/instanceGroupManagers/")
    assert sep and "/" not in group and "?" not in group, path
    return region, group


class FakeComputeTransport:
    """In-memory ComputeTransport recording requests with zero fleet side effects."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.read_calls: list[dict] = []
        self.op_seq = 100
        self.group_id_seq = 1000000
        self._group_ids: dict[tuple[str, str], str] = {}
        self.origins = ("https://www.googleapis.com", "https://compute.googleapis.com")
        self.status_seq = ("PENDING", "RUNNING", "DONE")
        self.handler = None
        self.responses: list = []
        self.read_handler = None
        self.read_responses: list = []

    def _group_id_for(self, region: str, group: str) -> str:
        key = (region, group)
        if key not in self._group_ids:
            self.group_id_seq += 1
            self._group_ids[key] = str(self.group_id_seq)
        return self._group_ids[key]

    def make_group(
        self,
        region: str,
        group: str,
        template: str,
        target_size: int = 1,
        *,
        origin: str | None = None,
        group_id: str | None = None,
        template_api_version: str = "beta",
        version_template: str | None = None,
        max_surge: int = 3,
        min_ready_sec: int = dispatch_mod.REQUIRED_MIN_READY_SEC,
        include_empty_autohealing: bool = False,
    ) -> dict:
        if group_id is None:
            group_id = self._group_id_for(region, group)
        if origin is None:
            origin = self.origins[(len(self.read_calls) - 1) % len(self.origins)]
        beta_region_path = f"/compute/beta/projects/{release.PROJECT}/regions/{region}"
        beta_manager_path = f"{beta_region_path}/instanceGroupManagers/{group}"
        tpl_url = template.replace("/compute/v1/", f"/compute/{template_api_version}/", 1)
        ver_tpl_url = tpl_url if version_template is None else version_template
        row: dict = {
            "id": group_id,
            "kind": "compute#instanceGroupManager",
            "name": group,
            "region": origin + beta_region_path,
            "selfLink": origin + beta_manager_path,
            "targetSize": target_size,
            "instanceTemplate": tpl_url,
            "versions": [
                {
                    "instanceTemplate": ver_tpl_url,
                    "targetSize": {"calculated": target_size},
                }
            ],
            "status": {
                "isStable": True,
                "versionTarget": {"isReached": True},
            },
            "currentActions": {
                "abandoning": 0,
                "creating": 0,
                "creatingWithoutRetries": 0,
                "deleting": 0,
                "none": target_size,
                "recreating": 0,
                "refreshing": 0,
                "restarting": 0,
                "resuming": 0,
                "starting": 0,
                "stopping": 0,
                "suspending": 0,
                "verifying": 0,
            },
            "updatePolicy": {
                "type": "PROACTIVE",
                "minimalAction": "REPLACE",
                "replacementMethod": "SUBSTITUTE",
                "instanceRedistributionType": "NONE",
                "minReadySec": min_ready_sec,
                "maxUnavailable": {"fixed": 0, "calculated": 0},
                "maxSurge": {"fixed": max_surge, "calculated": max_surge},
            },
        }
        if include_empty_autohealing:
            row["autoHealingPolicies"] = []
        return row

    def read_group(
        self,
        request: dispatch_mod.GroupReadRequest,
        seconds: float,
        limit: int,
    ) -> tuple[int, bytes]:
        rec = {
            "method": "GET",
            "path": request.path,
            "request": request,
            "seconds": seconds,
            "limit": limit,
            "thread": threading.current_thread(),
        }
        self.read_calls.append(rec)
        if self.read_responses:
            nxt = self.read_responses.pop(0)
            return nxt(rec) if callable(nxt) else nxt
        if self.read_handler is not None:
            return self.read_handler(rec)
        region, group = _parse_beta_group_path(request.path)
        row = self.make_group(
            region,
            group,
            request.expected_template,
            request.expected_target_size,
        )
        return 200, json.dumps(row, separators=(",", ":")).encode("utf-8")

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

    def test_group_read_order_forward_recovery_and_accepted_variants(self) -> None:
        # Joint 2-region forward wave: read all targets before preflight, then fresh read before each control+send.
        decision_w, digest_w, scope_w, deadline_w, _ = self._capture_retained(step=WAVE, run_central_first=True)
        r0, r1 = sorted(WAVE_REGIONS)
        events: list[str] = []
        phase = {"after_preflight": False}
        tr = FakeComputeTransport()

        def record_read(rec: dict) -> tuple[int, bytes]:
            req = rec["request"]
            self.assertIsInstance(req, dispatch_mod.GroupReadRequest)
            reg, grp = _parse_beta_group_path(req.path)
            self.assertEqual((reg, grp), (req.region, req.group))
            self.assertEqual(req.expected_template, self.h.f.names[reg])
            self.assertEqual(req.expected_target_size, 1)
            self.assertEqual(rec["limit"], dispatch_mod.MAX_RESPONSE_BYTES)
            self.assertGreater(rec["seconds"], 0)
            self.assertLessEqual(rec["seconds"], dispatch_mod.MAX_REQUEST_SECONDS)
            self.assertIs(rec["thread"], threading.current_thread())
            self.assertNotIn(req.expected_template, repr(req))
            tag = "send" if phase["after_preflight"] else "pre"
            events.append(f"read:{tag}:{reg}")
            row = tr.make_group(reg, grp, req.expected_template, req.expected_target_size)
            return 200, json.dumps(row, separators=(",", ":")).encode("utf-8")

        def record_send(rec: dict) -> tuple[int, bytes]:
            reg, grp, req_id = _parse_set_template_path(rec["path"])
            events.append(f"send:{reg}")
            return 200, json.dumps(tr.make_operation(reg, grp, req_id)).encode("utf-8")

        def record_preflight() -> None:
            phase["after_preflight"] = True
            events.append("preflight")

        def record_control(reserved: admission.Reserved, ctl_deadline: float) -> bool:
            events.append(f"control:{len([e for e in events if e.startswith('control:')]) + 1}")
            return True

        tr.read_handler = record_read
        tr.handler = record_send
        disp = dispatch_mod.ProtectedDispatcher(decision_w, digest_w, tr, record_control)
        self.assertTrue(disp.dispatch_replacement(scope_w, record_preflight, deadline_w))
        self.assertEqual(
            events,
            [
                f"read:pre:{r0}",
                f"read:pre:{r1}",
                "preflight",
                f"read:send:{r0}",
                "control:1",
                f"send:{r0}",
                f"read:send:{r1}",
                "control:2",
                f"send:{r1}",
            ],
        )
        self.assertEqual(len(tr.read_calls), 4)
        self.assertEqual(len(tr.calls), 2)
        with self.assertRaises(AttributeError):
            tr.read_calls[0]["request"].path = "/other"  # type: ignore[misc]

        # Accepted schema variants: both canonical origins, v1/beta templates, empty/omitted autoHealingPolicies, zone=None, maxSurge=1.
        decision1, digest1, scope1, deadline1, _ = self._capture_retained(step=CENTRAL)
        variant_cases = [
            ("www_beta_beta_omitted_ah", "https://www.googleapis.com", "beta", "beta", False, False, 3),
            ("compute_v1_v1_empty_ah", "https://compute.googleapis.com", "v1", "v1", True, True, 1),
            ("www_beta_v1_mixed", "https://www.googleapis.com", "beta", "v1", True, False, 2),
            ("compute_v1_beta_mixed", "https://compute.googleapis.com", "v1", "beta", False, True, 4),
        ]
        for label, origin, grp_ver, ver_ver, empty_ah, include_none_zone, surge in variant_cases:
            with self.subTest(accepted_variant=label):
                tr_v = FakeComputeTransport()
                def make_variant(
                    rec: dict,
                    transport=tr_v,
                    o=origin,
                    gv=grp_ver,
                    vv=ver_ver,
                    ah=empty_ah,
                    nz=include_none_zone,
                    ms=surge,
                ) -> tuple[int, bytes]:
                    req = rec["request"]
                    ver_tpl = req.expected_template.replace("/compute/v1/", f"/compute/{vv}/", 1)
                    row = transport.make_group(
                        req.region,
                        req.group,
                        req.expected_template,
                        req.expected_target_size,
                        origin=o,
                        template_api_version=gv,
                        version_template=ver_tpl,
                        max_surge=ms,
                        include_empty_autohealing=ah,
                    )
                    if nz:
                        row["zone"] = None
                    return 200, json.dumps(row, separators=(",", ":")).encode("utf-8")
                tr_v.read_handler = make_variant
                disp_v = dispatch_mod.ProtectedDispatcher(decision1, digest1, tr_v, lambda r, d: True)
                self.assertTrue(disp_v.dispatch_replacement(scope1, lambda: None, deadline1))
                self.assertEqual(len(tr_v.read_calls), 2)
                self.assertEqual(len(tr_v.calls), 1)

        # Primary and regional recovery: read expects forward transition template (beta or v1), POSTs restoration template.
        for rec_region in ("us-central1", r0):
            for tpl_ver in ("beta", "v1"):
                with self.subTest(recovery_region=rec_region, tpl_ver=tpl_ver):
                    dec_r, dig_r, sc_r, dl_r, _ = self._capture_retained(recovery_region=rec_region)
                    tr_r = FakeComputeTransport()
                    def recovery_read(rec: dict, transport=tr_r, tv=tpl_ver, reg=rec_region) -> tuple[int, bytes]:
                        req = rec["request"]
                        self.assertEqual(req.expected_template, self.h.f.targets[reg])
                        row = transport.make_group(
                            req.region,
                            req.group,
                            req.expected_template,
                            req.expected_target_size,
                            template_api_version=tv,
                        )
                        return 200, json.dumps(row, separators=(",", ":")).encode("utf-8")
                    tr_r.read_handler = recovery_read
                    disp_r = dispatch_mod.ProtectedDispatcher(dec_r, dig_r, tr_r, lambda r, d: True)
                    self.assertTrue(disp_r.dispatch_replacement(sc_r, lambda: None, dl_r))
                    self.assertEqual(len(tr_r.read_calls), 2)
                    self.assertEqual(len(tr_r.calls), 1)
                    self.assertEqual(json.loads(tr_r.calls[0]["body"]), {"instanceTemplate": self.h.f.names[rec_region]})

        # Multi-instance region: targetSize must match exact outgoing count (2 accepted, 1 refused).
        self.reset_harness(auto_settle=False)
        extra_vm = hold_tests.member(11, "us-central1", self.h.f.names["us-central1"])
        self.h.live.members[extra_vm.key] = extra_vm
        self.h.f.images[extra_vm.key] = self.h.f.fixture.digest
        self.h.sync_documents()
        self.backend.capture_only = True
        with self.assertRaises(action.Uncertain):
            self.h.interlock.submit_forward(CENTRAL)
        dec2, dig2, _ = self.backend.pinned_prefixes[-1]
        _, sc2, _, dl2 = self.backend.captured_handoffs[-1]
        self.assertEqual(len(sc2.outgoing), 2)

        tr_mismatch = FakeComputeTransport()
        tr_mismatch.read_handler = lambda rec: (
            200,
            json.dumps(
                tr_mismatch.make_group(rec["request"].region, rec["request"].group, rec["request"].expected_template, 1)
            ).encode("utf-8"),
        )
        disp_mm = dispatch_mod.ProtectedDispatcher(dec2, dig2, tr_mismatch, lambda r, d: True)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            disp_mm.dispatch_replacement(sc2, lambda: None, dl2)
        self.assertEqual(len(tr_mismatch.read_calls), 1)
        self.assertEqual(tr_mismatch.calls, [])

        disp_ok2, tr_ok2 = self._fresh_dispatcher(dec2, dig2)
        self.assertTrue(disp_ok2.dispatch_replacement(sc2, lambda: None, dl2))
        self.assertEqual(len(tr_ok2.read_calls), 2)
        self.assertEqual(tr_ok2.read_calls[0]["request"].expected_target_size, 2)
        self.assertEqual(len(tr_ok2.calls), 1)

    def test_joint_wave_second_region_invalid_and_between_read_changes(self) -> None:
        decision_w, digest_w, scope_w, deadline_w, _ = self._capture_retained(step=WAVE, run_central_first=True)
        r0, r1 = sorted(WAVE_REGIONS)

        # Joint wave: first region valid, second region invalid on pre-preflight read -> zero preflights, zero controls, zero POSTs.
        tr_second_bad = FakeComputeTransport()
        def second_invalid(rec: dict) -> tuple[int, bytes]:
            req = rec["request"]
            row = tr_second_bad.make_group(req.region, req.group, req.expected_template, req.expected_target_size)
            if req.region == r1:
                row["updatePolicy"]["minReadySec"] = 300
            return 200, json.dumps(row).encode("utf-8")
        tr_second_bad.read_handler = second_invalid
        preflight_calls = 0
        control_calls = 0
        def count_preflight() -> None:
            nonlocal preflight_calls
            preflight_calls += 1
        def count_control(reserved: admission.Reserved, dl: float) -> bool:
            nonlocal control_calls
            control_calls += 1
            return True
        disp_bad2 = dispatch_mod.ProtectedDispatcher(decision_w, digest_w, tr_second_bad, count_control)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            disp_bad2.dispatch_replacement(scope_w, count_preflight, deadline_w)
        self.assertEqual(len(tr_second_bad.read_calls), 2)
        self.assertEqual(preflight_calls, 0)
        self.assertEqual(control_calls, 0)
        self.assertEqual(tr_second_bad.calls, [])
        self.assertTrue(disp_bad2.consumed)

        # Real DeploymentInterlock: joint wave second region invalid -> zero POSTs for wave and release poisoned.
        self.reset_harness(auto_settle=True)
        self.h.interlock.run_forward(CENTRAL)
        self.backend.auto_settle = False
        calls_before = len(self.backend.transport.calls)
        def second_recreate(rec: dict) -> tuple[int, bytes]:
            req = rec["request"]
            row = self.backend.transport.make_group(
                req.region, req.group, req.expected_template, req.expected_target_size
            )
            if req.region == r1:
                row["updatePolicy"]["replacementMethod"] = "RECREATE"
            return 200, json.dumps(row).encode("utf-8")
        self.backend.transport.read_handler = second_recreate
        with self.assertRaises(action.Uncertain):
            self.h.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.transport.calls), calls_before)
        self.assertTrue(self.h.interlock.poisoned)

        # Changes between pre-preflight read and per-send read on first target -> Refused, 0 controls, 0 POSTs.
        def _mutate_max_surge(row: dict, req: dispatch_mod.GroupReadRequest) -> None:
            row["updatePolicy"]["maxSurge"] = {"fixed": 4, "calculated": 4}
        def _mutate_extra_policy(row: dict, req: dispatch_mod.GroupReadRequest) -> None:
            row["updatePolicy"]["mostDisruptiveAllowedAction"] = "REPLACE"
        def _mutate_min_ready(row: dict, req: dispatch_mod.GroupReadRequest) -> None:
            row["updatePolicy"]["minReadySec"] = 0
        def _mutate_group_id(row: dict, req: dispatch_mod.GroupReadRequest) -> None:
            row["id"] = "9999999"
        def _mutate_unstable(row: dict, req: dispatch_mod.GroupReadRequest) -> None:
            row["status"]["isStable"] = False
        def _mutate_template(row: dict, req: dispatch_mod.GroupReadRequest) -> None:
            drifted = self.h.f.targets[req.region].replace("/compute/v1/", "/compute/beta/", 1)
            row["instanceTemplate"] = drifted
            row["versions"][0]["instanceTemplate"] = drifted

        for label, mut in (
            ("policy_max_surge_changed", _mutate_max_surge),
            ("policy_extra_field_added", _mutate_extra_policy),
            ("policy_min_ready_changed", _mutate_min_ready),
            ("group_id_changed", _mutate_group_id),
            ("became_unstable", _mutate_unstable),
            ("template_drifted", _mutate_template),
        ):
            with self.subTest(drift_before_first_send=label):
                tr_d1 = FakeComputeTransport()
                seen_r0 = {"n": 0}
                def drift_first(rec: dict, transport=tr_d1, fn=mut, cnt=seen_r0) -> tuple[int, bytes]:
                    req = rec["request"]
                    row = transport.make_group(req.region, req.group, req.expected_template, req.expected_target_size)
                    if req.region == r0:
                        cnt["n"] += 1
                        if cnt["n"] == 2:
                            fn(row, req)
                    return 200, json.dumps(row).encode("utf-8")
                tr_d1.read_handler = drift_first
                pf_n, ctl_n = 0, 0
                def pf1() -> None:
                    nonlocal pf_n
                    pf_n += 1
                def ctl1(reserved: admission.Reserved, dl: float) -> bool:
                    nonlocal ctl_n
                    ctl_n += 1
                    return True
                disp_d1 = dispatch_mod.ProtectedDispatcher(decision_w, digest_w, tr_d1, ctl1)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    disp_d1.dispatch_replacement(scope_w, pf1, deadline_w)
                self.assertEqual(pf_n, 1)
                self.assertEqual(ctl_n, 0)
                self.assertEqual(len(tr_d1.read_calls), 3)
                self.assertEqual(tr_d1.calls, [])
                self.assertTrue(disp_d1.consumed)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    disp_d1.dispatch_replacement(scope_w, pf1, deadline_w)
                self.assertEqual(tr_d1.calls, [])

        # Changes between reads on second target after first POST -> Uncertain, 1 POST only, no 2nd control, no resume.
        def _mutate_autohealing(row: dict, req: dispatch_mod.GroupReadRequest) -> None:
            row["autoHealingPolicies"] = [{"healthCheck": "hc-1"}]

        for label, mut in (
            ("policy_max_surge_changed", _mutate_max_surge),
            ("policy_extra_field_added", _mutate_extra_policy),
            ("group_id_changed", _mutate_group_id),
            ("autohealing_added", _mutate_autohealing),
        ):
            with self.subTest(drift_after_first_send=label):
                tr_d2 = FakeComputeTransport()
                seen_r1 = {"n": 0}
                def drift_second(rec: dict, transport=tr_d2, fn=mut, cnt=seen_r1) -> tuple[int, bytes]:
                    req = rec["request"]
                    row = transport.make_group(req.region, req.group, req.expected_template, req.expected_target_size)
                    if req.region == r1:
                        cnt["n"] += 1
                        if cnt["n"] == 2:
                            fn(row, req)
                    return 200, json.dumps(row).encode("utf-8")
                tr_d2.read_handler = drift_second
                ctl_n2 = 0
                def ctl2(reserved: admission.Reserved, dl: float) -> bool:
                    nonlocal ctl_n2
                    ctl_n2 += 1
                    return True
                disp_d2 = dispatch_mod.ProtectedDispatcher(decision_w, digest_w, tr_d2, ctl2)
                with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$"):
                    disp_d2.dispatch_replacement(scope_w, lambda: None, deadline_w)
                self.assertEqual(len(tr_d2.read_calls), 4)
                self.assertEqual(ctl_n2, 1)
                self.assertEqual(len(tr_d2.calls), 1)
                self.assertEqual(len(disp_d2.accepted_operations), 1)
                self.assertEqual(disp_d2.accepted_operations[0].region, r0)
                self.assertTrue(disp_d2.consumed)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    disp_d2.dispatch_replacement(scope_w, lambda: None, deadline_w)
                self.assertEqual(len(tr_d2.calls), 1)

        # Same post-first-send policy drift inside real DeploymentInterlock -> 1 POST only, release poisoned.
        self.reset_harness(auto_settle=True)
        self.h.interlock.run_forward(CENTRAL)
        self.backend.auto_settle = False
        calls_before = len(self.backend.transport.calls)
        r1_reads = {"n": 0}
        def interlock_drift_r1(rec: dict) -> tuple[int, bytes]:
            req = rec["request"]
            row = self.backend.transport.make_group(
                req.region, req.group, req.expected_template, req.expected_target_size
            )
            if req.region == r1:
                r1_reads["n"] += 1
                if r1_reads["n"] == 2:
                    row["updatePolicy"]["maxSurge"] = {"fixed": 5, "calculated": 5}
            return 200, json.dumps(row).encode("utf-8")
        self.backend.transport.read_handler = interlock_drift_r1
        with self.assertRaises(action.Uncertain):
            self.h.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.backend.transport.calls), calls_before + 1)
        self.assertTrue(self.h.interlock.poisoned)
        with self.assertRaises(proof.Refused):
            self.h.interlock.submit_forward(WAVE)
        with self.assertRaises(proof.Refused):
            self.h.interlock.finalize()
        self.assertEqual(len(self.backend.transport.calls), calls_before + 1)

    def test_group_read_missing_method_clock_thread_and_size_bounds(self) -> None:
        decision, digest, scope, deadline, _ = self._capture_retained(step=CENTRAL)
        base_wall_c, base_tick_c = self.h.f.wall, self.h.f.tick
        decision_w, digest_w, scope_w, deadline_w, _ = self._capture_retained(step=WAVE, run_central_first=True)
        base_wall, base_tick = self.h.f.wall, self.h.f.tick
        r0, _ = sorted(WAVE_REGIONS)

        # Missing or non-callable read_group fails closed at construction.
        self.h.f.wall, self.h.f.tick = base_wall_c, base_tick_c
        class PostOnlyTransport:
            def request(self, method: str, path: str, body: bytes, seconds: float, limit: int) -> tuple[int, bytes]:
                return 200, b"{}"

        class NullReadTransport(PostOnlyTransport):
            read_group = None

        class NonCallableReadTransport(PostOnlyTransport):
            read_group = "GET"

        for bad_tr in (PostOnlyTransport(), NullReadTransport(), NonCallableReadTransport()):
            with self.subTest(missing_read_method=type(bad_tr).__name__):
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    dispatch_mod.ProtectedDispatcher(decision, digest, bad_tr, lambda r, d: True)

        # Removing read_group after construction fails closed before preflight with 0 POSTs.
        tr_removed = FakeComputeTransport()
        disp_removed = dispatch_mod.ProtectedDispatcher(decision, digest, tr_removed, lambda r, d: True)
        tr_removed.read_group = None  # type: ignore[method-assign]
        pf_called = False
        def mark_pf() -> None:
            nonlocal pf_called
            pf_called = True
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            disp_removed.dispatch_replacement(scope, mark_pf, deadline)
        self.assertFalse(pf_called)
        self.assertEqual(tr_removed.calls, [])
        self.assertTrue(disp_removed.consumed)

        # Off-thread dispatch is refused before any read_group or POST call.
        disp_off, tr_off = self._fresh_dispatcher(decision, digest)
        off_err: list[BaseException] = []
        def call_off() -> None:
            try:
                disp_off.dispatch_replacement(scope, lambda: None, deadline)
            except BaseException as exc:
                off_err.append(exc)
        worker = threading.Thread(target=call_off)
        worker.start()
        worker.join(timeout=3)
        self.assertEqual(len(off_err), 1)
        self.assertIsInstance(off_err[0], proof.Refused)
        self.assertEqual(tr_off.read_calls, [])
        self.assertEqual(tr_off.calls, [])
        self.assertTrue(disp_off.consumed)

        # Tighter caller deadline bounds read_group seconds.
        self.h.f.wall, self.h.f.tick = base_wall, base_tick
        disp_tight, tr_tight = self._fresh_dispatcher(decision_w, digest_w)
        self.assertTrue(disp_tight.dispatch_replacement(scope_w, lambda: None, base_tick + 6.5))
        self.assertEqual(tr_tight.read_calls[0]["seconds"], 6.5)

        # Pre-preflight read clock overrun, regression, and expiry -> Refused, 1 read, 0 preflights, 0 POSTs.
        def _exp_wall() -> None:
            self.h.f.wall = decision_w.expires_at
        def _exp_tick() -> None:
            self.h.f.tick = deadline_w
        def _reg_tick() -> None:
            self.h.f.tick -= 1
        def _reg_wall() -> None:
            self.h.f.wall -= 1

        read_clock_cases = [
            ("mono_exact_cap", lambda: setattr(self.h.f, "tick", self.h.f.tick + 5)),
            ("mono_over_cap", lambda: setattr(self.h.f, "tick", self.h.f.tick + 6)),
            ("wall_exact_cap", lambda: setattr(self.h.f, "wall", self.h.f.wall + 5)),
            ("wall_over_cap", lambda: setattr(self.h.f, "wall", self.h.f.wall + 6)),
            ("wall_expired", _exp_wall),
            ("deadline_expired", _exp_tick),
            ("mono_regressed", _reg_tick),
            ("wall_regressed", _reg_wall),
        ]
        for label, mut in read_clock_cases:
            with self.subTest(pre_read_clock=label):
                self.h.f.wall, self.h.f.tick = base_wall, base_tick
                tr_c = FakeComputeTransport()
                def late_read(rec: dict, fn=mut, transport=tr_c) -> tuple[int, bytes]:
                    req = rec["request"]
                    fn()
                    row = transport.make_group(req.region, req.group, req.expected_template, req.expected_target_size)
                    return 200, json.dumps(row).encode("utf-8")
                tr_c.read_handler = late_read
                pf_n = 0
                def inc_pf() -> None:
                    nonlocal pf_n
                    pf_n += 1
                with patch.object(dispatch_mod, "MAX_REQUEST_SECONDS", 5):
                    disp_c = dispatch_mod.ProtectedDispatcher(decision_w, digest_w, tr_c, lambda r, d: True)
                    with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                        disp_c.dispatch_replacement(scope_w, inc_pf, deadline_w)
                self.assertEqual(len(tr_c.read_calls), 1)
                self.assertEqual(pf_n, 0)
                self.assertEqual(tr_c.calls, [])
                self.assertTrue(disp_c.consumed)

        # Pre-preflight read post-parse overrun -> Refused, 1 read, 0 preflights, 0 POSTs.
        orig_loads = gate.check._loads_strict_object
        for label, dt, dw in (("read_parse_mono_over", 1, 0), ("read_parse_wall_over", 0, 1)):
            with self.subTest(pre_read_post_parse=label):
                self.h.f.wall, self.h.f.tick = base_wall, base_tick
                tr_p = FakeComputeTransport()
                def almost_late_read(rec: dict, transport=tr_p) -> tuple[int, bytes]:
                    req = rec["request"]
                    self.h.f.tick += 4
                    self.h.f.wall += 4
                    row = transport.make_group(req.region, req.group, req.expected_template, req.expected_target_size)
                    return 200, json.dumps(row).encode("utf-8")
                tr_p.read_handler = almost_late_read
                def slow_read_loads(raw, *args, d_t=dt, d_w=dw, **kwargs):
                    self.h.f.tick += d_t
                    self.h.f.wall += d_w
                    return orig_loads(raw, *args, **kwargs)
                with (
                    patch.object(dispatch_mod, "MAX_REQUEST_SECONDS", 5),
                    patch.object(gate.check, "_loads_strict_object", side_effect=slow_read_loads),
                ):
                    disp_p = dispatch_mod.ProtectedDispatcher(decision_w, digest_w, tr_p, lambda r, d: True)
                    with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                        disp_p.dispatch_replacement(scope_w, lambda: None, deadline_w)
                self.assertEqual(len(tr_p.read_calls), 1)
                self.assertEqual(tr_p.calls, [])

        # Per-send read 2 overrun/regression after region 1 POST -> Uncertain, 1 POST only, no 2nd control.
        for label, dt2, dw2 in (
            ("second_read_mono_over", 5, 0),
            ("second_read_wall_over", 0, 5),
            ("second_read_mono_regress", -1, 0),
        ):
            with self.subTest(post_send1_read_clock=label):
                self.h.f.wall, self.h.f.tick = base_wall, base_tick
                tr_c2 = FakeComputeTransport()
                def late_read4(rec: dict, d_t=dt2, d_w=dw2, transport=tr_c2) -> tuple[int, bytes]:
                    req = rec["request"]
                    if len(transport.read_calls) == 4:
                        self.h.f.tick += d_t
                        self.h.f.wall += d_w
                    row = transport.make_group(req.region, req.group, req.expected_template, req.expected_target_size)
                    return 200, json.dumps(row).encode("utf-8")
                tr_c2.read_handler = late_read4
                ctl_count = 0
                def inc_ctl(reserved: admission.Reserved, dl: float) -> bool:
                    nonlocal ctl_count
                    ctl_count += 1
                    return True
                with patch.object(dispatch_mod, "MAX_REQUEST_SECONDS", 5):
                    disp_c2 = dispatch_mod.ProtectedDispatcher(decision_w, digest_w, tr_c2, inc_ctl)
                    with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$"):
                        disp_c2.dispatch_replacement(scope_w, lambda: None, deadline_w)
                self.assertEqual(len(tr_c2.read_calls), 4)
                self.assertEqual(ctl_count, 1)
                self.assertEqual(len(tr_c2.calls), 1)
                self.assertEqual(len(disp_c2.accepted_operations), 1)
                self.assertEqual(disp_c2.accepted_operations[0].region, r0)
                self.assertTrue(disp_c2.consumed)

        # Transport errors, status codes, response size bounds, malformed JSON, and duplicate keys -> Refused, 1 read, 0 POSTs.
        self.h.f.wall, self.h.f.tick = base_wall_c, base_tick_c
        valid_group = FakeComputeTransport().make_group(
            "us-central1", gate.REGIONS["us-central1"], self.h.f.names["us-central1"], 1
        )
        valid_raw = json.dumps(valid_group, separators=(",", ":"))
        dup_top_raw = ('{"id":"1000001",' + valid_raw[1:]).encode("utf-8")
        dup_policy_raw = valid_raw.replace('"minReadySec":600', '"minReadySec":0,"minReadySec":600', 1).encode("utf-8")
        self.assertNotEqual(dup_policy_raw, valid_raw.encode("utf-8"))

        bad_read_replies = [
            ("transport_timeout", lambda rec: (_ for _ in ()).throw(TimeoutError("secret-read-timeout"))),
            ("transport_oserror", lambda rec: (_ for _ in ()).throw(OSError("secret-read-sock"))),
            ("status_500", lambda rec: (500, valid_raw.encode("utf-8"))),
            ("status_503", lambda rec: (503, valid_raw.encode("utf-8"))),
            ("status_404", lambda rec: (404, valid_raw.encode("utf-8"))),
            ("status_302_redirect", lambda rec: (302, valid_raw.encode("utf-8"))),
            ("status_204", lambda rec: (204, valid_raw.encode("utf-8"))),
            ("bool_status", lambda rec: (True, valid_raw.encode("utf-8"))),
            ("float_status", lambda rec: (200.0, valid_raw.encode("utf-8"))),
            ("str_status", lambda rec: ("200", valid_raw.encode("utf-8"))),
            ("not_tuple", lambda rec: "bad"),
            ("wrong_tuple_len", lambda rec: (200, valid_raw.encode("utf-8"), None)),
            ("str_body", lambda rec: (200, valid_raw)),
            ("empty_body", lambda rec: (200, b"")),
            ("oversized_body", lambda rec: (200, b" " * (dispatch_mod.MAX_RESPONSE_BYTES + 1))),
            ("invalid_utf8", lambda rec: (200, b"\xff\xfe")),
            ("truncated_json", lambda rec: (200, b'{"id":"1000001"')),
            ("json_array", lambda rec: (200, b"[]")),
            ("nan_constant", lambda rec: (200, b'{"id":"1000001","x":NaN}')),
            ("duplicate_top_key", lambda rec: (200, dup_top_raw)),
            ("duplicate_nested_policy_key", lambda rec: (200, dup_policy_raw)),
        ]
        for label, handler in bad_read_replies:
            with self.subTest(bad_read_reply=label):
                tr_br = FakeComputeTransport()
                tr_br.read_handler = handler
                disp_br = dispatch_mod.ProtectedDispatcher(decision, digest, tr_br, lambda r, d: True)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$") as caught:
                    disp_br.dispatch_replacement(scope, lambda: None, deadline)
                self.assertNotIn("secret-", str(caught.exception))
                self.assertEqual(len(tr_br.read_calls), 1)
                self.assertEqual(tr_br.calls, [])
                self.assertTrue(disp_br.consumed)

    def test_group_read_validation_fields_roles_templates_and_policy(self) -> None:
        decision, digest, scope, deadline, _ = self._capture_retained(step=CENTRAL)
        r0 = "us-central1"
        g0 = gate.REGIONS[r0]
        new_tpl = self.h.f.targets[r0].replace("/compute/v1/", "/compute/beta/", 1)
        other_region_tpl = self.h.f.names["us-west1"].replace("/compute/v1/", "/compute/beta/", 1)

        def _drop(key: str):
            return lambda row: row.pop(key, None)

        def _set(key: str, val):
            return lambda row: row.__setitem__(key, val)

        def _set_status(key: str, val):
            return lambda row: row["status"].__setitem__(key, val)

        def _drop_status(key: str):
            return lambda row: row["status"].pop(key, None)

        def _set_action(key: str, val):
            return lambda row: row["currentActions"].__setitem__(key, val)

        def _set_policy(key: str, val):
            return lambda row: row["updatePolicy"].__setitem__(key, val)

        def _drop_policy(key: str):
            return lambda row: row["updatePolicy"].pop(key, None)

        def _set_both_templates(url: str):
            def _mut(row: dict) -> None:
                row["instanceTemplate"] = url
                row["versions"][0]["instanceTemplate"] = url
            return _mut

        def _set_target_size_consistent(n: int):
            def _mut(row: dict) -> None:
                row["targetSize"] = n
                row["currentActions"]["none"] = n
                row["versions"][0]["targetSize"]["calculated"] = n
            return _mut

        field_cases = [
            # Error fields
            ("error_dict", _set("error", {"errors": [{"code": "FAILED"}]})),
            ("error_none", _set("error", None)),
            ("errors_empty_list", _set("errors", [])),
            ("http_error_code_zero", _set("httpErrorStatusCode", 0)),
            ("http_error_msg", _set("httpErrorMessage", "")),
            # Identity, kind, group name, region, selfLink, zone
            ("missing_id", _drop("id")),
            ("zero_id", _set("id", "0")),
            ("non_numeric_id", _set("id", "mig-1")),
            ("int_id", _set("id", 1000001)),
            ("overflow_id", _set("id", str(1 << 64))),
            ("none_id", _set("id", None)),
            ("missing_kind", _drop("kind")),
            ("wrong_kind", _set("kind", "compute#instanceGroup")),
            ("missing_name", _drop("name")),
            ("wrong_name", _set("name", g0 + "-other")),
            ("missing_region", _drop("region")),
            ("wrong_region", _set("region", f"https://compute.googleapis.com/compute/beta/projects/{release.PROJECT}/regions/us-west1")),
            ("v1_region_route", _set("region", f"https://compute.googleapis.com/compute/v1/projects/{release.PROJECT}/regions/{r0}")),
            ("http_region", _set("region", f"http://compute.googleapis.com/compute/beta/projects/{release.PROJECT}/regions/{r0}")),
            ("other_host_region", _set("region", f"https://example.com/compute/beta/projects/{release.PROJECT}/regions/{r0}")),
            ("relative_region", _set("region", f"projects/{release.PROJECT}/regions/{r0}")),
            ("wrong_project_region", _set("region", f"https://compute.googleapis.com/compute/beta/projects/other-proj-123/regions/{r0}")),
            ("missing_self_link", _drop("selfLink")),
            ("wrong_group_self_link", _set("selfLink", f"https://compute.googleapis.com/compute/beta/projects/{release.PROJECT}/regions/{r0}/instanceGroupManagers/{g0}-other")),
            ("v1_self_link", _set("selfLink", f"https://compute.googleapis.com/compute/v1/projects/{release.PROJECT}/regions/{r0}/instanceGroupManagers/{g0}")),
            ("http_self_link", _set("selfLink", f"http://compute.googleapis.com/compute/beta/projects/{release.PROJECT}/regions/{r0}/instanceGroupManagers/{g0}")),
            ("other_host_self_link", _set("selfLink", f"https://example.com/compute/beta/projects/{release.PROJECT}/regions/{r0}/instanceGroupManagers/{g0}")),
            ("relative_self_link", _set("selfLink", f"projects/{release.PROJECT}/regions/{r0}/instanceGroupManagers/{g0}")),
            ("wrong_project_self_link", _set("selfLink", f"https://compute.googleapis.com/compute/beta/projects/other-proj-123/regions/{r0}/instanceGroupManagers/{g0}")),
            ("unexpected_zone", _set("zone", f"https://compute.googleapis.com/compute/beta/projects/{release.PROJECT}/zones/{r0}-a")),
            # Target size
            ("missing_target_size", _drop("targetSize")),
            ("zero_target_size", _set_target_size_consistent(0)),
            ("negative_target_size", _set("targetSize", -1)),
            ("bool_target_size", _set("targetSize", True)),
            ("float_target_size", _set("targetSize", 1.0)),
            ("str_target_size", _set("targetSize", "1")),
            ("wrong_target_size", _set_target_size_consistent(2)),
            # Status
            ("missing_status", _drop("status")),
            ("status_none", _set("status", None)),
            ("not_stable", _set_status("isStable", False)),
            ("int_stable", _set_status("isStable", 1)),
            ("missing_is_stable", _drop_status("isStable")),
            ("missing_version_target", _drop_status("versionTarget")),
            ("version_target_not_reached", lambda row: row["status"]["versionTarget"].__setitem__("isReached", False)),
            ("int_version_target_reached", lambda row: row["status"]["versionTarget"].__setitem__("isReached", 1)),
            ("missing_is_reached", lambda row: row["status"]["versionTarget"].pop("isReached", None)),
            # Autohealing policies
            ("nonempty_autohealing", _set("autoHealingPolicies", [{"healthCheck": "hc"}])),
            ("none_autohealing", _set("autoHealingPolicies", None)),
            ("dict_autohealing", _set("autoHealingPolicies", {})),
            # Current actions
            ("missing_current_actions", _drop("currentActions")),
            ("missing_none_action", lambda row: row["currentActions"].pop("none", None)),
            ("none_action_zero", _set_action("none", 0)),
            ("none_action_bool", _set_action("none", True)),
            ("none_action_mismatch", _set_action("none", 2)),
            ("deleting_nonzero", _set_action("deleting", 1)),
            ("creating_nonzero", _set_action("creating", 1)),
            ("recreating_nonzero", _set_action("recreating", 1)),
            ("refreshing_nonzero", _set_action("refreshing", 1)),
            ("restarting_nonzero", _set_action("restarting", 1)),
            ("creating_bool_false", _set_action("creating", False)),
            ("deleting_float_zero", _set_action("deleting", 0.0)),
            ("unknown_action_nonzero", _set_action("customAction", 1)),
            ("verifying_none", _set_action("verifying", None)),
            # Templates and versions (forward role & no-op overwrite)
            ("missing_group_template", _drop("instanceTemplate")),
            ("noop_overwrite_forward", _set_both_templates(new_tpl)),
            ("group_new_version_old", _set("instanceTemplate", new_tpl)),
            ("group_old_version_new", lambda row: row["versions"][0].__setitem__("instanceTemplate", new_tpl)),
            ("wrong_region_template", _set_both_templates(other_region_tpl)),
            ("alpha_template_route", _set_both_templates(self.h.f.names[r0].replace("/compute/v1/", "/compute/alpha/", 1))),
            ("http_template", _set_both_templates(self.h.f.names[r0].replace("https://", "http://", 1))),
            ("other_host_template", _set_both_templates(self.h.f.names[r0].replace("googleapis.com", "example.com", 1))),
            ("wrong_project_template", _set_both_templates(self.h.f.names[r0].replace(f"/projects/{release.PROJECT}/", "/projects/other-proj-123/", 1))),
            ("regional_template_path", _set_both_templates(self.h.f.names[r0].replace("/global/instanceTemplates/", f"/regions/{r0}/instanceTemplates/", 1))),
            ("missing_versions", _drop("versions")),
            ("empty_versions", _set("versions", [])),
            ("two_versions", lambda row: row["versions"].append(dict(row["versions"][0]))),
            ("non_dict_version", _set("versions", ["bad"])),
            ("missing_version_template", lambda row: row["versions"][0].pop("instanceTemplate", None)),
            ("missing_version_target_size", lambda row: row["versions"][0].pop("targetSize", None)),
            ("missing_version_calculated", lambda row: row["versions"][0]["targetSize"].pop("calculated", None)),
            ("bool_version_calculated", lambda row: row["versions"][0]["targetSize"].__setitem__("calculated", True)),
            ("mismatch_version_calculated", lambda row: row["versions"][0]["targetSize"].__setitem__("calculated", 2)),
            ("zero_version_calculated", lambda row: row["versions"][0]["targetSize"].__setitem__("calculated", 0)),
            # Update policy and bool/int strictness
            ("missing_policy", _drop("updatePolicy")),
            ("non_dict_policy", _set("updatePolicy", [])),
            ("missing_policy_type", _drop_policy("type")),
            ("opportunistic_policy", _set_policy("type", "OPPORTUNISTIC")),
            ("missing_minimal_action", _drop_policy("minimalAction")),
            ("refresh_minimal_action", _set_policy("minimalAction", "REFRESH")),
            ("restart_minimal_action", _set_policy("minimalAction", "RESTART")),
            ("none_minimal_action", _set_policy("minimalAction", "NONE")),
            ("missing_replacement_method", _drop_policy("replacementMethod")),
            ("recreate_replacement_method", _set_policy("replacementMethod", "RECREATE")),
            ("missing_redistribution", _drop_policy("instanceRedistributionType")),
            ("proactive_redistribution", _set_policy("instanceRedistributionType", "PROACTIVE")),
            ("missing_min_ready", _drop_policy("minReadySec")),
            ("min_ready_zero", _set_policy("minReadySec", 0)),
            ("min_ready_599", _set_policy("minReadySec", 599)),
            ("min_ready_601", _set_policy("minReadySec", 601)),
            ("min_ready_float", _set_policy("minReadySec", 600.0)),
            ("min_ready_str", _set_policy("minReadySec", "600")),
            ("min_ready_bool", _set_policy("minReadySec", True)),
            ("missing_max_unavailable", _drop_policy("maxUnavailable")),
            ("max_unavailable_fixed_1", _set_policy("maxUnavailable", {"fixed": 1, "calculated": 0})),
            ("max_unavailable_calc_1", _set_policy("maxUnavailable", {"fixed": 0, "calculated": 1})),
            ("max_unavailable_fixed_bool", _set_policy("maxUnavailable", {"fixed": False, "calculated": 0})),
            ("max_unavailable_calc_bool", _set_policy("maxUnavailable", {"fixed": 0, "calculated": False})),
            ("max_unavailable_fixed_float", _set_policy("maxUnavailable", {"fixed": 0.0, "calculated": 0})),
            ("max_unavailable_missing_fixed", _set_policy("maxUnavailable", {"calculated": 0})),
            ("max_unavailable_missing_calc", _set_policy("maxUnavailable", {"fixed": 0})),
            ("max_unavailable_percent_zero", _set_policy("maxUnavailable", {"fixed": 0, "calculated": 0, "percent": 0})),
            ("max_unavailable_percent_10", _set_policy("maxUnavailable", {"fixed": 0, "calculated": 0, "percent": 10})),
            ("max_unavailable_percent_none", _set_policy("maxUnavailable", {"fixed": 0, "calculated": 0, "percent": None})),
            ("missing_max_surge", _drop_policy("maxSurge")),
            ("max_surge_fixed_0", _set_policy("maxSurge", {"fixed": 0, "calculated": 0})),
            ("max_surge_fixed_neg", _set_policy("maxSurge", {"fixed": -1, "calculated": -1})),
            ("max_surge_fixed_bool", _set_policy("maxSurge", {"fixed": True, "calculated": 1})),
            ("max_surge_calc_bool", _set_policy("maxSurge", {"fixed": 1, "calculated": True})),
            ("max_surge_calc_mismatch", _set_policy("maxSurge", {"fixed": 2, "calculated": 3})),
            ("max_surge_float", _set_policy("maxSurge", {"fixed": 1.0, "calculated": 1.0})),
            ("max_surge_missing_fixed", _set_policy("maxSurge", {"calculated": 1})),
            ("max_surge_missing_calc", _set_policy("maxSurge", {"fixed": 1})),
            ("max_surge_percent_zero", _set_policy("maxSurge", {"fixed": 1, "calculated": 1, "percent": 0})),
            ("max_surge_percent_50", _set_policy("maxSurge", {"fixed": 1, "calculated": 1, "percent": 50})),
            ("max_surge_percent_none", _set_policy("maxSurge", {"fixed": 1, "calculated": 1, "percent": None})),
        ]
        for label, mut in field_cases:
            with self.subTest(group_field_case=label):
                tr = FakeComputeTransport()
                def make_invalid(rec: dict, fn=mut, transport=tr) -> tuple[int, bytes]:
                    req = rec["request"]
                    row = transport.make_group(req.region, req.group, req.expected_template, req.expected_target_size)
                    fn(row)
                    return 200, json.dumps(row).encode("utf-8")
                tr.read_handler = make_invalid
                disp = dispatch_mod.ProtectedDispatcher(decision, digest, tr, lambda r, d: True)
                with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                    disp.dispatch_replacement(scope, lambda: None, deadline)
                self.assertEqual(len(tr.read_calls), 1)
                self.assertEqual(tr.calls, [])
                self.assertTrue(disp.consumed)

        # Recovery role rejections (both primary and regional): already on restoration template (no-op) or wrong template.
        for rec_region in ("us-central1", sorted(WAVE_REGIONS)[0]):
            dec_r, dig_r, sc_r, dl_r, _ = self._capture_retained(recovery_region=rec_region)
            for label, bad_tpl in (
                ("noop_overwrite_recovery", self.h.f.names[rec_region]),
                ("unrelated_template_recovery", signed.PREFIX + "third"),
            ):
                with self.subTest(recovery_region=rec_region, case=label):
                    tr_r = FakeComputeTransport()
                    tr_r.read_handler = lambda rec, transport=tr_r, tpl=bad_tpl: (
                        200,
                        json.dumps(
                            transport.make_group(rec["request"].region, rec["request"].group, tpl, 1)
                        ).encode("utf-8"),
                    )
                    disp_r = dispatch_mod.ProtectedDispatcher(dec_r, dig_r, tr_r, lambda r, d: True)
                    with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
                        disp_r.dispatch_replacement(sc_r, lambda: None, dl_r)
                    self.assertEqual(len(tr_r.read_calls), 1)
                    self.assertEqual(tr_r.calls, [])

        # Construction-time no-op overwrite: same template name across distinct canonical origins refused.
        tgt_url = dict(decision.reserved.transition.targets)[r0]
        alt_origin_tpl = (
            tgt_url.replace("https://www.googleapis.com/", "https://compute.googleapis.com/", 1)
            if tgt_url.startswith("https://www.googleapis.com/")
            else tgt_url.replace("https://compute.googleapis.com/", "https://www.googleapis.com/", 1)
        )
        self.assertNotEqual(alt_origin_tpl, tgt_url)
        noop_restoration = tuple(
            (r, alt_origin_tpl if r == r0 else t, img) for r, t, img in decision.reserved.restoration
        )
        noop_res = replace(decision.reserved, restoration=noop_restoration)
        noop_hold = replace(
            decision.hold,
            hold=replace(decision.hold.hold, transition_sha256=hold_mod.transition_digest(noop_res)),
        )
        noop_dec = replace(decision, reserved=noop_res, hold=noop_hold)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            dispatch_mod.ProtectedDispatcher(noop_dec, action._digest(noop_dec), FakeComputeTransport(), lambda r, d: True)

        # Current controls remain enforced after valid pre-preflight and per-send group reads.
        decision_w, digest_w, scope_w, deadline_w, _ = self._capture_retained(step=WAVE, run_central_first=True)
        disp_c1, tr_c1 = self._fresh_dispatcher(decision_w, digest_w, check_control=lambda r, d: False)
        with self.assertRaisesRegex(proof.Refused, "^replacement dispatch refused$"):
            disp_c1.dispatch_replacement(scope_w, lambda: None, deadline_w)
        self.assertEqual(len(tr_c1.read_calls), 3)
        self.assertEqual(tr_c1.calls, [])

        ctl_seen = {"n": 0}
        def ctl_only_first(reserved: admission.Reserved, dl: float) -> bool:
            ctl_seen["n"] += 1
            return ctl_seen["n"] == 1
        disp_c2, tr_c2 = self._fresh_dispatcher(decision_w, digest_w, check_control=ctl_only_first)
        with self.assertRaisesRegex(action.Uncertain, "^replacement dispatch unconfirmed$"):
            disp_c2.dispatch_replacement(scope_w, lambda: None, deadline_w)
        self.assertEqual(len(tr_c2.read_calls), 4)
        self.assertEqual(len(tr_c2.calls), 1)
        self.assertEqual(len(disp_c2.accepted_operations), 1)


if __name__ == "__main__":
    unittest.main()
