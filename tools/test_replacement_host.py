"""Unit and real-interlock integration tests for tools.replacement_host.

Exercises ProtectedHost against synthetic, strictly role-separated collaborators
and FakeComputeTransport using the test_replacement_hold and
test_replacement_dispatch fixtures, with temporary directories and zero
subprocesses, network calls, or sleeps.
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
from tools import release_possession as gate
from tools import replacement_action as action
from tools import replacement_admission as admission
from tools import replacement_dispatch as dispatch_mod
from tools import replacement_final as final
from tools import replacement_hold as hold_mod
from tools import replacement_host as host_mod
from tools import replacement_proof as proof
from tools import test_replacement_admission as signed
from tools import test_replacement_dispatch as dispatch_tests
from tools import test_replacement_hold as hold_tests


CENTRAL = hold_tests.CENTRAL
WAVE = hold_tests.WAVE
WEST_STEP = hold_tests.WEST_STEP
WAVE_REGIONS = hold_tests.WAVE_REGIONS


class FakeControl:
    """Strictly scoped control collaborator exposing only control methods."""

    def __init__(self, backend: hold_tests.ProtectedBackend) -> None:
        self._b = backend
        self.calls: list[str] = []
        self.reserve_hook = None
        self.read_reserved_hook = None
        self.check_control_hook = None
        self.read_deletions_hook = None
        self.read_template_changes_hook = None
        self.check_final_hook = None
        self.narrow_hook = None

    def reserve_action(self, expected: admission.Reserved, deadline: float) -> bool:
        self.calls.append("reserve_action")
        if self.reserve_hook is not None:
            return self.reserve_hook(expected, deadline)
        return self._b.reserve_action(expected, deadline)

    def read_reserved(self, deadline: float) -> admission.Reserved:
        self.calls.append("read_reserved")
        if self.read_reserved_hook is not None:
            return self.read_reserved_hook(deadline)
        return self._b.read_reserved(deadline)

    def check_control(self, scope: admission.Reserved | interlock.ReleasePlan, deadline: float) -> bool:
        self.calls.append("check_control")
        if self.check_control_hook is not None:
            return self.check_control_hook(scope, deadline)
        return self._b.check_control(scope, deadline)

    def read_deletions(self, since_wall: float, zones: tuple[str, ...], deadline: float):
        self.calls.append("read_deletions")
        if self.read_deletions_hook is not None:
            return self.read_deletions_hook(since_wall, zones, deadline)
        return self._b.read_deletions(since_wall, zones, deadline)

    def read_template_changes(self, since_wall: float, regions: tuple[str, ...], deadline: float):
        self.calls.append("read_template_changes")
        if self.read_template_changes_hook is not None:
            return self.read_template_changes_hook(since_wall, regions, deadline)
        return self._b.read_template_changes(since_wall, regions, deadline)

    def check_final_reservation(self, plan: interlock.ReleasePlan, deadline: float) -> bool:
        self.calls.append("check_final_reservation")
        if self.check_final_hook is not None:
            return self.check_final_hook(plan, deadline)
        return self._b.check_final_reservation(plan, deadline)

    def narrow_custody_list(self, scope: interlock.NarrowScope, preflight, deadline: float) -> bool:
        self.calls.append("narrow_custody_list")
        if self.narrow_hook is not None:
            return self.narrow_hook(scope, preflight, deadline)
        return self._b.narrow_custody_list(scope, preflight, deadline)

    def general_mutate(self, *args, **kwargs):
        raise AssertionError("general mutation must never be forwarded")


class FakeAudit:
    """Strictly scoped audit collaborator exposing only audit methods."""

    def __init__(self, backend: hold_tests.ProtectedBackend) -> None:
        self._b = backend
        self.calls: list[str] = []
        self.retain_hook = None
        self.fetch_hook = None
        self.final_hook = None

    def retain_audit_prefix(
        self,
        decision: admission.Admission,
        digest: str,
        prefix: str,
        deadline: float,
    ) -> str:
        self.calls.append("retain_audit_prefix")
        if self.retain_hook is not None:
            return self.retain_hook(decision, digest, prefix, deadline)
        return self._b.retain_audit_prefix(decision, digest, prefix, deadline)

    def fetch_audit_receipt(
        self,
        submitted: action.Submitted,
        raw_audit: bytes,
        deadline: float,
    ) -> interlock.AuditReceipt:
        self.calls.append("fetch_audit_receipt")
        if self.fetch_hook is not None:
            return self.fetch_hook(submitted, raw_audit, deadline)
        return self._b.fetch_audit_receipt(submitted, raw_audit, deadline)

    def retain_final_coverage(self, coverage: final.Coverage, deadline: float) -> bool:
        self.calls.append("retain_final_coverage")
        if self.final_hook is not None:
            return self.final_hook(coverage, deadline)
        return self._b.retain_final_coverage(coverage, deadline)


class FakeBoot:
    """Strictly scoped boot-hold collaborator exposing only boot methods."""

    def __init__(self, backend: hold_tests.ProtectedBackend) -> None:
        self._b = backend
        self.calls: list[tuple] = []
        self.request_hook = None
        self.check_hook = None
        self.reconcile_hook = None

    def request_boot_hold(
        self, request: hold_mod.HoldRequest, deadline: float
    ) -> hold_mod.HoldReceipt:
        self.calls.append(("request_boot_hold", request.action_name))
        if self.request_hook is not None:
            return self.request_hook(request, deadline)
        return self._b.request_boot_hold(request, deadline)

    def check_boot_hold(
        self, request: hold_mod.HoldLiveRequest, deadline: float
    ) -> hold_mod.HoldLiveReceipt:
        self.calls.append(("check_boot_hold", request.boundary))
        if self.check_hook is not None:
            return self.check_hook(request, deadline)
        return self._b.check_boot_hold(request, deadline)

    def reconcile_forward(self, decision_id: str, deadline: float) -> hold_mod.PredecessorEvidence:
        self.calls.append(("reconcile_forward", decision_id, deadline))
        if self.reconcile_hook is not None:
            return self.reconcile_hook(decision_id, deadline)
        return self._b.reconcile_forward(decision_id, deadline)

    def clear_hold(self, *args, **kwargs):
        raise AssertionError("clear_hold must never be exposed or forwarded")


def _forbid_backend_dispatch(*args, **kwargs):
    raise AssertionError("collaborator dispatch_replacement must never be called")


def _clone_decision(
    decision: admission.Admission,
    scope: interlock.MutationScope,
    *,
    seq: int,
) -> tuple[admission.Admission, str, str, interlock.MutationScope]:
    new_ordinal = scope.ordinal + seq
    new_nonce = f"{seq + 10:064x}"
    new_hold_sha = f"{seq + 1000:064x}"
    new_prefix = f"{seq + 2000:064x}"
    new_act = replace(decision.reserved.action, ordinal=new_ordinal)
    new_res = replace(decision.reserved, action=new_act)
    new_ev = replace(decision.evidence, nonce_sha256=new_nonce)
    new_vhold = replace(decision.hold.hold, receipt_sha256=new_hold_sha)
    new_hold = replace(decision.hold, hold=new_vhold)
    new_dec = replace(decision, reserved=new_res, evidence=new_ev, hold=new_hold)
    new_digest = action._digest(new_dec)
    new_scope = replace(
        scope,
        ordinal=new_ordinal,
        nonce_sha256=new_nonce,
        decision_sha256=new_digest,
        hold_receipt_sha256=new_hold_sha,
    )
    return new_dec, new_digest, new_prefix, new_scope


class ProtectedHostTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = hold_tests.ProtectedInterlockTests()
        self.addCleanup(self.h.doCleanups)
        self.h.setUp()
        self.enterContext(patch.object(dispatch_mod, "time", admission.time))
        self.reset_host()

    def reset_host(self) -> None:
        self.h.reset()
        self.backend = self.h.backend
        self.backend.auto_settle = False
        self.backend.dispatch_hook = _forbid_backend_dispatch
        self.control = FakeControl(self.backend)
        self.audit = FakeAudit(self.backend)
        self.boot = FakeBoot(self.backend)
        self.transport = dispatch_tests.FakeComputeTransport()
        self.host = host_mod.ProtectedHost(
            control=self.control,
            audit=self.audit,
            boot=self.boot,
            transport=self.transport,
        )
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.interlock = self.h.make_protected_interlock(root=root, backend=self.host)

    def _latest_scope(self) -> interlock.MutationScope:
        decision, digest, _ = self.backend.pinned_prefixes[-1]
        act = decision.reserved.action
        vhold = decision.hold.hold
        return interlock.MutationScope(
            run=act.run,
            attempt=act.attempt,
            source=act.source,
            reservation_sha256=act.reservation_sha256,
            ordinal=act.ordinal,
            action=act.name,
            region_targets=decision.evidence.kept_templates,
            outgoing=tuple((z, n, i) for z, n, i, _ in act.targets),
            nonce_sha256=decision.evidence.nonce_sha256,
            decision_sha256=digest,
            hold_receipt_sha256=vhold.receipt_sha256,
            hold_generation=vhold.generation,
            outgoing_boots=tuple((z, n, i, b) for z, n, i, b, _ in vhold.outgoing_boots),
        )

    def _settle_latest(
        self,
        *,
        regions_to_settle=None,
        bind_op_ids: bool = True,
        register_reconcile: bool = True,
    ) -> interlock.MutationScope:
        scope = self._latest_scope()
        if register_reconcile and scope.hold_receipt_sha256 is not None:
            self.backend._dispatch_by_hold_sha[scope.hold_receipt_sha256] = (scope, self.h.f.wall)
        before_tpl_count = len(self.backend.template_changes)
        self.h.settle_scope(scope, regions_to_settle=regions_to_settle, record_history=True)
        if bind_op_ids:
            latest_ops = self.host.accepted_operations[-len(scope.region_targets):]
            op_by_region = {op.region: op.operation_id for op in latest_ops}
            for idx in range(before_tpl_count, len(self.backend.template_changes)):
                rec = self.backend.template_changes[idx]
                if rec.region in op_by_region:
                    self.backend.template_changes[idx] = replace(
                        rec, operation_id=op_by_region[rec.region]
                    )
        return scope

    def _capture_retained(
        self,
        *,
        step: str = CENTRAL,
        run_central_first: bool = False,
    ) -> tuple[
        admission.Admission,
        str,
        str,
        interlock.MutationScope,
        float,
        host_mod.ProtectedHost,
        FakeControl,
        FakeAudit,
        FakeBoot,
        dispatch_tests.FakeComputeTransport,
    ]:
        # Default ProtectedBackend registers _dispatch_by_hold_sha for fake reconcile.
        self.h.reset()
        self.h.backend.auto_settle = True
        if run_central_first:
            self.h.interlock.run_forward(CENTRAL)
        captured: list[tuple[interlock.MutationScope, float]] = []

        def capture_dispatch(scope: interlock.MutationScope, preflight, deadline: float) -> bool:
            captured.append((scope, deadline))
            raise RuntimeError("captured")

        self.h.backend.auto_settle = False
        self.h.backend.dispatch_hook = capture_dispatch
        with self.assertRaises(action.Uncertain):
            self.h.interlock.submit_forward(step)

        decision, digest, prefix = self.h.backend.pinned_prefixes[-1]
        scope, deadline = captured[-1]
        self.h.backend.dispatch_hook = _forbid_backend_dispatch
        ctl = FakeControl(self.h.backend)
        aud = FakeAudit(self.h.backend)
        boot = FakeBoot(self.h.backend)
        tr = dispatch_tests.FakeComputeTransport()
        host = host_mod.ProtectedHost(control=ctl, audit=aud, boot=boot, transport=tr)
        return decision, digest, prefix, scope, deadline, host, ctl, aud, boot, tr

    def test_representation_is_constant_across_submission(self) -> None:
        self.assertEqual(repr(self.host), "<ProtectedHost>")
        self.assertEqual(str(self.host), "<ProtectedHost>")
        self.interlock.submit_forward(CENTRAL)
        self.assertEqual(len(self.host.accepted_operations), 1)
        self.assertEqual(repr(self.host), "<ProtectedHost>")
        self.assertEqual(str(self.host), "<ProtectedHost>")

    def test_real_interlock_three_wave_protected_release_and_finalization(self) -> None:
        self.assertFalse(hasattr(self.host, "__getattr__"))
        self.assertFalse(hasattr(self.host, "metadata_request"))
        self.assertFalse(hasattr(self.host, "fence_identity"))
        self.assertFalse(hasattr(self.host, "general_mutate"))
        self.assertFalse(hasattr(self.host, "clear_hold"))
        self.assertTrue(self.interlock.protected_mode)

        # Wave 1: us-central1 submit + matching completion.
        sub1 = self.interlock.submit_forward(CENTRAL)
        self.assertEqual(sub1.regions, ("us-central1",))
        self.assertFalse(self.host.armed)
        self.assertFalse(self.host.poisoned)
        self.assertEqual(len(self.transport.calls), 1)
        self.assertEqual(len(self.host.accepted_operations), 1)
        reg1, grp1, req1 = dispatch_tests._parse_set_template_path(self.transport.calls[0]["path"])
        self.assertEqual((reg1, grp1), ("us-central1", gate.REGIONS["us-central1"]))
        self.assertEqual(uuid.UUID(req1).version, 4)
        self.assertEqual(
            json.loads(self.transport.calls[0]["body"]),
            {"instanceTemplate": self.h.f.targets["us-central1"]},
        )
        self._settle_latest()
        conf1 = self.interlock.confirm_completion()
        self.assertEqual(conf1.regions, ("us-central1",))

        # Wave 2: joint two-region wave (europe-west4 + us-east4).
        sub2 = self.interlock.submit_forward(WAVE)
        self.assertEqual(sub2.regions, WAVE_REGIONS)
        self.assertEqual(len(self.transport.calls), 3)
        self.assertEqual(len(self.host.accepted_operations), 3)
        self._settle_latest()
        conf2 = self.interlock.confirm_completion()
        self.assertEqual(conf2.regions, WAVE_REGIONS)

        # Wave 3: us-west1 + final narrowing.
        sub3 = self.interlock.submit_forward(WEST_STEP)
        self.assertEqual(sub3.regions, (signed.WEST,))
        self.assertEqual(len(self.transport.calls), 4)
        self.assertEqual(len(self.host.accepted_operations), 4)
        self._settle_latest()
        conf3 = self.interlock.confirm_completion()
        self.assertEqual(conf3.regions, (signed.WEST,))

        finalized = self.interlock.finalize()
        self.assertTrue(self.interlock.finalized)
        self.assertFalse(self.interlock.poisoned)
        self.assertFalse(self.host.poisoned)
        self.assertEqual(self.interlock.completed_forward_steps, final.FORWARD)
        self.assertEqual(set(finalized.epochs), self.h.all_epochs)
        self.assertEqual(len({op.operation_id for op in self.host.accepted_operations}), 4)

        # Verify strict collaborator routing across all four roles.
        self.assertEqual(
            set(self.control.calls),
            {
                "reserve_action",
                "read_reserved",
                "check_control",
                "read_deletions",
                "read_template_changes",
                "check_final_reservation",
                "narrow_custody_list",
            },
        )
        self.assertEqual(
            set(self.audit.calls),
            {"retain_audit_prefix", "fetch_audit_receipt", "retain_final_coverage"},
        )
        reconcile_calls = [c for c in self.boot.calls if c[0] == "reconcile_forward"]
        self.assertEqual(len(reconcile_calls), 3)
        for _, decision_id, dl in reconcile_calls:
            self.assertIs(type(decision_id), str)
            self.assertIs(type(dl), float)
        self.assertNotIn(self.h.f.targets["us-central1"], repr(self.host))
        self.assertNotIn(self.host.accepted_operations[0].operation_id, repr(self.host))

    def test_interrupted_wave_and_regional_recovery_preserves_history(self) -> None:
        # Wave 1 completes normally.
        self.interlock.submit_forward(CENTRAL)
        self._settle_latest()
        self.interlock.confirm_completion()

        # Wave 2 dispatches both regions, only europe-west4 settles before interruption.
        self.interlock.submit_forward(WAVE)
        self.assertEqual(len(self.transport.calls), 3)
        self.assertEqual(len(self.host.accepted_operations), 3)
        region, other_region = WAVE_REGIONS
        self._settle_latest(regions_to_settle=(region,), register_reconcile=False)
        self.h.f.wall += 1

        # Subsequent regional recovery is allowed after Wave 2 dispatch and targets restoration.
        observed_regions_args: list[tuple[str, ...]] = []
        orig_read_tpl = self.backend.read_template_changes

        def spy_read_tpl(since_wall: float, regions: tuple[str, ...], deadline: float):
            observed_regions_args.append(regions)
            return orig_read_tpl(since_wall, regions, deadline)

        self.control.read_template_changes_hook = spy_read_tpl

        sub_rec = self.interlock.submit_recovery(region)
        self.assertEqual(sub_rec.action, f"recovery:{region}")
        self.assertEqual(len(self.transport.calls), 4)
        rec_reg, rec_grp, _ = dispatch_tests._parse_set_template_path(self.transport.calls[-1]["path"])
        self.assertEqual((rec_reg, rec_grp), (region, gate.REGIONS[region]))
        self.assertEqual(
            json.loads(self.transport.calls[-1]["body"]),
            {"instanceTemplate": self.h.f.names[region]},
        )
        self._settle_latest(register_reconcile=False)

        confirmed = self.interlock.confirm_completion()
        self.assertEqual(confirmed.regions, (region,))
        self.assertEqual(len(observed_regions_args), 1)
        self.assertIn(region, observed_regions_args[0])
        self.assertNotIn(other_region, observed_regions_args[0])

        # Complete unfiltered history (Wave 1 + interrupted Wave 2 + recovery) is preserved.
        frozen = self.host.read_template_changes(
            self.h.f.wall - 10, observed_regions_args[0], self.h.f.tick + 60
        )
        self.assertIs(type(frozen), tuple)
        self.assertEqual(len(frozen), 3)
        self.assertEqual(frozen[-1].operation_id, self.host.accepted_operations[-1].operation_id)

        # Unfiltered nonparticipant record is preserved for interlock to reject.
        self.reset_host()
        self.interlock.submit_forward(CENTRAL)
        self._settle_latest()
        rogue = interlock.TemplateChangeRecord(
            region=signed.WEST,
            template=self.h.f.targets[signed.WEST],
            inserted_at=self.h.f.wall,
            operation_id="999999",
        )
        self.backend.template_changes.append(rogue)
        all_recs = self.host.read_template_changes(
            self.h.f.wall, tuple(sorted(gate.REGIONS)), self.h.f.tick + 60
        )
        self.assertEqual(len(all_recs), 2)
        self.assertIn(rogue, all_recs)
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion()
        self.assertTrue(self.interlock.poisoned)

    def test_missing_approval_preflight_and_unarmed_dispatch_send_none(self) -> None:
        # Real interlock: failing preflight live-hold check sends zero requests.
        def refuse_preflight_hold(req: hold_mod.HoldLiveRequest, dl: float):
            if req.boundary == "preflight":
                raise proof.Refused("secret-missing-approval")
            return self.backend.check_boot_hold(req, dl)

        self.boot.check_hook = refuse_preflight_hold
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(CENTRAL)
        self.assertEqual(self.transport.calls, [])
        self.assertFalse(self.host.armed)
        self.assertTrue(self.interlock.poisoned)

        # Direct host: unarmed dispatch is refused with zero sends.
        decision, digest, prefix, scope, deadline, host, _, aud, _, tr = self._capture_retained()
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host.dispatch_replacement(scope, lambda: None, deadline)
        self.assertEqual(tr.calls, [])

        # Direct host: failing preflight (Refused or RuntimeError) sends none, leaks nothing, consumes arm.
        for err in (proof.Refused("secret-approval-token"), RuntimeError("secret-preflight-boom")):
            with self.subTest(error=type(err).__name__):
                dec, dig, pref, sc, dl, h, _, _, _, tr_i = self._capture_retained()
                self.assertEqual(h.retain_audit_prefix(dec, dig, pref, dl), pref)
                self.assertTrue(h.armed)

                def bad_preflight() -> None:
                    raise err

                with self.assertRaisesRegex(proof.Refused, "^protected host refused$") as caught:
                    h.dispatch_replacement(sc, bad_preflight, dl)
                self.assertNotIn("secret-", str(caught.exception))
                self.assertEqual(tr_i.calls, [])
                self.assertFalse(h.armed)
                # Consumed arm cannot be reused with a passing preflight.
                with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
                    h.dispatch_replacement(sc, lambda: None, dl)
                self.assertEqual(tr_i.calls, [])

        # Failed or mismatched audit prefix retention never arms and poisons host.
        for label, hook in (
            ("wrong_pin", lambda d, g, p, dl: "0" * 64),
            ("audit_raises", lambda d, g, p, dl: (_ for _ in ()).throw(TimeoutError("secret-audit"))),
            (
                "expired_during_pin",
                lambda d, g, p, dl: (setattr(self.h.f, "wall", d.expires_at), p)[1],
            ),
        ):
            with self.subTest(retain_failure=label):
                dec, dig, pref, sc, dl, h, _, aud_i, _, tr_i = self._capture_retained()
                aud_i.retain_hook = hook
                with self.assertRaisesRegex(proof.Refused, "^protected host refused$") as caught:
                    h.retain_audit_prefix(dec, dig, pref, dl)
                self.assertNotIn("secret-", str(caught.exception))
                self.assertFalse(h.armed)
                self.assertTrue(h.poisoned)
                with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
                    h.dispatch_replacement(sc, lambda: None, dl)
                self.assertEqual(tr_i.calls, [])

    def test_mismatched_recorded_operation_despite_valid_template_rejected(self) -> None:
        # Real interlock: valid template/region/status/error, but wrong operation_id -> rejected.
        self.interlock.submit_forward(CENTRAL)
        self._settle_latest(bind_op_ids=False)
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            self.host.read_template_changes(
                self.h.f.wall, tuple(sorted(gate.REGIONS)), self.h.f.tick + 60
            )
        with self.assertRaises(action.Uncertain):
            self.interlock.confirm_completion()
        self.assertTrue(self.interlock.poisoned)

        # Direct host on 2-region joint wave: every history mismatch condition rejected.
        dec, dig, pref, sc, dl, h, ctl, _, _, _ = self._capture_retained(
            step=WAVE, run_central_first=True
        )
        self.assertEqual(h.retain_audit_prefix(dec, dig, pref, dl), pref)
        self.assertTrue(h.dispatch_replacement(sc, lambda: None, dl))
        op1, op2 = h.accepted_operations
        now = self.h.f.wall
        prior = interlock.TemplateChangeRecord(
            region="us-central1",
            template=self.h.f.targets["us-central1"],
            inserted_at=now - 5,
            operation_id="50",
        )
        good1 = interlock.TemplateChangeRecord(
            region=op1.region,
            template=op1.template,
            inserted_at=now,
            operation_id=op1.operation_id,
            status="DONE",
            error=None,
        )
        good2 = interlock.TemplateChangeRecord(
            region=op2.region,
            template=op2.template,
            inserted_at=now,
            operation_id=op2.operation_id,
            status="DONE",
            error=None,
        )
        all_regions = tuple(sorted(gate.REGIONS))

        # Submitted region outside requested scope refused before reading.
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            h.read_template_changes(now, (op1.region,), dl)

        bad_histories = [
            ("wrong_op_id_valid_template", [prior, replace(good1, operation_id="9999"), good2]),
            ("wrong_region", [prior, replace(good1, region="us-west1"), good2]),
            ("wrong_template", [prior, replace(good1, template=self.h.f.names[op1.region]), good2]),
            ("status_running", [prior, replace(good1, status="RUNNING"), good2]),
            ("error_present", [prior, replace(good1, error="failed"), good2]),
            ("duplicate_matching_op_id", [prior, good1, good1, good2]),
            ("missing_second_region", [prior, good1]),
            ("non_sequence", "not-a-sequence"),
            ("wrong_record_type", [prior, good1, good2, object()]),
        ]
        for label, bad_rows in bad_histories:
            with self.subTest(history_case=label):
                ctl.read_template_changes_hook = lambda sw, rg, d, rows=bad_rows: rows
                with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
                    h.read_template_changes(now, all_regions, dl)

        # Valid complete history is frozen as tuple without filtering and immune to list mutation.
        mutable_source = [prior, good1, good2]
        ctl.read_template_changes_hook = lambda sw, rg, d: mutable_source
        frozen = h.read_template_changes(now, all_regions, dl)
        mutable_source.clear()
        self.assertIs(type(frozen), tuple)
        self.assertEqual(frozen, (prior, good1, good2))

    def test_lost_acknowledgement_poisons_and_prevents_replay(self) -> None:
        # Direct host: lost transport ack poisons and blocks both replay and new decision.
        dec1, dig1, pref1, sc1, dl1, host, ctl, aud, boot, tr = self._capture_retained(step=CENTRAL)
        dec2, dig2, pref2, _ = _clone_decision(dec1, sc1, seq=1)
        self.assertEqual(host.retain_audit_prefix(dec1, dig1, pref1, dl1), pref1)
        tr.handler = lambda rec: (_ for _ in ()).throw(TimeoutError("secret-network-timeout"))
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$") as caught:
            host.dispatch_replacement(sc1, lambda: None, dl1)
        self.assertNotIn("secret-", str(caught.exception))
        self.assertTrue(host.poisoned)
        self.assertFalse(host.armed)
        self.assertEqual(len(tr.calls), 1)

        aud_calls_before = len(aud.calls)
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host.dispatch_replacement(sc1, lambda: None, dl1)
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host.retain_audit_prefix(dec2, dig2, pref2, dl1)
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host.reconcile_forward("hold-0001", dl1)
        self.assertEqual(len(aud.calls), aud_calls_before)
        self.assertEqual(len(tr.calls), 1)

        # Partial joint wave failure (control lost before region 2) poisons and records partial op.
        dec_w, dig_w, pref_w, sc_w, dl_w, host_w, ctl_w, _, _, tr_w = self._capture_retained(
            step=WAVE, run_central_first=True
        )
        self.assertEqual(host_w.retain_audit_prefix(dec_w, dig_w, pref_w, dl_w), pref_w)
        ctl_count = 0

        def lose_second_control(scope, dl):
            nonlocal ctl_count
            ctl_count += 1
            return ctl_count == 1

        ctl_w.check_control_hook = lose_second_control
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host_w.dispatch_replacement(sc_w, lambda: None, dl_w)
        self.assertTrue(host_w.poisoned)
        self.assertEqual(len(tr_w.calls), 1)
        self.assertEqual(len(host_w.accepted_operations), 1)
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host_w.dispatch_replacement(sc_w, lambda: None, dl_w)
        self.assertEqual(len(tr_w.calls), 1)

        # Real interlock: lost transport ack poisons both host and interlock; replay sends zero extra.
        self.reset_host()
        self.transport.handler = lambda rec: (_ for _ in ()).throw(TimeoutError("secret-socket"))
        with self.assertRaises(action.Uncertain):
            self.interlock.submit_forward(CENTRAL)
        self.assertTrue(self.host.poisoned)
        self.assertTrue(self.interlock.poisoned)
        self.assertEqual(len(self.transport.calls), 1)
        with self.assertRaises(proof.Refused):
            self.interlock.submit_forward(CENTRAL)
        self.assertEqual(len(self.transport.calls), 1)

        # Lost reconcile_forward ack poisons host and refuses without leaking input.
        self.reset_host()
        self.boot.reconcile_hook = lambda did, dl: (_ for _ in ()).throw(TimeoutError("secret-reconcile"))
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$") as caught:
            self.host.reconcile_forward("hold-0001", self.h.f.tick + 60)
        self.assertNotIn("secret-", str(caught.exception))
        self.assertTrue(self.host.poisoned)

    def test_cross_role_swaps_and_construction_validation_refused(self) -> None:
        # Keyword-only enforcement.
        with self.assertRaises(TypeError):
            host_mod.ProtectedHost(self.control, self.audit, self.boot, self.transport)  # type: ignore[misc]

        # All pairwise cross-role swaps refused.
        swaps = [
            ("control_audit", dict(control=self.audit, audit=self.control, boot=self.boot, transport=self.transport)),
            ("control_boot", dict(control=self.boot, audit=self.audit, boot=self.control, transport=self.transport)),
            ("control_transport", dict(control=self.transport, audit=self.audit, boot=self.boot, transport=self.control)),
            ("audit_boot", dict(control=self.control, audit=self.boot, boot=self.audit, transport=self.transport)),
            ("audit_transport", dict(control=self.control, audit=self.transport, boot=self.boot, transport=self.audit)),
            ("boot_transport", dict(control=self.control, audit=self.audit, boot=self.transport, transport=self.boot)),
        ]
        for label, kwargs in swaps:
            with self.subTest(swap=label):
                with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
                    host_mod.ProtectedHost(**kwargs)

        # Same object reused across two roles refused even if it has every method.
        class Combined:
            def __getattr__(self, name: str):
                return lambda *args, **kwargs: True

        mega = Combined()
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host_mod.ProtectedHost(control=mega, audit=mega, boot=self.boot, transport=self.transport)

        # Passing a class instead of an instance refused.
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host_mod.ProtectedHost(control=FakeControl, audit=self.audit, boot=self.boot, transport=self.transport)  # type: ignore[arg-type]

        # Boot reconcile_forward with extra required parameter refused.
        class BadBoot(FakeBoot):
            def reconcile_forward(self, decision_id: str, proposed: object, deadline: float):  # type: ignore[override]
                return self._b.reconcile_forward(decision_id, deadline)

        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host_mod.ProtectedHost(
                control=self.control,
                audit=self.audit,
                boot=BadBoot(self.backend),
                transport=self.transport,
            )

        # Collaborator raising on attribute probe refused without leaking text.
        class RaisingProbe:
            def __getattr__(self, name: str):
                raise RuntimeError("secret-probe-error")

        with self.assertRaisesRegex(proof.Refused, "^protected host refused$") as caught:
            host_mod.ProtectedHost(
                control=RaisingProbe(),  # type: ignore[arg-type]
                audit=self.audit,
                boot=self.boot,
                transport=self.transport,
            )
        self.assertNotIn("secret-", str(caught.exception))

    def test_off_thread_reentrant_overwrite_and_reused_arm_refused(self) -> None:
        # Armed replacement cannot be overwritten; original still dispatches, then reuse & duplicate arm refused.
        dec1, dig1, pref1, sc1, dl1, host, _, aud, _, tr = self._capture_retained(step=CENTRAL)
        dec2, dig2, pref2, _ = _clone_decision(dec1, sc1, seq=1)
        self.assertEqual(host.retain_audit_prefix(dec1, dig1, pref1, dl1), pref1)
        self.assertTrue(host.armed)

        aud_before = len(aud.calls)
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host.retain_audit_prefix(dec2, dig2, pref2, dl1)
        self.assertEqual(len(aud.calls), aud_before)
        self.assertTrue(host.armed)

        # Original armed decision dispatches cleanly.
        self.assertTrue(host.dispatch_replacement(sc1, lambda: None, dl1))
        self.assertFalse(host.armed)
        self.assertEqual(len(tr.calls), 1)

        # Reusing consumed arm or re-arming the same prefix/digest is refused with zero extra calls.
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host.dispatch_replacement(sc1, lambda: None, dl1)
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host.retain_audit_prefix(dec1, dig1, pref1, dl1)
        self.assertEqual(len(tr.calls), 1)
        self.assertEqual(len(aud.calls), aud_before)

        # Off-thread retain_audit_prefix refused without calling audit or arming.
        dec_o, dig_o, pref_o, sc_o, dl_o, host_o, _, aud_o, _, tr_o = self._capture_retained(step=CENTRAL)
        off_err: list[BaseException] = []

        def off_arm() -> None:
            try:
                host_o.retain_audit_prefix(dec_o, dig_o, pref_o, dl_o)
            except BaseException as exc:
                off_err.append(exc)

        t1 = threading.Thread(target=off_arm)
        t1.start()
        t1.join(timeout=3)
        self.assertEqual(len(off_err), 1)
        self.assertIsInstance(off_err[0], proof.Refused)
        self.assertEqual(aud_o.calls, [])
        self.assertFalse(host_o.armed)

        # Off-thread dispatch_replacement refused, sends none, and consumes armed replacement.
        self.assertEqual(host_o.retain_audit_prefix(dec_o, dig_o, pref_o, dl_o), pref_o)
        self.assertTrue(host_o.armed)
        off_disp_err: list[BaseException] = []

        def off_dispatch() -> None:
            try:
                host_o.dispatch_replacement(sc_o, lambda: None, dl_o)
            except BaseException as exc:
                off_disp_err.append(exc)

        t2 = threading.Thread(target=off_dispatch)
        t2.start()
        t2.join(timeout=3)
        self.assertEqual(len(off_disp_err), 1)
        self.assertIsInstance(off_disp_err[0], proof.Refused)
        self.assertEqual(tr_o.calls, [])
        self.assertFalse(host_o.armed)
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host_o.dispatch_replacement(sc_o, lambda: None, dl_o)
        self.assertEqual(tr_o.calls, [])

        # Reentrant dispatch_replacement and retain_audit_prefix from preflight refused with zero sends.
        for label in ("reentrant_dispatch", "reentrant_arm"):
            with self.subTest(reentry=label):
                dec_r, dig_r, pref_r, sc_r, dl_r, host_r, _, _, _, tr_r = self._capture_retained(step=CENTRAL)
                dec_r2, dig_r2, pref_r2, _ = _clone_decision(dec_r, sc_r, seq=2)
                self.assertEqual(host_r.retain_audit_prefix(dec_r, dig_r, pref_r, dl_r), pref_r)

                def reenter() -> None:
                    if label == "reentrant_dispatch":
                        host_r.dispatch_replacement(sc_r, lambda: None, dl_r)
                    else:
                        host_r.retain_audit_prefix(dec_r2, dig_r2, pref_r2, dl_r)

                with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
                    host_r.dispatch_replacement(sc_r, reenter, dl_r)
                self.assertEqual(tr_r.calls, [])
                self.assertFalse(host_r.armed)

        # Reentrant retain_audit_prefix inside audit.retain_audit_prefix refused & poisons.
        dec_a, dig_a, pref_a, sc_a, dl_a, host_a, _, aud_a, _, tr_a = self._capture_retained(step=CENTRAL)
        dec_a2, dig_a2, pref_a2, _ = _clone_decision(dec_a, sc_a, seq=3)

        def reenter_audit(d, g, p, dl):
            host_a.retain_audit_prefix(dec_a2, dig_a2, pref_a2, dl)
            return p

        aud_a.retain_hook = reenter_audit
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host_a.retain_audit_prefix(dec_a, dig_a, pref_a, dl_a)
        self.assertTrue(host_a.poisoned)
        self.assertFalse(host_a.armed)
        self.assertEqual(tr_a.calls, [])

    def test_deadlines_duplicate_op_id_and_release_lifetime_op_bound(self) -> None:
        # Invalid or expired deadlines refused without touching collaborators.
        for bad_dl in (0, -1, self.h.f.tick, True, float("nan"), float("inf"), None, "240"):
            with self.subTest(bad_deadline=bad_dl):
                self.control.calls.clear()
                with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
                    self.host.check_control(self.h.plan, bad_dl)  # type: ignore[arg-type]
                self.assertEqual(self.control.calls, [])

        # Cross-dispatch duplicate Google operation_id poisons host.
        dec1, dig1, pref1, sc1, dl1, host_d, _, _, _, tr_d = self._capture_retained(step=CENTRAL)
        dec2, dig2, pref2, sc2 = _clone_decision(dec1, sc1, seq=1)

        def constant_op(rec: dict) -> tuple[int, bytes]:
            reg, grp, req_id = dispatch_tests._parse_set_template_path(rec["path"])
            return 200, json.dumps(tr_d.make_operation(reg, grp, req_id, op_id="777")).encode("utf-8")

        tr_d.handler = constant_op
        self.assertEqual(host_d.retain_audit_prefix(dec1, dig1, pref1, dl1), pref1)
        self.assertTrue(host_d.dispatch_replacement(sc1, lambda: None, dl1))
        self.assertEqual(host_d.retain_audit_prefix(dec2, dig2, pref2, dl1), pref2)
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host_d.dispatch_replacement(sc2, lambda: None, dl1)
        self.assertTrue(host_d.poisoned)

        # Release-lifetime dispatch/accepted-op bound enforced cleanly.
        dec_b, _, _, sc_b, dl_b, host_b, _, _, _, _ = self._capture_retained(step=CENTRAL)
        for seq in range(1, host_mod.MAX_DISPATCHES + 1):
            d_i, g_i, p_i, s_i = _clone_decision(dec_b, sc_b, seq=seq)
            self.assertEqual(host_b.retain_audit_prefix(d_i, g_i, p_i, dl_b), p_i)
            self.assertTrue(host_b.dispatch_replacement(s_i, lambda: None, dl_b))
        self.assertEqual(len(host_b.accepted_operations), host_mod.MAX_DISPATCHES)

        d_over, g_over, p_over, _ = _clone_decision(dec_b, sc_b, seq=host_mod.MAX_DISPATCHES + 1)
        with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
            host_b.retain_audit_prefix(d_over, g_over, p_over, dl_b)
        self.assertFalse(host_b.armed)
        self.assertEqual(len(host_b.accepted_operations), host_mod.MAX_DISPATCHES)

    def test_transport_missing_or_non_callable_read_group_refused_at_construction(self) -> None:
        class PostOnlyTransport:
            def __init__(self) -> None:
                self.calls: list[tuple] = []

            def request(self, method: str, path: str, body: bytes, seconds: float, limit: int):
                self.calls.append((method, path))
                raise AssertionError("transport.request must not be called")

        class NonCallableReadGroupTransport(PostOnlyTransport):
            read_group = "not-callable"

        for label, transport_cls in (
            ("post_only", PostOnlyTransport),
            ("non_callable_read_group", NonCallableReadGroupTransport),
        ):
            with self.subTest(transport=label):
                ctl = FakeControl(self.backend)
                aud = FakeAudit(self.backend)
                boot = FakeBoot(self.backend)
                tr = transport_cls()
                with self.assertRaisesRegex(proof.Refused, "^protected host refused$"):
                    host_mod.ProtectedHost(
                        control=ctl,
                        audit=aud,
                        boot=boot,
                        transport=tr,  # type: ignore[arg-type]
                    )
                self.assertEqual(ctl.calls, [])
                self.assertEqual(aud.calls, [])
                self.assertEqual(boot.calls, [])
                self.assertEqual(tr.calls, [])


if __name__ == "__main__":
    unittest.main()
