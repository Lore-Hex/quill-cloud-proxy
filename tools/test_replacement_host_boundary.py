"""Boundary unit and protected-interlock tests for tools.replacement_host.

Assumptions and test boundaries:
- Uses only standard-library unittest, in-memory synthetic collaborators,
  synthetic monotonic/wall clocks, and temporary directories for interlock
  slot roots; performs no subprocess calls, network access, or sleeps.
- Exercises ProtectedHost boundary invariants directly and end-to-end with
  DeploymentInterlock.protected:
  - narrow_custody_list guarded preflight: single valid call, single clean
    failed preflight without poisoning, duplicate/re-entrant/off-thread/
    non-None/swallowed-failed invalidation and permanent poisoning, concurrent
    invalid-before-valid and invalid-during-active without holding locks across
    external callbacks, and refusal of late callback invocations after return
    with zero execution of the original preflight.
  - Bounded history materialization in read_deletions and
    read_template_changes: len() checked before touching elements, bounded
    iteration with exact declared cardinality, and end-of-call deadline
    recheck.
  - Strict two-required-positional-argument signature enforcement for
    boot.reconcile_forward at ProtectedHost construction.
"""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from tools import deployment_interlock as interlock
from tools import release_custody as release
from tools import release_possession as gate
from tools import replacement_action as action
from tools import replacement_admission as admission
from tools import replacement_dispatch as dispatch_mod
from tools import replacement_final as final
from tools import replacement_hold as hold_mod
from tools import replacement_host as host_mod
from tools import replacement_proof as proof
from tools import test_replacement_dispatch as dispatch_tests
from tools import test_replacement_hold as hold_tests


_REFUSED_RE = r"\Aprotected host refused\Z"


class _SyntheticClock:
    """Deterministic monotonic/wall clock for boundary tests without sleeps."""

    def __init__(self, tick: float = 10.0, wall: float = 1_700_000_000.0) -> None:
        self.tick = tick
        self.wall = wall

    def monotonic(self) -> float:
        return self.tick

    def time(self) -> float:
        return self.wall


def _make_narrow_scope() -> interlock.NarrowScope:
    targets = tuple(
        (
            region,
            f"https://compute.googleapis.com/compute/v1/projects/{release.PROJECT}"
            f"/global/instanceTemplates/tpl-{region}",
        )
        for region in gate.REGIONS
    )
    transition = final.Transition(
        run=42,
        attempt=1,
        source="a" * 40,
        incoming="sha256:" + "1" * 64,
        targets=targets,
        initial_epochs=frozenset({"e" * 32}),
    )
    return interlock.NarrowScope(
        transition=transition,
        reservation_sha256="b" * 64,
        incoming=transition.incoming,
        nonce_sha256="c" * 64,
        custody_list_sha256="d" * 64,
        epochs=("e" * 32,),
        holders=("us-central1-a/1001", "us-west1-a/1002"),
    )


def _make_deletion(seq: int) -> interlock.DeletionRecord:
    return interlock.DeletionRecord(
        zone="us-central1-a",
        name=f"quill-enclave-mig-vm{seq}",
        instance_id=str(1000 + seq),
        inserted_at=1000.0 + seq,
        operation_id=f"del-{seq}",
    )


def _make_template_change(seq: int) -> interlock.TemplateChangeRecord:
    return interlock.TemplateChangeRecord(
        region="us-central1",
        template=(
            f"https://compute.googleapis.com/compute/v1/projects/{release.PROJECT}"
            "/global/instanceTemplates/tpl-central"
        ),
        inserted_at=1000.0 + seq,
        operation_id=f"tpl-{seq}",
    )


class _StubControl:
    def __init__(self) -> None:
        self.narrow_fn = None
        self.deletions_fn = None
        self.template_changes_fn = None

    def reserve_action(self, expected, deadline):
        return True

    def read_reserved(self, deadline):
        raise AssertionError("unexpected read_reserved")

    def check_control(self, scope, deadline):
        return True

    def read_deletions(self, since_wall, zones, deadline):
        if self.deletions_fn is not None:
            return self.deletions_fn(since_wall, zones, deadline)
        return ()

    def read_template_changes(self, since_wall, regions, deadline):
        if self.template_changes_fn is not None:
            return self.template_changes_fn(since_wall, regions, deadline)
        return ()

    def check_final_reservation(self, plan, deadline):
        return True

    def narrow_custody_list(self, scope, preflight, deadline):
        if self.narrow_fn is not None:
            return self.narrow_fn(scope, preflight, deadline)
        preflight()
        return True


class _StubAudit:
    def retain_audit_prefix(self, decision, digest, prefix, deadline):
        return prefix

    def fetch_audit_receipt(self, submitted, raw_audit, deadline):
        raise AssertionError("unexpected fetch_audit_receipt")

    def retain_final_coverage(self, coverage, deadline):
        return True


class _StubBoot:
    def request_boot_hold(self, request, deadline):
        raise AssertionError("unexpected request_boot_hold")

    def check_boot_hold(self, request, deadline):
        raise AssertionError("unexpected check_boot_hold")

    def reconcile_forward(self, decision_id: str, deadline: float) -> hold_mod.PredecessorEvidence:
        raise AssertionError("unexpected reconcile_forward")


class _StubTransport:
    def read_group(self, request, seconds, limit):
        raise AssertionError("unexpected transport.read_group")

    def request(self, method, path, body, seconds, limit):
        raise AssertionError("unexpected transport.request")


class _OversizeGuardedSequence(Sequence):
    """Sequence declaring an oversize length that fails loudly if any row is read."""

    def __init__(self, declared_len: int) -> None:
        self._declared_len = declared_len
        self.getitem_calls = 0
        self.iter_calls = 0

    def __len__(self) -> int:
        return self._declared_len

    def __getitem__(self, index):
        self.getitem_calls += 1
        raise AssertionError("oversize history row must never be read")

    def __iter__(self):
        self.iter_calls += 1
        raise AssertionError("oversize history iterable must never be iterated")


class _MismatchedSequence(Sequence):
    """Sequence whose iterator yields a different count than __len__ declares."""

    def __init__(
        self,
        declared_len: int,
        factory,
        *,
        yield_count: int | None,
        second_len: int | None = None,
        on_yield=None,
    ) -> None:
        self._declared_len = declared_len
        self._second_len = second_len
        self._len_calls = 0
        self._factory = factory
        self._yield_count = yield_count
        self._on_yield = on_yield
        self.yielded = 0

    def __len__(self) -> int:
        self._len_calls += 1
        if self._second_len is not None and self._len_calls > 1:
            return self._second_len
        return self._declared_len

    def __getitem__(self, index):
        return self._factory(index + 1)

    def __iter__(self):
        i = 0
        while self._yield_count is None or i < self._yield_count:
            i += 1
            self.yielded += 1
            if self._on_yield is not None:
                self._on_yield(self.yielded)
            yield self._factory(i)


class ProtectedHostNarrowBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = _SyntheticClock()
        self.enterContext(patch.object(dispatch_mod, "time", self.clock))
        self.scope = _make_narrow_scope()
        self.deadline = self.clock.tick + 60.0

    def _make_host(self) -> tuple[host_mod.ProtectedHost, _StubControl]:
        control = _StubControl()
        host = host_mod.ProtectedHost(
            control=control,
            audit=_StubAudit(),
            boot=_StubBoot(),
            transport=_StubTransport(),
        )
        return host, control

    def test_successful_single_preflight_and_clean_decline_before_preflight(self) -> None:
        host, control = self._make_host()
        calls = 0

        def preflight() -> None:
            nonlocal calls
            calls += 1

        self.assertTrue(host.narrow_custody_list(self.scope, preflight, self.deadline))
        self.assertEqual(calls, 1)
        self.assertFalse(host.poisoned)

        # Clean False before calling preflight does not poison.
        host2, control2 = self._make_host()
        control2.narrow_fn = lambda scope, pf, dl: False
        calls2 = 0

        def preflight2() -> None:
            nonlocal calls2
            calls2 += 1

        self.assertFalse(host2.narrow_custody_list(self.scope, preflight2, self.deadline))
        self.assertEqual(calls2, 0)
        self.assertFalse(host2.poisoned)

    def test_duplicate_and_swallowed_refusal_invalidate_and_poison(self) -> None:
        for return_value in (True, False, "propagate"):
            with self.subTest(duplicate_after_success=return_value):
                host, control = self._make_host()
                calls = 0

                def preflight() -> None:
                    nonlocal calls
                    calls += 1

                def dup_narrow(scope, guarded_pf, dl):
                    guarded_pf()
                    if return_value == "propagate":
                        guarded_pf()
                        return True
                    try:
                        guarded_pf()
                    except proof.Refused:
                        pass
                    return return_value

                control.narrow_fn = dup_narrow
                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
                    host.narrow_custody_list(self.scope, preflight, self.deadline)
                self.assertEqual(calls, 1)
                self.assertTrue(host.poisoned)

        # Swallowing a failed preflight (returning True, False, or retrying a second time) poisons.
        for mode in ("swallow_true", "swallow_false", "retry_after_fail"):
            with self.subTest(failed_preflight_mode=mode):
                host, control = self._make_host()
                calls = 0

                def failing_preflight() -> None:
                    nonlocal calls
                    calls += 1
                    raise proof.Refused("private-preflight-secret")

                def bad_narrow(scope, guarded_pf, dl):
                    try:
                        guarded_pf()
                    except proof.Refused:
                        if mode == "swallow_true":
                            return True
                        if mode == "swallow_false":
                            return False
                        guarded_pf()
                    return True

                control.narrow_fn = bad_narrow
                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE) as caught:
                    host.narrow_custody_list(self.scope, failing_preflight, self.deadline)
                self.assertNotIn("private-preflight-secret", str(caught.exception))
                self.assertEqual(calls, 1)
                self.assertTrue(host.poisoned)

        # Non-None return value from original preflight invalidates and poisons even if swallowed.
        for swallow in (False, True):
            with self.subTest(non_none_preflight_swallow=swallow):
                host, control = self._make_host()
                calls = 0

                def non_none_preflight():
                    nonlocal calls
                    calls += 1
                    return False

                def call_narrow(scope, guarded_pf, dl):
                    try:
                        guarded_pf()
                    except proof.Refused:
                        if not swallow:
                            raise
                    return True

                control.narrow_fn = call_narrow
                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
                    host.narrow_custody_list(self.scope, non_none_preflight, self.deadline)
                self.assertEqual(calls, 1)
                self.assertTrue(host.poisoned)

        # Re-entrant invocation inside original preflight invalidates without a second entry.
        host, control = self._make_host()
        calls = 0
        captured: list = []

        def reentrant_preflight() -> None:
            nonlocal calls
            calls += 1
            try:
                captured[0]()
            except proof.Refused:
                pass

        def capture_and_run(scope, guarded_pf, dl):
            captured.append(guarded_pf)
            try:
                guarded_pf()
            except proof.Refused:
                pass
            return True

        control.narrow_fn = capture_and_run
        with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
            host.narrow_custody_list(self.scope, reentrant_preflight, self.deadline)
        self.assertEqual(calls, 1)
        self.assertTrue(host.poisoned)

    def test_single_failed_preflight_without_submission_keeps_clean_refusal(self) -> None:
        for err in (proof.Refused("private-reason"), RuntimeError("private-runtime")):
            with self.subTest(error=type(err).__name__):
                host, control = self._make_host()
                calls = 0

                def fail_once() -> None:
                    nonlocal calls
                    calls += 1
                    raise err

                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE) as caught:
                    host.narrow_custody_list(self.scope, fail_once, self.deadline)
                self.assertNotIn("private-", str(caught.exception))
                self.assertEqual(calls, 1)
                self.assertFalse(host.poisoned)

                # Host remains usable after a clean single preflight refusal.
                ok_calls = 0

                def succeed() -> None:
                    nonlocal ok_calls
                    ok_calls += 1

                self.assertTrue(host.narrow_custody_list(self.scope, succeed, self.deadline))
                self.assertEqual(ok_calls, 1)
                self.assertFalse(host.poisoned)

    def test_concurrent_invalid_then_valid_and_invalid_during_active(self) -> None:
        # Part A: off-thread invalid attempt FIRST, swallowed, then owner-thread attempt.
        for swallow_owner in (True, False):
            with self.subTest(invalid_then_valid_swallow=swallow_owner):
                host, control = self._make_host()
                calls = 0

                def preflight() -> None:
                    nonlocal calls
                    calls += 1

                worker_errors: list[BaseException | None] = []

                def off_thread_then_owner(scope, guarded_pf, dl):
                    def run_worker() -> None:
                        try:
                            guarded_pf()
                            worker_errors.append(None)
                        except BaseException as exc:
                            worker_errors.append(exc)

                    worker = threading.Thread(target=run_worker)
                    worker.start()
                    worker.join(timeout=2.0)
                    self.assertFalse(worker.is_alive())
                    try:
                        guarded_pf()
                    except proof.Refused:
                        if not swallow_owner:
                            raise
                    return True

                control.narrow_fn = off_thread_then_owner
                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
                    host.narrow_custody_list(self.scope, preflight, self.deadline)
                self.assertEqual(len(worker_errors), 1)
                self.assertIsInstance(worker_errors[0], proof.Refused)
                self.assertEqual(calls, 0)
                self.assertTrue(host.poisoned)

        # Part B: off-thread invalid attempt WHILE owner is inside external preflight() (no deadlock).
        host, control = self._make_host()
        calls = 0
        entered = threading.Event()
        worker_done = threading.Event()
        worker_errors: list[BaseException | None] = []

        def blocking_preflight() -> None:
            nonlocal calls
            calls += 1
            entered.set()
            self.assertTrue(worker_done.wait(timeout=2.0))

        def concurrent_during_active(scope, guarded_pf, dl):
            def run_worker() -> None:
                self.assertTrue(entered.wait(timeout=2.0))
                try:
                    guarded_pf()
                    worker_errors.append(None)
                except BaseException as exc:
                    worker_errors.append(exc)
                finally:
                    worker_done.set()

            worker = threading.Thread(target=run_worker)
            worker.start()
            try:
                guarded_pf()
            except proof.Refused:
                pass
            worker.join(timeout=2.0)
            self.assertFalse(worker.is_alive())
            return True

        control.narrow_fn = concurrent_during_active
        with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
            host.narrow_custody_list(self.scope, blocking_preflight, self.deadline)
        self.assertEqual(calls, 1)
        self.assertEqual(len(worker_errors), 1)
        self.assertIsInstance(worker_errors[0], proof.Refused)
        self.assertTrue(host.poisoned)

        # Part C: owner succeeds, then off-thread invalid attempt swallowed before return True.
        host3, control3 = self._make_host()
        calls3 = 0
        worker_errors3: list[BaseException | None] = []

        def preflight3() -> None:
            nonlocal calls3
            calls3 += 1

        def valid_then_off_thread(scope, guarded_pf, dl):
            guarded_pf()

            def run_worker() -> None:
                try:
                    guarded_pf()
                    worker_errors3.append(None)
                except BaseException as exc:
                    worker_errors3.append(exc)

            worker = threading.Thread(target=run_worker)
            worker.start()
            worker.join(timeout=2.0)
            self.assertFalse(worker.is_alive())
            return True

        control3.narrow_fn = valid_then_off_thread
        with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
            host3.narrow_custody_list(self.scope, preflight3, self.deadline)
        self.assertEqual(calls3, 1)
        self.assertEqual(len(worker_errors3), 1)
        self.assertIsInstance(worker_errors3[0], proof.Refused)
        self.assertTrue(host3.poisoned)

    def test_delayed_callback_after_return_never_executes_original(self) -> None:
        for invoke_first, expected_return, expected_calls in (
            (True, True, 1),
            (False, False, 0),
        ):
            with self.subTest(invoke_first=invoke_first):
                host, control = self._make_host()
                calls = 0
                saved_cb: list = []

                def preflight() -> None:
                    nonlocal calls
                    calls += 1

                def save_and_finish(scope, guarded_pf, dl):
                    saved_cb.append(guarded_pf)
                    if invoke_first:
                        guarded_pf()
                        return True
                    return False

                control.narrow_fn = save_and_finish
                result = host.narrow_custody_list(self.scope, preflight, self.deadline)
                self.assertIs(result, expected_return)
                self.assertEqual(calls, expected_calls)

                # Delayed call on owner thread after return must refuse without invoking original.
                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
                    saved_cb[0]()
                self.assertEqual(calls, expected_calls)

                # Delayed call on worker thread after return must also refuse without invoking original.
                late_err: list[BaseException | None] = []

                def late_worker() -> None:
                    try:
                        saved_cb[0]()
                        late_err.append(None)
                    except BaseException as exc:
                        late_err.append(exc)

                worker = threading.Thread(target=late_worker)
                worker.start()
                worker.join(timeout=2.0)
                self.assertFalse(worker.is_alive())
                self.assertEqual(len(late_err), 1)
                self.assertIsInstance(late_err[0], proof.Refused)
                self.assertEqual(calls, expected_calls)


class ProtectedHostHistoryBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = _SyntheticClock()
        self.enterContext(patch.object(dispatch_mod, "time", self.clock))
        self.deadline = self.clock.tick + 60.0

    def _make_host(self) -> tuple[host_mod.ProtectedHost, _StubControl]:
        control = _StubControl()
        host = host_mod.ProtectedHost(
            control=control,
            audit=_StubAudit(),
            boot=_StubBoot(),
            transport=_StubTransport(),
        )
        return host, control

    def test_oversize_history_refused_without_reading_rows(self) -> None:
        for size in (host_mod.MAX_HISTORY_RECORDS + 1, 10_000_000):
            with self.subTest(kind="deletions", size=size):
                host, control = self._make_host()
                seq = _OversizeGuardedSequence(size)
                control.deletions_fn = lambda sw, z, dl, s=seq: s
                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
                    host.read_deletions(100.0, ("us-central1-a",), self.deadline)
                self.assertEqual(seq.getitem_calls, 0)
                self.assertEqual(seq.iter_calls, 0)

            with self.subTest(kind="template_changes", size=size):
                host, control = self._make_host()
                seq = _OversizeGuardedSequence(size)
                control.template_changes_fn = lambda sw, r, dl, s=seq: s
                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
                    host.read_template_changes(100.0, ("us-central1",), self.deadline)
                self.assertEqual(seq.getitem_calls, 0)
                self.assertEqual(seq.iter_calls, 0)

        # Exact MAX_HISTORY_RECORDS boundary is accepted.
        host, control = self._make_host()
        del_rows = tuple(_make_deletion(i) for i in range(1, host_mod.MAX_HISTORY_RECORDS + 1))
        tpl_rows = tuple(_make_template_change(i) for i in range(1, host_mod.MAX_HISTORY_RECORDS + 1))
        control.deletions_fn = lambda sw, z, dl: del_rows
        control.template_changes_fn = lambda sw, r, dl: tpl_rows
        self.assertEqual(
            len(host.read_deletions(100.0, ("us-central1-a",), self.deadline)),
            host_mod.MAX_HISTORY_RECORDS,
        )
        self.assertEqual(
            len(host.read_template_changes(100.0, ("us-central1",), self.deadline)),
            host_mod.MAX_HISTORY_RECORDS,
        )

    def test_mismatched_declared_size_bounded_and_refused(self) -> None:
        cases = (
            ("fewer_than_declared", 3, 2, None, 2),
            ("more_than_declared", 2, 3, None, 3),
            ("unbounded_behind_small_len", 2, None, None, 3),
            ("declared_zero_yields_one", 0, 1, None, 1),
            ("len_changes_after_iter", 2, 2, 3, 2),
        )
        for label, declared, yield_count, second_len, max_yielded in cases:
            with self.subTest(kind="deletions", case=label):
                host, control = self._make_host()
                seq = _MismatchedSequence(
                    declared, _make_deletion, yield_count=yield_count, second_len=second_len
                )
                control.deletions_fn = lambda sw, z, dl, s=seq: s
                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
                    host.read_deletions(100.0, ("us-central1-a",), self.deadline)
                self.assertLessEqual(seq.yielded, max_yielded)

            with self.subTest(kind="template_changes", case=label):
                host, control = self._make_host()
                seq = _MismatchedSequence(
                    declared, _make_template_change, yield_count=yield_count, second_len=second_len
                )
                control.template_changes_fn = lambda sw, r, dl, s=seq: s
                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
                    host.read_template_changes(100.0, ("us-central1",), self.deadline)
                self.assertLessEqual(seq.yielded, max_yielded)

        # Non-sequence generator is rejected without consuming any element.
        host, control = self._make_host()
        gen_reads = 0

        def del_gen():
            nonlocal gen_reads
            gen_reads += 1
            yield _make_deletion(1)

        control.deletions_fn = lambda sw, z, dl: del_gen()
        with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
            host.read_deletions(100.0, ("us-central1-a",), self.deadline)
        self.assertEqual(gen_reads, 0)

    def test_deadline_recheck_at_end_of_history_reads(self) -> None:
        # Expire clock during bounded iteration -> final deadline recheck refuses.
        host, control = self._make_host()
        del_seq = _MismatchedSequence(
            1,
            _make_deletion,
            yield_count=1,
            on_yield=lambda _: setattr(self.clock, "tick", self.deadline),
        )
        control.deletions_fn = lambda sw, z, dl: del_seq
        with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
            host.read_deletions(100.0, ("us-central1-a",), self.deadline)

        self.clock.tick = 10.0
        tpl_seq = _MismatchedSequence(
            1,
            _make_template_change,
            yield_count=1,
            on_yield=lambda _: setattr(self.clock, "tick", self.deadline),
        )
        control.template_changes_fn = lambda sw, r, dl: tpl_seq
        with self.assertRaisesRegex(proof.Refused, _REFUSED_RE):
            host.read_template_changes(100.0, ("us-central1",), self.deadline)


class ProtectedHostReconcileSignatureTests(unittest.TestCase):
    def _build_with_boot(self, boot: object) -> host_mod.ProtectedHost:
        return host_mod.ProtectedHost(
            control=_StubControl(),
            audit=_StubAudit(),
            boot=boot,
            transport=_StubTransport(),
        )

    def test_accepts_exact_two_required_positional_parameters(self) -> None:
        class _PositionalOnlyBoot(_StubBoot):
            def reconcile_forward(self, decision_id: str, deadline: float, /):
                raise AssertionError("not called")

        class _StaticMethodBoot(_StubBoot):
            @staticmethod
            def reconcile_forward(decision_id: str, deadline: float):
                raise AssertionError("not called")

        class _CallableObj:
            def __call__(self, decision_id: str, deadline: float):
                raise AssertionError("not called")

        lambda_boot = _StubBoot()
        lambda_boot.reconcile_forward = lambda decision_id, deadline: None  # type: ignore[assignment]

        callable_boot = _StubBoot()
        callable_boot.reconcile_forward = _CallableObj()  # type: ignore[assignment]

        for label, boot in (
            ("standard_method", _StubBoot()),
            ("positional_only", _PositionalOnlyBoot()),
            ("staticmethod", _StaticMethodBoot()),
            ("lambda", lambda_boot),
            ("callable_obj", callable_boot),
        ):
            with self.subTest(valid_signature=label):
                host = self._build_with_boot(boot)
                self.assertFalse(host.poisoned)

    def test_refuses_extra_optional_varargs_kwargs_and_spoofed_wrapped(self) -> None:
        class _ExtraOptionalPos(_StubBoot):
            def reconcile_forward(self, decision_id: str, deadline: float, evidence=None):
                raise AssertionError("not called")

        class _ExtraRequiredPos(_StubBoot):
            def reconcile_forward(self, decision_id: str, deadline: float, evidence):
                raise AssertionError("not called")

        class _ExtraKeywordOnly(_StubBoot):
            def reconcile_forward(self, decision_id: str, deadline: float, *, evidence=None):
                raise AssertionError("not called")

        class _TrailingVarArgs(_StubBoot):
            def reconcile_forward(self, decision_id: str, deadline: float, *args):
                raise AssertionError("not called")

        class _TrailingKwArgs(_StubBoot):
            def reconcile_forward(self, decision_id: str, deadline: float, **kwargs):
                raise AssertionError("not called")

        class _OnlyVarArgs(_StubBoot):
            def reconcile_forward(self, *args):
                raise AssertionError("not called")

        class _VarArgsAndKwArgs(_StubBoot):
            def reconcile_forward(self, *args, **kwargs):
                raise AssertionError("not called")

        class _OneAndVarArgs(_StubBoot):
            def reconcile_forward(self, decision_id: str, *args):
                raise AssertionError("not called")

        class _OneAndKwArgs(_StubBoot):
            def reconcile_forward(self, decision_id: str, **kwargs):
                raise AssertionError("not called")

        class _KeywordOnlyDeadline(_StubBoot):
            def reconcile_forward(self, decision_id: str, *, deadline: float):
                raise AssertionError("not called")

        class _DefaultDeadline(_StubBoot):
            def reconcile_forward(self, decision_id: str, deadline: float = 1.0):
                raise AssertionError("not called")

        class _TooFewOne(_StubBoot):
            def reconcile_forward(self, decision_id: str):
                raise AssertionError("not called")

        class _TooFewZero(_StubBoot):
            def reconcile_forward(self):
                raise AssertionError("not called")

        def _spoofed_fn(decision_id: str, deadline: float, evidence=None):
            raise AssertionError("not called")

        _spoofed_fn.__wrapped__ = lambda decision_id, deadline: None  # type: ignore[attr-defined]
        spoofed_boot = _StubBoot()
        spoofed_boot.reconcile_forward = _spoofed_fn  # type: ignore[assignment]

        bad_boots = (
            ("extra_optional_pos", _ExtraOptionalPos()),
            ("extra_required_pos", _ExtraRequiredPos()),
            ("extra_keyword_only", _ExtraKeywordOnly()),
            ("trailing_varargs", _TrailingVarArgs()),
            ("trailing_kwargs", _TrailingKwArgs()),
            ("only_varargs", _OnlyVarArgs()),
            ("varargs_and_kwargs", _VarArgsAndKwArgs()),
            ("one_and_varargs", _OneAndVarArgs()),
            ("one_and_kwargs", _OneAndKwArgs()),
            ("keyword_only_deadline", _KeywordOnlyDeadline()),
            ("default_deadline", _DefaultDeadline()),
            ("too_few_one", _TooFewOne()),
            ("too_few_zero", _TooFewZero()),
            ("spoofed_wrapped", spoofed_boot),
        )
        for label, boot in bad_boots:
            with self.subTest(bad_signature=label):
                with self.assertRaisesRegex(proof.Refused, _REFUSED_RE) as caught:
                    self._build_with_boot(boot)
                self.assertNotIn("evidence", str(caught.exception))


class _ControlProxy:
    def __init__(self, backend: hold_tests.ProtectedBackend) -> None:
        self._backend = backend
        self.narrow_hook = None

    def reserve_action(self, expected, deadline):
        return self._backend.reserve_action(expected, deadline)

    def read_reserved(self, deadline):
        return self._backend.read_reserved(deadline)

    def check_control(self, scope, deadline):
        return self._backend.check_control(scope, deadline)

    def read_deletions(self, since_wall, zones, deadline):
        return self._backend.read_deletions(since_wall, zones, deadline)

    def read_template_changes(self, since_wall, regions, deadline):
        return self._backend.read_template_changes(since_wall, regions, deadline)

    def check_final_reservation(self, plan, deadline):
        return self._backend.check_final_reservation(plan, deadline)

    def narrow_custody_list(self, scope, preflight, deadline):
        if self.narrow_hook is not None:
            return self.narrow_hook(scope, preflight, deadline)
        return self._backend.narrow_custody_list(scope, preflight, deadline)


class _AuditProxy:
    def __init__(self, backend: hold_tests.ProtectedBackend) -> None:
        self._backend = backend

    def retain_audit_prefix(self, decision, digest, prefix, deadline):
        return self._backend.retain_audit_prefix(decision, digest, prefix, deadline)

    def fetch_audit_receipt(self, submitted, raw_audit, deadline):
        return self._backend.fetch_audit_receipt(submitted, raw_audit, deadline)

    def retain_final_coverage(self, coverage, deadline):
        return self._backend.retain_final_coverage(coverage, deadline)


class _BootProxy:
    def __init__(self, backend: hold_tests.ProtectedBackend) -> None:
        self._backend = backend

    def request_boot_hold(self, request, deadline):
        return self._backend.request_boot_hold(request, deadline)

    def check_boot_hold(self, request, deadline):
        return self._backend.check_boot_hold(request, deadline)

    def reconcile_forward(self, decision_id: str, deadline: float) -> hold_mod.PredecessorEvidence:
        return self._backend.reconcile_forward(decision_id, deadline)


class ProtectedHostEndToEndFinalizationBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = hold_tests.ProtectedInterlockTests()
        self.addCleanup(self.h.doCleanups)
        self.h.setUp()
        self.enterContext(patch.object(dispatch_mod, "time", admission.time))
        self._reset_stack()

    def _reset_stack(self) -> None:
        self.h.reset()
        self.backend = self.h.backend
        self.transport = dispatch_tests.FakeComputeTransport()
        self.control = _ControlProxy(self.backend)
        self.audit = _AuditProxy(self.backend)
        self.boot = _BootProxy(self.backend)
        self.host = host_mod.ProtectedHost(
            control=self.control,
            audit=self.audit,
            boot=self.boot,
            transport=self.transport,
        )
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.interlock = self.h.make_protected_interlock(root=self.root, backend=self.host)

    def _run_forward_wave(self, step: str) -> interlock.ConfirmedAction:
        before_ops = len(self.host.accepted_operations)
        self.interlock.submit_forward(step)
        new_ops = self.host.accepted_operations[before_ops:]
        decision, digest, _ = self.backend.pinned_prefixes[-1]
        _, _, _, _, scope = dispatch_mod._validate_decision(decision, digest)
        if scope.hold_receipt_sha256 is not None:
            self.backend._dispatch_by_hold_sha[scope.hold_receipt_sha256] = (scope, self.h.f.wall)
        self.h.settle_scope(scope, record_history=False)
        for op in new_ops:
            self.backend.template_changes.append(
                interlock.TemplateChangeRecord(
                    region=op.region,
                    template=op.template,
                    inserted_at=self.h.f.wall,
                    operation_id=op.operation_id,
                )
            )
        for zone, name, instance_id in scope.outgoing:
            self.backend.deletions.append(
                interlock.DeletionRecord(
                    zone=zone,
                    name=name,
                    instance_id=instance_id,
                    inserted_at=self.h.f.wall,
                    operation_id=self.backend._next_op("del"),
                )
            )
        return self.interlock.confirm_completion()

    def test_end_to_end_three_waves_refuses_swallowed_duplicate_narrow_preflight(self) -> None:
        for step in final.FORWARD:
            self._run_forward_wave(step)

        def duplicate_swallowed_narrow(scope, guarded_pf, deadline):
            guarded_pf()
            try:
                guarded_pf()
            except proof.Refused:
                pass
            return True

        self.control.narrow_hook = duplicate_swallowed_narrow
        with self.assertRaises(action.Uncertain):
            self.interlock.finalize()
        self.assertTrue(self.host.poisoned)
        self.assertTrue(self.interlock.poisoned)
        self.assertFalse(self.interlock.finalized)

    def test_end_to_end_three_waves_succeeds_with_single_narrow_preflight(self) -> None:
        for step in final.FORWARD:
            self._run_forward_wave(step)

        finalized = self.interlock.finalize()
        self.assertTrue(self.interlock.finalized)
        self.assertFalse(self.interlock.poisoned)
        self.assertFalse(self.host.poisoned)
        self.assertEqual(set(finalized.epochs), self.h.all_epochs)
        self.assertEqual(len(self.backend.narrows), 1)


if __name__ == "__main__":
    unittest.main()
