"""Deterministic stop races with an in-memory transport and private temporary state."""
from contextlib import nullcontext
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import loopback_fakes as fakes  # noqa: E402
from batchload import fixtures, stub  # noqa: E402
from batchload.clients import AnswerError, ControlPlane, StubAdmin  # noqa: E402
from batchload.controller import OBSERVATIONS_SCHEMA, OBSERVED, Controller  # noqa: E402
from batchload.driver import Driver, Refused, read_stop  # noqa: E402
from batchload.httpclient import CallError, strict_loads  # noqa: E402
from batchload.journal import Journal, JournalError, read_records  # noqa: E402
from batchload.ownerfiles import CredentialError  # noqa: E402
from batchload.manifest import Manifest  # noqa: E402


class HaltTests(unittest.TestCase):
    def use(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.now = 1_800_000_000
        self.clock = SimpleNamespace(now=lambda: self.now, sleep=self.sleep)
        urls = dict.fromkeys(("gateway", "control", "storage"), "http://127.0.0.1:1")
        document = fakes.manifest_document(root.name, self.now, {"provider": 2, "admin": 3}, urls)
        document["stub"]["handshake_timeout_seconds"] = 5
        document["stub"]["read_timeout_seconds"] = 10
        self.manifest = Manifest(json.dumps(document).encode())
        self.due = self.manifest["run"]["work_deadline"]
        self.scope = {"manifest_sha256": self.manifest.sha256, "run": self.manifest.run, "expire": None}
        self.ok = {"run": self.manifest.run, "stopped": True}
        self.order = []
        counters = dict.fromkeys(("charges_microdollars", "holds_microdollars", "payouts_microdollars",
                                  "open_orders", "open_grants", "real_provider_routes"), 0)
        self.receipt = self.ok | counters | {"batches": []}
        self.batch = {"batch_id": "batch_" + "a" * 32, "kind": "managed"}
        auth = SimpleNamespace(same_as=lambda other: False, matches=lambda value: value == "fixture")
        for module in ("stub", "driver"):
            self.use(mock.patch(f"batchload.{module}.read_secret", return_value=auth))
        self.service = stub.Stub(self.manifest, self.clock)
        self.addCleanup(lambda: self.service.close())
        self.admin = StubAdmin(self.manifest)
        self.admin._call = self.request

    def sleep(self, seconds):
        self.now += seconds

    def handler(self, cls, path, body, after_read=lambda: None):
        handler = object.__new__(cls)
        handler.server = SimpleNamespace(stub=self.service)
        handler.connection = mock.Mock()
        handler.client, handler.number, handler.path = "127.0.0.1", 1, path
        handler.close_connection, handler.bytes_out = False, 0
        handler.headers = {"Authorization": "Bearer fixture", "Content-Length": str(len(body))}
        def read(size):
            after_read()
            return body[:size]
        handler.rfile, handler.wfile = SimpleNamespace(read=read), io.BytesIO()
        handler.do_POST()
        head, payload = handler.wfile.getvalue().split(b"\r\n\r\n")
        return int(head.split()[1]), json.loads(payload)

    def request(self, method, path, document=None):
        if method == "GET":
            self.assertEqual(path, "/admin/status")
            return self.service.status()
        self.order.append(document["expire"] or "close")
        code, answer = self.handler(stub._AdminHandler, path, json.dumps(document).encode())
        if code != 200:
            raise AnswerError("refused")
        return answer

    def queued(self, after_read, expected, reason):
        text = fixtures.item_text(self.manifest.run, "plateau", "managed", "s1", 0, 96)
        body = json.dumps(dict(model="stand-in-wire-1", **fixtures.item_body(text, 8))).encode()
        code, _ = self.handler(stub._ProviderHandler, stub.PROVIDER_PATH, body, after_read)
        self.assertEqual(code, expected)
        self.assertEqual(self.service.status()["requests"], 0)
        with open(self.manifest["stub"]["ledger_file"]) as ledger:
            self.assertEqual(json.loads(ledger.readlines()[-1])["reason"], reason)

    def test_body_crosses_admission_halt(self):
        self.queued(self.admin.halt, 503, "admission_closed")
        self.assertIsNone(self.service.expired)

    def test_body_crosses_expiry(self):
        self.queued(lambda: self.service.expire("reason", "127.0.0.1"), 503, "stub_expired")

    def test_body_crosses_clock_limit(self):
        self.queued(lambda: self.sleep(self.due - self.now), 503, "stub_expired")
        self.assertLess(self.now, self.manifest["stub"]["expires_at"])
        with self.assertRaises(stub._Expired):
            stub._ProviderHandler._wait(None, self.service, 0)

    def test_body_crosses_allowlist_change(self):
        self.queued(lambda: self.service.set_allowlist([], "127.0.0.1"), 403, "address")

    def test_halt_waits_for_durable_state_and_survives_restart(self):
        self.service.arm("old", "s1", 0, 50, 1, "127.0.0.1")
        with mock.patch.object(self.service.ledger, "sync", side_effect=OSError):
            with self.assertRaises(OSError):
                self.admin.halt()
        self.assertTrue(self.service.halted)
        self.admin.halt()
        self.service.close()
        self.service = stub.Stub(self.manifest, self.clock)
        self.assertTrue(self.service.status()["admission_closed"])
        self.service.set_allowlist(["127.0.0.1/32"], "127.0.0.1")
        self.queued(lambda: self.fail("body read after halt"), 503, "admission_closed")
        with self.assertRaises(ValueError):
            self.service.arm("new", "s2", 0, 50, 1, "127.0.0.1")
        self.service.release("old", "127.0.0.1")
        self.assertEqual(self.service.barriers["old"].state, "released")

    def test_expiry_ends_barriers_and_requires_quiescence(self):
        self.service.arm("waiting", "s1", 0, 50, 1, "127.0.0.1")
        self.admin.halt()
        self.assertEqual(self.service.barriers["waiting"].state, "armed")
        timeouts = []

        def check(condition, timeout):
            timeouts.append(timeout)
            return condition()
        with mock.patch.object(self.service, "active", 1), mock.patch.object(
                self.service.cond, "wait_for", side_effect=check):
            with self.assertRaises(AnswerError):
                self.admin.halt("cleanup")
        self.assertEqual(timeouts, [1])
        self.assertEqual(self.service.barriers["waiting"].state, "expired")
        self.admin.halt("cleanup")
        self.assertEqual(self.service.expired, "admin:cleanup")

    def test_a_barrier_ends_when_its_hold_is_over(self):
        self.service.arm("waiting", "s1", 0, 50, 1, "127.0.0.1")
        barrier = self.service.barriers["waiting"]
        self.assertEqual(barrier.deadline, 1_800_000_050)
        for self.now, state in ((1_800_000_049.999, "armed"), (1_800_000_050, "timeout")):
            with mock.patch.object(self.service._closing, "wait", side_effect=[False, True]) as wait:
                self.service._reap()
            self.assertEqual(wait.call_args_list, [mock.call(0.05), mock.call(0.05)])
            self.assertEqual(barrier.state, state)
        records, _, _ = read_records(self.manifest["stub"]["ledger_file"])
        self.assertEqual([(r["name"], r["why"]) for r in records if r["k"] == "barrier_end"],
                         [("waiting", "timeout")])

    def test_work_cutoff_ends_held_work_without_administration(self):
        self.service.arm("waiting", "s1", 0, 50, 1, "127.0.0.1")
        self.now = self.due
        self.assertLess(self.now, self.manifest["stub"]["expires_at"])
        with mock.patch.object(self.service._closing, "wait", side_effect=[False, True]) as wait:
            self.service._reap()
        self.assertEqual(wait.call_args_list, [mock.call(0.05), mock.call(0.05)])
        self.assertEqual(self.service.expired, "expires_at")
        self.assertEqual(self.service.barriers["waiting"].state, "expired")
        self.assertEqual(self.service.status()["expires_at"], self.due)

    def test_halt_scope(self):
        for change in ({"run": "other"}, {"manifest_sha256": "different"}, {"expire": "other"},
                       {"unexpected": True}):
            with self.subTest(change=change), self.assertRaises(AnswerError):
                self.request("POST", "/admin/halt", self.scope | change)
        self.assertFalse(self.service.halted)
        self.assertIsNone(self.service.expired)

    def test_halt_answer(self):
        for change in ({"run": "other"}, {"manifest_sha256": "different"}, {"expire": "cleanup"},
                       {"closed": 1}, {"closed": False}, {"extra": "field"}):
            answer = self.scope | {"closed": True} | change
            self.admin._call = mock.Mock(return_value=answer)
            with self.subTest(change=change), self.assertRaises(AnswerError):
                self.admin.halt()

    def test_stop_answer(self):
        control = ControlPlane(self.manifest)
        for change in ({"run": "other"}, {"stopped": 1}, {"stopped": 1.0},
                       {"stopped": False}, {"extra": True}):
            control._call = mock.Mock(return_value=self.ok | change)
            with self.subTest(change=change), self.assertRaises(AnswerError):
                control.stop("threshold")

    def controller(self):
        obj = Controller(self.manifest, self.clock, io.StringIO())
        obj.admin = self.admin
        def cp(method, path, body):
            self.order.append("control")
            return self.ok
        obj.control._call = cp
        obj._observations = lambda now: ["threshold"]
        obj._time_and_journal = lambda now: []
        obj._record = mock.Mock()
        self.use(mock.patch("batchload.controller.write_stop", return_value=True))
        return obj

    def test_stop_retry_needs_both_confirmations(self):
        controller = self.controller()
        with mock.patch.object(self.admin, "halt", side_effect=AnswerError):
            self.assertFalse(controller.check())
        self.assertEqual(self.order, ["control"])
        self.assertFalse(controller.control_stopped)
        with mock.patch.object(controller.control, "_call", return_value=self.ok | {"stopped": False}):
            self.assertFalse(controller.check())
        self.assertTrue(controller.admission_closed)
        self.assertFalse(controller.control_stopped)
        self.assertFalse(controller.check())
        self.assertEqual(self.order, ["control", "close", "control"])
        self.assertTrue(controller.control_stopped)
        self.now = self.due
        with mock.patch.object(self.admin, "halt", side_effect=AnswerError):
            self.assertFalse(controller.check())
        self.assertTrue(controller.check())
        self.assertEqual(self.service.expired, "admin:work_deadline")

    def test_lost_closure_evidence(self):
        controller = self.controller()
        controller.check()
        for change in ({"run": "other"}, {"manifest_sha256": "other"}, {"admission_closed": 1}):
            previous = len(self.order)
            with mock.patch.object(self.admin, "status", return_value=self.service.status() | change):
                self.assertFalse(controller.check())
            self.assertEqual(self.order[previous:], ["close", "control"])

    def test_wake_at_work_deadline(self):
        controller = self.controller()
        self.now = self.due - 1
        sleeps = []

        def sleep(seconds):
            self.assertEqual(sleeps, [], f"unexpected sleep of {seconds}s")
            sleeps.append(seconds)
            self.sleep(seconds)

        self.clock.sleep = sleep
        self.assertEqual(controller.run(), 0)
        self.assertEqual(sleeps, [1])
        self.assertEqual(self.now, self.due)
        self.assertEqual(self.order, ["close", "control", "work_deadline"])

    def test_closed_stub_prevents_submission_without_a_local_marker(self):
        driver = Driver(self.manifest, self.clock, io.StringIO())
        driver.limit_reason = lambda _: None
        driver.admin = self.admin
        driver.preflight()
        self.admin.halt()
        with self.assertRaisesRegex(Refused, "closed"):
            driver.preflight()
        for change in (dict(run="other", admission_closed=False), dict(admission_closed=0)):
            with mock.patch.object(self.admin, "status", return_value=self.service.status() | change):
                with self.assertRaises(Refused):
                    driver.preflight()

    def test_missing_administration_cannot_prevent_halt(self):
        controller = self.controller()
        controller._observations = lambda now: []
        with mock.patch.object(self.admin, "_call", side_effect=CredentialError):
            self.assertFalse(controller.check())
        self.assertFalse(controller.control_stopped)
        self.assertEqual(self.order, ["control"])
        self.assertEqual(controller.stop_reason, "missing_evidence:stub")

    def cleanup_driver(self):
        main = threading.current_thread()
        clock = SimpleNamespace(now=self.clock.now)
        driver = Driver(self.manifest, clock, io.StringIO())

        def wait_finish(_seconds):
            if threading.current_thread() is main:
                self.fail("unexpected sleep in cleanup_driver drain")
            if not driver._finish.wait(fakes.GUARD):
                raise AssertionError("poller did not stop in time")
        clock.sleep = wait_finish
        driver.admin = self.admin
        self.admin.ledger_page = mock.Mock(return_value=(b"", 0, 0))
        driver.control._call = mock.Mock(side_effect=[self.ok, self.receipt, self.receipt])
        driver.read = mock.Mock(return_value=(None, None, "unavailable"))
        self.use(mock.patch("batchload.driver.write_stop", return_value=True))
        return driver

    def cleanup_result(self, driver, expected=4):
        self.assertEqual(driver.cleanup(), expected)
        with open(driver.paths["cleanup"]) as source:
            result = json.load(source)
        self.assertIs(result["complete"], expected == 0)
        return result

    def test_cleanup_retry_requires_stop_and_receipt(self):
        driver = self.cleanup_driver()
        receipts = self.receipt
        with mock.patch.object(self.admin, "halt", side_effect=CredentialError):
            driver.control._call = mock.Mock(side_effect=[self.ok, receipts, receipts])
            self.assertEqual(driver.cleanup(), 4)
            self.assertEqual(driver.control._call.call_count, 3)
            with open(driver.paths["cleanup"]) as source:
                self.assertIs(json.load(source)["stop_confirmed"], False)
        for stop, audit, expected in ((False, True, 4), (True, False, 4), (True, True, 0)):
            driver.control._call = mock.Mock(side_effect=[self.ok | {"stopped": stop}, receipts,
                                                         receipts | {"stopped": audit}])
            self.assertEqual(driver.cleanup(), expected)
            with open(driver.paths["cleanup"]) as source:
                record = json.load(source)
            self.assertIs(record["stop_confirmed"], expected == 0)
            self.assertIs(record["complete"], expected == 0)

    def test_cleanup_missing_admin(self):
        driver = self.cleanup_driver()
        self.admin.ledger_page.side_effect = CredentialError
        with mock.patch.object(self.admin, "halt", side_effect=CredentialError) as halt:
            result = self.cleanup_result(driver)
        halt.assert_called_once_with("cleanup")
        self.assertEqual([args.args[0] for args in driver.control._call.call_args_list], ["POST", "GET", "GET"])
        self.assertEqual(result["cleanup_errors"], {"drain": "CredentialError", "reconcile": "CredentialError"})
        self.assertFalse(result["stop_confirmed"])
        self.assertEqual(result["control_plane"]["open_grants"], 0)

    def intent(self, driver, job, kind):
        driver.journal.append({"k": "intent", "job": job, "kind": kind, "items": 1, "bytes": 2,
                               "phase": "plateau", "due": self.now})

    def test_cleanup_missing_control(self):
        driver = self.cleanup_driver()
        driver.open()
        self.intent(driver, "s1", "managed")
        driver._close("interrupted")
        # The unacknowledged intent causes the drain to ask for receipts.
        driver.control._call.side_effect = CredentialError
        result = self.cleanup_result(driver)
        self.assertEqual([args.args[0] for args in driver.control._call.call_args_list], ["GET", "POST", "GET", "GET"])
        self.assertEqual(self.order, ["cleanup"])
        self.assertEqual(result["control_plane"], {"error": "CredentialError"})
        self.assertEqual(result["unresolved_creates"][0]["job"], "s1")
        self.assertFalse(result["stop_confirmed"])

    def test_cleanup_missing_gateway_preserves_cancellation(self):
        driver = self.cleanup_driver()
        driver.open()
        self.intent(driver, "s1", "pool")
        driver.journal.append({"k": "accepted", "job": "s1", "batch_id": "batch_pool_" + "b" * 32,
                               "order_id": "order", "status": "pending"})
        driver._close("interrupted")
        cancelled = {"run": self.manifest.run, "order_id": "order", "status": "cancelled"}
        driver.control._call.side_effect = [self.ok, cancelled, self.receipt]
        with mock.patch("batchload.driver.read_secret", side_effect=CredentialError):
            result = self.cleanup_result(driver)
        self.assertEqual(result["cleanup_errors"], {"drain": "CredentialError"})
        self.assertEqual(result["unfinished_jobs"], ["s1"])
        self.assertEqual(result["cancelled_orders"][0]["result"], "cancelled")
        self.assertEqual(self.order, ["cleanup"])
        driver.read.assert_not_called()
        self.assertTrue(result["stop_confirmed"])

    def test_cleanup_failed_marker_is_incomplete(self):
        driver = self.cleanup_driver()
        with mock.patch("batchload.driver.write_stop", side_effect=OSError):
            result = self.cleanup_result(driver)
        self.assertTrue(result["stop_confirmed"])
        self.assertEqual(result["cleanup_errors"], {"stop_file": "OSError"})

    def test_cleanup_retains_journal_checks(self):
        driver = self.cleanup_driver()
        journal = Journal(driver.paths["journal"], "other", self.clock)
        try:
            with self.assertRaisesRegex(JournalError, "holds"):
                driver.cleanup()
        finally:
            journal.close()
        with self.assertRaisesRegex(JournalError, "manifest"):
            driver.cleanup()
        driver.control._call.assert_not_called()
        self.assertEqual(self.order, [])

    def test_cleanup_final_receipt(self):
        driver = self.cleanup_driver()
        extra = self.receipt | {"batches": [self.batch]}
        for first, last in ((self.receipt, extra), (extra, extra), (extra, self.receipt)):
            with self.subTest(first=first, last=last):
                driver.control._call.side_effect = [self.ok, first, last]
                result = self.cleanup_result(driver)
                self.assertTrue(result["stop_confirmed"])
                self.assertEqual(result["receipt_differences"],
                                 [self.batch | {"local_jobs": 0, "in_receipt": last is extra}])
        self.assertEqual(driver.read.call_count, 2)

    def test_cleanup_missing_or_duplicate_local_batch(self):
        driver = self.cleanup_driver()
        found = self.receipt | {"batches": [self.batch]}
        for name in ("s1", "s2"):
            driver.open()
            self.intent(driver, name, "managed")
            driver.journal.append({"k": "accepted", "job": name, "batch_id": self.batch["batch_id"],
                                   "status": "completed"})
            driver.journal.append({"k": "terminal", "job": name, "verdict": {
                "completed": 1, "failed": 0, "refusal": None, "status": "completed"}})
            driver._close("drained")
            if name == "s1":
                result = self.cleanup_result(driver)
                self.assertEqual(result["receipt_differences"],
                                 [self.batch | {"local_jobs": 1, "in_receipt": False}])
                driver.control._call.side_effect = [self.ok, found, found]
                self.assertEqual(self.cleanup_result(driver, 0)["receipt_differences"], [])
            else:
                driver.control._call.side_effect = [self.ok, found, found]
                result = self.cleanup_result(driver)
                self.assertEqual(result["receipt_differences"],
                                 [self.batch | {"local_jobs": 2, "in_receipt": True}])

    def test_cleanup_unavailable_reconciliation(self):
        driver = self.cleanup_driver()
        driver.control._call.side_effect = [self.ok, AnswerError, self.receipt]
        self.assertEqual(self.cleanup_result(driver)["cleanup_errors"], {"reconcile": "unavailable"})
        driver.control._call.side_effect = [self.ok, self.receipt, self.receipt]
        self.admin.ledger_page.side_effect = AnswerError
        self.assertEqual(self.cleanup_result(driver)["cleanup_errors"], {"reconcile": "unavailable"})

    def test_ledger_refuses_missing_page_and_retries_bad_record(self):
        response = SimpleNamespace(status=200, body=lambda _: b"", headers={"x-ledger-size": "1",
                                                                           "x-ledger-next": "0"})
        self.admin._headers = mock.Mock(return_value={})
        self.admin.endpoint.call = mock.Mock(return_value=nullcontext(response))
        with self.assertRaises(AnswerError):
            self.admin.ledger_page(0, 100)
        driver = self.cleanup_driver()
        data = b'{"k":"arrive","seq":1}\n'
        self.admin.ledger_page.side_effect = [(data, len(data), len(data)), (b"", len(data), len(data))]
        result = self.cleanup_result(driver)
        self.assertEqual(result["cleanup_errors"], {"reconcile": "unavailable"})
        self.assertEqual(driver._ledger_noted, 0)

    def pending(self, items=1):
        driver = Driver(self.manifest, self.clock, io.StringIO())
        driver.open()
        self.addCleanup(driver._close, "done")
        driver.key = SimpleNamespace(reveal=lambda: "fixture")
        driver._create_slots, driver._creates = mock.Mock(), mock.Mock()
        driver._dispatch("s1", "managed", "plateau", None, items, b"{}", self.now)
        fn, *args = driver._creates.submit.call_args.args
        return driver, lambda: fn(*args)

    def unsent(self, driver, reason, name="s1"):
        self.assertEqual(driver.state.stop["why"], reason)
        self.assertEqual(driver.state.jobs[name].why, "unsent:stopped")
        self.assertEqual(driver.state.charged_items(), 0)
        self.assertEqual(driver.state.outstanding_jobs, 0)
        records, _, _ = read_records(driver.paths["journal"])
        self.assertEqual([record["k"] for record in records if record.get("job") == name], ["intent", "refused"])

    def test_queued_submit_deadline(self):
        driver, run = self.pending()
        driver.target.call = mock.Mock(side_effect=CallError("offline", sent=False))
        self.now = self.manifest["run"]["submit_deadline"]
        run()
        driver.target.call.assert_not_called()
        self.unsent(driver, "submit_deadline")

    def test_queued_stop_file(self):
        driver, run = self.pending()
        driver.target.call = mock.Mock(side_effect=CallError("offline", sent=False))
        with mock.patch("batchload.driver.read_stop", return_value="controller:threshold"):
            run()
        driver.target.call.assert_not_called()
        self.unsent(driver, "controller:threshold")

    def test_stop_during_case_setup(self):
        driver = Driver(self.manifest, self.clock, io.StringIO())
        driver.open()
        driver.journal.append({"k": "start", "epoch": self.now})
        driver._close("ready")
        driver.admin = self.admin
        driver.target.call = mock.Mock(side_effect=CallError("offline", sent=False))
        def arm(*args):
            self.now = self.manifest["run"]["submit_deadline"]
        self.admin.arm = arm
        barrier = {"name": "b", "pass_first": 0, "max_hold": 10, "max_held": 1}
        self.assertEqual(driver.case("stop", ["managed"], barrier), 3)
        driver.target.call.assert_not_called()
        driver.open()
        self.addCleanup(driver._close, "done")
        self.unsent(driver, "submit_deadline", "c1")

    def test_stop_during_connection(self):
        driver, run = self.pending()
        connection = mock.Mock()
        driver.target._connection = mock.Mock(return_value=connection)
        connection.connect.side_effect = lambda: setattr(self, "now", self.due)
        connection.endheaders.side_effect = OSError
        run()
        connection.connect.assert_called_once()
        connection.endheaders.assert_not_called()
        connection.close.assert_called_once()
        self.unsent(driver, "submit_deadline")

    def test_reserved_final_intent(self):
        driver, run = self.pending(self.manifest["limits"]["max_accepted_items"])
        driver.target.call = mock.Mock(side_effect=CallError("offline", sent=False))
        run()
        driver.target.call.assert_called_once()
        self.assertIsNone(driver.state.stop)
        self.assertEqual(driver.state.jobs["s1"].why, "unsent:offline")

    def provider(self, transmit):
        handler = object.__new__(stub._ProviderHandler)
        handler.bytes_out, handler.close_connection = 0, False
        handler.connection = mock.Mock()
        handler.wfile = SimpleNamespace(write=transmit)
        return handler

    def reply(self, handler, form, end):
        plan = SimpleNamespace(ending=form, first_byte_ms=0, chunk_ms=0, total_ms=0)
        args = ("test", 0, "sample", "a", "stop", {}, 0, end)
        if form == "stream":
            handler._stream(self.service, plan, {"tokens_per_chunk": 8}, *args)
        else:
            handler._whole(self.service, plan, *args)

    def test_success_writes_respect_deadline(self):
        for form, writes in (("stream", 6), ("whole", 2), ("mid_body", 2)):
            for end_at in range(writes + 1):
                with self.subTest(form=form, end_at=end_at):
                    sent, end = [], {}
                    self.now = self.due - (0.25 if end_at else 0)
                    def transmit(data):
                        self.assertLess(self.now, self.due)
                        sent.append(data)
                        if len(sent) == end_at:
                            self.now = self.due
                    handler = self.provider(transmit)
                    with self.assertRaises(stub._Expired):
                        self.reply(handler, form, end)
                    self.assertEqual(len(sent), end_at)
                    self.assertEqual(end, {})
                    if end_at:
                        self.assertEqual(handler.connection.settimeout.call_count, 2 * end_at - 1)
                        self.assertEqual(handler.connection.settimeout.call_args_list[0], mock.call(0.25))

    def test_full_expiry_during_success_write(self):
        sent, end = [], {}
        def transmit(data):
            sent.append(data)
            if b"[DONE]" in data:
                self.service.expire("cleanup", "127.0.0.1")
        with self.assertRaises(stub._Expired):
            self.reply(self.provider(transmit), "stream", end)
        self.assertEqual(len(sent), 6)
        self.assertEqual(end, {})
        with self.assertRaises(stub._Expired):
            self.reply(self.provider(transmit), "whole", end)
        self.assertEqual(len(sent), 6)

    def test_admission_only_halt_drains_replies(self):
        self.admin.halt()
        self.now = self.due - 0.25
        for form in ("stream", "whole"):
            end = {}
            handler = self.provider(lambda data: None)
            self.reply(handler, form, end)
            self.assertEqual(end["outcome"], "answered")
            handler.connection.settimeout.assert_called_with(10)

    def test_nested_status_cannot_prevent_stop(self):
        controller = self.controller()
        self.admin._headers = mock.Mock(return_value={})
        del self.admin._call
        nested = b"[" * 20000 + b"0" + b"]" * 20000
        response = SimpleNamespace(status=200, body=lambda _: nested)
        self.admin.endpoint.call = mock.Mock(return_value=nullcontext(response))
        self.assertFalse(controller.check())
        self.assertEqual(self.order, ["control"])
        self.assertFalse(controller.control_stopped)
        # The parser depth bound varies by platform and available stack.
        with mock.patch("json.loads", side_effect=RecursionError), self.assertRaises(ValueError):
            strict_loads(nested)

    def test_nested_local_inputs(self):
        controller = self.controller()
        nested = b"[" * 20000 + b"0" + b"]" * 20000
        with mock.patch("builtins.open", mock.mock_open(read_data=nested + b"\n")), \
                mock.patch("json.loads", side_effect=RecursionError):
            self.assertEqual(read_stop(controller.paths["stop"]), "unreadable")
            self.assertEqual(Controller._observations(controller, self.now), ["missing_evidence:observations"])
            self.assertEqual(Controller._time_and_journal(controller, self.now), ["missing_evidence:journal"])
        observed = dict.fromkeys(OBSERVED, 0) | {"schema": OBSERVATIONS_SCHEMA, "run": self.manifest.run,
                                                "observed_at": 10**500}
        with mock.patch("builtins.open", mock.mock_open(read_data=json.dumps(observed).encode())):
            self.assertEqual(Controller._observations(controller, float(self.now)), ["missing_evidence:observations"])

    def test_invalid_journal_fields_cannot_prevent_stop(self):
        controller = self.controller()
        for row in ({"k": "start", "epoch": []}, {"k": "start", "epoch": -1}, {"k": "stop", "why": []}):
            with self.subTest(row=row), mock.patch("batchload.controller.read_records", return_value=([row], 0, b"")):
                self.assertEqual(Controller._time_and_journal(controller, self.now), ["missing_evidence:journal"])

    def test_inconsistent_status_cannot_delay_stop(self):
        controller = self.controller()
        status = self.service.status()
        for field, values in (("requests", (-1, False, 0.0)), ("refused_bodies", (False, 0.0, -1)),
                              ("expired", ("expired", False, "", 0))):
            for value in values:
                with self.subTest(field=field, value=value), mock.patch.object(
                        self.admin, "status", return_value=status | {field: value}):
                    self.assertTrue(controller._stub())
        del status["expired"]
        with mock.patch.object(self.admin, "status", return_value=status):
            self.assertTrue(controller._stub())
        with mock.patch.object(self.admin, "status", return_value=status | {"expired": 0, "admission_closed": True}):
            self.assertEqual(controller._stub(), ["stub_closure_lost"])
