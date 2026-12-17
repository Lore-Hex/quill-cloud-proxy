"""The independent stop controller: what it watches, what it does, and that
the driver obeys it."""
import ast
import http.client
import io
import json
import os
import sys
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import loopback_fakes as fakes  # noqa: E402
from loopback_fakes import FixedClock  # noqa: E402
from batchload.controller import Controller  # noqa: E402
from batchload.driver import read_stop, write_stop  # noqa: E402
from batchload.journal import Journal  # noqa: E402
from batchload.stub import PROVIDER_PATH  # noqa: E402


class ControllerCase(unittest.TestCase):
    def setUp(self):
        self.harness = fakes.Harness()
        self.addCleanup(self.harness.close)
        self.out = io.StringIO()
        self.stop_path = os.path.join(self.harness.state, "stop.json")

    def controller(self, clock=None) -> Controller:
        controller = Controller(self.harness.manifest, clock or self.harness.clock, self.out)
        controller.open()
        self.addCleanup(controller.close)
        return controller

    def checks(self) -> list[dict]:
        with open(os.path.join(self.harness.state, "controller.jsonl")) as source:
            return [json.loads(line) for line in source if '"k":"check"' in line]

    def stops(self) -> list[dict]:
        return [call[2] for call in self.harness.control.calls if call[1] == "/cp/stop"]


class ObservationTests(ControllerCase):
    def test_a_quiet_check_takes_no_action(self):
        self.harness.write_observations()
        self.assertFalse(self.controller().check())
        self.assertEqual(self.checks()[-1]["reasons"], [])
        self.assertIsNone(read_stop(self.stop_path))
        self.assertEqual(self.stops(), [])

    def test_a_threshold_stops_new_work_and_lets_accepted_work_drain(self):
        self.harness.write_observations(serving_p99_ms=2001)
        controller = self.controller()
        self.assertFalse(controller.check())
        self.assertEqual(read_stop(self.stop_path), "controller:threshold:serving_p99_ms")
        self.assertEqual(self.stops(), [{"run": "rehearsal-unit", "reason": "threshold:serving_p99_ms"}])
        self.assertIsNone(self.harness.stub.status()["expired"])  # the stub keeps answering accepted work
        self.harness.write_observations(control_plane_error_bps=101)
        controller.check()
        self.assertEqual(len(self.stops()), 1)  # one stop request; the first reason stands
        self.assertEqual(read_stop(self.stop_path), "controller:threshold:serving_p99_ms")

    def test_every_watched_value_has_its_reason(self):
        harness = fakes.Harness(change=lambda doc: doc["stop"].update(max_observation_age_seconds=120),
                                start_stub=False, gateway=False)
        self.addCleanup(harness.close)
        now = float(int(harness.clock.now()))
        controller = Controller(harness.manifest, FixedClock(now), self.out)
        cases = {"threshold:serving_error_bps": {"serving_error_bps": 101},
                 "threshold:control_plane_p99_ms": {"control_plane_p99_ms": 1001},
                 "threshold:store_operations": {"store_operations": 100001},
                 "spend_ceiling": {"spend_microdollars": 900},
                 "real_provider_route": {"real_provider_routes": 1},
                 "nonzero_charge": {"nonzero_charges": 1},
                 "missing_evidence:stale_observations": {"observed_at": now - 121},
                 "missing_evidence:observations": {"run": "another-run"}}
        for reason, changes in cases.items():
            with self.subTest(reason=reason):
                harness.write_observations(**{"observed_at": now, **changes})
                self.assertEqual(controller._observations(now), [reason])
        # What observes may run on a clock a little ahead.
        for observed_at in (now - 120, now + 60):
            harness.write_observations(observed_at=observed_at)
            self.assertEqual(controller._observations(now), [])
        harness.write_observations(observed_at=now + 61)
        self.assertEqual(controller._observations(now), ["missing_evidence:stale_observations"])
        harness.write_observations(observed_at=now, spend_microdollars=899)
        self.assertEqual(controller._observations(now), [])

    def test_missing_or_malformed_observations_are_missing_evidence(self):
        controller = self.controller()
        now = float(int(self.harness.clock.now()))
        self.assertEqual(controller._observations(now), ["missing_evidence:observations"])
        path = self.harness.document["stop"]["observations_file"]
        for raw in (b"{}", b"[]", b"not json", b'{"schema": 1}'):
            with open(path, "wb") as target:
                target.write(raw)
            self.assertEqual(controller._observations(now), ["missing_evidence:observations"])
        self.harness.write_observations(observed_at=now, serving_p99_ms=-1)
        self.assertEqual(controller._observations(now), ["missing_evidence:observations"])


class DeadlineTests(ControllerCase):
    def test_at_the_work_deadline_it_stops_the_run_and_expires_the_stub(self):
        self.harness.write_observations()
        late = FixedClock(self.harness.manifest["run"]["work_deadline"] + 1)
        self.harness.write_observations(observed_at=late.now())
        self.assertTrue(self.controller(late).check())
        self.assertEqual(read_stop(self.stop_path), "controller:work_deadline")
        self.assertEqual(self.stops(), [{"run": "rehearsal-unit", "reason": "work_deadline"}])
        self.assertEqual(self.harness.stub.status()["expired"], "admin:work_deadline")

    def test_failed_actions_are_retried_on_the_next_check(self):
        self.harness.control.fail_stop = 1
        late = FixedClock(self.harness.manifest["run"]["work_deadline"] + 1)
        self.harness.write_observations(observed_at=late.now())
        controller = self.controller(late)
        self.assertFalse(controller.check())
        self.assertEqual(self.checks()[-1]["actions"], ["stop_file", "control_plane_stop_failed:AnswerError",
                                                        "stub_expire"])
        self.assertTrue(controller.check())
        self.assertEqual(self.checks()[-1]["actions"], ["control_plane_stop"])

    def test_a_stop_file_that_cannot_be_written_still_stops_the_control_plane(self):
        self.harness.write_observations(serving_p99_ms=5000)
        controller = self.controller()
        with mock.patch("batchload.controller.write_stop", side_effect=PermissionError(13, "denied")):
            controller.check()
        self.assertEqual(self.checks()[-1]["actions"], ["stop_file_failed:PermissionError", "control_plane_stop"])
        self.assertEqual(self.stops(), [{"run": "rehearsal-unit", "reason": "threshold:serving_p99_ms"}])
        controller.check()  # the stop file is written on the next check
        self.assertEqual(read_stop(self.stop_path), "controller:threshold:serving_p99_ms")

    def test_a_restarted_controller_sends_a_failed_stop_again(self):
        self.harness.write_observations(serving_p99_ms=5000)
        self.harness.control.fail_stop = 1
        first = self.controller()
        first.check()
        self.assertEqual(self.checks()[-1]["actions"], ["stop_file", "control_plane_stop_failed:AnswerError"])
        self.assertFalse(self.harness.control.stopped)
        first.close()
        self.harness.write_observations()  # the threshold is no longer crossed
        self.controller().check()
        self.assertEqual(self.checks()[-1]["actions"], ["control_plane_stop"])
        self.assertTrue(self.harness.control.stopped)
        self.assertEqual(self.stops()[-1], {"run": "rehearsal-unit",
                                            "reason": "stop_file:controller:threshold:serving_p99_ms"})

    def test_the_cleanup_s_stop_file_does_not_stop_authorizations(self):
        self.harness.write_observations()
        self.assertTrue(write_stop(self.stop_path, "cleanup", "cleanup", 0.0))
        self.controller().check()
        self.assertEqual((self.checks()[-1]["reasons"], self.stops()), ([], []))

    def test_run_ends_once_the_work_is_ended(self):
        late = FixedClock(self.harness.manifest["run"]["work_deadline"] + 1)
        late.sleep = lambda seconds: self.fail(f"unexpected sleep of {seconds}s")
        controller = Controller(self.harness.manifest, late, self.out)
        self.assertEqual(controller.run(), 0)


class WatchTests(ControllerCase):
    def test_it_recounts_the_driver_journal_itself(self):
        harness = fakes.Harness(change=lambda doc: doc["limits"].update(max_elapsed_seconds=3600), gateway=False)
        self.addCleanup(harness.close)
        now = float(int(harness.clock.now()))
        fixed = FixedClock(now)
        harness.write_observations(observed_at=now)
        journal = Journal(os.path.join(harness.state, "journal.jsonl"), harness.manifest.sha256, fixed)
        journal.append({"k": "start", "epoch": now})
        journal.append({"k": "intent", "job": "s1", "kind": "managed", "phase": "plateau", "case": None,
                        "items": 65, "bytes": 1, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
        controller = Controller(harness.manifest, fixed, self.out)
        controller.open()
        self.addCleanup(controller.close)
        self.assertEqual(controller._time_and_journal(now), ["max_accepted_items"])
        journal.append({"k": "stop", "why": "max_refused_creates", "source": "driver"})
        journal.close()
        controller.check()
        self.assertEqual([call[2] for call in harness.control.calls if call[1] == "/cp/stop"],
                         [{"run": "rehearsal-unit", "reason": "driver:max_refused_creates"}])
        self.assertNotIn("max_elapsed_seconds", controller._time_and_journal(now + 3599))
        self.assertIn("max_elapsed_seconds", controller._time_and_journal(now + 3600))

    def test_a_request_that_was_not_the_harness_s_at_the_stub_stops_the_run(self):
        self.harness.write_observations()
        connection = http.client.HTTPConnection("127.0.0.1", self.harness.ports[0], timeout=fakes.GUARD)
        connection.request("POST", PROVIDER_PATH, json.dumps({"model": "stand-in-wire-1", "messages": [
            {"role": "user", "content": "a customer prompt"}]}),
            {"Authorization": "Bearer " + self.harness.provider_key})
        self.assertEqual(connection.getresponse().status, 400)
        connection.close()
        self.controller().check()
        self.assertEqual(read_stop(self.stop_path), "controller:non_synthetic_request_at_stub")

    def test_an_unreachable_stub_is_missing_evidence_after_the_allowed_failures(self):
        self.harness.write_observations()
        self.harness.stop_stub()
        controller = self.controller()
        controller.check()
        self.assertIsNone(read_stop(self.stop_path))
        controller.check()
        self.assertEqual(read_stop(self.stop_path), "controller:missing_evidence:stub")

    def test_it_holds_no_cloud_credential_and_calls_only_the_stub_and_the_control_plane(self):
        with open(os.path.join(HERE, "batchload", "controller.py")) as source:
            tree = ast.parse(source.read())
        imported = {alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                    for alias in node.names}
        self.assertFalse(imported & {"subprocess", "urllib.request", "Endpoint", "Helper"})
        self.harness.write_observations(serving_p99_ms=5000)
        late = FixedClock(self.harness.manifest["run"]["work_deadline"] + 1)
        self.controller(late).check()
        self.assertEqual(self.harness.gateway.requests, [])


class ObeyTests(ControllerCase):
    def test_the_driver_stops_submitting_when_the_controller_stops_the_run(self):
        self.harness.write_observations()
        driver = fakes.GuardedDriver(self.harness.manifest, self.harness.clock, self.out)
        two_sent = threading.Event()
        stopped = threading.Event()
        gate_failed: list[str] = []
        dispatch = driver._dispatch

        def gated(job, *args):
            ok = dispatch(job, *args)
            if job == "s2" and ok:
                fakes.wait_for(lambda: len(self.harness.gateway.creates) >= 2)
                two_sent.set()
                if not stopped.wait(fakes.GUARD):
                    gate_failed.append("timeout")
                    raise AssertionError("controller did not stop in time")
            return ok
        driver._dispatch = gated
        self.addCleanup(stopped.set)
        result = {}
        thread = fakes.Caller(lambda: result.setdefault("code", driver.submit()))
        thread.start()
        fakes.wait_for(lambda: two_sent.is_set() or not thread.is_alive())
        self.assertTrue(two_sent.is_set())
        self.harness.write_observations(store_operations=10 ** 6)
        self.controller().check()
        stopped.set()
        fakes.join(thread)
        self.assertEqual(gate_failed, [])
        self.assertEqual(result["code"], 3)
        journal = self.harness.journal()
        self.assertEqual([r["why"] for r in journal if r["k"] == "stop"],
                         ["controller:threshold:store_operations"])
        self.assertLess(len(self.harness.gateway.creates), 8)
        self.assertEqual(self.stops(), [{"run": "rehearsal-unit", "reason": "threshold:store_operations"}])
        report = fakes.GuardedDriver(self.harness.manifest, self.harness.clock, self.out).report()
        self.assertEqual(report["accounting"]["why_incomplete"], [])  # accepted work still drained


if __name__ == "__main__":
    unittest.main()
