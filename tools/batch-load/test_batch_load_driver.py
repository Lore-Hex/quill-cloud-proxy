"""The paced driver against the stub and a fake gateway on loopback: exact
accounting after a timeout and after a restart, refusal at its limits,
missed arrivals at its bounds, forced-case jobs, re-reads and cleanup."""
import fcntl
import http.client
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import loopback_fakes as fakes  # noqa: E402
from batchload import fixtures  # noqa: E402
from batchload.clients import AnswerError  # noqa: E402
from batchload.controller import Controller  # noqa: E402
from batchload.ownerfiles import CredentialError  # noqa: E402
from batchload.driver import Refused, read_stop, write_stop  # noqa: E402
from batchload.httpclient import CallError  # noqa: E402
from batchload.journal import JournalError, fold  # noqa: E402
from batchload.stub import PROVIDER_PATH  # noqa: E402

Driver = fakes.GuardedDriver

RESTARTED_DRIVER = """
import sys, threading
sys.path.insert(0, sys.argv[1])
from batchload.driver import Driver
from batchload.manifest import Manifest
from loopback_fakes import TestClock
clock = TestClock(float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]))
driver = Driver(Manifest.load(sys.argv[2]), clock)
if len(sys.argv) > 6 and sys.argv[6]:
    pause_at = sys.argv[6]
    dispatch = driver._dispatch
    def gated(job, *args):
        if job == pause_at:
            threading.Event().wait()
        return dispatch(job, *args)
    driver._dispatch = gated
sys.exit(driver.submit())
"""


class DriverCase(unittest.TestCase):
    change = None

    def setUp(self):
        self.harness = fakes.Harness(change=self.change)
        self.addCleanup(self._check_gateway_guard)
        self.addCleanup(self.harness.close)
        self.out = io.StringIO()

    def _check_gateway_guard(self):
        if self.harness.gateway is not None:
            self.assertEqual(self.harness.gateway.timed_out, [], "held create wait hit hang guard")

    def driver(self, clock=None) -> Driver:
        return self.harness.attach(Driver(self.harness.manifest, clock or self.harness.clock, self.out))

    def records(self, kind: str) -> list[dict]:
        return [record for record in self.harness.journal() if record["k"] == kind]

    def by_job(self, kind: str) -> dict:
        return {record["job"]: record for record in self.records(kind)}

    def wait_for(self, predicate, seconds=fakes.GUARD):
        fakes.wait_for(predicate, seconds, interval=0.02)

    def join(self, thread: threading.Thread, seconds=fakes.GUARD):
        fakes.join(thread, seconds)

    def wait_before_serving(self, job: str):
        """Holds gateway reads of job until it reaches a terminal status, so
        faults applied only to finished results run on the first read."""
        gateway = self.harness.gateway
        original = gateway.serve_batch

        def serve(handler, batch):
            if batch["job"] == job:
                self.wait_for(lambda: gateway.job_finished(job))
            return original(handler, batch)
        gateway.serve_batch = serve

    def pass_work_deadline_when(self, condition):
        self.harness.clock.pass_when(condition, self.harness.manifest["run"]["work_deadline"])

    def others_done(self, state, excluded: str) -> bool:
        return (state.schedule_end and state.count(None) == 0
                and all(job.terminal for name, job in state.jobs.items() if name != excluded and job.exists))

    def count_passes_after(self, driver: Driver, ready) -> list[int]:
        """Counts completed resolve_once passes that began with ready(state) true."""
        passes = [0]
        real_resolve = driver.resolve_once

        def counted():
            seen = ready(driver.state)
            answer = real_resolve()
            if seen:
                passes[0] += 1
            return answer
        driver.resolve_once = counted
        return passes

    def in_thread(self, call):
        """Runs call in the background; joining the thread raises what it raised."""
        result = {}
        thread = fakes.Caller(lambda: result.setdefault("value", call()))
        thread.start()
        return thread, result

    def arrivals(self) -> dict:
        """The stub's distinct items per job."""
        seen: dict[str, set] = {}
        for record in self.harness.ledger():
            if record["k"] == "arrive":
                seen.setdefault(record["marker"]["job"], set()).add(record["marker"]["item"])
        return seen

    def assert_exact(self, report: dict):
        """Every scheduled create is in exactly one state, no create was sent
        twice, and every job the gateway made is accounted and verified."""
        journal = self.harness.journal()
        intents = [record["job"] for record in journal if record["k"] == "intent"]
        missed = [record["job"] for record in journal if record["k"] == "missed"]
        self.assertEqual(len(intents), len(set(intents)))
        self.assertFalse(set(intents) & set(missed))
        self.assertEqual(sorted(self.harness.gateway.creates), sorted(intents))  # never sent twice
        made = {batch["job"]: batch_id for batch_id, batch in self.harness.gateway.jobs.items()}
        for kind in ("managed", "pool"):
            tally = report["accounting"]["kinds"][kind]
            self.assertEqual(tally["scheduled"]["jobs"], tally["sent"]["jobs"] + tally["missed"]["jobs"]
                             + tally["unsubmitted"]["jobs"])
            self.assertEqual(tally["sent"]["jobs"], tally["accepted"]["jobs"] + tally["refused"]["jobs"]
                             + tally["ambiguous"]["jobs"] + tally["in_flight"]["jobs"])
        jobs = {record["job"]: record for record in journal if record["k"] == "terminal"}
        for job, batch_id in made.items():
            self.assertIn(job, jobs, f"{job} was made but never verified")
            self.assertIsNone(jobs[job]["verdict"]["refusal"])
            self.assertEqual(jobs[job]["verdict"]["batch_id"], batch_id)
            self.assertEqual(len(self.arrivals()[job]), jobs[job]["verdict"]["total"])
        self.assertEqual(report["accounting"]["kinds"]["native"]["jobs"], 0)
        state = fold(journal)  # the running totals agree with a full recount
        live = [job for job in state.jobs.values() if job.outstanding]
        self.assertEqual(state.charged_items(), sum(job.items for job in state.jobs.values() if job.exists))
        self.assertEqual(state.outstanding(), (len(live), sum(j.items for j in live), sum(j.bytes for j in live)))
        for outcome in (None, "accepted", "refused", "ambiguous", "missed"):
            self.assertEqual(state.count(outcome), sum(1 for j in state.jobs.values() if j.outcome == outcome))


class CleanRunTests(DriverCase):
    def test_a_clean_run_accounts_for_every_item_once(self):
        self.assertEqual(self.driver().submit(), 0)
        report = self.driver().report()
        self.assertTrue(report["accounting"]["complete"], report["accounting"]["why_incomplete"])
        self.assert_exact(report)
        for kind in ("managed", "pool"):
            tally = report["accounting"]["kinds"][kind]
            self.assertEqual((tally["scheduled"]["items"], tally["accepted"]["items"], tally["items_completed"]),
                             (8, 8, 8))
            self.assertEqual(tally["terminal_jobs"], {"completed": 4})
            for column in ("scheduled", "accepted", "first_arrivals", "unique_successes", "completed"):
                self.assertEqual(sum(row[kind][column] for row in report["minutes"]), 8, column)
        self.assertEqual(report["stub"]["retries"], 0)
        self.assertEqual((report["latency"]["item_answer_ms"]["n"], report["poll_errors"]), (16, {}))
        self.assertNotIn("DELETE", {method for method, _ in self.harness.gateway.requests})
        self.assertEqual([r["job"] for r in self.records("intent")], [f"s{n}" for n in range(1, 9)])
        self.assertEqual(sorted(self.harness.gateway.creates), [f"s{n}" for n in range(1, 9)])

    def test_an_interrupted_result_stream_is_read_again_never_accepted(self):
        self.harness.gateway.faults["s1"] = "truncate_once"
        self.assertEqual(self.driver().submit(), 0)
        errors = [r for r in self.records("poll_error") if r["job"] == "s1"]
        self.assertEqual([r["why"] for r in errors], ["incomplete_stream"])
        self.assertIsNone(self.by_job("terminal")["s1"]["verdict"]["refusal"])
        report = self.driver().report()
        self.assertEqual(report["poll_errors"], {"incomplete_stream": 1})
        self.assertTrue(report["accounting"]["complete"])
        self.assert_exact(report)

    def test_the_key_never_leaves_memory(self):
        self.harness.gateway.plan["s3"] = "refuse"
        self.driver().submit()
        self.driver().report()
        key = self.harness.key.encode()
        for directory, _, names in os.walk(self.harness.state):
            for name in names:
                with open(os.path.join(directory, name), "rb") as source:
                    self.assertNotIn(key, source.read(), name)
        with open(self.harness.document["stub"]["ledger_file"], "rb") as source:
            self.assertNotIn(key, source.read())
        self.assertNotIn(self.harness.key, self.out.getvalue())
        opened = self.driver()
        opened.open()
        try:
            self.assertIsNotNone(opened.key)
            shown = repr(vars(opened)) + str(opened.key) + repr(opened.key) + f"{opened.key}"
            self.assertNotIn(self.harness.key, shown)
        finally:
            opened.journal.close()


class AmbiguousTests(DriverCase):
    def test_a_timed_out_create_is_charged_never_resent_and_reconciled_from_receipts(self):
        self.harness.gateway.plan["s3"] = "hold"  # the job is made; the answer outlasts the timeout
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: "s3" in self.by_job("ambiguous") and self.harness.gateway.has_job("s3"))
        self.assertEqual(self.by_job("ambiguous")["s3"]["why"], "TimeoutError")
        self.assertEqual(self.harness.held_timeouts, [fakes.CREATE_TIMEOUT])
        self.harness.gateway.release.set()
        self.join(thread)
        self.assertEqual(result["value"], 0)
        resolved = self.by_job("resolved")["s3"]
        self.assertEqual((resolved["outcome"], resolved["evidence"]), ("created", "control_plane_receipt"))
        report = self.driver().report()
        self.assertTrue(report["accounting"]["complete"], report["accounting"]["why_incomplete"])
        self.assert_exact(report)
        self.assertEqual(self.harness.gateway.creates.count("s3"), 1)
        managed = report["accounting"]["kinds"]["managed"]
        self.assertEqual((managed["ambiguous"]["created"]["jobs"], managed["items_completed"]), (1, 8))

    def test_a_pool_answer_that_names_its_batch_is_settled_by_reading_that_batch(self):
        self.harness.gateway.plan.update(s2="unconfirmed", s4="unconfirmed_absent")
        self.assertEqual(self.driver().submit(), 0)
        resolved = self.by_job("resolved")
        self.assertEqual((resolved["s2"]["outcome"], resolved["s2"]["evidence"]), ("created", "gateway_read"))
        self.assertEqual((resolved["s4"]["outcome"], resolved["s4"]["evidence"]),
                         ("not_created", "gateway_not_found_twice_without_receipt"))
        (absent,) = [r for r in self.records("absent") if r["job"] == "s4"]
        self.assertGreaterEqual(resolved["s4"]["t"] - absent["t"], self.harness.manifest["polling"]["interval_seconds"])
        report = self.driver().report()
        self.assertTrue(report["accounting"]["complete"], report["accounting"]["why_incomplete"])
        pool = report["accounting"]["kinds"]["pool"]
        self.assertEqual((pool["ambiguous"]["created"]["jobs"], pool["ambiguous"]["not_created"]["jobs"],
                          pool["items_completed"]), (1, 1, 6))
        self.assert_exact(report)


class CreateTimeoutTests(DriverCase):
    @staticmethod
    def change(document):
        document["target"]["create_timeout_seconds"] = 2

    def test_a_create_waits_for_its_answer_no_longer_than_configured(self):
        driver = Driver(self.harness.manifest, self.harness.clock, self.out)
        driver.open()
        connection = mock.Mock()
        connection.getresponse.side_effect = TimeoutError
        driver.target._connection = mock.Mock(return_value=connection)
        try:
            driver.journal.append({"k": "intent", "job": "s1", "kind": "managed", "phase": "plateau", "case": None,
                                   "items": 2, "bytes": 2, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
            driver._send_create("s1", "managed", b"{}")
        finally:
            driver.journal.close()
        driver.target._connection.assert_called_once_with(2, None)
        connection.sock.settimeout.assert_called_once_with(2)
        connection.getresponse.assert_called_once_with()
        self.assertEqual(self.by_job("ambiguous")["s1"]["why"], "TimeoutError")


class UnresolvedTests(DriverCase):
    def test_an_ambiguous_create_without_evidence_leaves_the_accounting_incomplete(self):
        self.harness.gateway.plan["s1"] = "drop_before"  # sent in full, then the connection ends; no job
        driver = self.driver()
        resolves = [0]
        real_resolve = driver.resolve_once

        def counted():
            answer = real_resolve()
            resolves[0] += 1
            return answer
        driver.resolve_once = counted

        def done():
            state = fold(self.harness.journal())
            return (resolves[0] >= 1 and "s1" in state.jobs and state.jobs["s1"].outcome == "ambiguous"
                    and self.others_done(state, "s1"))
        self.pass_work_deadline_when(done)
        self.assertEqual(driver.submit(), 0)
        self.assertEqual(self.by_job("ambiguous")["s1"]["why"], "RemoteDisconnected")
        self.assertNotIn("s1", self.by_job("resolved"))
        report = self.driver().report()
        self.assertFalse(report["accounting"]["complete"])
        self.assertEqual(report["accounting"]["why_incomplete"], ["1 ambiguous creates unresolved"])
        self.assertEqual(report["accounting"]["kinds"]["managed"]["ambiguous"]["unresolved"]["jobs"], 1)
        self.assertEqual(self.records("close")[-1]["why"], "work_deadline")
        self.assertEqual(self.driver().resolve(), 4)


class RestartTests(DriverCase):
    def test_a_restart_resumes_polling_and_accounting_and_never_replays_a_create(self):
        gateway = self.harness.gateway
        gateway.hold_after = 3  # the fourth create on is made and then held unanswered
        process = subprocess.Popen(
            [sys.executable, "-c", RESTARTED_DRIVER, HERE, self.harness.manifest_path, str(fakes.FACTOR),
             repr(self.harness.origin), repr(self.harness.clock.started), "s6"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            self.wait_for(lambda: process.poll() is not None
                          or (len(gateway.jobs) == 5 and len(self.by_job("accepted")) >= 3))
            self.assertIsNone(process.poll())
        finally:
            process.terminate()  # the default action: no handler runs, like a crash
            _, errors = process.communicate(timeout=fakes.GUARD)
        self.assertNotEqual(process.returncode, 0, errors)
        first = self.harness.journal()
        unsettled = {r["job"] for r in first if r["k"] == "intent"} - {
            r["job"] for r in first if r["k"] in ("accepted", "refused", "ambiguous")}
        self.assertGreaterEqual(len(unsettled), 2, first)
        gateway.hold_after = None
        gateway.release.set()
        self.assertEqual(self.driver().submit(), 0)
        ambiguous = self.by_job("ambiguous")
        self.assertEqual({job for job, record in ambiguous.items() if record["why"] == "restart"}, unsettled)
        for job in unsettled:
            self.assertEqual(self.by_job("resolved")[job]["outcome"], "created")
        self.assertEqual(len(gateway.creates), len(set(gateway.creates)))  # nothing sent twice
        report = self.driver().report()
        self.assertTrue(report["accounting"]["complete"], report["accounting"]["why_incomplete"])
        self.assert_exact(report)
        journal = self.harness.journal()
        opens = [r for r in journal if r["k"] == "open"]
        self.assertEqual(len(opens), 2)  # the first run and the restart
        self.assertGreaterEqual(opens[1]["t"], first[-1]["t"])
        recorded = {r["job"] for r in journal if r["k"] in ("intent", "missed")}
        self.assertEqual(recorded, {f"s{n}" for n in range(1, 9)})
        for record in self.records("missed"):
            self.assertEqual(record["why"], "driver_absent")


class LimitTests(DriverCase):
    change = staticmethod(lambda document: document["limits"].update(max_elapsed_seconds=3600))

    def journaled(self, *records, clock=None):
        driver = self.driver(clock)
        driver.open()
        for record in records:
            driver.journal.append(record)
        return driver

    def intent(self, job: str, items: int, **extra):
        return {"k": "intent", "job": job, "kind": "managed", "phase": "plateau", "case": None, "items": items,
                "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64, **extra}

    def test_each_limit_stops_submission_when_reached(self):
        now = float(int(self.harness.clock.now()))
        clock = fakes.FixedClock(now)
        cases = [
            ("max_accepted_items", [self.intent("s1", 64)], 5),
            ("max_accepted_items", [self.intent("s1", 64), {"k": "ambiguous", "job": "s1", "why": "TimeoutError",
                                                            "http": None, "candidate": None}], 5),
            ("max_ambiguous_creates", [self.intent(f"s{n}", 1) for n in range(1, 6)]
             + [{"k": "ambiguous", "job": f"s{n}", "why": "x", "http": None, "candidate": None}
                for n in range(1, 6)], 1),
            ("max_refused_creates", [self.intent(f"s{n}", 1) for n in range(1, 6)]
             + [{"k": "refused", "job": f"s{n}", "why": "http_400", "http": 400, "code": None,
                 "certificate": False} for n in range(1, 6)], 1),
            ("max_elapsed_seconds", [{"k": "start", "epoch": now - 3600}], 1),
            ("verifier:content", [self.intent("s1", 2), {"k": "terminal", "job": "s1", "verdict": {
                "refusal": "content", "status": "completed", "completed": 2, "failed": 0}}], 1),
            ("certificate", [self.intent("s1", 2), {"k": "refused", "job": "s1", "why": "unsent:x", "http": None,
                                                    "code": None, "certificate": True}], 1),
            ("foreign_batch", [{"k": "foreign", "batch_id": "batch_" + "0" * 32}], 1),
        ]
        journal = os.path.join(self.harness.state, "journal.jsonl")
        driver = self.journaled({"k": "start", "epoch": now - 3599}, clock=clock)
        try:
            self.assertIsNone(driver.limit_reason(1))
        finally:
            driver.journal.close()
        for reason, records, items in cases:
            with self.subTest(reason=reason):
                if os.path.exists(journal):
                    os.unlink(journal)
                driver = self.journaled(*records, clock=clock)
                try:
                    self.assertEqual(driver.limit_reason(items), reason)
                    with self.assertRaises(Refused):
                        driver.preflight()
                finally:
                    driver.journal.close()

    def test_an_ambiguous_create_is_charged_until_it_is_resolved_not_created(self):
        state = fold([])
        record = {"t": 1.0, "kind": "managed", "phase": "plateau", "items": 5, "bytes": 100, "due": 0.0}
        state.apply({"k": "intent", "job": "s1", **record})
        state.apply({"k": "intent", "job": "s2", **record})
        self.assertEqual((state.charged_items(), state.outstanding()), (10, (2, 10, 200)))
        state.apply({"k": "ambiguous", "t": 2.0, "job": "s1", "why": "TimeoutError", "candidate": None})
        state.apply({"k": "ambiguous", "t": 2.0, "job": "s2", "why": "restart", "candidate": None})
        self.assertEqual((state.charged_items(), state.outstanding()), (10, (2, 10, 200)))
        state.apply({"k": "resolved", "t": 3.0, "job": "s1", "outcome": "not_created", "batch_id": None})
        self.assertEqual((state.charged_items(), state.outstanding()), (5, (1, 5, 100)))
        state.apply({"k": "resolved", "t": 3.0, "job": "s2", "outcome": "created", "batch_id": "batch_" + "0" * 32})
        state.apply({"k": "terminal", "t": 4.0, "job": "s2", "verdict": {"refusal": None, "status": "completed",
                                                                          "completed": 5, "failed": 0}})
        self.assertEqual((state.charged_items(), state.outstanding()), (5, (0, 0, 0)))

    def test_a_job_made_by_a_refused_create_is_charged_until_it_ends(self):
        state = fold([])
        state.apply({"k": "intent", "t": 1.0, "job": "s3", "kind": "managed", "phase": "plateau", "items": 3,
                     "bytes": 40, "due": 0.0})
        state.apply({"k": "refused", "t": 2.0, "job": "s3", "why": "http_400"})
        self.assertEqual((state.charged_items(), state.outstanding()), (0, (0, 0, 0)))
        state.apply({"k": "resolved", "t": 3.0, "job": "s3", "outcome": "created", "anomaly": "refused",
                     "batch_id": "batch_" + "1" * 32})
        self.assertEqual((state.charged_items(), state.outstanding(), state.anomalies), (3, (1, 3, 40), ["s3"]))
        state.apply({"k": "terminal", "t": 4.0, "job": "s3", "verdict": {"refusal": None, "status": "completed",
                                                                          "completed": 3, "failed": 0}})
        self.assertEqual((state.charged_items(), state.outstanding()), (3, (0, 0, 0)))

    def test_it_refuses_to_start_when_a_limit_or_the_run_forbids_it(self):
        stop = os.path.join(self.harness.state, "stop.json")
        self.assertTrue(write_stop(stop, "threshold:serving_p99_ms", "controller", 0.0))
        self.assertFalse(write_stop(stop, "later", "controller", 0.0))  # the first stop stands
        with self.assertRaises(Refused) as caught:
            self.driver().submit()
        self.assertIn("controller:threshold:serving_p99_ms", str(caught.exception))
        self.assertEqual(self.harness.gateway.creates, [])
        os.unlink(stop)
        os.chmod(self.harness.manifest["target"]["key_file"], 0o644)
        with self.assertRaises(CredentialError):
            self.driver().submit()
        os.chmod(self.harness.manifest["target"]["key_file"], 0o600)
        self.harness.stub.expire("unit", "127.0.0.1")
        with self.assertRaises(Refused) as caught:
            self.driver().submit()
        self.assertIn("expired", str(caught.exception))

    def test_a_journal_whose_records_do_not_fold_is_refused(self):
        path = os.path.join(self.harness.state, "journal.jsonl")
        with open(path, "w") as target:
            target.write(json.dumps({"k": "accepted", "t": 1.0, "job": "s9", "batch_id": "b", "status": None}) + "\n")
        with self.assertRaises(JournalError):
            self.driver().open()

    def test_a_journal_belongs_to_one_manifest_and_one_driver(self):
        driver = self.driver()
        driver.open()
        with self.assertRaises(JournalError):
            self.driver().open()
        driver.journal.close()
        document = json.loads(json.dumps(self.harness.document))
        document["polling"]["interval_seconds"] = 7
        other = fakes.write_manifest(os.path.join(self.harness.directory, "other.json"), document)
        with self.assertRaises(JournalError):
            Driver(other, self.harness.clock).open()


class StopTests(DriverCase):
    @staticmethod
    def change(document):
        document["limits"]["max_ambiguous_creates"] = 0

    def test_an_ambiguous_create_beyond_the_maximum_stops_submission(self):
        self.harness.gateway.plan["s2"] = "drop_after"
        driver = self.driver()
        dispatch = driver._dispatch

        def one_at_a_time(job, *args):
            ok = dispatch(job, *args)
            if ok:
                self.wait_for(lambda: any(r["k"] in ("accepted", "refused", "ambiguous") and r.get("job") == job
                                          for r in self.harness.journal()))
            return ok
        driver._dispatch = one_at_a_time
        self.assertEqual(driver.submit(), 3)
        (stop,) = self.records("stop")
        self.assertEqual(stop["why"], "max_ambiguous_creates")
        self.assertEqual(self.harness.gateway.creates, ["s1", "s2"])
        report = self.driver().report()
        self.assertEqual(report["accounting"]["kinds"]["managed"]["unsubmitted"]["jobs"]
                         + report["accounting"]["kinds"]["pool"]["unsubmitted"]["jobs"], 6)
        self.assertEqual(self.by_job("resolved")["s2"]["outcome"], "created")
        self.assert_exact(report)
        with self.assertRaises(Refused):
            self.driver().submit()  # a stopped run does not start again

    def test_a_verifier_refusal_stops_submission(self):
        self.harness.gateway.faults["s1"] = "alter"
        self.assertEqual(self.driver().submit(), 3)
        self.assertEqual(self.records("stop")[0]["why"], "verifier:content")
        self.assertEqual(self.by_job("terminal")["s1"]["verdict"]["refusal"], "content")
        self.assertFalse(self.driver().report()["accounting"]["complete"])


class BoundTests(DriverCase):
    @staticmethod
    def change(document):
        document["limits"]["max_outstanding_jobs"] = 2

    def test_a_bound_records_missed_arrivals_instead_of_queueing_them(self):
        admin = self.driver().admin
        admin.arm("hold-s1", "s1", 0, fakes.MAX_BARRIER_SECONDS, 8)
        admin.arm("hold-s2", "s2", 0, fakes.MAX_BARRIER_SECONDS, 8)
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: any(r["k"] == "schedule_end" for r in self.harness.journal()))
        admin.release("hold-s1")
        admin.release("hold-s2")
        self.join(thread)
        self.assertEqual(result["value"], 0)
        missed = self.by_job("missed")
        self.assertEqual(set(missed), {f"s{n}" for n in range(3, 9)})
        self.assertEqual({record["why"] for record in missed.values()}, {"outstanding_jobs"})
        self.assertEqual([r["job"] for r in self.records("intent")], ["s1", "s2"])
        self.assertEqual(sorted(self.harness.gateway.creates), ["s1", "s2"])
        report = self.driver().report()
        self.assertEqual(sum(row[kind]["missed"] for row in report["minutes"] for kind in ("managed", "pool")), 12)
        self.assert_exact(report)


class CaseTests(DriverCase):
    def test_case_jobs_bind_their_held_requests_and_read_the_same_twice(self):
        self.assertEqual(self.driver().submit(), 0)
        admin = self.driver().admin
        with self.assertRaises(Refused):
            self.driver().case("stop", ["managed", "pool"], {"name": "two", "pass_first": 1,
                                                             "max_hold": fakes.MAX_BARRIER_SECONDS, "max_held": 8})
        self.assertEqual(self.driver().case("stop", ["managed"], {"name": "stop-c1", "pass_first": 1,
                                                                  "max_hold": fakes.MAX_BARRIER_SECONDS,
                                                                  "max_held": 8}), 0)
        self.assertEqual([b["job"] for b in admin.status()["barriers"]], ["c1"])
        self.wait_for(lambda: len(admin.status()["held"]) == 1)
        admin.release("stop-c1")
        self.assertEqual(self.driver().case("finishing", ["managed", "pool"]), 0)
        self.assertEqual(self.driver().drain(), 0)
        terminal = self.by_job("terminal")
        for job in ("c1", "c2", "c3"):
            self.assertIsNone(terminal[job]["verdict"]["refusal"])
        self.assertEqual(self.driver().fetch("c2", None), 0)
        self.assertTrue(self.by_job("fetch")["c2"]["same_as_first"])
        report = self.driver().report()
        self.assertEqual(report["case_bindings"]["c1"], {"case": "stop", "held": 1, "clients": ["127.0.0.1"],
                                                         "bound_to_one_address": True})
        self.assertEqual(report["accounting"]["cases"]["finishing"]["items_completed"], 6)
        self.assertEqual(sum(row["managed"]["first_arrivals"] for row in report["minutes"]), 8)  # cases apart
        self.assertTrue(report["accounting"]["complete"])


class CaseLimitTests(DriverCase):
    @staticmethod
    def change(document):
        document["limits"]["max_accepted_items"] = 19

    def test_case_jobs_count_against_the_accepted_item_maximum(self):
        self.assertEqual(self.driver().submit(), 0)
        self.assertEqual(self.driver().case("rewrite", ["managed"]), 0)
        with self.assertRaises(Refused) as caught:
            self.driver().case("rewrite", ["pool"])
        self.assertIn("max_accepted_items", str(caught.exception))
        self.wait_for(self.harness.gateway.finished)


class CleanupTests(DriverCase):
    def test_cleanup_cancels_unfinished_pool_orders_and_records_what_remains(self):
        admin = self.driver().admin
        # Exercise explicit cleanup before the stub clock reaches its own
        # cutoff. The stub suite separately checks independent expiry.
        self.harness.stub.clock = fakes.FixedClock(self.harness.clock.now())
        self.harness.stub.ledger.now = self.harness.stub.clock.now
        admin.arm("hold-s2", "s2", 0, fakes.MAX_BARRIER_SECONDS, 8)  # s2 stays unfinished before the work deadline
        # Keep s2 deterministically in_progress during the first cleanup even
        # after stub expiry so we verify both sides: unfinished on first cleanup,
        # then terminal on a later cleanup without retrying a successful cancel.
        finish_s2 = threading.Event()
        s2_timed_out: list[int] = []
        original_execute = self.harness.gateway.execute

        def gated_execute(batch, index, request):
            result = original_execute(batch, index, request)
            if batch["job"] == "s2" and not finish_s2.wait(fakes.GUARD):
                s2_timed_out.append(index)
            return result
        self.harness.gateway.execute = gated_execute
        self.addCleanup(finish_s2.set)

        def done():
            state = fold(self.harness.journal())
            return ("s2" in state.jobs and state.jobs["s2"].outcome == "accepted"
                    and self.others_done(state, "s2"))
        self.pass_work_deadline_when(done)
        self.assertEqual(self.driver().submit(), 0)
        self.assertEqual(self.driver().cleanup(), 4)
        with open(os.path.join(self.harness.state, "cleanup.json")) as source:
            record = json.load(source)
        self.assertFalse(record["complete"])
        self.assertEqual(record["unfinished_jobs"], ["s2"])
        order = self.harness.gateway.jobs[self.by_job("accepted")["s2"]["batch_id"]]["order_id"]
        self.assertEqual(record["cancelled_orders"], [{"job": "s2", "order_id": order, "result": "cancelled"}])
        self.assertIn(("POST", "/cp/orders/cancel", {"run": "rehearsal-unit", "order_id": order}),
                      self.harness.control.calls)
        self.assertEqual(record["stub"], "expired")
        self.assertEqual(len(record["retained_jobs"]), 8)
        self.assertNotIn("DELETE", {method for method, _ in self.harness.gateway.requests})
        self.assertEqual(admin.status()["expired"], "admin:cleanup")
        self.assertEqual(read_stop(os.path.join(self.harness.state, "stop.json")), "cleanup:cleanup")
        self.assertEqual(self.records("stop"), [])  # the stop file alone stops creates
        self.assertTrue(record["stop_confirmed"])  # dispatch closes after draining
        with self.assertRaises(Refused):
            self.driver().submit()
        # Once the previously cancelled order finishes, a later cleanup rechecks
        # it and completes without issuing a duplicate successful cancellation.
        finish_s2.set()
        self.wait_for(self.harness.gateway.finished)
        self.assertEqual(s2_timed_out, [])
        self.assertEqual(self.driver().cleanup(), 0)
        with open(os.path.join(self.harness.state, "cleanup.json")) as source:
            after = json.load(source)
        self.assertTrue(after["complete"])
        self.assertEqual(after["unfinished_jobs"], [])
        self.assertEqual(after["cancelled_orders"], [])
        self.assertEqual([c for c in self.harness.control.calls if c[1] == "/cp/orders/cancel"],
                         [("POST", "/cp/orders/cancel", {"run": "rehearsal-unit", "order_id": order})])


class CrashThenResolveTests(DriverCase):
    def test_resolve_after_a_crash_settles_the_creates_left_in_flight(self):
        gateway = self.harness.gateway
        gateway.hold_after = 3
        process = subprocess.Popen(
            [sys.executable, "-c", RESTARTED_DRIVER, HERE, self.harness.manifest_path, str(fakes.FACTOR),
             repr(self.harness.origin), repr(self.harness.clock.started), "s6"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            self.wait_for(lambda: process.poll() is not None
                          or (len(gateway.jobs) == 5 and len(self.by_job("accepted")) >= 3))
            self.assertIsNone(process.poll())
        finally:
            process.terminate()
            process.communicate(timeout=fakes.GUARD)
        gateway.hold_after = None
        gateway.release.set()
        self.wait_for(gateway.finished)
        first = self.harness.journal()
        in_flight = {r["job"] for r in first if r["k"] == "intent"} - {
            r["job"] for r in first if r["k"] in ("accepted", "refused", "ambiguous")}
        self.assertGreaterEqual(len(in_flight), 2)
        self.assertEqual(self.driver().resolve(), 0, self.out.getvalue())
        self.assertGreaterEqual(self.records("open")[1]["t"], first[-1]["t"])
        self.assertEqual(self.records("foreign"), [])
        self.assertEqual(self.records("stop"), [])
        self.assertEqual({job for job, r in self.by_job("ambiguous").items() if r["why"] == "restart"}, in_flight)
        for job in in_flight:
            self.assertEqual(self.by_job("resolved")[job]["outcome"], "created")
            self.assertIsNone(self.by_job("terminal")[job]["verdict"]["refusal"])
        self.assertEqual(self.driver().drain(), 0)  # the accepted jobs are polled to their end
        report = self.driver().report()
        self.assertTrue(report["accounting"]["complete"], report["accounting"]["why_incomplete"])
        self.assert_exact(report)


class CandidateTests(DriverCase):
    def journal_ambiguous_pool_create(self, job: str, batch_id: str, clock=None):
        driver = self.driver(clock)
        driver.open()
        driver.journal.append({"k": "start", "epoch": driver.clock.now()})
        driver.journal.append({"k": "intent", "job": job, "kind": "pool", "phase": "plateau", "case": None,
                               "items": 2, "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
        driver.journal.append({"k": "ambiguous", "job": job, "why": "http_503", "http": 503, "candidate": batch_id})
        return driver

    def test_a_failed_read_of_a_named_batch_settles_nothing(self):
        gateway = self.harness.gateway
        original = gateway.serve_batch

        def serve(handler, batch):
            if batch["job"] == "s2":  # every read of it ends the connection
                handler.close_connection = True
                handler.connection.shutdown(socket.SHUT_RDWR)
                return
            original(handler, batch)
        gateway.serve_batch = serve
        self.harness.control.register = lambda batch_id: None  # and no receipt either
        batch = gateway.make(json.loads(self.harness.manifest.body("plateau", "pool", "s2", 2)), "s2", True)
        clock = fakes.FixedClock(int(self.harness.clock.now()))
        driver = self.journal_ambiguous_pool_create("s2", batch["id"], clock)
        try:
            driver.resolve_once()
            clock.moment += 30
            driver.resolve_once()
        finally:
            driver.journal.close()
            self.wait_for(gateway.finished)
        outcomes = {r["outcome"] for r in self.records("resolved") if r["job"] == "s2"}
        self.assertNotIn("not_created", outcomes)
        self.assertLessEqual(outcomes, {"created_unidentified"})  # the stub saw its items; nothing more
        self.assertEqual(self.records("absent"), [])

    def test_a_named_batch_read_once_in_vain_is_still_the_create_s_when_the_receipts_list_it(self):
        gateway = self.harness.gateway
        gateway.plan["s2"] = "unconfirmed"
        gateway.ends["s2"] = "expired"  # abandoned: it ends with no result to name its create
        self.wait_before_serving("s2")
        original, failed = gateway.serve_batch, []

        def serve(handler, batch):
            if batch["job"] == "s2" and not failed:
                failed.append(batch["id"])
                return handler.reply(503, {"error": {"code": "unavailable"}})
            original(handler, batch)
        gateway.serve_batch = serve
        self.assertEqual(self.driver().submit(), 0)
        self.assertEqual(self.records("foreign"), [])
        resolved = self.by_job("resolved")["s2"]
        self.assertEqual((resolved["outcome"], resolved["evidence"], resolved["batch_id"]),
                         ("created", "control_plane_receipt_and_answer", failed[0]))
        verdict = self.by_job("terminal")["s2"]["verdict"]
        self.assertEqual((verdict["status"], verdict["refusal"], verdict["items_missing"]), ("expired", None, 2))
        report = self.driver().report()
        self.assertTrue(report["accounting"]["complete"], report["accounting"]["why_incomplete"])

    def test_a_named_batch_read_incompletely_is_not_settled_by_that_read(self):
        self.harness.gateway.plan["s2"] = "unconfirmed"
        self.harness.gateway.faults["s2"] = "truncate_once"  # the first read of its results breaks off
        self.wait_before_serving("s2")
        self.assertEqual(self.driver().submit(), 0)
        resolved = self.by_job("resolved")["s2"]
        self.assertEqual((resolved["outcome"], resolved["evidence"]), ("created", "control_plane_receipt_and_answer"))
        self.assertIsNone(self.by_job("terminal")["s2"]["verdict"]["refusal"])

    def test_a_named_batch_with_refused_results_is_the_create_s_and_stops_the_run(self):
        self.harness.gateway.plan["s2"] = "unconfirmed"
        self.harness.gateway.faults["s2"] = "alter"
        self.wait_before_serving("s2")
        self.driver().submit()
        self.assertEqual(self.by_job("resolved")["s2"]["outcome"], "created")
        self.assertEqual(self.by_job("terminal")["s2"]["verdict"]["refusal"], "content")
        self.assertEqual(self.records("stop")[0]["why"], "verifier:content")
        self.assertEqual(self.records("foreign"), [])

    def test_one_empty_read_is_not_enough_to_say_not_created(self):
        missing = "batch_pool_" + "9" * 32
        start = float(int(self.harness.clock.now()))
        interval = self.harness.manifest["polling"]["interval_seconds"]
        clock = fakes.FixedClock(start)
        driver = self.journal_ambiguous_pool_create("s2", missing, clock)
        try:
            driver.resolve_once()
            driver.resolve_once()  # clock not moved
            self.assertNotIn("s2", self.by_job("resolved"))
            clock.moment = start + interval - 0.001  # just under a poll interval later
            driver.resolve_once()
            self.assertNotIn("s2", self.by_job("resolved"))
            self.harness.control.batches.append({"batch_id": missing, "kind": "pool"})
            clock.moment = start + interval  # at the poll interval
            driver.resolve_once()  # the receipts list it: still not settled
            self.assertNotIn("s2", self.by_job("resolved"))
            self.harness.control.batches.clear()
            driver.resolve_once()
        finally:
            driver.journal.close()
        self.assertEqual(self.by_job("resolved")["s2"]["outcome"], "not_created")
        self.assertEqual(len(self.records("absent")), 1)


class AttributionTests(DriverCase):
    def test_a_create_that_made_two_batches_is_settled_once_and_the_second_is_foreign(self):
        """One ambiguous Pool create made two batches: X, which its answer
        named, and Y. The first read of X fails, and the receipts list Y
        before X: Y settles the create, so X is a second batch for it."""
        gateway = self.harness.gateway
        self.harness.control.register = lambda batch_id: None  # the receipts are set below
        document = json.loads(self.harness.manifest.body("plateau", "pool", "s2", 2))
        named, other = gateway.make(document, "s2", True), gateway.make(document, "s2", True)
        self.wait_for(gateway.finished)
        serve, failed = gateway.serve_batch, []

        def serve_once_in_vain(handler, batch):
            if batch["id"] == named["id"] and not failed:
                failed.append(batch["id"])
                return handler.reply(503, {"error": {"code": "unavailable"}})
            return serve(handler, batch)
        gateway.serve_batch = serve_once_in_vain
        self.harness.control.batches[:] = [{"batch_id": other["id"], "kind": "pool"},
                                           {"batch_id": named["id"], "kind": "pool"}]
        driver = self.driver()
        driver.open()
        try:
            driver.journal.append({"k": "start", "epoch": self.harness.clock.now()})
            driver.journal.append({"k": "intent", "job": "s2", "kind": "pool", "phase": "plateau", "case": None,
                                   "items": 2, "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
            driver.journal.append({"k": "ambiguous", "job": "s2", "why": "http_503", "http": 503,
                                   "candidate": named["id"]})
            driver.resolve_once()
        finally:
            driver.journal.close()
        self.assertEqual(failed, [named["id"]])
        (resolved,) = self.records("resolved")
        self.assertEqual((resolved["job"], resolved["batch_id"], resolved["evidence"]),
                         ("s2", other["id"], "control_plane_receipt"))
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["job"], foreign["refusal"]),
                         (named["id"], "s2", "second_batch_for_one_job"))
        self.assertEqual([r["why"] for r in self.records("stop")], ["foreign_batch"])

    def test_a_job_made_by_a_create_the_journal_says_was_refused_is_an_anomaly_not_foreign(self):
        gateway = self.harness.gateway
        gateway.plan["s3"] = "made_then_400"
        gateway.plan["s1"] = "hold"  # an ambiguous create, so the receipts are read
        original_make = gateway.make

        def make_and_finish_s3(document, job, pool):
            batch = original_make(document, job, pool)
            if job == "s3":
                self.wait_for(lambda: gateway.job_finished("s3"))
            return batch
        gateway.make = make_and_finish_s3
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: "s1" in self.by_job("ambiguous") and gateway.has_job("s1"))
        gateway.release.set()
        self.join(thread)
        self.assertEqual(self.records("foreign"), [])
        resolved = self.by_job("resolved")["s3"]
        self.assertEqual((resolved["outcome"], resolved["anomaly"]), ("created", "refused"))
        self.assertIsNone(self.by_job("terminal")["s3"]["verdict"]["refusal"])
        self.assertEqual(self.records("stop")[0]["why"], "anomalous_create")
        report = self.driver().report()
        self.assertFalse(report["accounting"]["complete"])
        self.assertEqual(report["accounting"]["anomalies"], ["s3"])
        self.assertEqual(self.driver().resolve(), 4)

    def test_a_resultless_batch_when_no_create_is_ambiguous_is_foreign(self):
        self.assertEqual(self.driver().submit(), 0)
        self.harness.gateway.ends["s901"] = "expired"
        stray = self.harness.gateway.make(json.loads(self.harness.manifest.body("plateau", "managed", "s901", 2)),
                                          "s901", False)
        self.wait_for(self.harness.gateway.finished)
        self.assertEqual(self.driver().resolve(), 4)
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["refusal"]), (stray["id"], "no_ambiguous_create_of_its_kind"))

    def test_a_second_batch_for_a_job_that_has_one_is_foreign(self):
        self.assertEqual(self.driver().submit(), 0)
        second = self.harness.gateway.make(json.loads(self.harness.manifest.body("plateau", "managed", "s1", 2)),
                                           "s1", False)
        self.wait_for(self.harness.gateway.finished)
        self.assertEqual(self.driver().resolve(), 4)
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["job"], foreign["refusal"]),
                         (second["id"], "s1", "second_batch_for_one_job"))
        self.assertNotEqual(self.by_job("accepted")["s1"]["batch_id"], second["id"])

    def test_a_batch_listed_twice_settles_its_create_once(self):
        gateway = self.harness.gateway
        driver = self.driver()
        driver.open()
        try:
            driver.journal.append({"k": "start", "epoch": self.harness.clock.now()})
            driver.journal.append({"k": "intent", "job": "s3", "kind": "managed", "phase": "plateau", "case": None,
                                   "items": 2, "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
            driver.journal.append({"k": "ambiguous", "job": "s3", "why": "TimeoutError", "http": None,
                                   "candidate": None})
            batch = gateway.make(json.loads(self.harness.manifest.body("plateau", "managed", "s3", 2)), "s3", False)
            self.wait_for(gateway.finished)
            entry = {"batch_id": batch["id"], "kind": "managed"}
            driver._resolve_receipts({"batches": [entry, dict(entry)]})
        finally:
            driver.journal.close()
        self.assertEqual(self.records("foreign"), [])
        self.assertEqual([r["job"] for r in self.records("resolved")], ["s3"])
        self.harness.control.batches[:] = [entry, dict(entry)]
        with self.assertRaises(AnswerError) as caught:
            Driver(self.harness.manifest, self.harness.clock, self.out).control.receipts()
        self.assertIn("twice", str(caught.exception))

    def test_a_batch_no_ambiguous_create_could_have_made_is_foreign(self):
        self.assertEqual(self.driver().submit(), 0)
        batch = self.harness.gateway.make(json.loads(self.harness.manifest.body("plateau", "managed", "s999", 2)),
                                          "s999", False)
        self.wait_for(self.harness.gateway.finished)
        self.assertEqual(self.driver().resolve(), 4)
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["refusal"]), (batch["id"], "unknown_item"))


class UnattributedTests(DriverCase):
    def test_a_batch_that_ended_with_no_result_is_unattributed_until_it_can_be_named(self):
        gateway = self.harness.gateway
        gateway.plan["s3"] = "hold"
        gateway.ends["s3"] = "failed"  # no result will ever name its create
        submitter = self.driver()
        passes_after = [0]
        real_resolve = submitter.resolve_once

        def counted():
            seen = bool(submitter.state.unattributed)
            answer = real_resolve()
            if seen:
                passes_after[0] += 1
            return answer
        submitter.resolve_once = counted
        thread, result = self.in_thread(submitter.submit)
        self.wait_for(lambda: "s3" in self.by_job("ambiguous") and gateway.has_job("s3"))
        gateway.release.set()
        self.wait_for(lambda: self.records("unattributed"))
        driver = self.driver()
        self.assertEqual(self.records("foreign"), [])
        (record,) = self.records("unattributed")
        made = {batch["job"]: batch_id for batch_id, batch in gateway.jobs.items()}
        self.assertEqual((record["batch_id"], record["status"]), (made["s3"], "failed"))

        def done():
            state = fold(self.harness.journal())
            return passes_after[0] >= 1 and self.others_done(state, "s3")
        self.pass_work_deadline_when(done)
        self.join(thread)
        self.assertEqual(len(self.records("unattributed")), 1)  # recorded once, read again each pass
        self.assertEqual(driver.resolve(), 4)
        self.assertIn(f"{made['s3']} unattributed (failed)", self.out.getvalue())
        report = self.driver().report()
        self.assertEqual(report["accounting"]["unattributed_batches"], [made["s3"]])
        self.assertFalse(report["accounting"]["complete"])


class ForeignCandidateTests(DriverCase):
    def _s2_foreign_driver(self) -> Driver:
        driver = self.driver()
        passes = self.count_passes_after(
            driver,
            lambda state: "s2" in state.jobs and bool(state.jobs["s2"].candidate)
            and state.jobs["s2"].candidate in state.foreign)

        def done() -> bool:
            state = fold(self.harness.journal())
            return (passes[0] >= 1 and bool(state.foreign) and state.stop is not None
                    and "s2" in state.jobs and state.jobs["s2"].resolution == "created_unidentified"
                    and self.others_done(state, "s2"))
        self.pass_work_deadline_when(done)
        return driver

    def test_a_named_batch_that_answers_as_another_batch_is_foreign(self):
        self.harness.gateway.plan["s2"] = "unconfirmed"
        self.harness.gateway.faults["s2"] = "renamed"  # a read of it answers under another batch's id
        self.assertEqual(self._s2_foreign_driver().submit(), 3)
        self.wait_for(self.harness.gateway.finished)
        made = {batch["job"]: batch_id for batch_id, batch in self.harness.gateway.jobs.items()}
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["refusal"]), (made["s2"], "batch_id"))
        self.assertEqual([r["outcome"] for r in self.records("resolved") if r["job"] == "s2"],
                         ["created_unidentified"])  # the stub saw its items; the named batch is not its
        self.assertEqual(self.records("stop")[0]["why"], "foreign_batch")

    def test_a_named_batch_whose_results_name_another_job_is_foreign(self):
        self.harness.gateway.plan["s2"] = "unconfirmed"
        self.harness.gateway.faults["s2"] = "foreign_marker"
        self.wait_before_serving("s2")
        self.assertEqual(self._s2_foreign_driver().submit(), 3)
        made = {batch["job"]: batch_id for batch_id, batch in self.harness.gateway.jobs.items()}
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["refusal"]), (made["s2"], "unknown_item"))
        # The create stays unresolved: the stub saw its items, but the batch its answer named is not its.
        self.assertEqual([r["outcome"] for r in self.records("resolved") if r["job"] == "s2"],
                         ["created_unidentified"])
        self.assertEqual(self.records("stop")[0]["why"], "foreign_batch")


class ExpiredWithoutResultsTests(DriverCase):
    def test_an_expired_batch_with_no_results_of_an_ambiguous_pool_create_is_unattributed(self):
        gateway = self.harness.gateway
        gateway.plan["s2"] = "hold"  # Pool: made, answered after the create timeout, no batch named
        gateway.ends["s2"] = "expired"  # unfilled: the gateway streams "results":[] for it
        driver = self.driver()
        s2_id: list[str] = []
        passes = self.count_passes_after(driver, lambda state: bool(s2_id) and s2_id[0] in state.unattributed)
        thread, result = self.in_thread(driver.submit)
        self.wait_for(lambda: "s2" in self.by_job("ambiguous") and gateway.has_job("s2"))
        with gateway.lock:
            s2_id.append(next(batch_id for batch_id, batch in gateway.jobs.items() if batch["job"] == "s2"))
        gateway.release.set()

        def done():
            state = fold(self.harness.journal())
            return passes[0] >= 1 and s2_id[0] in state.unattributed and self.others_done(state, "s2")
        self.pass_work_deadline_when(done)
        self.join(thread)
        self.assertEqual(self.records("foreign"), [])
        self.assertEqual(self.records("stop"), [])
        (record,) = self.records("unattributed")
        made = {batch["job"]: batch_id for batch_id, batch in gateway.jobs.items()}
        self.assertEqual((record["batch_id"], record["kind"], record["status"]), (made["s2"], "pool", "expired"))

    def test_a_resultless_batch_of_a_kind_no_ambiguous_create_has_is_foreign(self):
        gateway = self.harness.gateway
        gateway.plan["s1"] = "drop_before"  # an ambiguous managed create that made nothing
        gateway.ends["s900"] = "expired"
        stray = gateway.make(json.loads(self.harness.manifest.body("plateau", "pool", "s900", 2)), "s900", True)
        self.wait_for(gateway.finished)

        driver = self.driver()
        passes = self.count_passes_after(driver, lambda state: stray["id"] in state.foreign)

        def done():
            state = fold(self.harness.journal())
            return (passes[0] >= 1 and stray["id"] in state.foreign and state.stop is not None
                    and self.others_done(state, "s1"))
        self.pass_work_deadline_when(done)
        self.assertEqual(driver.submit(), 3)  # a foreign batch stops the run
        self.assertEqual(self.records("stop")[0]["why"], "foreign_batch")
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["refusal"]), (stray["id"], "no_ambiguous_create_of_its_kind"))
        self.assertEqual(self.records("unattributed"), [])


class CleanupForeignTests(DriverCase):
    def test_cleanup_lists_foreign_and_unattributed_batches_and_is_not_complete(self):
        self.assertEqual(self.driver().submit(), 0)
        batch = self.harness.gateway.make(json.loads(self.harness.manifest.body("plateau", "managed", "s999", 2)),
                                          "s999", False)
        self.wait_for(self.harness.gateway.finished)
        self.assertEqual(self.driver().cleanup(), 4)
        with open(os.path.join(self.harness.state, "cleanup.json")) as source:
            record = json.load(source)
        self.assertFalse(record["complete"])
        self.assertEqual((record["foreign_batches"], record["unattributed_batches"], record["anomalies"]),
                         ([batch["id"]], [], []))


class LedgerCopyTests(DriverCase):
    def post(self, item: int):
        text = fixtures.item_text("rehearsal-unit", "plateau", "managed", "s1", item, 96)
        connection = http.client.HTTPConnection("127.0.0.1", self.harness.ports[0], timeout=fakes.GUARD)
        connection.request("POST", PROVIDER_PATH, json.dumps({"model": "stand-in-wire-1", "messages": [
            {"role": "user", "content": text}], "max_tokens": 8}).encode(),
            {"Authorization": "Bearer " + self.harness.provider_key})
        connection.getresponse().read()
        connection.close()

    def test_two_syncing_processes_keep_the_copy_a_byte_copy(self):
        self.post(0)
        first = self.driver()
        first.sync_ledger()
        self.post(1)
        self.post(2)
        self.driver().sync_ledger()
        first.sync_ledger()
        with open(os.path.join(self.harness.state, "stub-ledger.jsonl"), "ab") as copy:
            copy.write(b'{"k":"arrive","seq":')  # a syncer that died mid-write
        self.harness.ledger()
        self.driver().sync_ledger()
        with open(self.harness.document["stub"]["ledger_file"], "rb") as stub, \
                open(os.path.join(self.harness.state, "stub-ledger.jsonl"), "rb") as copy:
            self.assertEqual(stub.read(), copy.read())
        self.assertEqual(self.driver().report()["stub"]["requests"], 3)
        self.assertEqual(set(first._ledger_jobs), {"s1"})


class ReportTests(DriverCase):
    def test_the_report_counts_each_ledger_line_once(self):
        self.assertEqual(self.driver().submit(), 0)
        before = self.driver().report()
        copy = os.path.join(self.harness.state, "stub-ledger.jsonl")
        with open(copy, "rb") as source:
            lines = source.readlines()
        with open(copy, "ab") as target:  # as a copy two syncers wrote before they shared a lock
            target.writelines(lines[len(lines) // 2:])
        after = self.driver().report()
        self.assertEqual(after["stub"], before["stub"])
        self.assertEqual(after["minutes"], before["minutes"])
        self.assertEqual(after["latency"]["provider_response_ms"], before["latency"]["provider_response_ms"])


class CaseBoundTests(DriverCase):
    @staticmethod
    def change(document):
        document["limits"]["max_outstanding_jobs"] = 2

    def test_a_barrier_is_armed_only_for_a_case_job_the_bounds_let_through(self):
        driver = self.driver()
        driver.open()
        driver.journal.append({"k": "start", "epoch": self.harness.clock.now()})
        for job in ("s1", "s2"):  # two jobs outstanding: the bound is full
            driver.journal.append({"k": "intent", "job": job, "kind": "managed", "phase": "plateau", "case": None,
                                   "items": 2, "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
            driver.journal.append({"k": "accepted", "job": job, "batch_id": "batch_" + job[1] * 32,
                                   "order_id": None, "status": "in_progress", "http": 202, "took": 0.1})
        driver.journal.close()
        with self.assertRaises(Refused) as caught:
            self.driver().case("stop", ["managed"], {"name": "hold-c1", "pass_first": 1,
                                                     "max_hold": fakes.MAX_BARRIER_SECONDS, "max_held": 4})
        self.assertIn("outstanding bound", str(caught.exception))
        self.assertEqual(self.driver().admin.status()["barriers"], [])
        self.assertEqual(self.harness.gateway.creates, [])


SLOW_SYNCER = """
import sys
sys.path.insert(0, sys.argv[1])
from batchload.driver import Driver
from batchload.manifest import Manifest
driver = Driver(Manifest.load(sys.argv[2]))
page = driver.admin.ledger_page
def slow(offset, limit):
    open(sys.argv[3], "w").close()  # the copy is locked and its length read
    sys.stdin.read(1)  # wait until the parent releases the lock holder
    return page(offset, limit)
driver.admin.ledger_page = slow
driver.sync_ledger()
"""


class CopyLockTests(DriverCase):
    def test_a_second_process_waits_while_the_first_syncs_the_copy(self):
        LedgerCopyTests.post(self, 0)
        ready = os.path.join(self.harness.directory, "syncing")
        copy_path = os.path.join(self.harness.state, "stub-ledger.jsonl")
        real_flock = fcntl.flock
        waiting = threading.Event()
        events: list[str] = []

        def watched_flock(descriptor, operation):
            try:
                is_copy = os.fstat(descriptor).st_ino == os.stat(copy_path).st_ino
            except OSError:
                is_copy = False
            if is_copy and operation == fcntl.LOCK_EX:
                waiting.set()
            result = real_flock(descriptor, operation)
            if is_copy and operation == fcntl.LOCK_EX:
                events.append("parent_locked")
            return result

        process = subprocess.Popen([sys.executable, "-c", SLOW_SYNCER, HERE, self.harness.manifest_path, ready],
                                   stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            self.wait_for(lambda: process.poll() is not None or os.path.exists(ready))
            self.assertIsNone(process.poll())
            LedgerCopyTests.post(self, 1)
            with open(copy_path, "rb") as probe:
                with self.assertRaises(BlockingIOError):
                    real_flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            with mock.patch("batchload.driver.fcntl.flock", watched_flock):
                thread, _ = self.in_thread(self.driver().sync_ledger)  # joining it raises a failed copy
                self.wait_for(lambda: waiting.is_set() or not thread.is_alive())
                self.assertTrue(waiting.is_set())
                self.assertEqual(events, [])
                self.assertIsNone(process.poll())
                events.append("releasing_child")
                process.stdin.close()
                process.stdin = None
                self.join(thread)
        finally:
            if process.stdin is not None:
                process.stdin.close()
                process.stdin = None
            _, errors = process.communicate(timeout=fakes.GUARD)
        self.assertEqual(process.returncode, 0, errors)
        self.assertEqual(events, ["releasing_child", "parent_locked"])
        self.harness.ledger()
        self.driver().sync_ledger()
        with open(self.harness.document["stub"]["ledger_file"], "rb") as stub, \
                open(os.path.join(self.harness.state, "stub-ledger.jsonl"), "rb") as copy:
            self.assertEqual(stub.read(), copy.read())


class CrossingLimitTests(DriverCase):
    change = staticmethod(lambda document: document["limits"].update(max_accepted_items=18))

    def test_a_create_that_would_cross_the_item_maximum_is_refused(self):
        self.assertEqual(self.driver().submit(), 0)  # 16 charged
        with self.assertRaises(Refused) as caught:
            self.driver().case("rewrite", ["managed"])  # 3 more would be 19
        self.assertIn("max_accepted_items", str(caught.exception))
        self.assertEqual(self.records("intent")[-1]["job"], "s8")


class MoreLimitTests(DriverCase):
    def test_the_submit_deadline_stops_submission(self):
        deadline = self.harness.manifest["run"]["submit_deadline"]
        clock = fakes.FixedClock(deadline - 1)
        driver = Driver(self.harness.manifest, clock, self.out)
        driver.open()
        try:
            self.assertIsNone(driver.limit_reason(1))
            clock.moment = deadline
            self.assertEqual(driver.limit_reason(1), "submit_deadline")
        finally:
            driver.journal.close()
        with self.assertRaises(Refused) as caught:
            Driver(self.harness.manifest, clock, self.out).submit()
        self.assertIn("submit_deadline", str(caught.exception))

    def test_a_recorded_stop_holds_without_the_stop_file(self):
        driver = self.driver()
        driver.open()
        driver.journal.append({"k": "stop", "why": "controller:threshold:store_operations", "source": "driver"})
        driver.journal.close()
        self.assertFalse(os.path.exists(os.path.join(self.harness.state, "stop.json")))
        with self.assertRaises(Refused) as caught:
            self.driver().submit()
        self.assertIn("controller:threshold:store_operations", str(caught.exception))
        self.assertEqual(self.harness.gateway.creates, [])

    def test_a_408_answer_is_ambiguous_not_refused(self):
        self.harness.gateway.plan["s1"] = "answer_408"  # the job was made behind the 408
        self.assertEqual(self.driver().submit(), 0)
        self.assertEqual(self.by_job("ambiguous")["s1"]["why"], "http_408")
        self.assertNotIn("s1", self.by_job("refused"))
        self.assertEqual(self.by_job("resolved")["s1"]["outcome"], "created")

    def test_slots_due_while_the_driver_was_away_are_missed_not_sent(self):
        driver = self.driver()
        driver.open()
        driver.journal.append({"k": "start", "epoch": self.harness.clock.now() - 90})
        driver.journal.close()
        self.assertEqual(self.driver().submit(), 0)
        due_before = {slot.job for slot in self.harness.manifest.slots if slot.offset < 90}
        missed = self.by_job("missed")
        self.assertEqual(due_before & set(missed), due_before)
        self.assertEqual({missed[job]["why"] for job in due_before}, {"driver_absent"})
        self.assertFalse(set(self.harness.gateway.creates) & due_before)


class BytesBoundTests(DriverCase):
    @staticmethod
    def change(document):
        from batchload.manifest import Manifest
        manifest = Manifest(json.dumps(document).encode())
        sizes = [len(manifest.body(slot.phase, slot.kind, slot.job, slot.items)) for slot in manifest.slots[:2]]
        document["limits"]["max_outstanding_bytes"] = sum(sizes)  # room for s1 and s2 only

    def test_the_outstanding_bytes_bound_records_missed_arrivals(self):
        admin = self.driver().admin
        admin.arm("hold-s1", "s1", 0, fakes.MAX_BARRIER_SECONDS, 8)
        admin.arm("hold-s2", "s2", 0, fakes.MAX_BARRIER_SECONDS, 8)
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: any(r["k"] == "schedule_end" for r in self.harness.journal()))
        admin.release("hold-s1")
        admin.release("hold-s2")
        self.join(thread)
        self.assertEqual(result["value"], 0)
        missed = self.by_job("missed")
        self.assertEqual(set(missed), {f"s{n}" for n in range(3, 9)})
        self.assertEqual({record["why"] for record in missed.values()}, {"outstanding_bytes"})
        self.assertEqual([r["job"] for r in self.records("intent")], ["s1", "s2"])
        self.assertEqual(sorted(self.harness.gateway.creates), ["s1", "s2"])


class InflightBoundTests(DriverCase):
    @staticmethod
    def change(document):
        document["limits"]["max_inflight_calls"] = 3  # two for polls, one for creates
        document["limits"]["max_ambiguous_creates"] = 8

    def test_creates_beyond_the_calls_in_flight_are_missed_not_queued(self):
        self.harness.gateway.hold_after = 0  # held until the schedule finishes; does not get the short timeout
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: any(r["k"] == "schedule_end" for r in self.harness.journal()))
        self.assertEqual(self.records("accepted"), [])
        self.assertEqual(self.records("ambiguous"), [])
        self.assertEqual(self.records("refused"), [])
        self.harness.gateway.release.set()
        self.join(thread)
        self.assertEqual(result["value"], 0)
        missed = self.by_job("missed")
        self.assertEqual(set(missed), {f"s{n}" for n in range(2, 9)})
        self.assertEqual({record["why"] for record in missed.values()}, {"inflight_calls"})
        sent = self.records("intent")
        self.assertEqual([record["job"] for record in sent], ["s1"])
        self.assertEqual(self.harness.gateway.creates, ["s1"])
        journal = self.harness.journal()
        end_index = next(idx for idx, record in enumerate(journal) if record["k"] == "schedule_end")
        accepted_index = next(idx for idx, record in enumerate(journal) if record["k"] == "accepted")
        self.assertLess(end_index, accepted_index)


class DurabilityTests(DriverCase):
    def test_each_intent_is_on_disk_before_its_create_reaches_the_gateway(self):
        """Watches os.fsync itself: when the gateway receives a create, an
        fsync of the journal that began after the intent was written has
        finished."""
        journal_path = os.path.join(self.harness.state, "journal.jsonl")
        synced, lock, fsync = {"bytes": 0}, threading.Lock(), os.fsync

        def watched(descriptor):
            size = os.fstat(descriptor).st_size  # what this fsync covers: written before it began
            fsync(descriptor)
            try:
                ours = os.fstat(descriptor).st_ino == os.stat(journal_path).st_ino
            except OSError:
                ours = False
            if ours:
                with lock:
                    synced["bytes"] = max(synced["bytes"], size)
        checked, late = [], []
        handle = self.harness.gateway.handle_create

        def arrive(handler, document, job, behavior):
            with lock:
                covered = synced["bytes"]
            offset, end = 0, None
            with open(journal_path, "rb") as source:
                for line in source:
                    offset += len(line)
                    if json.loads(line).get("k") == "intent" and json.loads(line)["job"] == job:
                        end = offset
            checked.append(job)
            if end is None or end > covered:
                late.append((job, end, covered))
            return handle(handler, document, job, behavior)
        self.harness.gateway.handle_create = arrive
        with mock.patch("os.fsync", watched):
            self.assertEqual(self.driver().submit(), 0)
        self.assertEqual([r["job"] for r in self.records("intent")], [f"s{n}" for n in range(1, 9)])
        self.assertEqual(sorted(checked), [f"s{n}" for n in range(1, 9)])
        self.assertEqual(late, [])


class FreeCalls:
    """So many free calls, none of which ever ends. A create that waits for
    one fails at once."""

    def __init__(self, free: int):
        self.free = free

    def acquire(self, blocking=True, timeout=None) -> bool:
        if self.free > 0:
            self.free -= 1
            return True
        if blocking:
            raise AssertionError("a create waited for a free call")
        return False


class LatenessTests(DriverCase):
    def scheduled(self, free_calls: int) -> tuple[list, dict]:
        """Runs submit, without its calls, polls and drain, on a clock that only
        its own waits move. Returns what it sent, with the time, and its
        journal's records of each job."""
        clock = fakes.FixedClock(self.harness.clock.now())
        driver = Driver(self.harness.manifest, clock, self.out)
        sent = []
        self.epoch = clock.now()

        def pool(max_workers, thread_name_prefix):
            if thread_name_prefix == "create":
                driver._create_slots = FreeCalls(free_calls)
            return mock.Mock(submit=lambda _call, job, _kind, _body: sent.append((job, clock.now())))
        driver._poll_loop = lambda: None
        driver._drain = lambda: "drained"
        with mock.patch("batchload.driver.ThreadPoolExecutor", pool):
            self.assertEqual(driver.submit(), 0)
        self.assertEqual([record["epoch"] for record in self.records("start")], [self.epoch])
        return sent, {kind: self.by_job(kind) for kind in ("intent", "missed")}

    def test_each_create_is_sent_at_its_time(self):
        slots = self.harness.manifest.slots
        sent, records = self.scheduled(len(slots))
        self.assertEqual([job for job, _ in sent], [slot.job for slot in slots])
        self.assertEqual(records["missed"], {})
        for slot, (job, at) in zip(slots, sent):
            with self.subTest(job=job):
                self.assertAlmostEqual(at, self.epoch + slot.offset, places=3)
                self.assertAlmostEqual(records["intent"][job]["due"], self.epoch + slot.offset, places=3)
                self.assertAlmostEqual(records["intent"][job]["late"], 0.0, places=3)

    def test_a_create_without_a_free_call_is_missed_at_its_time(self):
        first, *others = self.harness.manifest.slots
        sent, records = self.scheduled(1)
        self.assertEqual([job for job, _ in sent], [first.job])
        self.assertAlmostEqual(records["intent"][first.job]["late"], 0.0, places=3)
        self.assertEqual(list(records["missed"]), [slot.job for slot in others])
        for slot in others:
            with self.subTest(job=slot.job):
                missed = records["missed"][slot.job]
                self.assertEqual(missed["why"], "inflight_calls")
                self.assertAlmostEqual(missed["t"], self.epoch + slot.offset, places=3)

    def test_the_last_create_is_reconciled_at_once(self):
        """On a clock that only the driver's own waits move: a create still under
        way when the last one is sent, and then uncertain, is looked up at once
        and again after the poll interval, and the run ends one wait later."""
        *others, last = self.harness.manifest.slots
        missing = "batch_pool_" + "0" * 32
        under_way = []

        class Clock(fakes.FixedClock):
            def sleep(self, seconds: float):
                super().sleep(seconds)
                if self.now() > epoch + last.offset + 60:
                    raise AssertionError(f"the run should have ended by now: {lookups}")
                if under_way:
                    driver.journal.append({"k": "ambiguous", "job": under_way.pop(), "why": "http_503", "http": 503,
                                           "candidate": missing, "took": 0.0})

        clock = Clock(self.harness.clock.now())
        driver, epoch = Driver(self.harness.manifest, clock, self.out), clock.now()
        real_read, lookups = driver.read, []

        def read(batch_id, expected):
            lookups.append(batch_id)
            return real_read(batch_id, expected)
        driver.read = read
        free = iter([False] * len(others) + [True])  # all but the last are missed

        def pool(max_workers, thread_name_prefix):
            if thread_name_prefix == "create":
                driver._create_slots = mock.Mock(acquire=lambda blocking: next(free))
            return mock.Mock(submit=lambda _call, job, _kind, _body: under_way.append(job))
        driver._poll_loop = lambda: None
        with mock.patch("batchload.driver.ThreadPoolExecutor", pool):
            self.assertEqual(driver.submit(), 0)
        self.assertEqual((last.kind, list(self.by_job("intent"))), ("pool", [last.job]))
        self.assertEqual(lookups, [missing, missing])
        (absent,), (resolved,) = self.records("absent"), self.records("resolved")
        self.assertEqual((absent["job"], absent["batch_id"]), (last.job, missing))
        self.assertEqual((resolved["job"], resolved["outcome"]), (last.job, "not_created"))
        sent = epoch + last.offset
        self.assertAlmostEqual(absent["t"], sent + 1, places=3)
        self.assertAlmostEqual(resolved["t"], sent + 7, places=3)
        self.assertAlmostEqual(clock.now(), sent + 8, places=3)

    def test_late_dispatches_are_counted_by_minute(self):
        driver = self.driver()
        dispatch = driver._dispatch

        def late(*args):
            due = args[6]
            self.harness.clock.pass_when(lambda: True, max(self.harness.clock.now(), due) + 1.6)
            self.harness.clock.now()
            return dispatch(*args)
        driver._dispatch = late
        self.assertEqual(driver.submit(), 0)
        report = self.driver().report()
        cells = [row[kind] for row in report["minutes"] for kind in ("managed", "pool")]
        self.assertEqual(sum(cell["late_creates"] for cell in cells), 8)
        # Only minutes with scheduled creates have a lateness; a minute that
        # holds completions alone, as a slow gateway's can, has none.
        scheduled = [cell for cell in cells if cell["scheduled"]]
        self.assertEqual(len(scheduled), 4)
        self.assertGreaterEqual(min(cell["late_max_ms"] for cell in scheduled), 1500)
        self.assertEqual(report["latency"]["dispatch_late_ms"]["n"], 8)

    def test_dispatch_lateness_is_recorded_in_seconds_and_reported_in_milliseconds(self):
        slot = self.harness.manifest.slots[0]
        body = self.harness.manifest.body(slot.phase, slot.kind, slot.job, slot.items)
        journal = os.path.join(self.harness.state, "journal.jsonl")
        for delay, expected_ms, expected_late in ((0.25, 250, 0), (0.999, 999, 0), (1.0, 1000, 1)):
            with self.subTest(delay=delay):
                if os.path.exists(journal):
                    os.unlink(journal)
                clock = fakes.FixedClock(delay)
                driver = Driver(self.harness.manifest, clock, self.out)
                driver.open()
                driver._create_slots = FreeCalls(1)
                driver._creates = mock.Mock()
                driver.journal.append({"k": "start", "epoch": 0.0})
                try:
                    self.assertTrue(driver._dispatch(slot.job, slot.kind, slot.phase, None, slot.items, body, 0.0))
                finally:
                    driver.journal.close()
                self.assertEqual(self.by_job("intent")[slot.job]["late"], delay)
                report = Driver(self.harness.manifest, clock, self.out).report()
                cell = next(row[slot.kind] for row in report["minutes"] if row["minute"] == slot.minute)
                self.assertEqual(cell["late_max_ms"], expected_ms)
                self.assertEqual(cell["late_creates"], expected_late)
                self.assertEqual(report["latency"]["dispatch_late_ms"],
                                 {"n": 1, "p50": float(expected_ms), "p95": float(expected_ms),
                                  "p99": float(expected_ms)})


class FinishEvent(threading.Event):
    """The driver's end, on a clock that only its waits move. A poller may wait
    for it or sleep on the clock."""

    def __init__(self, clock):
        super().__init__()
        self.clock = clock

    def wait(self, timeout=None) -> bool:
        if timeout is None:
            raise AssertionError("the poller waits with no limit")
        if not self.is_set():
            self.clock.sleep(timeout)
        return self.is_set()


class PollingTests(DriverCase):
    def test_polls_are_scheduled_within_the_configured_interval_and_jitter(self):
        for delay, jitter, expected, expected_sleeps in ((None, -2.0, 4.0, [1.0] * 4),
                                                         (None, 0.25, 6.25, [1.0] * 6 + [0.25]),
                                                         (None, 2.0, 8.0, [1.0] * 8),
                                                         (0.0, 2.0, 0.0, [])):  # a resumed job's first poll
            with self.subTest(delay=delay, jitter=jitter):
                start = float(int(self.harness.clock.now()))
                clock = fakes.FixedClock(start)
                driver = Driver(self.harness.manifest, clock, self.out)
                driver._finish = FinishEvent(clock)
                driver._poll_slots = threading.BoundedSemaphore(1)
                sleeps = []
                seen = []

                def sleep(seconds, _clock=clock, _driver=driver, _sleeps=sleeps):
                    if not _driver._finish.is_set():
                        if len(_sleeps) >= 8 or sum(_sleeps) + seconds > 8:
                            self.fail(f"poller slept past 8s upper bound: {_sleeps + [seconds]}")
                        _sleeps.append(seconds)
                    _clock.moment += max(0.0, seconds)

                def submit(fn, job, _clock=clock, _driver=driver, _seen=seen, _start=start):
                    self.assertEqual(fn, _driver._poll)
                    _seen.append((job, _clock.now() - _start))
                    _driver._poll_slots.release()
                    _driver._finish.set()

                clock.sleep = sleep
                driver._polls = mock.Mock(submit=submit)
                driver._enqueue("s1", delay)
                with mock.patch.object(driver._random, "uniform", return_value=jitter) as uniform:
                    self.poll(driver)
                self.assertEqual(uniform.mock_calls, [mock.call(-2, 2)] if delay is None else [])
                self.assertEqual(seen, [("s1", expected)])
                self.assertEqual(sleeps, expected_sleeps)

    def test_a_job_that_comes_while_the_poller_is_idle_is_polled_one_interval_later(self):
        clock = fakes.FixedClock(self.harness.clock.now())
        start, waits, polled = clock.now(), [], []
        driver = Driver(self.harness.manifest, clock, self.out)
        driver._finish = FinishEvent(clock)
        driver._poll_slots = threading.BoundedSemaphore(1)

        def sleep(seconds):
            if not driver._finish.is_set():
                if len(waits) == 7:
                    self.fail(f"the job should have been polled by now: {waits}")
                waits.append(seconds)
            clock.moment += seconds
            if len(waits) == 1:
                driver._enqueue("s1", None)

        def submit(_call, job):
            polled.append((job, clock.now() - start))
            driver._finish.set()
        clock.sleep = sleep
        driver._polls = mock.Mock(submit=submit)
        with mock.patch.object(driver._random, "uniform", return_value=0.0):
            self.poll(driver)
        self.assertEqual((polled, waits), ([("s1", 7.0)], [1.0] * 7))

    def poll(self, driver):
        """Runs the poll loop, in a thread: one that waits for what never comes
        fails at the guard, and then ends."""
        thread, _ = self.in_thread(driver._poll_loop)
        try:
            self.join(thread)
        finally:
            driver._finish.set()

    def test_an_accepted_create_is_polled_one_interval_later_and_then_again(self):
        """The loop takes up what a poll put back a turn later, a second at
        most: hence 7 between polls of a 6-second interval. The create, once
        done, has given its call back."""
        clock = fakes.FixedClock(self.harness.clock.now())
        driver = Driver(self.harness.manifest, clock, self.out)
        driver.open()
        slot = self.harness.manifest.slots[0]
        body = self.harness.manifest.body(slot.phase, slot.kind, slot.job, slot.items)
        driver._create_slots, driver._poll_slots = threading.BoundedSemaphore(1), threading.BoundedSemaphore(1)
        driver._finish = FinishEvent(clock)
        driver._creates = mock.Mock(submit=lambda call, *args: call(*args))
        driver.read = mock.Mock(return_value=(503, None, "http_503"))
        polled = []

        def submit(call, job):
            self.assertEqual(call, driver._poll)
            polled.append((job, clock.now() - start))
            call(job)
            if len(polled) == 3:
                driver._finish.set()

        def sleep(seconds):
            if clock.now() - start >= 20 and not driver._finish.is_set():
                self.fail(f"three polls should have been made by now: {polled}")
            clock.moment += seconds
        clock.sleep = sleep
        driver._polls = mock.Mock(submit=submit)
        start = clock.now()
        try:
            driver.journal.append({"k": "start", "epoch": start})
            self.assertTrue(driver._dispatch(slot.job, slot.kind, slot.phase, None, slot.items, body, start))
            self.assertEqual(driver.state.jobs[slot.job].outcome, "accepted")
            self.assertTrue(driver._create_slots.acquire(blocking=False))
            with mock.patch.object(driver._random, "uniform", return_value=0.0):
                self.poll(driver)
        finally:
            driver.journal.close()
            self.wait_for(self.harness.gateway.finished)
        self.assertEqual(polled, [(slot.job, 6.0), (slot.job, 13.0), (slot.job, 20.0)])


class QualifyingTests(DriverCase):
    @staticmethod
    def change(document):
        document["run"]["qualifying"] = True

    def test_a_qualifying_run_is_refused_until_its_gates_exist(self):
        for call in (lambda d: d.submit(), lambda d: d.fetch("s1", "127.0.0.1")):
            with self.assertRaises(Refused) as caught:
                call(self.driver())
            self.assertIn("fleet-freshness gate", str(caught.exception))
        self.assertEqual(self.harness.gateway.creates, [])


def serve_item_cost_once(gateway, target_job: str) -> list[str]:
    """Serves target_job's first completed read with a nonzero item usage cost
    (real verifier refusal capturing status='completed' and order_id=None), then
    clean reads."""
    original = gateway.serve_batch
    served_ids: list[str] = []

    def serve(handler, batch):
        if batch["job"] == target_job and batch["status"] in ("completed", "expired") and not served_ids:
            served_ids.append(batch["id"])
            document = gateway.public(batch)
            items = [json.loads(json.dumps(batch["results"][index])) for index in sorted(batch["results"])]
            items[0]["response"]["body"]["usage"]["cost"] = 0.01
            pool = document.pop("pool", None)
            document.pop("results")
            document.pop("error")
            body = (json.dumps(document, separators=(",", ":"))[:-1]
                    + ',"results":['
                    + ",".join(json.dumps(item, separators=(",", ":")) for item in items)
                    + '],"error":null'
                    + (',"pool":' + json.dumps(pool, separators=(",", ":")) if pool else "")
                    + "}").encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
            return
        return original(handler, batch)

    gateway.serve_batch = serve
    return served_ids


def serve_live_cost_once(gateway, target_job: str) -> list[str]:
    """Serves target_job's first non-terminal read with a nonzero batch usage
    cost (real verifier refusal with status='in_progress'), then clean reads."""
    original = gateway.serve_batch
    served_ids: list[str] = []

    def serve(handler, batch):
        if batch["job"] == target_job and batch["status"] not in ("completed", "expired") and not served_ids:
            served_ids.append(batch["id"])
            document = gateway.public(batch)
            document["usage"] = {"cost": 0.25}
            return handler.reply(200, document)
        return original(handler, batch)

    gateway.serve_batch = serve
    return served_ids


def make_live_pool_batch(harness: fakes.Harness, job: str = "s2") -> dict:
    """Registers a Pool batch that stays deterministically in_progress until a
    test transitions it."""
    document = json.loads(harness.manifest.body("plateau", "pool", job, 2))
    with harness.gateway.lock:
        batch_id = f"batch_pool_{len(harness.gateway.jobs) + 1:032x}"
        batch = {"id": batch_id, "job": job, "endpoint": document["endpoint"], "model": document["model"],
                 "pool": document["pool"], "requests": document["requests"], "status": "in_progress",
                 "created_at": int(time.time()), "finalized_at": None, "results": {},
                 "order_id": f"order_{job}_{len(harness.gateway.jobs) + 1}"}
        harness.gateway.jobs[batch_id] = batch
    harness.control.register(batch_id)
    return batch


class FirstRefusalTests(DriverCase):
    def journal_ambiguous(self, harness: fakes.Harness, job: str, kind: str, candidate: str | None):
        driver = Driver(harness.manifest, harness.clock, io.StringIO())
        driver.open()
        driver.journal.append({"k": "start", "epoch": harness.clock.now()})
        driver.journal.append({"k": "intent", "job": job, "kind": kind, "phase": "plateau", "case": None,
                               "items": 2, "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
        driver.journal.append({"k": "ambiguous", "job": job, "why": "http_503", "http": 503, "candidate": candidate})
        driver.journal.close()

    def test_named_pool_item_nonzero_cost_stops_immediately_even_if_later_read_is_good(self):
        gateway = self.harness.gateway
        batch = gateway.make(json.loads(self.harness.manifest.body("plateau", "pool", "s2", 2)), "s2", True)
        self.wait_for(gateway.finished)
        served_ids = serve_item_cost_once(gateway, "s2")
        self.journal_ambiguous(self.harness, "s2", "pool", batch["id"])

        self.assertEqual(self.driver().resolve(), 0)
        self.assertEqual(served_ids, [batch["id"]])
        resolved = self.by_job("resolved")["s2"]
        self.assertEqual((resolved["outcome"], resolved["evidence"]), ("created", "gateway_read"))
        verdict = self.by_job("terminal")["s2"]["verdict"]
        self.assertEqual((verdict["refusal"], verdict["status"], verdict["order_id"]),
                         ("nonzero_cost", "completed", None))
        self.assertEqual(self.records("stop")[0]["why"], "verifier:nonzero_cost")
        self.assertEqual(self.records("foreign"), [])

        rebuilt = fold(self.harness.journal())
        self.assertEqual(rebuilt.refusals, ["nonzero_cost"])
        self.assertEqual((rebuilt.jobs["s2"].refusal, rebuilt.jobs["s2"].terminal), ("nonzero_cost", True))
        self.assertEqual(rebuilt.stop["why"], "verifier:nonzero_cost")

        # Subsequent reads are clean, yet resume must still refuse and preserve the first refusal.
        with self.assertRaises(Refused) as caught:
            self.driver().submit()
        self.assertIn("verifier:nonzero_cost", str(caught.exception))
        self.assertEqual(self.driver().drain(), 0)
        self.assertEqual(self.driver().fetch("s2", None), 5)
        self.assertFalse(self.by_job("fetch")["s2"]["same_as_first"])
        report = self.driver().report()
        self.assertFalse(report["accounting"]["complete"])
        self.assertEqual(report["accounting"]["why_incomplete"], ["1 result streams refused"])
        self.assertEqual(report["accounting"]["kinds"]["pool"]["terminal_jobs"], {"refused_by_verifier": 1})

    def test_receipt_resolution_item_nonzero_cost_for_managed_and_pool_stops_across_resume(self):
        cases = [
            ("managed", "s1", False, "control_plane_receipt"),
            ("pool", "s2", False, "control_plane_receipt"),
            ("pool", "s2", True, "control_plane_receipt_and_answer"),
        ]
        for kind, job, via_candidate_receipt, expected_evidence in cases:
            with self.subTest(kind=kind, job=job, evidence=expected_evidence):
                harness = fakes.Harness()
                self.addCleanup(harness.close)
                gateway = harness.gateway
                batch = gateway.make(json.loads(harness.manifest.body("plateau", kind, job, 2)), job, kind == "pool")
                self.wait_for(gateway.finished)
                served_ids = serve_item_cost_once(gateway, job)
                if via_candidate_receipt:
                    serve_cost = gateway.serve_batch
                    failed_once = []

                    def fail_candidate_then_cost(handler, item_batch, _serve=serve_cost, _seen=failed_once,
                                                 _batch_id=batch["id"]):
                        if item_batch["id"] == _batch_id and not _seen:
                            _seen.append(item_batch["id"])
                            return handler.reply(503, {"error": {"code": "unavailable"}})
                        return _serve(handler, item_batch)
                    gateway.serve_batch = fail_candidate_then_cost
                self.journal_ambiguous(harness, job, kind, batch["id"] if via_candidate_receipt else None)

                out = io.StringIO()
                self.assertEqual(Driver(harness.manifest, harness.clock, out).resolve(), 0)
                self.assertEqual(served_ids, [batch["id"]])
                journal = harness.journal()
                resolved = {r["job"]: r for r in journal if r["k"] == "resolved"}[job]
                self.assertEqual((resolved["outcome"], resolved["evidence"]), ("created", expected_evidence))
                terminal = {r["job"]: r for r in journal if r["k"] == "terminal"}[job]
                self.assertEqual((terminal["verdict"]["refusal"], terminal["verdict"]["status"],
                                  terminal["verdict"]["order_id"]), ("nonzero_cost", "completed", None))
                stops = [r["why"] for r in journal if r["k"] == "stop"]
                self.assertEqual(stops, ["verifier:nonzero_cost"])
                self.assertEqual([r for r in journal if r["k"] == "foreign"], [])

                rebuilt = fold(journal)
                self.assertEqual(rebuilt.refusals, ["nonzero_cost"])
                self.assertEqual(rebuilt.jobs[job].refusal, "nonzero_cost")
                with self.assertRaises(Refused) as caught:
                    Driver(harness.manifest, harness.clock, out).submit()
                self.assertIn("verifier:nonzero_cost", str(caught.exception))
                self.assertEqual(Driver(harness.manifest, harness.clock, out).drain(), 0)
                report = Driver(harness.manifest, harness.clock, out).report()
                self.assertFalse(report["accounting"]["complete"])
                self.assertEqual(report["accounting"]["kinds"][kind]["terminal_jobs"], {"refused_by_verifier": 1})

    def test_unavailable_and_incomplete_stream_stay_retryable_in_named_and_receipt_resolution(self):
        for kind, job, named in (("pool", "s2", True), ("managed", "s1", False)):
            with self.subTest(kind=kind, named=named):
                harness = fakes.Harness()
                self.addCleanup(harness.close)
                gateway = harness.gateway
                batch = gateway.make(json.loads(harness.manifest.body("plateau", kind, job, 2)), job, kind == "pool")
                self.wait_for(gateway.finished)
                if named:
                    harness.control.batches.clear()  # isolate named candidate resolution
                original = gateway.serve_batch
                attempts = [0]

                def flaky(handler, item_batch, _orig=original, _attempts=attempts, _batch_id=batch["id"],
                          _gateway=gateway, _job=job):
                    if item_batch["id"] == _batch_id:
                        _attempts[0] += 1
                        if _attempts[0] == 1:
                            return handler.reply(503, {"error": {"code": "unavailable"}})
                        if _attempts[0] == 2:
                            _gateway.faults[_job] = "truncate_once"
                    return _orig(handler, item_batch)
                gateway.serve_batch = flaky
                self.journal_ambiguous(harness, job, kind, batch["id"] if named else None)

                for expected_attempts in (1, 2):
                    driver = Driver(harness.manifest, harness.clock, io.StringIO())
                    driver.open()
                    try:
                        driver.resolve_once()
                    finally:
                        driver.journal.close()
                    self.assertEqual(attempts[0], expected_attempts)
                    state = fold(harness.journal())
                    self.assertTrue(state.jobs[job].unresolved)
                    self.assertEqual(state.refusals, [])
                    self.assertIsNone(state.stop)

                self.assertEqual(Driver(harness.manifest, harness.clock, io.StringIO()).resolve(), 0)
                state = fold(harness.journal())
                self.assertEqual((state.jobs[job].resolution, state.jobs[job].terminal, state.jobs[job].refusal),
                                 ("created", True, None))
                self.assertIsNone(state.stop)
                self.assertTrue(Driver(harness.manifest, harness.clock, io.StringIO()).report()["accounting"]["complete"])

    def test_live_pool_order_refusal_preserves_cancellation_and_first_refusal_across_later_good_read(self):
        # Part 1: named live Pool order sees nonzero_cost while in_progress.
        # Must stop immediately, NOT mark terminal, and remain cancellable in cleanup.
        self.harness.stub.clock = fakes.FixedClock(self.harness.clock.now())
        self.harness.stub.ledger.now = self.harness.stub.clock.now
        batch = make_live_pool_batch(self.harness, "s2")
        self.harness.control.counters["open_orders"] = 1
        served_ids = serve_live_cost_once(self.harness.gateway, "s2")
        self.journal_ambiguous(self.harness, "s2", "pool", batch["id"])

        self.assertEqual(self.driver().resolve(), 0)
        self.assertEqual(served_ids, [batch["id"]])
        self.assertEqual(self.records("terminal"), [])
        (refusal_record,) = self.records("verifier_refusal")
        self.assertEqual((refusal_record["job"], refusal_record["verdict"]["refusal"],
                          refusal_record["verdict"]["status"]), ("s2", "nonzero_cost", "in_progress"))
        self.assertEqual(self.records("stop")[0]["why"], "verifier:nonzero_cost")

        rebuilt = fold(self.harness.journal())
        self.assertFalse(rebuilt.jobs["s2"].terminal)
        self.assertEqual(rebuilt.jobs["s2"].refusal, "nonzero_cost")
        self.assertEqual(rebuilt.refusals, ["nonzero_cost"])
        self.assertTrue(rebuilt.jobs["s2"].outstanding)

        # Next read is clean in_progress (revealing order_id); cleanup cancels it.
        past = fakes.FixedClock(self.harness.manifest["run"]["work_deadline"] + 1)
        cleanup_driver = Driver(self.harness.manifest, past, self.out)
        real_cancel = cleanup_driver.control.cancel_order

        def cancel_and_end(order_id):
            answer = real_cancel(order_id)
            batch["status"] = "cancelled"
            batch["finalized_at"] = int(time.time())
            self.harness.control.counters["open_orders"] = 0
            return answer
        cleanup_driver.control.cancel_order = cancel_and_end
        self.assertEqual(cleanup_driver.cleanup(), 0)
        cancels = [call[2] for call in self.harness.control.calls if call[1] == "/cp/orders/cancel"]
        self.assertEqual(cancels, [{"run": "rehearsal-unit", "order_id": batch["order_id"]}])

        # Even after clean terminal "cancelled", journal reconstruction and report keep the first refusal.
        after = fold(self.harness.journal())
        self.assertTrue(after.jobs["s2"].terminal)
        self.assertIsNone(after.jobs["s2"].verdict["refusal"])
        self.assertEqual(after.jobs["s2"].refusal, "nonzero_cost")
        self.assertEqual(after.refusals, ["nonzero_cost"])
        report = self.driver(past).report()
        self.assertFalse(report["accounting"]["complete"])
        self.assertEqual(report["accounting"]["why_incomplete"], ["1 result streams refused"])
        self.assertEqual(report["accounting"]["kinds"]["pool"]["terminal_jobs"], {"refused_by_verifier": 1})

    def test_live_pool_order_malformed_json_stays_non_terminal_and_first_refusal_survives_clean_end(self):
        batch = make_live_pool_batch(self.harness, "s2")
        driver = self.driver()
        driver.open()
        driver.journal.append({"k": "start", "epoch": self.harness.clock.now()})
        driver.journal.append({"k": "intent", "job": "s2", "kind": "pool", "phase": "plateau", "case": None,
                               "items": 2, "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
        driver.journal.append({"k": "accepted", "job": "s2", "batch_id": batch["id"], "order_id": batch["order_id"],
                               "status": "in_progress", "http": 202, "took": 0.1})
        original = self.harness.gateway.serve_batch
        corrupted = [False]

        def serve_malformed_once(handler, item_batch):
            if item_batch["id"] == batch["id"] and not corrupted[0]:
                corrupted[0] = True
                body = b"{not-json"
                handler.send_response(200)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(body)))
                handler.end_headers()
                handler.wfile.write(body)
                return
            return original(handler, item_batch)
        self.harness.gateway.serve_batch = serve_malformed_once
        try:
            driver._poll_slots = threading.BoundedSemaphore(1)
            driver._poll_slots.acquire()
            driver._poll("s2")
        finally:
            driver.journal.close()

        state = fold(self.harness.journal())
        self.assertFalse(state.jobs["s2"].terminal)
        self.assertEqual(state.jobs["s2"].refusal, "malformed_json")
        self.assertEqual(state.refusals, ["malformed_json"])
        self.assertEqual(state.stop["why"], "verifier:malformed_json")

        # Later clean terminal read on resume must not erase the first refusal.
        batch["status"] = "cancelled"
        batch["finalized_at"] = int(time.time())
        self.assertEqual(self.driver().drain(), 0)
        rebuilt = fold(self.harness.journal())
        self.assertTrue(rebuilt.jobs["s2"].terminal)
        self.assertIsNone(rebuilt.jobs["s2"].verdict["refusal"])
        self.assertEqual(rebuilt.jobs["s2"].refusal, "malformed_json")
        self.assertEqual(rebuilt.refusals, ["malformed_json"])
        with self.assertRaises(Refused) as caught:
            self.driver().submit()
        self.assertIn("verifier:malformed_json", str(caught.exception))
        self.assertEqual(self.driver().fetch("s2", None), 5)
        self.assertFalse(self.driver().report()["accounting"]["complete"])

    def test_streamed_item_cost_refusal_with_in_progress_or_missing_status_stays_non_terminal_and_cancellable(self):
        cases = [
            ("in_progress", "nonzero_cost", "in_progress"),
            (None, "nonzero_cost", None),
            ("omit", "results_before_fields", None),
        ]
        for streamed_status, expected_refusal, expected_status in cases:
            with self.subTest(streamed_status=streamed_status):
                harness = fakes.Harness()
                self.addCleanup(harness.close)
                harness.stub.clock = fakes.FixedClock(harness.clock.now())
                harness.stub.ledger.now = harness.stub.clock.now
                batch = make_live_pool_batch(harness, "s2")
                harness.control.counters["open_orders"] = 1

                # Build a synthetic valid item 0 with nonzero item cost so the real verifier
                # reaches the item cost check (or results_before_fields when status is omitted).
                manifest = harness.manifest
                profile_name, profile = manifest.profile("plateau")
                marker = fixtures.Marker(manifest.run, "plateau", "pool", "s2", 0)
                text, completion, finish = fixtures.expected_output(
                    manifest.seed, manifest.version, profile_name, profile, marker, 8)
                prompt = fixtures.prompt_tokens(
                    fixtures.item_text(manifest.run, "plateau", "pool", "s2", 0, 96))
                cid = fixtures.custom_id("s2", 0)
                bad_item = {
                    "id": fixtures.result_id(batch["id"], cid), "custom_id": cid,
                    "response": {"status_code": 200, "request_id": "req-0", "body": {
                        "id": "chatcmpl-0", "object": "chat.completion", "created": 1, "model": "efficient",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                                     "finish_reason": finish}],
                        "usage": {"prompt_tokens": prompt, "completion_tokens": completion,
                                  "total_tokens": prompt + completion, "cost": 0.01}}},
                    "error": None,
                }
                head = {"id": batch["id"], "object": "batch", "endpoint": batch["endpoint"],
                        "model": batch["model"], "completion_window": "24h", "created_at": batch["created_at"],
                        "finalized_at": None, "request_counts": {"total": 2, "completed": 1, "failed": 0},
                        "pool": {**batch["pool"], "order_id": "order_untrusted"}}
                if streamed_status != "omit":
                    head["status"] = streamed_status
                bad_body = (json.dumps(head, separators=(",", ":"))[:-1]
                            + ',"results":[' + json.dumps(bad_item, separators=(",", ":"))
                            + '],"error":null}').encode()

                original = harness.gateway.serve_batch
                served_bad = [False]

                def serve_bad_once(handler, item_batch, _orig=original, _served=served_bad,
                                   _batch_id=batch["id"], _body=bad_body):
                    if item_batch["id"] == _batch_id and not _served[0]:
                        _served[0] = True
                        handler.send_response(200)
                        handler.send_header("Content-Type", "application/json")
                        handler.send_header("Content-Length", str(len(_body)))
                        handler.end_headers()
                        handler.wfile.write(_body)
                        return
                    return _orig(handler, item_batch)
                harness.gateway.serve_batch = serve_bad_once
                self.journal_ambiguous(harness, "s2", "pool", batch["id"])

                out = io.StringIO()
                self.assertEqual(Driver(harness.manifest, harness.clock, out).resolve(), 0)
                self.assertTrue(served_bad[0])
                journal = harness.journal()
                self.assertEqual([r for r in journal if r["k"] == "terminal"], [])
                (refusal_record,) = [r for r in journal if r["k"] == "verifier_refusal"]
                self.assertEqual((refusal_record["verdict"]["refusal"], refusal_record["verdict"]["status"],
                                  refusal_record["verdict"]["order_id"]),
                                 (expected_refusal, expected_status, None))
                self.assertEqual([r["why"] for r in journal if r["k"] == "stop"], ["verifier:" + expected_refusal])

                # Reload from journal: still non-terminal, arbitrary order_id not trusted.
                rebuilt = fold(journal)
                self.assertFalse(rebuilt.jobs["s2"].terminal)
                self.assertIsNone(rebuilt.jobs["s2"].order_id)
                self.assertEqual(rebuilt.jobs["s2"].refusal, expected_refusal)
                self.assertEqual(rebuilt.refusals, [expected_refusal])

                # Later clean read during cleanup learns real order_id, cancels once, reconciles to success.
                past = fakes.FixedClock(harness.manifest["run"]["work_deadline"] + 1)
                cleanup_driver = Driver(harness.manifest, past, out)
                real_cancel = cleanup_driver.control.cancel_order

                def cancel_and_end(order_id, _real=real_cancel, _batch=batch, _harness=harness):
                    answer = _real(order_id)
                    _batch["status"] = "cancelled"
                    _batch["finalized_at"] = int(time.time())
                    _harness.control.counters["open_orders"] = 0
                    return answer
                cleanup_driver.control.cancel_order = cancel_and_end
                self.assertEqual(cleanup_driver.cleanup(), 0)
                cancels = [call[2] for call in harness.control.calls if call[1] == "/cp/orders/cancel"]
                self.assertEqual(cancels, [{"run": "rehearsal-unit", "order_id": batch["order_id"]}])

                # Reload after clean terminal "cancelled": first refusal still stands and blocks resume/report.
                after = fold(harness.journal())
                self.assertTrue(after.jobs["s2"].terminal)
                self.assertIsNone(after.jobs["s2"].verdict["refusal"])
                self.assertEqual(after.jobs["s2"].refusal, expected_refusal)
                self.assertEqual(after.refusals, [expected_refusal])
                with self.assertRaises(Refused) as caught:
                    Driver(harness.manifest, past, out).submit()
                self.assertIn("verifier:" + expected_refusal, str(caught.exception))
                self.assertEqual(Driver(harness.manifest, past, out).fetch("s2", None), 5)
                report = Driver(harness.manifest, past, out).report()
                self.assertFalse(report["accounting"]["complete"])
                self.assertEqual(report["accounting"]["why_incomplete"], ["1 result streams refused"])
                self.assertEqual(report["accounting"]["kinds"]["pool"]["terminal_jobs"], {"refused_by_verifier": 1})

    def test_foreign_attribution_preserved_for_receipt_batch_id_mismatch(self):
        gateway = self.harness.gateway
        batch = gateway.make(json.loads(self.harness.manifest.body("plateau", "managed", "s1", 2)), "s1", False)
        self.wait_for(gateway.finished)
        gateway.faults["s1"] = "renamed"
        self.journal_ambiguous(self.harness, "s1", "managed", None)

        self.assertEqual(self.driver().resolve(), 4)
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["refusal"]), (batch["id"], "batch_id"))
        self.assertEqual(self.records("stop")[0]["why"], "foreign_batch")
        self.assertEqual(self.records("verifier_refusal"), [])
        self.assertEqual(self.records("terminal"), [])
        self.assertTrue(fold(self.harness.journal()).jobs["s1"].unresolved)

    def test_verifier_refusal_enforces_l7_limits_and_independent_stop_checks(self):
        now = float(int(self.harness.clock.now()))
        fixed = fakes.FixedClock(now)
        batch = make_live_pool_batch(self.harness, "s2")
        # Simulate crash after durable verifier_refusal before stop record was written.
        driver = self.driver(fixed)
        driver.open()
        driver.journal.append({"k": "start", "epoch": now})
        driver.journal.append({"k": "intent", "job": "s2", "kind": "pool", "phase": "plateau", "case": None,
                               "items": 2, "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
        driver.journal.append({"k": "accepted", "job": "s2", "batch_id": batch["id"], "order_id": None,
                               "status": "in_progress", "http": 202, "took": 0.1})
        driver.journal.append({"k": "verifier_refusal", "job": "s2",
                               "verdict": {"refusal": "nonzero_cost", "status": "in_progress", "items_ok": 0,
                                           "items_failed": 0}})
        driver.journal.append({"k": "observe", "job": "s2", "status": "in_progress", "completed": 0, "failed": 0,
                               "order_id": batch["order_id"]})
        driver.journal.append({"k": "cancel_order", "job": "s2", "order_id": batch["order_id"], "result": "cancelled"})
        driver.journal.close()

        resumed = Driver(self.harness.manifest, fixed, self.out)
        resumed.open()
        try:
            self.assertEqual(resumed.limit_reason(0), "verifier:nonzero_cost")
            self.assertEqual(resumed._wait_until(now + 30), "verifier:nonzero_cost")
            self.assertEqual(fixed.now(), now)  # woke immediately without sleeping until due
            with self.assertRaises(Refused) as caught:
                resumed.preflight()
            self.assertIn("verifier:nonzero_cost", str(caught.exception))
            with self.assertRaises(CallError) as caught_send:
                resumed._check_create()
            self.assertFalse(caught_send.exception.sent)
            self.assertEqual(resumed.state.stop["why"], "verifier:nonzero_cost")
            self.assertEqual(resumed.state.jobs["s2"].order_id, batch["order_id"])
            self.assertIn(batch["order_id"], resumed.state.cancelled_orders)
        finally:
            resumed.journal.close()

        # Independent controller cleanly folds the new journal records and sees the driver stop.
        controller = Controller(self.harness.manifest, fixed, self.out)
        self.assertEqual(controller._time_and_journal(now), ["driver:verifier:nonzero_cost"])

        # Journal fold rejects invalid verifier_refusal payloads.
        for bad_refusal in (None, "", "incomplete_stream"):
            with self.assertRaises(JournalError):
                fold([{"k": "intent", "t": 1.0, "job": "s1", "kind": "managed", "phase": "plateau", "case": None,
                       "items": 1, "bytes": 10, "due": 0.0},
                      {"k": "verifier_refusal", "t": 2.0, "job": "s1", "verdict": {"refusal": bad_refusal}}])

    def test_resolved_refusal_prefix_blocks_restart_and_preserves_first_refusal_across_clean_terminal(self):
        cases = [
            ("pool", "s2", True, False, "gateway_read"),
            ("managed", "s1", False, False, "control_plane_receipt"),
            ("pool", "s2", False, False, "control_plane_receipt"),
            ("pool", "s2", True, True, "gateway_read"),
            ("pool", "s2", False, True, "control_plane_receipt"),
        ]
        for kind, job, named, live, expected_evidence in cases:
            with self.subTest(kind=kind, job=job, named=named, live=live):
                harness = fakes.Harness()
                self.addCleanup(harness.close)
                gateway = harness.gateway
                if live:
                    harness.stub.clock = fakes.FixedClock(harness.clock.now())
                    harness.stub.ledger.now = harness.stub.clock.now
                    batch = make_live_pool_batch(harness, job)
                    harness.control.counters["open_orders"] = 1
                    if named:
                        served_ids = serve_live_cost_once(gateway, job)
                    else:
                        manifest = harness.manifest
                        profile_name, profile = manifest.profile("plateau")
                        marker = fixtures.Marker(manifest.run, "plateau", "pool", job, 0)
                        text, completion, finish = fixtures.expected_output(
                            manifest.seed, manifest.version, profile_name, profile, marker, 8)
                        prompt = fixtures.prompt_tokens(
                            fixtures.item_text(manifest.run, "plateau", "pool", job, 0, 96))
                        cid = fixtures.custom_id(job, 0)
                        bad_item = {
                            "id": fixtures.result_id(batch["id"], cid), "custom_id": cid,
                            "response": {"status_code": 200, "request_id": "req-0", "body": {
                                "id": "chatcmpl-0", "object": "chat.completion", "created": 1, "model": "efficient",
                                "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                                             "finish_reason": finish}],
                                "usage": {"prompt_tokens": prompt, "completion_tokens": completion,
                                          "total_tokens": prompt + completion, "cost": 0.01}}},
                            "error": None,
                        }
                        head = {"id": batch["id"], "object": "batch", "endpoint": batch["endpoint"],
                                "model": batch["model"], "completion_window": "24h",
                                "created_at": batch["created_at"], "finalized_at": None, "status": "in_progress",
                                "request_counts": {"total": 2, "completed": 1, "failed": 0},
                                "pool": {**batch["pool"], "order_id": "order_untrusted"}}
                        bad_body = (json.dumps(head, separators=(",", ":"))[:-1]
                                    + ',"results":[' + json.dumps(bad_item, separators=(",", ":"))
                                    + '],"error":null}').encode()
                        original = gateway.serve_batch
                        served_ids = []

                        def serve_bad_once(handler, item_batch, _orig=original, _served=served_ids,
                                           _batch_id=batch["id"], _body=bad_body):
                            if item_batch["id"] == _batch_id and not _served:
                                _served.append(item_batch["id"])
                                handler.send_response(200)
                                handler.send_header("Content-Type", "application/json")
                                handler.send_header("Content-Length", str(len(_body)))
                                handler.end_headers()
                                handler.wfile.write(_body)
                                return
                            return _orig(handler, item_batch)
                        gateway.serve_batch = serve_bad_once
                else:
                    batch = gateway.make(json.loads(harness.manifest.body("plateau", kind, job, 2)),
                                         job, kind == "pool")
                    self.wait_for(gateway.finished)
                    served_ids = serve_item_cost_once(gateway, job)

                self.journal_ambiguous(harness, job, kind, batch["id"] if named else None)
                out = io.StringIO()
                resolver = Driver(harness.manifest, harness.clock, out)
                real_settle = resolver._settle_read
                before_settle = {}

                def inspect_before_settle(name, verdict, _real=real_settle, _driver=resolver, _out=before_settle):
                    entry = _driver.state.jobs[name]
                    _out["job_refusal"] = entry.refusal
                    _out["refusals"] = list(_driver.state.refusals)
                    _out["limit"] = _driver.limit_reason(0)
                    _out["terminal"] = entry.terminal
                    _out["order_id"] = entry.order_id
                    return _real(name, verdict)
                resolver._settle_read = inspect_before_settle
                self.assertEqual(resolver.resolve(), 0)
                self.assertEqual(served_ids, [batch["id"]])
                self.assertEqual(before_settle, {
                    "job_refusal": "nonzero_cost", "refusals": ["nonzero_cost"],
                    "limit": "verifier:nonzero_cost", "terminal": False, "order_id": None,
                })

                # Full run still emits verifier_refusal / terminal and stop without duplicate counting.
                full_journal = harness.journal()
                full_state = fold(full_journal)
                self.assertEqual(full_state.refusals, ["nonzero_cost"])
                self.assertEqual([r["why"] for r in full_journal if r["k"] == "stop"], ["verifier:nonzero_cost"])
                if live:
                    self.assertEqual(len([r for r in full_journal if r["k"] == "verifier_refusal"]), 1)
                    self.assertEqual([r for r in full_journal if r["k"] == "terminal"], [])
                else:
                    self.assertEqual(len([r for r in full_journal if r["k"] == "terminal"]), 1)

                # Truncate journal right after the durable resolved line to simulate a crash before _settle_read.
                journal_path = os.path.join(harness.state, "journal.jsonl")
                with open(journal_path, "rb") as source:
                    raw_lines = source.readlines()
                resolved_index = next(
                    idx for idx, line in enumerate(raw_lines)
                    if json.loads(line).get("k") == "resolved" and json.loads(line).get("job") == job
                )
                resolved_record = json.loads(raw_lines[resolved_index])
                self.assertEqual((resolved_record["outcome"], resolved_record["batch_id"],
                                  resolved_record["order_id"], resolved_record["evidence"],
                                  resolved_record["refusal"]),
                                 ("created", batch["id"], None, expected_evidence, "nonzero_cost"))
                with open(journal_path, "wb") as target:
                    target.writelines(raw_lines[:resolved_index + 1])

                # Reload from just the resolved prefix: refusal blocks creates and accounting immediately.
                prefix = fold(harness.journal())
                self.assertEqual((prefix.jobs[job].resolution, prefix.jobs[job].batch_id,
                                  prefix.jobs[job].order_id, prefix.jobs[job].terminal,
                                  prefix.jobs[job].refusal),
                                 ("created", batch["id"], None, False, "nonzero_cost"))
                self.assertEqual(prefix.refusals, ["nonzero_cost"])
                self.assertIsNone(prefix.stop)

                reloaded = Driver(harness.manifest, harness.clock, out)
                reloaded.open()
                try:
                    self.assertEqual(reloaded.limit_reason(0), "verifier:nonzero_cost")
                finally:
                    reloaded.journal.close()

                with self.assertRaises(Refused) as caught:
                    Driver(harness.manifest, harness.clock, out).submit()
                self.assertIn("verifier:nonzero_cost", str(caught.exception))
                self.assertEqual(gateway.creates, [])

                prefix_report = Driver(harness.manifest, harness.clock, out).report()
                self.assertFalse(prefix_report["accounting"]["complete"])
                self.assertIn("1 result streams refused", prefix_report["accounting"]["why_incomplete"])
                self.assertIn("1 jobs not finished", prefix_report["accounting"]["why_incomplete"])

                # A later clean verified read (and Pool cancellation when live) must not erase the original refusal.
                after_clock = harness.clock
                if live:
                    after_clock = fakes.FixedClock(harness.manifest["run"]["work_deadline"] + 1)
                    cleanup_driver = Driver(harness.manifest, after_clock, out)
                    real_cancel = cleanup_driver.control.cancel_order

                    def cancel_and_end(order_id, _real=real_cancel, _batch=batch, _harness=harness):
                        answer = _real(order_id)
                        _batch["status"] = "cancelled"
                        _batch["finalized_at"] = int(time.time())
                        _harness.control.counters["open_orders"] = 0
                        return answer
                    cleanup_driver.control.cancel_order = cancel_and_end
                    self.assertEqual(cleanup_driver.cleanup(), 0)
                    cancels = [call[2] for call in harness.control.calls if call[1] == "/cp/orders/cancel"]
                    self.assertEqual(cancels, [{"run": "rehearsal-unit", "order_id": batch["order_id"]}])
                else:
                    self.assertEqual(Driver(harness.manifest, harness.clock, out).drain(), 0)

                after = fold(harness.journal())
                self.assertTrue(after.jobs[job].terminal)
                self.assertIsNone(after.jobs[job].verdict["refusal"])
                self.assertEqual(after.jobs[job].refusal, "nonzero_cost")
                self.assertEqual(after.refusals, ["nonzero_cost"])
                self.assertEqual(after.stop["why"], "verifier:nonzero_cost")
                with self.assertRaises(Refused) as caught_after:
                    Driver(harness.manifest, after_clock, out).submit()
                self.assertIn("verifier:nonzero_cost", str(caught_after.exception))
                self.assertEqual(gateway.creates, [])
                self.assertEqual(Driver(harness.manifest, after_clock, out).fetch(job, None), 5)
                after_report = Driver(harness.manifest, after_clock, out).report()
                self.assertFalse(after_report["accounting"]["complete"])
                self.assertEqual(after_report["accounting"]["why_incomplete"], ["1 result streams refused"])
                self.assertEqual(after_report["accounting"]["kinds"][kind]["terminal_jobs"],
                                 {"refused_by_verifier": 1})

        # Journal fold rejects invalid refusal values on resolved records, ignores untrusted order_id on
        # refused resolved records, and keeps legacy resolved records without refusal compatible.
        for bad_refusal in ("", "incomplete_stream", 123):
            with self.assertRaises(JournalError):
                fold([{"k": "intent", "t": 1.0, "job": "s1", "kind": "managed", "phase": "plateau", "case": None,
                       "items": 1, "bytes": 10, "due": 0.0},
                      {"k": "ambiguous", "t": 2.0, "job": "s1", "why": "TimeoutError", "candidate": None},
                      {"k": "resolved", "t": 3.0, "job": "s1", "outcome": "created",
                       "batch_id": "batch_" + "0" * 32, "refusal": bad_refusal}])
        unsafe = fold([{"k": "intent", "t": 1.0, "job": "s2", "kind": "pool", "phase": "plateau", "case": None,
                        "items": 2, "bytes": 10, "due": 0.0},
                       {"k": "ambiguous", "t": 2.0, "job": "s2", "why": "http_503",
                        "candidate": "batch_pool_" + "0" * 32},
                       {"k": "resolved", "t": 3.0, "job": "s2", "outcome": "created",
                        "batch_id": "batch_pool_" + "0" * 32, "order_id": "order_untrusted",
                        "refusal": "nonzero_cost"}])
        self.assertIsNone(unsafe.jobs["s2"].order_id)
        self.assertEqual((unsafe.jobs["s2"].refusal, unsafe.refusals), ("nonzero_cost", ["nonzero_cost"]))
        legacy = fold([{"k": "intent", "t": 1.0, "job": "s1", "kind": "managed", "phase": "plateau", "case": None,
                        "items": 1, "bytes": 10, "due": 0.0},
                       {"k": "ambiguous", "t": 2.0, "job": "s1", "why": "TimeoutError", "candidate": None},
                       {"k": "resolved", "t": 3.0, "job": "s1", "outcome": "created",
                        "batch_id": "batch_" + "0" * 32}])
        self.assertIsNone(legacy.jobs["s1"].refusal)
        self.assertEqual(legacy.refusals, [])


class CleanupDiscoveryTests(DriverCase):
    def prepare_unresolved_live_pool(self, job: str = "s2"):
        now = self.harness.clock.now()
        fixed = fakes.FixedClock(now)
        self.harness.stub.clock = fixed
        self.harness.stub.ledger.now = fixed.now
        batch = make_live_pool_batch(self.harness, job)
        self.harness.control.counters["open_orders"] = 1
        driver = self.driver(fixed)
        driver.open()
        driver.journal.append({"k": "start", "epoch": now})
        driver.journal.append({"k": "intent", "job": job, "kind": "pool", "phase": "plateau", "case": None,
                               "items": 2, "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
        driver.journal.append({"k": "ambiguous", "job": job, "why": "http_503", "http": 503,
                               "candidate": batch["id"]})
        driver.journal.close()
        return batch, fakes.FixedClock(self.harness.manifest["run"]["work_deadline"] + 1)

    def read_cleanup(self) -> dict:
        with open(os.path.join(self.harness.state, "cleanup.json")) as source:
            return json.load(source)

    def test_cleanup_cancels_newly_discovered_live_pool_order_and_reconciles_before_success(self):
        batch, past = self.prepare_unresolved_live_pool("s2")
        driver = Driver(self.harness.manifest, past, self.out)
        real_cancel = driver.control.cancel_order

        def cancel_and_finish(order_id):
            answer = real_cancel(order_id)
            batch["status"] = "cancelled"
            batch["finalized_at"] = int(time.time())
            self.harness.control.counters["open_orders"] = 0
            return answer
        driver.control.cancel_order = cancel_and_finish

        self.assertEqual(driver.cleanup(), 0)
        record = self.read_cleanup()
        self.assertTrue(record["complete"])
        self.assertEqual(record["unfinished_jobs"], [])
        self.assertEqual(record["unresolved_creates"], [])
        self.assertEqual(record["cancelled_orders"],
                         [{"job": "s2", "order_id": batch["order_id"], "result": "cancelled"}])
        calls = self.harness.control.calls
        cancel_indexes = [idx for idx, call in enumerate(calls) if call[1] == "/cp/orders/cancel"]
        self.assertEqual(len(cancel_indexes), 1)
        receipts_after_cancel = [idx for idx, call in enumerate(calls)
                                 if call[1] == "/cp/receipts" and idx > cancel_indexes[0]]
        self.assertGreaterEqual(len(receipts_after_cancel), 2)

        # Re-running cleanup must not issue a duplicate successful cancellation.
        self.assertEqual(Driver(self.harness.manifest, past, self.out).cleanup(), 0)
        self.assertEqual([c for c in self.harness.control.calls if c[1] == "/cp/orders/cancel"],
                         [("POST", "/cp/orders/cancel", {"run": "rehearsal-unit", "order_id": batch["order_id"]})])

    def test_cleanup_no_duplicate_successful_cancellation_when_order_remains_live(self):
        batch, past = self.prepare_unresolved_live_pool("s2")
        self.assertEqual(Driver(self.harness.manifest, past, self.out).cleanup(), 4)
        record = self.read_cleanup()
        self.assertFalse(record["complete"])
        self.assertEqual(record["unfinished_jobs"], ["s2"])
        self.assertEqual(record["cancelled_orders"],
                         [{"job": "s2", "order_id": batch["order_id"], "result": "cancelled"}])
        self.assertEqual(len([c for c in self.harness.control.calls if c[1] == "/cp/orders/cancel"]), 1)

        # Even across a second cleanup invocation while still live, do not duplicate a successful cancel.
        self.assertEqual(Driver(self.harness.manifest, past, self.out).cleanup(), 4)
        self.assertEqual(len([c for c in self.harness.control.calls if c[1] == "/cp/orders/cancel"]), 1)

    def test_cleanup_failed_cancellation_is_bounded_and_retryable_on_next_cleanup(self):
        batch, past = self.prepare_unresolved_live_pool("s2")
        first = Driver(self.harness.manifest, past, self.out)
        attempts = [0]

        def fail_cancel(order_id):
            attempts[0] += 1
            raise AnswerError("POST /cp/orders/cancel answered 503")
        first.control.cancel_order = fail_cancel
        self.assertEqual(first.cleanup(), 4)
        self.assertEqual(attempts[0], 1)
        record = self.read_cleanup()
        self.assertFalse(record["complete"])
        self.assertEqual(record["cleanup_errors"]["cancel_order"], "failed:AnswerError")
        self.assertEqual(record["cancelled_orders"],
                         [{"job": "s2", "order_id": batch["order_id"], "result": "failed:AnswerError"}])

        # A subsequent cleanup may retry the failed cancellation and succeed.
        second = Driver(self.harness.manifest, past, self.out)
        real_cancel = second.control.cancel_order

        def cancel_and_finish(order_id):
            answer = real_cancel(order_id)
            batch["status"] = "cancelled"
            batch["finalized_at"] = int(time.time())
            self.harness.control.counters["open_orders"] = 0
            return answer
        second.control.cancel_order = cancel_and_finish
        self.assertEqual(second.cleanup(), 0)
        second_record = self.read_cleanup()
        self.assertTrue(second_record["complete"])
        self.assertEqual(second_record["cleanup_errors"], {})
        self.assertEqual(second_record["unfinished_jobs"], [])
        self.assertEqual(second_record["cancelled_orders"],
                         [{"job": "s2", "order_id": batch["order_id"], "result": "cancelled"}])
        self.assertEqual(Driver(self.harness.manifest, past, self.out).cleanup(), 0)
        self.assertEqual(len([c for c in self.harness.control.calls if c[1] == "/cp/orders/cancel"]), 1)

    def test_cleanup_handles_unavailable_receipts_without_unbounded_retry(self):
        # Subtest 1: receipts unavailable on every pass; candidate resolution still discovers and cancels order.
        batch, past = self.prepare_unresolved_live_pool("s2")
        driver = Driver(self.harness.manifest, past, self.out)
        receipt_calls = [0]

        def fail_receipts():
            receipt_calls[0] += 1
            raise AnswerError("GET /cp/receipts answered 503")
        driver.control.receipts = fail_receipts
        self.assertEqual(driver.cleanup(), 4)
        record = self.read_cleanup()
        self.assertFalse(record["complete"])
        self.assertEqual(record["cleanup_errors"]["reconcile"], "unavailable")
        self.assertEqual(record["cancelled_orders"],
                         [{"job": "s2", "order_id": batch["order_id"], "result": "cancelled"}])
        self.assertLessEqual(receipt_calls[0], 4)  # bounded: pass 0 + post-cancel pass 1 + final audit

        # Subtest 2: receipts succeed on pass 0, then become unavailable on post-cancel reconcile.
        harness2 = fakes.Harness()
        self.addCleanup(harness2.close)
        now2 = harness2.clock.now()
        fixed2 = fakes.FixedClock(now2)
        harness2.stub.clock = fixed2
        harness2.stub.ledger.now = fixed2.now
        batch2 = make_live_pool_batch(harness2, "s2")
        harness2.control.counters["open_orders"] = 1
        setup = Driver(harness2.manifest, fixed2, io.StringIO())
        setup.open()
        setup.journal.append({"k": "start", "epoch": now2})
        setup.journal.append({"k": "intent", "job": "s2", "kind": "pool", "phase": "plateau", "case": None,
                              "items": 2, "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
        setup.journal.append({"k": "ambiguous", "job": "s2", "why": "http_503", "http": 503,
                              "candidate": batch2["id"]})
        setup.journal.close()
        past2 = fakes.FixedClock(harness2.manifest["run"]["work_deadline"] + 1)
        driver2 = Driver(harness2.manifest, past2, io.StringIO())
        real_receipts = driver2.control.receipts
        real_cancel = driver2.control.cancel_order
        seen = [0]

        def fail_after_first_receipt():
            seen[0] += 1
            if seen[0] > 1:
                raise AnswerError("GET /cp/receipts answered 503")
            return real_receipts()

        def cancel_and_finish2(order_id):
            answer = real_cancel(order_id)
            batch2["status"] = "cancelled"
            batch2["finalized_at"] = int(time.time())
            harness2.control.counters["open_orders"] = 0
            return answer
        driver2.control.receipts = fail_after_first_receipt
        driver2.control.cancel_order = cancel_and_finish2
        self.assertEqual(driver2.cleanup(), 4)
        with open(os.path.join(harness2.state, "cleanup.json")) as source:
            record2 = json.load(source)
        self.assertFalse(record2["complete"])
        self.assertEqual(record2["cleanup_errors"]["reconcile"], "unavailable")

    def test_cleanup_handles_hard_stop_failure_and_controller_work_deadline_stop(self):
        # Subtest 1: control-plane stop fails; cleanup still cancels newly discovered order and refuses success.
        batch, past = self.prepare_unresolved_live_pool("s2")
        self.harness.control.fail_stop = 1
        driver = Driver(self.harness.manifest, past, self.out)
        real_cancel = driver.control.cancel_order

        def cancel_and_finish(order_id):
            answer = real_cancel(order_id)
            batch["status"] = "cancelled"
            batch["finalized_at"] = int(time.time())
            self.harness.control.counters["open_orders"] = 0
            return answer
        driver.control.cancel_order = cancel_and_finish
        self.assertEqual(driver.cleanup(), 4)
        record = self.read_cleanup()
        self.assertFalse(record["complete"])
        self.assertFalse(record["stop_confirmed"])
        self.assertEqual(record["cleanup_errors"]["stop"], "AnswerError")
        self.assertEqual(record["cancelled_orders"],
                         [{"job": "s2", "order_id": batch["order_id"], "result": "cancelled"}])

        # Subtest 2: independent controller work_deadline hard stop exits drain immediately and preserves stop file.
        harness2 = fakes.Harness()
        self.addCleanup(harness2.close)
        now = harness2.clock.now()
        before_deadline = fakes.FixedClock(now)
        harness2.stub.clock = before_deadline
        harness2.stub.ledger.now = before_deadline.now
        batch2 = make_live_pool_batch(harness2, "s2")
        harness2.control.counters["open_orders"] = 1
        stop_path = os.path.join(harness2.state, "stop.json")
        self.assertTrue(write_stop(stop_path, "work_deadline", "controller", now))
        setup = Driver(harness2.manifest, before_deadline, io.StringIO())
        setup.open()
        setup.journal.append({"k": "start", "epoch": now})
        setup.journal.append({"k": "intent", "job": "s2", "kind": "pool", "phase": "plateau", "case": None,
                              "items": 2, "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
        setup.journal.append({"k": "ambiguous", "job": "s2", "why": "http_503", "http": 503,
                              "candidate": batch2["id"]})
        setup.journal.close()
        driver2 = Driver(harness2.manifest, before_deadline, io.StringIO())
        real_cancel2 = driver2.control.cancel_order

        def cancel_and_finish2(order_id):
            answer = real_cancel2(order_id)
            batch2["status"] = "cancelled"
            batch2["finalized_at"] = int(time.time())
            harness2.control.counters["open_orders"] = 0
            return answer
        driver2.control.cancel_order = cancel_and_finish2
        self.assertEqual(driver2.cleanup(), 0)
        self.assertEqual(before_deadline.now(), now)  # exited drain immediately on controller:work_deadline
        self.assertEqual(read_stop(stop_path), "controller:work_deadline")
        with open(os.path.join(harness2.state, "cleanup.json")) as source:
            record2 = json.load(source)
        self.assertTrue(record2["complete"])
        self.assertEqual(record2["cancelled_orders"],
                         [{"job": "s2", "order_id": batch2["order_id"], "result": "cancelled"}])


if __name__ == "__main__":
    unittest.main()
