"""The paced driver against the stub and a fake gateway on loopback: exact
accounting after a timeout and after a restart, refusal at its limits,
missed arrivals at its bounds, forced-case jobs, re-reads and cleanup."""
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
from batchload.ownerfiles import CredentialError  # noqa: E402
from batchload.driver import Driver, Refused, read_stop, write_stop  # noqa: E402
from batchload.journal import JournalError, fold  # noqa: E402
from batchload.stub import PROVIDER_PATH  # noqa: E402

RESTARTED_DRIVER = """
import sys
sys.path.insert(0, sys.argv[1])
from batchload.driver import Driver, ScaledClock
from batchload.manifest import Manifest
sys.exit(Driver(Manifest.load(sys.argv[2]), ScaledClock(float(sys.argv[3]), float(sys.argv[4]))).submit())
"""


class FixedClock:
    def __init__(self, moment: float):
        self.moment = moment

    def now(self) -> float:
        return self.moment

    def sleep(self, seconds: float):
        self.moment += seconds


def short_deadlines(document):
    """A work deadline about four real seconds away, for runs that wait for
    it."""
    now = time.time()
    document["run"].update(start_not_after=fakes.utc(now + 60), submit_deadline=fakes.utc(now + 180),
                           work_deadline=fakes.utc(now + 240))


class DriverCase(unittest.TestCase):
    change = None

    def setUp(self):
        self.harness = fakes.Harness(change=self.change)
        self.addCleanup(self.harness.close)
        self.out = io.StringIO()

    def driver(self) -> Driver:
        return Driver(self.harness.manifest, self.harness.clock, self.out)

    def records(self, kind: str) -> list[dict]:
        return [record for record in self.harness.journal() if record["k"] == kind]

    def by_job(self, kind: str) -> dict:
        return {record["job"]: record for record in self.records(kind)}

    def wait_for(self, predicate, seconds=20.0):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.02)
        self.fail("condition not met in time")

    def in_thread(self, call):
        result = {}
        thread = threading.Thread(target=lambda: result.setdefault("value", call()), daemon=True)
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
        self.assertEqual(self.harness.gateway.creates, [f"s{n}" for n in range(1, 9)])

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
        self.wait_for(lambda: "s3" in self.by_job("ambiguous"))
        self.assertEqual(self.by_job("ambiguous")["s3"]["why"], "TimeoutError")
        self.harness.gateway.release.set()
        thread.join(60)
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


class UnresolvedTests(DriverCase):
    change = staticmethod(short_deadlines)

    def test_an_ambiguous_create_without_evidence_leaves_the_accounting_incomplete(self):
        self.harness.gateway.plan["s1"] = "drop_before"  # sent in full, then the connection ends; no job
        self.assertEqual(self.driver().submit(), 0)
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
             repr(self.harness.origin)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            self.wait_for(lambda: len(gateway.creates) >= 5)
        finally:
            process.terminate()  # the default action: no handler runs, like a crash
            _, errors = process.communicate(timeout=30)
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
        self.assertEqual([r["k"] for r in journal].count("open"), 2)  # the first run and the restart
        recorded = {r["job"] for r in journal if r["k"] in ("intent", "missed")}
        self.assertEqual(recorded, {f"s{n}" for n in range(1, 9)})
        for record in self.records("missed"):
            self.assertEqual(record["why"], "driver_absent")


class LimitTests(DriverCase):
    def journaled(self, *records):
        driver = self.driver()
        driver.open()
        for record in records:
            driver.journal.append(record)
        return driver

    def intent(self, job: str, items: int, **extra):
        return {"k": "intent", "job": job, "kind": "managed", "phase": "plateau", "case": None, "items": items,
                "bytes": 10, "due": 0.0, "late": 0.0, "sha256": "0" * 64, **extra}

    def test_each_limit_stops_submission_when_reached(self):
        now = self.harness.clock.now()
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
        for reason, records, items in cases:
            with self.subTest(reason=reason):
                if os.path.exists(journal):
                    os.unlink(journal)
                driver = self.journaled(*records)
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
        self.assertEqual(self.driver().submit(), 3)
        (stop,) = self.records("stop")
        self.assertEqual(stop["why"], "max_ambiguous_creates")
        sent = self.harness.gateway.creates
        self.assertLess(len(sent), 8)
        report = self.driver().report()
        self.assertGreater(report["accounting"]["kinds"]["managed"]["unsubmitted"]["jobs"]
                           + report["accounting"]["kinds"]["pool"]["unsubmitted"]["jobs"], 0)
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
        admin.arm("hold-s1", "s1", 0, 600, 8)
        admin.arm("hold-s2", "s2", 0, 600, 8)
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: any(r["k"] == "schedule_end" for r in self.harness.journal()))
        admin.release("hold-s1")
        admin.release("hold-s2")
        thread.join(60)
        self.assertEqual(result["value"], 0)
        missed = self.by_job("missed")
        self.assertEqual(set(missed), {f"s{n}" for n in range(3, 9)})
        self.assertEqual({record["why"] for record in missed.values()}, {"outstanding_jobs"})
        self.assertEqual(self.harness.gateway.creates, ["s1", "s2"])
        report = self.driver().report()
        self.assertEqual(sum(row[kind]["missed"] for row in report["minutes"] for kind in ("managed", "pool")), 12)
        self.assert_exact(report)


class CaseTests(DriverCase):
    def test_case_jobs_bind_their_held_requests_and_read_the_same_twice(self):
        self.assertEqual(self.driver().submit(), 0)
        admin = self.driver().admin
        with self.assertRaises(Refused):
            self.driver().case("stop", ["managed", "pool"], {"name": "two", "pass_first": 1, "max_hold": 600,
                                                             "max_held": 8})
        self.assertEqual(self.driver().case("stop", ["managed"], {"name": "stop-c1", "pass_first": 1,
                                                                  "max_hold": 600, "max_held": 8}), 0)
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


class CleanupTests(DriverCase):
    change = staticmethod(short_deadlines)

    def test_cleanup_cancels_unfinished_pool_orders_and_records_what_remains(self):
        admin = self.driver().admin
        # Exercise explicit cleanup before the stub clock reaches its own
        # cutoff. The stub suite separately checks independent expiry.
        self.harness.stub.clock = FixedClock(self.harness.clock.now())
        self.harness.stub.ledger.now = self.harness.stub.clock.now
        admin.arm("hold-s2", "s2", 0, 600, 8)  # s2 (Pool) cannot finish before the work deadline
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


class CrashThenResolveTests(DriverCase):
    def test_resolve_after_a_crash_settles_the_creates_left_in_flight(self):
        gateway = self.harness.gateway
        gateway.hold_after = 3
        process = subprocess.Popen(
            [sys.executable, "-c", RESTARTED_DRIVER, HERE, self.harness.manifest_path, str(fakes.FACTOR),
             repr(self.harness.origin)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            self.wait_for(lambda: len(gateway.creates) >= 5)
        finally:
            process.terminate()
            process.communicate(timeout=30)
        gateway.hold_after = None
        gateway.release.set()
        self.wait_for(gateway.finished)
        first = self.harness.journal()
        in_flight = {r["job"] for r in first if r["k"] == "intent"} - {
            r["job"] for r in first if r["k"] in ("accepted", "refused", "ambiguous")}
        self.assertGreaterEqual(len(in_flight), 2)
        self.assertEqual(self.driver().resolve(), 0, self.out.getvalue())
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
    def journal_ambiguous_pool_create(self, job: str, batch_id: str):
        driver = self.driver()
        driver.open()
        driver.journal.append({"k": "start", "epoch": self.harness.clock.now()})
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
        driver = self.journal_ambiguous_pool_create("s2", batch["id"])
        try:
            driver.resolve_once()
            self.harness.clock.sleep(30)
            driver.resolve_once()
        finally:
            driver.journal.close()
        outcomes = {r["outcome"] for r in self.records("resolved") if r["job"] == "s2"}
        self.assertNotIn("not_created", outcomes)
        self.assertLessEqual(outcomes, {"created_unidentified"})  # the stub saw its items; nothing more
        self.assertEqual(self.records("absent"), [])

    def test_a_named_batch_read_once_in_vain_is_still_the_create_s_when_the_receipts_list_it(self):
        gateway = self.harness.gateway
        gateway.plan["s2"] = "unconfirmed"
        gateway.ends["s2"] = "expired"  # abandoned: it ends with no result to name its create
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
        self.assertEqual(self.driver().submit(), 0)
        resolved = self.by_job("resolved")["s2"]
        self.assertEqual((resolved["outcome"], resolved["evidence"]), ("created", "control_plane_receipt_and_answer"))
        self.assertIsNone(self.by_job("terminal")["s2"]["verdict"]["refusal"])

    def test_a_named_batch_with_refused_results_is_the_create_s_and_stops_the_run(self):
        self.harness.gateway.plan["s2"] = "unconfirmed"
        self.harness.gateway.faults["s2"] = "alter"
        self.driver().submit()
        self.assertEqual(self.by_job("resolved")["s2"]["outcome"], "created")
        self.assertEqual(self.by_job("terminal")["s2"]["verdict"]["refusal"], "content")
        self.assertEqual(self.records("stop")[0]["why"], "verifier:content")
        self.assertEqual(self.records("foreign"), [])

    def test_one_empty_read_is_not_enough_to_say_not_created(self):
        missing = "batch_pool_" + "9" * 32
        driver = self.journal_ambiguous_pool_create("s2", missing)
        try:
            driver.resolve_once()
            driver.resolve_once()  # at once: not a poll interval later
            self.assertNotIn("s2", self.by_job("resolved"))
            self.harness.control.batches.append({"batch_id": missing, "kind": "pool"})
            self.harness.clock.sleep(self.harness.manifest["polling"]["interval_seconds"])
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
        self.harness.gateway.plan["s3"] = "made_then_400"
        self.harness.gateway.plan["s1"] = "hold"  # an ambiguous create, so the receipts are read
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: "s1" in self.by_job("ambiguous"))
        self.harness.gateway.release.set()
        thread.join(60)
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
    change = staticmethod(short_deadlines)

    def test_a_batch_that_ended_with_no_result_is_unattributed_until_it_can_be_named(self):
        gateway = self.harness.gateway
        gateway.plan["s3"] = "hold"
        gateway.ends["s3"] = "failed"  # no result will ever name its create
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: "s3" in self.by_job("ambiguous"))
        gateway.release.set()
        self.wait_for(lambda: self.records("unattributed"))
        driver = self.driver()
        self.assertEqual(self.records("foreign"), [])
        (record,) = self.records("unattributed")
        made = {batch["job"]: batch_id for batch_id, batch in gateway.jobs.items()}
        self.assertEqual((record["batch_id"], record["status"]), (made["s3"], "failed"))
        thread.join(60)
        self.assertEqual(len(self.records("unattributed")), 1)  # recorded once, read again each pass
        self.assertEqual(driver.resolve(), 4)
        self.assertIn(f"{made['s3']} unattributed (failed)", self.out.getvalue())
        report = self.driver().report()
        self.assertEqual(report["accounting"]["unattributed_batches"], [made["s3"]])
        self.assertFalse(report["accounting"]["complete"])


class ForeignCandidateTests(DriverCase):
    change = staticmethod(short_deadlines)  # the create stays unresolved until the work deadline

    def test_a_named_batch_that_answers_as_another_batch_is_foreign(self):
        self.harness.gateway.plan["s2"] = "unconfirmed"
        self.harness.gateway.faults["s2"] = "renamed"  # a read of it answers under another batch's id
        self.assertEqual(self.driver().submit(), 3)
        made = {batch["job"]: batch_id for batch_id, batch in self.harness.gateway.jobs.items()}
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["refusal"]), (made["s2"], "batch_id"))
        self.assertEqual([r["outcome"] for r in self.records("resolved") if r["job"] == "s2"],
                         ["created_unidentified"])  # the stub saw its items; the named batch is not its
        self.assertEqual(self.records("stop")[0]["why"], "foreign_batch")

    def test_a_named_batch_whose_results_name_another_job_is_foreign(self):
        self.harness.gateway.plan["s2"] = "unconfirmed"
        self.harness.gateway.faults["s2"] = "foreign_marker"
        self.assertEqual(self.driver().submit(), 3)
        made = {batch["job"]: batch_id for batch_id, batch in self.harness.gateway.jobs.items()}
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["refusal"]), (made["s2"], "unknown_item"))
        # The create stays unresolved: the stub saw its items, but the batch its answer named is not its.
        self.assertEqual([r["outcome"] for r in self.records("resolved") if r["job"] == "s2"],
                         ["created_unidentified"])
        self.assertEqual(self.records("stop")[0]["why"], "foreign_batch")


class ExpiredWithoutResultsTests(DriverCase):
    change = staticmethod(short_deadlines)

    def test_an_expired_batch_with_no_results_of_an_ambiguous_pool_create_is_unattributed(self):
        gateway = self.harness.gateway
        gateway.plan["s2"] = "hold"  # Pool: made, answered after the create timeout, no batch named
        gateway.ends["s2"] = "expired"  # unfilled: the gateway streams "results":[] for it
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: "s2" in self.by_job("ambiguous"))
        gateway.release.set()
        thread.join(60)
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
        self.assertEqual(self.driver().submit(), 3)  # a foreign batch stops the run
        self.assertEqual(self.records("stop")[0]["why"], "foreign_batch")
        (foreign,) = self.records("foreign")
        self.assertEqual((foreign["batch_id"], foreign["refusal"]), (stray["id"], "no_ambiguous_create_of_its_kind"))
        self.assertEqual(self.records("unattributed"), [])


class CleanupForeignTests(DriverCase):
    change = staticmethod(short_deadlines)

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
        connection = http.client.HTTPConnection("127.0.0.1", self.harness.ports[0], timeout=10)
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
            self.driver().case("stop", ["managed"], {"name": "hold-c1", "pass_first": 1, "max_hold": 600,
                                                     "max_held": 4})
        self.assertIn("outstanding bound", str(caught.exception))
        self.assertEqual(self.driver().admin.status()["barriers"], [])
        self.assertEqual(self.harness.gateway.creates, [])


SLOW_SYNCER = """
import sys, time
sys.path.insert(0, sys.argv[1])
from batchload.driver import Driver
from batchload.manifest import Manifest
driver = Driver(Manifest.load(sys.argv[2]))
page = driver.admin.ledger_page
def slow(offset, limit):
    open(sys.argv[3], "w").close()  # the copy is locked and its length read
    time.sleep(1.5)
    return page(offset, limit)
driver.admin.ledger_page = slow
driver.sync_ledger()
"""


class CopyLockTests(DriverCase):
    def test_a_second_process_waits_while_the_first_syncs_the_copy(self):
        LedgerCopyTests.post(self, 0)
        ready = os.path.join(self.harness.directory, "syncing")
        process = subprocess.Popen([sys.executable, "-c", SLOW_SYNCER, HERE, self.harness.manifest_path, ready],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            self.wait_for(lambda: os.path.exists(ready))
            LedgerCopyTests.post(self, 1)
            self.driver().sync_ledger()  # this process's sync waits for the other's lock
        finally:
            _, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors)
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
        late = FixedClock(self.harness.manifest["run"]["submit_deadline"])
        driver = Driver(self.harness.manifest, late, self.out)
        driver.open()
        try:
            self.assertEqual(driver.limit_reason(1), "submit_deadline")
        finally:
            driver.journal.close()
        with self.assertRaises(Refused) as caught:
            Driver(self.harness.manifest, late, self.out).submit()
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
        admin.arm("hold-s1", "s1", 0, 600, 8)
        admin.arm("hold-s2", "s2", 0, 600, 8)
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: any(r["k"] == "schedule_end" for r in self.harness.journal()))
        admin.release("hold-s1")
        admin.release("hold-s2")
        thread.join(60)
        missed = self.by_job("missed")
        self.assertEqual(set(missed), {f"s{n}" for n in range(3, 9)})
        self.assertEqual({record["why"] for record in missed.values()}, {"outstanding_bytes"})
        self.assertEqual(self.harness.gateway.creates, ["s1", "s2"])


class InflightBoundTests(DriverCase):
    @staticmethod
    def change(document):
        document["limits"]["max_inflight_calls"] = 3  # two for polls, one for creates
        document["limits"]["max_ambiguous_creates"] = 8

    def test_creates_beyond_the_calls_in_flight_are_missed_not_queued(self):
        self.harness.gateway.hold_after = 0  # every create is made and then held past its timeout
        thread, result = self.in_thread(self.driver().submit)
        self.wait_for(lambda: any(r["k"] == "schedule_end" for r in self.harness.journal()))
        self.harness.gateway.release.set()
        thread.join(60)
        missed = self.by_job("missed")
        self.assertTrue(missed)
        self.assertEqual({record["why"] for record in missed.values()}, {"inflight_calls"})
        sent = self.records("intent")
        self.assertEqual(len(self.harness.gateway.creates), len(sent))
        for record in sent:  # each sent on time, none after waiting for a call to end
            self.assertLess(record["late"], 5.0)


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
        self.assertEqual(checked, [f"s{n}" for n in range(1, 9)])
        self.assertEqual(late, [])


class LatenessTests(DriverCase):
    def test_late_dispatches_are_counted_by_minute(self):
        driver = self.driver()
        dispatch = driver._dispatch

        def late(*args):
            self.harness.clock.sleep(1.5)  # a scheduler held up by a second and a half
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


if __name__ == "__main__":
    unittest.main()
