"""The paced driver against the stub and a fake gateway on loopback: exact
accounting after a timeout and after a restart, refusal at its limits,
missed arrivals at its bounds, forced-case jobs, re-reads and cleanup."""
import io
import json
import os
import subprocess
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import loopback_fakes as fakes  # noqa: E402
from batchload.credentials import CredentialError  # noqa: E402
from batchload.driver import Driver, Refused, read_stop, write_stop  # noqa: E402
from batchload.journal import JournalError, fold  # noqa: E402

RESTARTED_DRIVER = """
import sys
sys.path.insert(0, sys.argv[1])
from batchload.driver import Driver, ScaledClock
from batchload.manifest import Manifest
sys.exit(Driver(Manifest.load(sys.argv[2]), ScaledClock(float(sys.argv[3]), float(sys.argv[4]))).submit())
"""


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
        self.assertNotIn(self.harness.key, repr(vars(self.driver())))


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
                         ("not_created", "gateway_not_found"))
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
        admin.arm("stop-c1", "c1", 1, 600, 8)
        self.assertEqual(self.driver().case("stop", ["managed"]), 0)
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
        self.assertEqual(self.records("stop"), [])  # cleanup stops creates, not the run's authorizations
        with self.assertRaises(Refused):
            self.driver().submit()


if __name__ == "__main__":
    unittest.main()
