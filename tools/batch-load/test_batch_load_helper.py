"""The bounded rewrite helper against a loopback object store."""
import io
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import loopback_fakes as fakes  # noqa: E402
from batchload.helper import Helper, HelperRefused  # noqa: E402
from batchload.journal import Journal  # noqa: E402

MANAGED = "batch_" + "1a" * 16
POOL = "batch_pool_" + "2b" * 16
RECORD = b'{"id":"' + MANAGED.encode() + b'","status":"in_progress","lease_owner":"w1","lease_until":99}'


class HelperCase(unittest.TestCase):
    def setUp(self):
        self.harness = fakes.Harness(gateway=False, start_stub=False)
        self.addCleanup(self.harness.close)
        self.storage = self.harness.storage
        journal = Journal(os.path.join(self.harness.state, "journal.jsonl"), self.harness.manifest.sha256,
                          self.harness.clock)
        for job, kind, case, batch_id in (("c1", "managed", "rewrite", MANAGED), ("c2", "pool", "rewrite", POOL),
                                          ("c3", "managed", "stop", "batch_" + "3c" * 16),
                                          ("s1", "managed", None, "batch_" + "4d" * 16)):
            journal.append({"k": "intent", "job": job, "kind": kind, "phase": case or "plateau", "case": case,
                            "items": 3, "bytes": 1, "due": 0.0, "late": 0.0, "sha256": "0" * 64})
            journal.append({"k": "accepted", "job": job, "batch_id": batch_id, "order_id": None,
                            "status": "in_progress", "http": 202, "took": 0.1})
        journal.close()
        self.name = f"trustedrouter-batches/v1/active/{MANAGED}.json"
        self.storage.objects[self.name] = (RECORD, 5)
        self.out = io.StringIO()

    def helper(self) -> Helper:
        return Helper(self.harness.manifest, self.harness.clock, self.out)

    def receipts(self) -> list[dict]:
        with open(os.path.join(self.harness.state, "helper.jsonl")) as source:
            return [json.loads(line) for line in source]


class RewriteTests(HelperCase):
    def test_it_writes_the_same_bytes_under_the_generation_it_read(self):
        self.assertEqual(self.helper().rewrite("c1"), 0)
        self.assertEqual(self.storage.objects[self.name], (RECORD, 6))
        (read, write) = self.storage.requests
        self.assertEqual((read[0], read[2]), ("GET", {"alt": ["media"]}))
        self.assertTrue(read[1].endswith("/o/" + self.name.replace("/", "%2F")))
        self.assertEqual((write[0], write[2]), ("POST", {"uploadType": ["media"], "name": [self.name],
                                                         "ifGenerationMatch": ["5"]}))
        receipts = self.receipts()
        self.assertEqual([(r["k"], r.get("generation"), r["status"]) for r in receipts],
                         [("read", 5, 200), ("write", 6, 200)])
        self.assertEqual(receipts[1]["if_generation_match"], 5)
        self.assertEqual(receipts[0]["sha256"], receipts[1]["sha256"])
        with open(os.path.join(self.harness.state, "helper.jsonl"), "rb") as source:
            self.assertNotIn(b"lease_owner", source.read())  # hashes and sizes, never the body

    def test_a_worker_write_between_the_read_and_the_write_is_the_recorded_conflict(self):
        self.storage.after_read = self.storage.bump
        self.assertEqual(self.helper().rewrite("c1"), 0)
        self.assertEqual([(r["k"], r["status"]) for r in self.receipts()], [("read", 200), ("write", 412)])
        self.assertEqual(self.storage.objects[self.name], (RECORD, 6))  # the worker's generation stands

    def test_a_pool_job_names_its_auction_record(self):
        name = f"trustedrouter-batches/v1/auction/active/{POOL}.json"
        self.storage.objects[name] = (b"{}", 9)
        self.assertEqual(self.helper().rewrite("c2"), 0)
        self.assertEqual(self.storage.objects[name], (b"{}", 10))


class BoundTests(HelperCase):
    def test_only_the_rewrite_case_job_is_ever_touched(self):
        for job in ("c3", "s1", "c9"):
            with self.subTest(job=job):
                with self.assertRaises(HelperRefused):
                    self.helper().rewrite(job)
        self.assertEqual(self.storage.requests, [])

    def test_attempts_are_bounded_across_invocations(self):
        self.storage.answer_status = 503
        self.assertEqual(self.helper().rewrite("c1"), 7)
        with self.assertRaises(HelperRefused):
            self.helper().rewrite("c1")
        self.assertEqual(len(self.storage.requests), 3)
        self.assertEqual([r["attempt"] for r in self.receipts()], [1, 2, 3])

    def test_an_object_beyond_the_size_bound_is_never_written(self):
        self.storage.objects[self.name] = (b"x" * 70_000, 5)
        with self.assertRaises(HelperRefused):
            self.helper().rewrite("c1")
        self.assertEqual([method for method, _, _ in self.storage.requests], ["GET"])

    def test_it_never_lists_and_names_one_object(self):
        self.helper().rewrite("c1")
        self.helper().observe("c1", 2, 1.0)
        one = "/storage/v1/b/unit-batch-bucket/o/" + self.name.replace("/", "%2F")
        for method, path, query in self.storage.requests:
            if method == "GET":
                self.assertEqual(path, one)  # a list would GET the collection, .../o
            else:
                self.assertEqual((path, query["name"]), ("/upload/storage/v1/b/unit-batch-bucket/o", [self.name]))
            self.assertNotIn("prefix", query)


class ObserveTests(HelperCase):
    def test_observe_reads_metadata_a_bounded_number_of_times(self):
        self.assertEqual(self.helper().observe("c1", 3, 1.0), 0)
        self.assertEqual([(method, query) for method, _, query in self.storage.requests], [("GET", {})] * 3)
        self.assertEqual([(r["k"], r["generation"], r["size"]) for r in self.receipts()],
                         [("metadata", 5, len(RECORD))] * 3)
        with self.assertRaises(HelperRefused):
            self.helper().observe("c1", 101, 1.0)


if __name__ == "__main__":
    unittest.main()
