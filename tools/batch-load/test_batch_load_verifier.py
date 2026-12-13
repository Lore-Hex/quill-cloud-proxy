"""The streamed result verifier: what it accepts, what it counts, and each
refusal."""
import copy
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import loopback_fakes as fakes  # noqa: E402
from batchload import fixtures  # noqa: E402
from batchload.manifest import Manifest  # noqa: E402
from batchload.verifier import Expectation, Limits, Refusal, verify  # noqa: E402

BATCH = "batch_" + "ab" * 16
POOL = "batch_pool_" + "cd" * 16
LIMITS = Limits(max_stream_bytes=1 << 20, max_item_bytes=4096)


def manifest() -> Manifest:
    urls = {"gateway": "https://gateway.example.test", "control": "https://control.example.test/cp",
            "storage": "https://storage.example.test"}
    raw = json.dumps(fakes.manifest_document("/var/trload/unit", 1_800_000_000, {"provider": 1, "admin": 2},
                                             urls)).encode()
    return Manifest(raw)


MANIFEST = manifest()


def expectation(kind="managed", batch_id=BATCH, items=3, order_id=None, run=None) -> Expectation:
    name, profile = MANIFEST.profile("plateau")
    return Expectation(batch_id=batch_id, kind=kind, job="s4", phase="plateau", items=items, order_id=order_id,
                       run=run or MANIFEST.run, seed=MANIFEST.seed, version=MANIFEST.version, profile_name=name,
                       profile=profile, text_bytes=96, max_tokens=8)


def item(expect: Expectation, index: int) -> dict:
    marker = fixtures.Marker(expect.run, expect.phase, expect.kind, expect.job, index)
    text, completion, finish = fixtures.expected_output(expect.seed, expect.version, expect.profile_name,
                                                        expect.profile, marker, expect.max_tokens)
    cid = fixtures.custom_id(expect.job, index)
    body = {"id": "chatcmpl-x", "object": "chat.completion", "created": 1, "model": "trustedrouter/stand-in",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": finish}],
            "usage": {"prompt_tokens": 7, "completion_tokens": completion, "total_tokens": 7 + completion,
                      "cost": 0}}
    return {"id": fixtures.result_id(expect.batch_id, cid), "custom_id": cid,
            "response": {"status_code": 200, "request_id": "req", "body": body}, "error": None}


def failed(expect: Expectation, index: int) -> dict:
    cid = fixtures.custom_id(expect.job, index)
    return {"id": fixtures.result_id(expect.batch_id, cid), "custom_id": cid, "response": None,
            "error": {"message": "upstream failed", "type": "server_error", "code": "batch_request_failed"}}


def stream(expect: Expectation, items=None, status="completed", counts=None, head=None, tail=None) -> bytes:
    items = [item(expect, n) for n in range(expect.items)] if items is None else items
    done = counts or {"total": expect.items, "completed": sum(1 for i in items if i["response"]),
                      "failed": sum(1 for i in items if i["response"] is None)}
    head = {"id": expect.batch_id, "object": "batch", "endpoint": "/v1/chat/completions", "model": "m",
            "completion_window": "24h", "status": status, "created_at": 1, "finalized_at": 2,
            "request_counts": done, "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2,
                                              "cost": 0, "is_byok": False}, **(head or {})}
    prefix = json.dumps(head, separators=(",", ":"))[:-1].encode()
    if status in ("completed", "expired"):
        body = prefix + b',"results":[' + b",".join(json.dumps(i).encode() for i in items) + b"]"
    else:
        body = prefix + b',"results":null'
    tail = {"error": None, **({"pool": {"max_price": "100%", "finish_within": "1h", "on_deadline": "cancel",
                                         "min_privacy": "open", "order_id": expect.order_id or "order_1"}}
                              if expect.kind == "pool" else {}), **(tail or {})}
    for key, value in tail.items():
        body += b"," + json.dumps(key).encode() + b":" + json.dumps(value).encode()
    return body + b"}"


def run(data: bytes, expect: Expectation | None, limits=LIMITS, piece=None, resolve=None) -> dict:
    source = io.BytesIO(data)
    read = source.read if piece is None else (lambda size: source.read(min(size, piece)))
    return verify(read, limits, expect, resolve)


class AcceptTests(unittest.TestCase):
    def test_a_complete_managed_result_is_counted_and_hashed(self):
        expect = expectation()
        verdict = run(stream(expect), expect)
        self.assertIsNone(verdict["refusal"], verdict)
        self.assertEqual((verdict["status"], verdict["items_ok"], verdict["items_failed"], verdict["items_missing"]),
                         ("completed", 3, 0, 0))
        self.assertEqual(len(verdict["result_sha256"]), 64)

    def test_the_same_bytes_in_one_byte_pieces_give_the_same_verdict(self):
        expect = expectation()
        self.assertEqual(run(stream(expect), expect, piece=1), run(stream(expect), expect))

    def test_failed_items_are_counted_not_refused(self):
        expect = expectation()
        items = [item(expect, 0), failed(expect, 1), item(expect, 2)]
        verdict = run(stream(expect, items), expect)
        self.assertIsNone(verdict["refusal"])
        self.assertEqual((verdict["items_ok"], verdict["items_failed"], verdict["errors"]),
                         (2, 1, {"batch_request_failed": 1}))

    def test_a_pool_result_needs_its_order_and_open_privacy(self):
        expect = expectation("pool", POOL, order_id="order_9")
        self.assertIsNone(run(stream(expect), expect)["refusal"])
        wrong = expectation("pool", POOL, order_id="order_8")
        self.assertEqual(run(stream(expect), wrong)["refusal"], "pool")
        closed = stream(expect, tail={"pool": {"min_privacy": "confidential", "order_id": "order_9"}})
        self.assertEqual(run(closed, expect)["refusal"], "pool")

    def test_an_expired_batch_may_lack_items(self):
        expect = expectation()
        verdict = run(stream(expect, [item(expect, 0), item(expect, 2)], status="expired"), expect)
        self.assertIsNone(verdict["refusal"])
        self.assertEqual(verdict["items_missing"], 1)

    def test_a_running_batch_has_no_results(self):
        expect = expectation()
        verdict = run(stream(expect, [], status="in_progress", counts={"total": 3, "completed": 1, "failed": 0}),
                      expect)
        self.assertIsNone(verdict["refusal"])
        self.assertEqual((verdict["status"], verdict["completed"], verdict["results"]), ("in_progress", 1, None))

    def test_the_job_may_be_named_by_the_first_result(self):
        expect = expectation()
        seen = []
        verdict = run(stream(expect), None, resolve=lambda job: seen.append(job) or expect)
        self.assertIsNone(verdict["refusal"])
        self.assertEqual((seen, verdict["job"]), (["s4"], "s4"))


class RefusalTests(unittest.TestCase):
    def refused(self, data: bytes, code: str, expect=None, limits=LIMITS):
        verdict = run(data, expect or expectation(), limits)
        self.assertEqual(verdict["refusal"], code, verdict)
        self.assertIsNone(verdict["result_sha256"])
        return verdict

    def test_an_interrupted_stream_is_incomplete(self):
        data = stream(expectation())
        for cut in (len(data) - 1, len(data) // 2, 40):
            with self.subTest(cut=cut):
                verdict = run(data[:cut], expectation())
                self.assertIn(verdict["refusal"], ("incomplete_stream", "malformed_json"))
        self.refused(data[:len(data) // 2], "incomplete_stream")

    def test_a_transport_failure_while_reading_is_incomplete(self):
        def read(_size):
            raise Refusal("incomplete_stream", "IncompleteRead")
        self.assertEqual(verify(read, LIMITS, expectation())["refusal"], "incomplete_stream")

    def test_duplicates_unknown_ids_missing_items_and_order(self):
        expect = expectation()
        good = [item(expect, n) for n in range(3)]
        self.refused(stream(expect, good + good[-1:], counts={"total": 3, "completed": 4, "failed": 0}),
                     "duplicate_item")
        foreign = copy.deepcopy(good)
        foreign[1]["custom_id"] = fixtures.custom_id("s5", 1)
        self.refused(stream(expect, foreign), "unknown_item")
        beyond = copy.deepcopy(good)
        beyond[2]["custom_id"] = fixtures.custom_id("s4", 3)
        self.refused(stream(expect, beyond), "unknown_item")
        self.refused(stream(expect, good[:2], counts={"total": 3, "completed": 2, "failed": 0}), "missing_item")
        self.refused(stream(expect, [good[1], good[0], good[2]]), "out_of_order")
        renamed = copy.deepcopy(good)
        renamed[0]["id"] = "batch_req_" + "0" * 24
        self.refused(stream(expect, renamed), "result_id")

    def test_answers_must_be_the_ones_the_stand_in_was_scheduled_to_give(self):
        expect = expectation()
        good = [item(expect, n) for n in range(3)]
        swapped = copy.deepcopy(good)
        swapped[0]["response"]["body"]["choices"][0]["message"]["content"] = \
            good[1]["response"]["body"]["choices"][0]["message"]["content"]
        self.refused(stream(expect, swapped), "content")
        usage = copy.deepcopy(good)
        usage[2]["response"]["body"]["usage"]["completion_tokens"] += 1
        self.refused(stream(expect, usage), "usage")
        finish = copy.deepcopy(good)
        finish[0]["response"]["body"]["choices"][0]["finish_reason"] = "length"
        self.refused(stream(expect, finish), "finish_reason")
        prompt = copy.deepcopy(good)
        prompt[1]["response"]["body"]["usage"]["prompt_tokens"] += 1
        self.refused(stream(expect, prompt), "usage")
        total = copy.deepcopy(good)
        total[1]["response"]["body"]["usage"]["total_tokens"] += 1
        self.refused(stream(expect, total), "usage")
        mine = good[0]["response"]["body"]["choices"][0]["message"]["content"]
        theirs = fixtures.result_marker(expect.seed, "another-run", expect.job, 0)
        self.assertEqual(mine.split()[1], fixtures.result_marker(expect.seed, expect.run, expect.job, 0))
        self.assertNotEqual(theirs, mine.split()[1])  # the marker names the run
        marked = copy.deepcopy(good)  # this run's text with another run's marker in it
        marked[0]["response"]["body"]["choices"][0]["message"]["content"] = mine.replace(mine.split()[1], theirs)
        self.refused(stream(expect, marked), "content")
        other_run = expectation(run="another-run")  # the same job and item numbers in another run
        borrowed = [item(other_run, n) for n in range(3)]
        for entry, ours in zip(borrowed, good, strict=True):
            entry["id"] = ours["id"]
        self.assertNotEqual(borrowed[0]["response"]["body"]["choices"][0]["message"]["content"],
                            good[0]["response"]["body"]["choices"][0]["message"]["content"])
        self.refused(stream(expect, borrowed), "content")
        status = copy.deepcopy(good)
        status[0]["response"]["status_code"] = 500
        self.refused(stream(expect, status), "response_shape")
        both = copy.deepcopy(good)
        both[0]["error"] = {"code": "x"}
        self.refused(stream(expect, both), "item_shape")

    def test_any_charge_is_refused(self):
        expect = expectation()
        good = [item(expect, n) for n in range(3)]
        for name, value in (("cost", 0.000001), ("cost_microdollars", 1), ("total_cost_microdollars", 5)):
            charged = copy.deepcopy(good)
            charged[1]["response"]["body"]["usage"][name] = value
            with self.subTest(field=name):
                self.refused(stream(expect, charged), "nonzero_cost")
        self.refused(stream(expect, head={"usage": {"cost": 0.25}}), "nonzero_cost")

    def test_an_expired_batch_s_counts_must_match_its_results(self):
        expect = expectation()
        present = [item(expect, 0), failed(expect, 2)]
        self.assertIsNone(run(stream(expect, present, status="expired"), expect)["refusal"])
        for counts in ({"total": 3, "completed": 2, "failed": 1}, {"total": 3, "completed": 1, "failed": 0},
                       {"total": 3, "completed": 0, "failed": 1}):
            with self.subTest(counts=counts):
                self.refused(stream(expect, present, status="expired", counts=counts), "counts")

    def test_the_batch_must_be_the_expected_one(self):
        expect = expectation()
        self.refused(stream(expect, head={"id": "batch_" + "ee" * 16}), "batch_id")
        self.refused(stream(expect, counts={"total": 4, "completed": 3, "failed": 0}), "counts")
        self.refused(stream(expect, counts={"total": 3, "completed": 2, "failed": 1}), "counts")
        self.refused(stream(expect, head={"status": "done"}), "batch_shape")
        self.refused(stream(expect, tail={"pool": {"order_id": "x"}}), "pool")
        self.refused(stream(expect, tail={"error": {"code": "x"}}), "batch_shape")
        running = stream(expect, status="in_progress").replace(b'"results":null', b'"results":[]')
        self.refused(running, "unexpected_results")
        self.refused(stream(expect, status="completed").replace(b'"results":[', b'"results":null,"x":['),
                     "missing_results")

    def test_json_must_be_strict_and_bounded(self):
        expect = expectation()
        data = stream(expect)
        self.refused(data + b" {}", "trailing_data")
        self.refused(data.replace(b'"object":"batch"', b'"object":"batch","object":"batch"', 1), "duplicate_key")
        self.refused(data.replace(b'"created_at":1', b'"created_at":NaN', 1), "malformed_json")
        self.refused(data, "item_too_large", limits=Limits(1 << 20, 256))
        self.refused(data, "stream_too_large", limits=Limits(len(data) - 1, 4096))
        late = stream(expect, head={"id": None}).replace(b'"id":null,', b"", 1)
        late = late[:-1] + b',"id":"' + BATCH.encode() + b'"}'
        self.refused(late, "results_before_fields")
        self.refused(b"[]", "malformed_json")
        self.refused(b"", "incomplete_stream")

    def test_a_result_no_journal_job_names_is_refused(self):
        expect = expectation()
        verdict = run(stream(expect), None, resolve=lambda job: None)
        self.assertEqual((verdict["refusal"], verdict["job"]), ("unknown_item", None))

    def test_streamed_item_refusal_captures_valid_status_only_and_never_trusts_order_id(self):
        pool_expect = expectation("pool", POOL, order_id="order_9")
        good = [item(pool_expect, n) for n in range(3)]
        charged = copy.deepcopy(good)
        charged[0]["response"]["body"]["usage"]["cost"] = 0.01

        # Completed / expired item refusal captures actual terminal status (direct and via resolve), never order_id.
        for status in ("completed", "expired"):
            data = stream(pool_expect, charged, status=status)
            verdict = run(data, pool_expect)
            self.assertEqual((verdict["refusal"], verdict["status"], verdict["order_id"], verdict["result_sha256"]),
                             ("nonzero_cost", status, None, None))
            resolved = run(data, None, resolve=lambda job, _e=pool_expect: _e)
            self.assertEqual((resolved["refusal"], resolved["status"], resolved["job"], resolved["order_id"]),
                             ("nonzero_cost", status, "s4", None))

        # Live in_progress item refusal captures non-terminal status and never trusts an order_id before or after.
        live_data = stream(pool_expect, charged, status="completed", head={"status": "in_progress"})
        live = run(live_data, pool_expect)
        self.assertEqual((live["refusal"], live["status"], live["order_id"]), ("nonzero_cost", "in_progress", None))

        # Pool block before results with matching order_id still must never populate verdict["order_id"] on refusal.
        head_with_pool = {
            "id": pool_expect.batch_id, "object": "batch", "status": "in_progress",
            "request_counts": {"total": 3, "completed": 3, "failed": 0},
            "pool": {"min_privacy": "open", "order_id": "order_9"},
        }
        before_results = (json.dumps(head_with_pool, separators=(",", ":"))[:-1]
                          + ',"results":[' + ",".join(json.dumps(i) for i in charged) + '],"error":null}').encode()
        live_before = run(before_results, pool_expect)
        self.assertEqual((live_before["refusal"], live_before["status"], live_before["order_id"]),
                         ("nonzero_cost", "in_progress", None))

        # Missing or invalid status keeps verdict["status"] as None.
        for bad_status in (None, "running"):
            verdict = run(stream(pool_expect, charged, status="completed", head={"status": bad_status}), pool_expect)
            self.assertEqual((verdict["refusal"], verdict["status"], verdict["order_id"]), ("nonzero_cost", None, None))
        no_status = stream(pool_expect, charged, status="completed", head={"status": None}).replace(
            b'"status":null,', b"", 1)
        missing = run(no_status, pool_expect)
        self.assertEqual((missing["refusal"], missing["status"], missing["order_id"]),
                         ("results_before_fields", None, None))

    def test_untrusted_identity_pool_framing_or_incomplete_refusal_never_captures_status(self):
        pool_expect = expectation("pool", POOL, order_id="order_9")
        good = [item(pool_expect, n) for n in range(3)]
        charged = copy.deepcopy(good)
        charged[0]["response"]["body"]["usage"]["cost"] = 0.01

        # Wrong batch id, foreign item, non-batch object, mismatched pool before results, duplicate key, incomplete.
        renamed = run(stream(pool_expect, good, head={"id": "batch_pool_" + "ee" * 16}), pool_expect)
        self.assertEqual((renamed["refusal"], renamed["status"], renamed["order_id"]), ("batch_id", None, None))

        foreign = copy.deepcopy(good)
        foreign[0]["custom_id"] = fixtures.custom_id("s9", 0)
        foreign_verdict = run(stream(pool_expect, foreign), pool_expect)
        self.assertEqual((foreign_verdict["refusal"], foreign_verdict["status"], foreign_verdict["order_id"]),
                         ("unknown_item", None, None))

        wrong_object = run(stream(pool_expect, charged, head={"object": "other"}), pool_expect)
        self.assertEqual((wrong_object["refusal"], wrong_object["status"]), ("nonzero_cost", None))

        wrong_pool_head = {
            "id": pool_expect.batch_id, "object": "batch", "status": "completed",
            "request_counts": {"total": 3, "completed": 3, "failed": 0},
            "pool": {"min_privacy": "open", "order_id": "order_wrong"},
        }
        wrong_pool_data = (json.dumps(wrong_pool_head, separators=(",", ":"))[:-1]
                           + ',"results":[' + ",".join(json.dumps(i) for i in charged) + '],"error":null}').encode()
        wrong_pool = run(wrong_pool_data, pool_expect)
        self.assertEqual((wrong_pool["refusal"], wrong_pool["status"], wrong_pool["order_id"]),
                         ("nonzero_cost", None, None))

        wrong_tail_pool = run(stream(pool_expect, good, tail={"pool": {"min_privacy": "open", "order_id": "order_8"}}),
                              pool_expect)
        self.assertEqual((wrong_tail_pool["refusal"], wrong_tail_pool["status"], wrong_tail_pool["order_id"]),
                         ("pool", None, None))

        full = stream(pool_expect, good)
        truncated = run(full[:len(full) // 2], pool_expect)
        self.assertEqual((truncated["refusal"], truncated["status"], truncated["order_id"]),
                         ("incomplete_stream", None, None))

        dup = run(full.replace(b'"status":"completed"', b'"status":"completed","status":"in_progress"', 1), pool_expect)
        self.assertEqual((dup["refusal"], dup["status"], dup["order_id"]), ("duplicate_key", None, None))


if __name__ == "__main__":
    unittest.main()
