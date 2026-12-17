"""The stand-in provider on loopback: answers, ledger, addresses, barriers,
forced errors, caps, expiry, restart and its TLS frontend."""
import ast
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import loopback_fakes as fakes  # noqa: E402
from batchload import fixtures  # noqa: E402
from batchload.httpclient import CallError, Endpoint  # noqa: E402
from batchload.ownerfiles import CredentialError  # noqa: E402
from batchload.stub import PROVIDER_PATH, LedgerError, Stub  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as source:
        return source.read()


class StubCase(unittest.TestCase):
    change = None

    def setUp(self):
        self.harness = fakes.Harness(change=self.change, gateway=False)
        self.addCleanup(self.harness.close)
        self.port, self.admin_port = self.harness.ports

    def text(self, job="s1", item=0, phase="plateau", kind="managed"):
        return fixtures.item_text("rehearsal-unit", phase, kind, job, item, 96)

    def body(self, job="s1", item=0, stream=False, **changes):
        document = {"model": "stand-in-wire-1", "messages": [{"role": "user", "content": self.text(job, item)}],
                    "max_tokens": 8, "stream": stream}
        document.update(changes)
        return json.dumps(document).encode()

    def post(self, body: bytes, headers=None, credential=None, path=PROVIDER_PATH, timeout=fakes.GUARD):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            sent = {"Authorization": "Bearer " + (credential or self.harness.provider_key),
                    "Content-Type": "application/json"}
            sent.update(headers or {})
            connection.request("POST", path, body, sent)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def admin(self, method, path, document=None, credential=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.admin_port, timeout=fakes.GUARD)
        try:
            body = None if document is None else json.dumps(document).encode()
            connection.request(method, path, body, {"Authorization": "Bearer " + (credential or
                                                                                  self.harness.admin_key)})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def expected(self, job="s1", item=0):
        manifest = self.harness.manifest
        name, profile = manifest.profile("plateau")
        marker = fixtures.Marker("rehearsal-unit", "plateau", "managed", job, item)
        return fixtures.expected_output(manifest.seed, manifest.version, name, profile, marker, 8)

    def records(self, kind):
        return [record for record in self.harness.ledger() if record["k"] == kind]

    def wait_for(self, predicate, seconds=fakes.GUARD):
        fakes.wait_for(predicate, seconds, interval=0.01)

    def join(self, thread: threading.Thread, seconds=fakes.GUARD):
        fakes.join(thread, seconds)


class AnswerTests(StubCase):
    def test_a_json_answer_carries_the_scheduled_text_usage_and_finish(self):
        status, _, raw = self.post(self.body())
        self.assertEqual(status, 200)
        answer = json.loads(raw)
        text, completion, finish = self.expected()
        self.assertEqual(answer["choices"][0]["message"]["content"], text)
        self.assertTrue(text.startswith(fixtures.RESULT_WORD + " "))
        self.assertEqual(answer["choices"][0]["finish_reason"], finish)
        self.assertEqual(answer["usage"], {"prompt_tokens": 7, "completion_tokens": completion,
                                           "total_tokens": 7 + completion})
        (arrive,) = self.records("arrive")
        self.assertEqual((arrive["attempt"], arrive["client"], arrive["stream"]), (1, "127.0.0.1", False))
        self.assertEqual(arrive["marker"], {"run": "rehearsal-unit", "phase": "plateau", "kind": "managed",
                                            "job": "s1", "item": 0})
        (end,) = self.records("end")
        self.assertEqual((end["arrive"], end["status"], end["outcome"], end["cancelled"]),
                         (arrive["seq"], 200, "answered", False))
        self.assertEqual(end["bytes_out"] > len(raw), True)

    def test_a_stream_has_valid_chunks_a_usage_chunk_and_the_terminal_marker(self):
        status, headers, raw = self.post(self.body(item=1, stream=True))
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "text/event-stream")
        events = [line[6:] for line in raw.decode().split("\n") if line.startswith("data: ")]
        self.assertEqual(events[-1], "[DONE]")
        chunks = [json.loads(event) for event in events[:-1]]
        self.assertTrue(all(chunk["object"] == "chat.completion.chunk" for chunk in chunks))
        text, completion, finish = self.expected(item=1)
        self.assertEqual("".join(c["choices"][0]["delta"].get("content", "") for c in chunks if c["choices"]), text)
        self.assertEqual([c["choices"][0]["finish_reason"] for c in chunks if c["choices"]][-1], finish)
        self.assertEqual(chunks[-1]["choices"], [])
        self.assertEqual(chunks[-1]["usage"]["completion_tokens"], completion)
        self.assertEqual(fakes._assemble(raw)["choices"][0]["message"]["content"], text)

    def test_a_content_list_is_read_like_a_string(self):
        status, _, _ = self.post(self.body(messages=[{"role": "user", "content": [
            {"type": "text", "text": self.text()}]}]))
        self.assertEqual(status, 200)

    def test_retries_are_numbered_apart_from_new_work(self):
        for _ in range(3):
            self.assertEqual(self.post(self.body())[0], 200)
        self.assertEqual(self.post(self.body(item=1))[0], 200)
        self.assertEqual([(r["marker"]["item"], r["attempt"]) for r in self.records("arrive")],
                         [(0, 1), (0, 2), (0, 3), (1, 1)])

    def test_the_plan_is_fixed_by_the_seed_and_varies_by_attempt(self):
        manifest = self.harness.manifest
        name, profile = manifest.profile("plateau")
        marker = fixtures.Marker("rehearsal-unit", "plateau", "managed", "s3", 1)
        first = fixtures.attempt_plan(manifest.seed, manifest.version, name, profile, marker, 1)
        self.assertEqual(first, fixtures.attempt_plan(manifest.seed, manifest.version, name, profile, marker, 1))
        plans = {fixtures.attempt_plan(manifest.seed, manifest.version, name, profile, marker, n) for n in range(1, 9)}
        self.assertGreater(len(plans), 1)
        self.assertNotEqual(fixtures.expected_output(1, 1, name, profile, marker, 8)[0],
                            fixtures.expected_output(2, 1, name, profile, marker, 8)[0])


class RefusalTests(StubCase):
    def assert_refused_without_content(self, status, reason, secret_parts):
        raw = read_bytes(self.harness.document["stub"]["ledger_file"])
        refusal = self.records("refuse")[-1]
        self.assertEqual((refusal["status"], refusal["reason"], refusal["client"]), (status, reason, "127.0.0.1"))
        self.assertNotIn("marker", refusal)
        for part in secret_parts:
            self.assertNotIn(part.encode(), raw)
        self.assertEqual(self.records("arrive"), [])

    def test_unknown_models_are_refused_and_not_stored(self):
        status, _, _ = self.post(self.body(model="someone-elses-model-xyz"))
        self.assertEqual(status, 400)
        self.assert_refused_without_content(400, "unknown_model", ["someone-elses-model-xyz", "trload/1"])

    def test_bodies_that_are_not_the_synthetic_item_are_refused_and_not_stored(self):
        prompt = "Please summarise my quarterly figures for Acme"
        for body in (self.body(messages=[{"role": "user", "content": prompt}]),
                     self.body(messages=[{"role": "system", "content": "x"}, {"role": "user", "content": self.text()}]),
                     self.body(tools=[{"type": "function"}]),
                     self.body(max_tokens=9),
                     self.body(stream="yes"),
                     self.body(messages=[{"role": "user", "content": self.text().replace("run=rehearsal-unit",
                                                                                        "run=another-run1")}]),
                     b"[1, 2]", b"{not json"):
            with self.subTest(body=body[:60]):
                self.assertEqual(self.post(body)[0], 400)
                self.assert_refused_without_content(400, "not_synthetic", [prompt])

    def test_a_wrong_or_missing_credential_is_refused_before_the_body_is_read(self):
        self.assertEqual(self.post(self.body(), credential="wrong")[0], 401)
        self.assertEqual(self.post(self.body(), credential=self.harness.admin_key)[0], 401)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=fakes.GUARD)
        connection.request("POST", PROVIDER_PATH, self.body())
        self.assertEqual(connection.getresponse().status, 401)
        connection.close()
        self.assertEqual([r["reason"] for r in self.records("refuse")], ["credential"] * 3)

    def test_no_offered_credential_reaches_the_ledger(self):
        offered = [self.harness.provider_key, self.harness.admin_key, " " + self.harness.provider_key,
                   self.harness.provider_key + "x", self.harness.admin_key[:-1]]
        for credential in offered:
            self.post(self.body(), credential=credential)
            self.admin("GET", "/admin/status", credential=credential)
        self.admin("GET", "/admin/status")
        raw = read_bytes(self.harness.document["stub"]["ledger_file"])
        for value in (self.harness.provider_key, self.harness.admin_key, self.harness.admin_key[:-1]):
            self.assertNotIn(value.encode(), raw)
        self.assertNotIn(b"Bearer", raw)
        self.assertNotIn(b"Authorization", raw)

    def test_other_routes_and_methods_are_refused(self):
        self.assertEqual(self.post(self.body(), path="/v1/completions")[0], 404)
        self.assertEqual(self.post(self.body(), path=PROVIDER_PATH + "?x=1")[0], 404)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=fakes.GUARD)
        connection.request("GET", PROVIDER_PATH)
        self.assertEqual(connection.getresponse().status, 404)
        connection.close()

    def test_bodies_over_the_size_cap_are_refused(self):
        self.assertEqual(self.post(b"x" * 70_000)[0], 413)


class AddressTests(StubCase):
    def test_the_ledger_keeps_the_socket_peer_and_never_a_header(self):
        spoofed = {"X-Forwarded-For": "203.0.113.7", "Forwarded": "for=203.0.113.8", "X-Real-IP": "203.0.113.9",
                   "True-Client-IP": "198.51.100.1", "CF-Connecting-IP": "198.51.100.2",
                   "X-Client-IP": "198.51.100.3"}
        self.assertEqual(self.post(self.body(), headers=spoofed)[0], 200)
        (arrive,) = self.records("arrive")
        self.assertEqual(arrive["client"], "127.0.0.1")
        raw = read_bytes(self.harness.document["stub"]["ledger_file"])
        for address in spoofed.values():
            self.assertNotIn(address.split("=")[-1].encode(), raw)

    def test_addresses_outside_the_allowlist_are_refused_and_recorded(self):
        self.assertEqual(self.admin("POST", "/admin/allowlist", {"cidrs": ["192.0.2.0/24"]})[0], 200)
        status, _, _ = self.post(self.body(), headers={"X-Forwarded-For": "192.0.2.10"})
        self.assertEqual(status, 403)
        refusal = self.records("refuse")[-1]
        self.assertEqual((refusal["reason"], refusal["client"]), ("address", "127.0.0.1"))
        self.assertEqual(self.admin("POST", "/admin/allowlist", {"cidrs": ["127.0.0.1/32"]})[0], 200)
        self.assertEqual(self.post(self.body())[0], 200)
        self.assertEqual([r["cidrs"] for r in self.records("allowlist")], [["192.0.2.0/24"], ["127.0.0.1/32"]])

    def test_mapped_addresses_are_recorded_as_their_ipv4_form(self):
        from batchload.stub import peer
        self.assertEqual(peer(("::ffff:10.1.2.3", 443, 0, 0)), "10.1.2.3")
        self.assertEqual(peer(("fe80::1%lo0", 443, 0, 0)), "fe80::1")


class ScheduleTests(StubCase):
    @staticmethod
    def change(document):
        document["schedule"]["profiles"]["errors"] = fakes.profile(
            errors_bps={"429": 10000, "500": 0, "502": 0, "503": 0, "504": 0}, retry_after_seconds=3)
        document["schedule"]["profiles"]["ends"] = fakes.profile(end_before_headers_bps=10000)
        document["schedule"]["profiles"]["cuts"] = fakes.profile(end_mid_body_bps=10000)
        document["cases"]["stop"]["profile"] = "errors"
        document["cases"]["rewrite"]["profile"] = "ends"
        document["cases"]["finishing"]["profile"] = "cuts"

    def case_body(self, case, stream=False):
        text = fixtures.item_text("rehearsal-unit", case, "managed", "c1", 0, 96)
        return json.dumps({"model": "stand-in-wire-1", "messages": [{"role": "user", "content": text}],
                           "max_tokens": 8, "stream": stream}).encode()

    def test_scheduled_errors_and_connection_endings_follow_the_profile(self):
        status, headers, raw = self.post(self.case_body("stop"))
        self.assertEqual((status, headers["Retry-After"], json.loads(raw)["error"]["code"]),
                         (429, "3", "scheduled_error"))
        with self.assertRaises((http.client.HTTPException, OSError)):
            self.post(self.case_body("rewrite"))
        with self.assertRaises((http.client.HTTPException, OSError)):
            self.post(self.case_body("finishing"))
        with self.assertRaises((http.client.HTTPException, OSError, ValueError)):
            fakes._assemble(self.post(self.case_body("finishing", stream=True))[2])
        ends = sorted(self.records("end"), key=lambda record: record["arrive"])
        self.assertEqual([r["outcome"] for r in ends],
                         ["error", "ended_before_headers", "ended_mid_body", "ended_mid_body"])


class BarrierTests(StubCase):
    def arm(self, **changes):
        document = {"name": "hold-s1", "job": "s1", "pass_first_items": 1,
                    "max_hold_seconds": fakes.MAX_BARRIER_SECONDS, "max_held": 4}
        document.update(changes)
        return self.admin("POST", "/admin/barrier", document)

    def status(self):
        return json.loads(self.admin("GET", "/admin/status")[1])

    def background(self, item):
        result = {}

        def run():
            try:
                result["status"] = self.post(self.body(item=item), timeout=fakes.GUARD)[0]
            except (OSError, http.client.HTTPException) as error:
                result["error"] = error
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, result

    def test_items_past_the_first_are_held_until_released(self):
        self.assertEqual(self.arm()[0], 200)
        self.assertEqual(self.post(self.body(item=0))[0], 200)
        thread, result = self.background(1)
        self.wait_for(lambda: len(self.status()["held"]) == 1)
        (held,) = self.status()["held"]
        self.assertEqual((held["job"], held["item"], held["client"], held["barrier"]), ("s1", 1, "127.0.0.1",
                                                                                         "hold-s1"))
        self.assertEqual(self.post(self.body(item=0))[0], 200)  # a passed item's retry passes
        self.assertEqual(self.admin("POST", "/admin/release", {"name": "hold-s1"})[0], 200)
        self.join(thread)
        self.assertEqual(result, {"status": 200})
        self.assertEqual([(r["why"]) for r in self.records("unhold")], ["released"])
        self.assertEqual([r["why"] for r in self.records("barrier_end")], ["released"])

    def test_a_barrier_ends_at_its_bound(self):
        hold = 43200  # half the longest the manifest allows
        before = self.harness.clock.now()
        self.assertEqual(self.arm(pass_first_items=0, max_hold_seconds=hold)[0], 200)
        after = self.harness.clock.now()
        deadline = self.status()["barriers"][0]["deadline"]
        self.assertLessEqual(before + hold, deadline)
        self.assertLessEqual(deadline, after + hold)
        thread, result = self.background(0)
        self.wait_for(lambda: len(self.status()["held"]) == 1)
        self.harness.clock.pass_when(lambda: True, deadline)
        self.join(thread)
        self.assertEqual(result, {"status": 503})
        self.assertEqual([r["why"] for r in self.records("unhold")], ["barrier_timeout"])
        self.assertEqual([r["why"] for r in self.records("barrier_end")], ["timeout"])
        self.assertEqual(self.post(self.body(item=1))[0], 200)  # the ended barrier holds nothing more

    def test_a_held_request_whose_client_leaves_is_recorded_as_cancelled(self):
        self.assertEqual(self.arm(pass_first_items=0)[0], 200)
        waits = []
        real_wait = self.harness.stub.cond.wait

        def record_wait(timeout=None):
            waits.append(timeout)
            return real_wait(0.05)

        with mock.patch.object(self.harness.stub.cond, "wait", side_effect=record_wait):
            client = socket.create_connection(("127.0.0.1", self.port), timeout=fakes.GUARD)
            raw = self.body()
            client.sendall(b"POST " + PROVIDER_PATH.encode() + b" HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer "
                           + self.harness.provider_key.encode() + b"\r\nContent-Length: " + str(len(raw)).encode()
                           + b"\r\n\r\n" + raw)
            self.wait_for(lambda: len(self.status()["held"]) == 1)
            client.close()
            self.wait_for(lambda: len(self.records("end")) == 1)
        (end,) = self.records("end")
        self.assertEqual((end["outcome"], end["cancelled"], end["barrier"]), ("cancelled", True, "hold-s1"))
        self.assertEqual([r["why"] for r in self.records("unhold")], ["cancelled"])
        self.assertEqual(set(waits), {0.05})

    def test_barriers_are_bounded_by_the_manifest(self):
        self.harness.stop_stub()
        self.harness.document["stub"]["max_barrier_seconds"] = 600
        self.harness.manifest = fakes.write_manifest(self.harness.manifest_path, self.harness.document)
        os.unlink(self.harness.document["stub"]["ledger_file"])
        self.harness.clock = fakes.FixedClock(self.harness.clock.now())
        self.harness.start_stub()
        self.port, self.admin_port = self.harness.ports
        self.assertEqual(self.arm(max_hold_seconds=601)[0], 400)
        self.assertEqual(self.arm(max_hold_seconds=600, max_held=9)[0], 400)
        self.assertEqual(self.arm(max_hold_seconds=600, job="x1")[0], 400)
        self.assertEqual(self.arm(max_hold_seconds=600, max_held=1, pass_first_items=0)[0], 200)
        self.assertEqual(self.arm(name="second", max_hold_seconds=600)[0], 400)  # one armed barrier per job
        thread, result = self.background(0)
        self.wait_for(lambda: len(self.status()["held"]) == 1)
        self.assertEqual(self.post(self.body(item=1))[0], 503)  # beyond max_held
        self.admin("POST", "/admin/release", {"name": "hold-s1"})
        self.join(thread)


class CapTests(StubCase):
    @staticmethod
    def change(document):
        document["stub"]["max_attempts_per_item"] = 2
        document["stub"]["max_requests"] = 3

    def test_attempt_and_request_caps_hold_without_the_driver(self):
        self.assertEqual([self.post(self.body())[0] for _ in range(3)], [200, 200, 503])
        self.assertEqual(self.post(self.body(item=1))[0], 200)
        self.assertEqual(self.post(self.body(item=2))[0], 503)
        self.assertEqual([r["reason"] for r in self.records("refuse")], ["attempt_cap", "request_cap"])
        self.assertEqual(self.records("refuse")[0]["marker"]["item"], 0)

    def test_expiry_ends_held_work_and_refuses_new_work(self):
        self.admin("POST", "/admin/barrier", {"name": "b", "job": "s2", "pass_first_items": 0,
                                              "max_hold_seconds": fakes.MAX_BARRIER_SECONDS, "max_held": 2})
        result = {}
        thread = threading.Thread(target=lambda: result.update(status=self.post(self.body(job="s2"))[0]), daemon=True)
        thread.start()
        self.wait_for(lambda: len(json.loads(self.admin("GET", "/admin/status")[1])["held"]) == 1)
        self.assertEqual(self.admin("POST", "/admin/expire", {"reason": "work_deadline"})[0], 200)
        self.join(thread)
        self.assertEqual(result["status"], 503)
        self.assertEqual(self.post(self.body())[0], 503)
        self.assertEqual(self.records("refuse")[-1]["reason"], "stub_expired")
        self.assertEqual(self.records("expire")[0]["reason"], "admin:work_deadline")


class ExpiryTests(StubCase):
    def test_the_stub_expires_on_its_own_at_its_deadline(self):
        self.assertEqual(self.post(self.body())[0], 200)
        self.admin("POST", "/admin/barrier", {"name": "b", "job": "s2", "pass_first_items": 0,
                                              "max_hold_seconds": fakes.MAX_BARRIER_SECONDS, "max_held": 2})
        result = {}
        thread = threading.Thread(target=lambda: result.update(status=self.post(self.body(job="s2"))[0]), daemon=True)
        thread.start()
        self.wait_for(lambda: len(json.loads(self.admin("GET", "/admin/status")[1])["held"]) == 1)
        self.harness.clock.pass_when(lambda: True, self.harness.stub.deadline)
        self.join(thread)
        self.assertEqual(result["status"], 503)
        self.assertEqual(json.loads(self.admin("GET", "/admin/status")[1])["expired"], "expires_at")
        self.assertEqual(self.post(self.body(item=1))[0], 503)
        self.assertEqual([r["reason"] for r in self.records("expire")], ["expires_at"])
        self.assertEqual([r["why"] for r in self.records("unhold")], ["stub_expired"])


class AdminTests(StubCase):
    def test_the_admin_interface_has_its_own_credential(self):
        self.assertEqual(self.admin("GET", "/admin/status", credential=self.harness.provider_key)[0], 401)
        self.assertEqual(self.admin("GET", "/admin/status", credential="wrong")[0], 401)
        status, raw = self.admin("GET", "/admin/status")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["manifest_sha256"], self.harness.manifest.sha256)
        self.assertEqual([r["status"] for r in self.records("admin")], [401, 401])

    def test_the_ledger_is_read_in_whole_lines(self):
        for item in range(3):
            self.post(self.body(item=item))
        self.assertEqual(len(self.records("end")), 3)
        connection = http.client.HTTPConnection("127.0.0.1", self.admin_port, timeout=fakes.GUARD)
        connection.request("GET", "/admin/ledger?offset=0&limit=65536",
                           headers={"Authorization": "Bearer " + self.harness.admin_key})
        response = connection.getresponse()
        data = response.read()
        connection.close()
        self.assertTrue(data.endswith(b"\n"))
        self.assertEqual(int(response.getheader("X-Ledger-Next")), len(data))
        self.assertEqual(len(data.splitlines()), 7)
        self.assertEqual(self.admin("GET", "/admin/ledger?offset=3")[0], 400)


class LifecycleTests(StubCase):
    def test_a_restarted_stub_continues_the_attempt_numbers(self):
        self.post(self.body())
        self.post(self.body())
        self.restart()
        self.post(self.body())
        self.assertEqual([r["attempt"] for r in self.records("arrive")], [1, 2, 3])
        self.assertEqual(len(self.records("start")), 2)

    def restart(self):
        self.harness.ledger()
        self.harness.stop_stub()
        self.harness.start_stub()
        self.port, self.admin_port = self.harness.ports

    def status(self) -> dict:
        return json.loads(self.admin("GET", "/admin/status")[1])

    def test_an_expiry_survives_a_restart(self):
        self.assertEqual(self.admin("POST", "/admin/expire", {"reason": "work_deadline"})[0], 200)
        self.restart()
        self.assertEqual(self.status()["expired"], "admin:work_deadline")
        self.assertEqual(self.post(self.body())[0], 503)
        self.assertEqual(self.records("start")[-1]["expired"], "admin:work_deadline")

    def test_an_allowlist_survives_a_restart(self):
        self.assertEqual(self.admin("POST", "/admin/allowlist", {"cidrs": ["192.0.2.0/24"]})[0], 200)
        self.restart()
        self.assertEqual(self.status()["allowlist"], ["192.0.2.0/24"])
        self.assertEqual(self.post(self.body())[0], 403)

    def test_an_armed_barrier_survives_a_restart_with_its_deadline_and_passed_items(self):
        self.admin("POST", "/admin/barrier", {"name": "hold-s1", "job": "s1", "pass_first_items": 2,
                                              "max_hold_seconds": fakes.MAX_BARRIER_SECONDS, "max_held": 4})
        self.admin("POST", "/admin/barrier", {"name": "done", "job": "s2", "pass_first_items": 0,
                                              "max_hold_seconds": fakes.MAX_BARRIER_SECONDS, "max_held": 4})
        self.admin("POST", "/admin/release", {"name": "done"})
        deadline = self.status()["barriers"][0]["deadline"]
        self.assertEqual(self.post(self.body(item=0))[0], 200)
        self.restart()
        barriers = {b["name"]: b for b in self.status()["barriers"]}
        self.assertEqual((barriers["hold-s1"]["state"], barriers["hold-s1"]["deadline"], barriers["hold-s1"]["passed"]),
                         ("armed", deadline, 1))
        self.assertEqual(barriers["done"]["state"], "released")
        self.assertEqual(self.post(self.body(item=0))[0], 200)  # passed before the restart: passes again
        self.assertEqual(self.post(self.body(item=1))[0], 200)  # the second of two let through
        result = {}
        thread = threading.Thread(target=lambda: result.update(status=self.post(self.body(item=2))[0]), daemon=True)
        thread.start()
        self.wait_for(lambda: len(self.status()["held"]) == 1)
        self.assertEqual(self.records("start")[-1]["armed_barriers"], ["hold-s1"])
        self.admin("POST", "/admin/release", {"name": "hold-s1"})
        self.join(thread)
        self.assertEqual(result["status"], 200)

    def test_an_item_held_when_the_stub_stopped_is_not_restored_as_let_through(self):
        self.admin("POST", "/admin/barrier", {"name": "hold-s1", "job": "s1", "pass_first_items": 1,
                                              "max_hold_seconds": fakes.MAX_BARRIER_SECONDS, "max_held": 4})
        self.assertEqual(self.post(self.body(item=0))[0], 200)
        thread = threading.Thread(target=lambda: self.post(self.body(item=1)), daemon=True)
        thread.start()
        self.wait_for(lambda: any(r["k"] == "hold" for r in self.harness.ledger()))
        path = self.harness.document["stub"]["ledger_file"]
        crashed = read_bytes(path)  # a stub that stopped here: the hold recorded, its end not
        self.harness.stop_stub()
        self.join(thread)
        with open(path, "wb") as target:
            target.write(crashed)
        self.harness.start_stub()
        self.port, self.admin_port = self.harness.ports
        (barrier,) = self.status()["barriers"]
        self.assertEqual((barrier["state"], barrier["passed"]), ("armed", 1))
        result = {}
        held = threading.Thread(target=lambda: result.update(status=self.post(self.body(item=1))[0]), daemon=True)
        held.start()
        self.wait_for(lambda: len(self.status()["held"]) == 1)  # held again, not let through
        self.admin("POST", "/admin/release", {"name": "hold-s1"})
        self.join(held)
        self.assertEqual(result["status"], 200)

    def test_the_request_count_and_refused_bodies_survive_a_restart(self):
        self.harness.stop_stub()
        self.harness.document["stub"]["max_requests"] = 3
        self.harness.manifest = fakes.write_manifest(self.harness.manifest_path, self.harness.document)
        os.unlink(self.harness.document["stub"]["ledger_file"])  # a ledger of this manifest only
        self.harness.start_stub()
        self.port, self.admin_port = self.harness.ports
        self.assertEqual(self.post(self.body(item=0))[0], 200)
        self.assertEqual(self.post(self.body(item=1))[0], 200)
        self.assertEqual(self.post(self.body(model="not-ours"))[0], 400)
        self.restart()
        self.assertEqual((self.status()["requests"], self.status()["refused_bodies"]), (2, 1))
        self.assertEqual(self.post(self.body(item=2))[0], 200)
        self.assertEqual(self.post(self.body(item=3))[0], 503)
        self.assertEqual(self.records("refuse")[-1]["reason"], "request_cap")

    def test_a_torn_last_line_is_cut_and_recorded(self):
        self.post(self.body())
        self.harness.ledger()
        self.harness.stop_stub()
        with open(self.harness.document["stub"]["ledger_file"], "ab") as target:
            target.write(b'{"k":"arrive","seq":99')
        self.harness.start_stub()
        torn = self.records("torn")
        self.assertEqual(torn[0]["bytes"], len(b'{"k":"arrive","seq":99'))

    def test_a_ledger_from_another_manifest_is_refused(self):
        self.harness.stop_stub()
        document = json.loads(read_bytes(self.harness.manifest_path))
        document["run"]["seed"] += 1
        other = fakes.write_manifest(os.path.join(self.harness.directory, "other.json"), document)
        with self.assertRaises(LedgerError):
            Stub(other)

    def test_two_stubs_cannot_write_one_ledger(self):
        with self.assertRaises(LedgerError):
            Stub(self.harness.manifest)

    def test_the_stub_opens_no_outbound_connection(self):
        tree = ast.parse(read_bytes(os.path.join(HERE, "batchload", "stub.py")))
        imported = {alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                    for alias in node.names} | {node.module for node in ast.walk(tree)
                                                if isinstance(node, ast.ImportFrom) and node.module}
        self.assertFalse(imported & {"urllib.request", "http.client", "httpclient", "clients", "requests"})
        calls = {node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute)}
        self.assertFalse(calls & {"create_connection", "connect", "connect_ex", "sendto", "urlopen"})


class TLSTests(unittest.TestCase):
    """The provider frontend terminates TLS itself, and the driver's direct
    path to one address keeps the TLS name's certificate check. The openssl
    command makes a throwaway certificate."""

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="trload-tls-")
        self.cert, key = os.path.join(self.directory, "cert.pem"), os.path.join(self.directory, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", key, "-out", self.cert, "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True,
                       timeout=fakes.GUARD)
        os.chmod(key, 0o600)
        self.key = key

        def change(document):
            document["stub"]["provider_listen"]["tls"] = {"cert_file": self.cert, "key_file": key}
        self.harness = fakes.Harness(change=change, gateway=False)
        self.addCleanup(self.harness.close)
        self.port = self.harness.ports[0]

    def test_requests_over_tls_are_answered_and_their_peer_recorded(self):
        context = ssl.create_default_context(cafile=self.cert)
        connection = http.client.HTTPSConnection("localhost", self.port, context=context, timeout=fakes.GUARD)
        # The port is this test's on 127.0.0.1 alone; localhost may be ::1 first.
        connection.sock = context.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=fakes.GUARD),
                                              server_hostname="localhost")
        text = fixtures.item_text("rehearsal-unit", "plateau", "pool", "s2", 0, 96)
        connection.request("POST", PROVIDER_PATH, json.dumps({
            "model": "stand-in-wire-1", "messages": [{"role": "user", "content": text}], "max_tokens": 8}),
            {"Authorization": "Bearer " + self.harness.provider_key})
        self.assertEqual(connection.getresponse().status, 200)
        connection.close()
        arrive = [r for r in self.harness.ledger() if r["k"] == "arrive"]
        self.assertEqual(arrive[0]["client"], "127.0.0.1")

    def test_a_handshake_that_fails_is_recorded(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=fakes.GUARD) as raw:
            raw.sendall(b"POST / HTTP/1.1\r\n\r\n")
            try:
                raw.recv(100)
            except OSError:
                pass  # the stub may reset a connection that never shook hands
        fakes.wait_for(lambda: any(r["k"] == "refuse" for r in self.harness.ledger()), interval=0.02)
        refusals = [r for r in self.harness.ledger() if r["k"] == "refuse"]
        self.assertEqual(refusals[0]["reason"], "tls_handshake")

    def test_a_private_key_file_others_can_read_is_refused(self):
        self.harness.stop_stub()
        os.chmod(self.key, 0o640)
        with self.assertRaises(CredentialError) as caught:
            self.harness.start_stub()
        self.assertIn("group or others", str(caught.exception))
        os.chmod(self.key, 0o600)
        self.harness.start_stub()  # the ledger was released: the stub starts again

    def test_the_direct_path_keeps_the_tls_name(self):
        good = Endpoint(f"https://localhost:{self.port}", self.cert, fakes.GUARD)
        with good.call("GET", PROVIDER_PATH, via="127.0.0.1", timeout=fakes.GUARD) as response:
            self.assertEqual(response.status, 404)
        wrong = Endpoint(f"https://another.example.test:{self.port}", self.cert, fakes.GUARD)
        with self.assertRaises(CallError) as caught:
            wrong.call("GET", PROVIDER_PATH, via="127.0.0.1", timeout=fakes.GUARD)
        self.assertTrue(caught.exception.certificate)
        self.assertFalse(caught.exception.sent)


if __name__ == "__main__":
    unittest.main()
