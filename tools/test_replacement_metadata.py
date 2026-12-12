"""Conditional replacement metadata tests. Only in-memory responses."""
from dataclasses import replace
import json
import threading
import types
import unittest
from unittest.mock import patch
import uuid

from tools import release_possession as gate
from tools import replacement_drain as drain
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof


OWNER = "release:42"
REGION = "us-central1"
STEP = gate.release.CENTRAL_STEP
KEEP = {REGION: "incoming"}
ORIGIN = "https://www.googleapis.com"
ZONE = f"/compute/v1/projects/{gate.release.PROJECT}/zones/{REGION}-a"
NAME = "quill-enclave-mig-unit-7"
INSTANCE = ZONE + "/instances/" + NAME
ATTR = {"key": "other", "value": "kept"}
EMPTY = {"key": "blank"}
MARK = {"key": gate.DRAIN, "value": OWNER}
CONFLICT = dict(error=dict(code=412, errors=[dict(reason="conditionNotMet")]))


def response(status, row):
    return status, json.dumps(row).encode()


def operation(zone, name, number, request):
    return dict(kind="compute#operation", operationType="setMetadata", status="DONE",
                zone=ORIGIN + zone, targetLink=ORIGIN + zone + "/instances/" + name,
                targetId=number, clientOperationId=request, name="operation-" + number, id="91")


class ConditionalTests(unittest.TestCase):
    def setUp(self):
        self.tick = 230
        clock = types.SimpleNamespace(monotonic=lambda: self.tick, sleep=self.advance)
        for module in (metadata, drain):
            self.enterContext(patch.object(module, "time", clock))
        self.enterContext(patch.object(gate, "cloud", side_effect=AssertionError("unexpected command")))
        self.vm = gate.Member(gate.release.Instance(NAME, None, "7", REGION + "-a"), REGION, "old")
        self.row = dict(id="7", name=NAME, zone=ORIGIN + ZONE, metadata=dict(
            fingerprint="YWJj", items=[ATTR, EMPTY]))
        self.reads, self.posts, self.polls = [], [], []
        self.calls, self.events, self.holds, self.sent = [], [], [], []
        self.adapter = self.make()

    def advance(self, seconds):
        self.tick += seconds

    def make(self, *, owner=OWNER, started=0, **overrides):
        members = {self.vm.key: self.vm}
        fleet = gate.Fleet(members, dict.fromkeys(gate.REGIONS, "old"), dict.fromkeys(gate.REGIONS, True))
        kwargs = dict(request=self.request, fenced=self.hold, record=self.record)
        return metadata.ConditionalMetadata(STEP, fleet, KEEP, set(), owner, started,
                                            **{**kwargs, **overrides})

    def hold(self, attempt, seconds):
        self.holds.append((attempt, seconds))
        return True

    def record(self, attempt, seconds):
        self.events.append((attempt, seconds))
        return True

    def request(self, method, path, data, seconds, limit):
        self.calls.append((method, path, seconds, limit, self.tick))
        if method == "POST":
            self.sent.append(json.loads(data))
            self.op = operation(ZONE, NAME, "7", path.split("=")[-1])
            if self.posts:
                return self.posts.pop(0)()
            self.apply()
            return response(200, self.op)
        if "/operations/" in path:
            if self.polls:
                return self.polls.pop(0)()
            return response(200, self.op)
        if self.reads:
            return self.reads.pop(0)()
        return response(200, self.row)

    def apply(self):
        self.row["metadata"] = dict(fingerprint="ZGVm", items=self.sent[-1]["items"])

    def applied_with(self, change):
        self.apply()
        return response(200, self.op | change)

    def reset_write(self):
        self.adapter = self.make()
        self.sent.clear()
        self.row["metadata"] = dict(fingerprint="YWJj", items=[ATTR, EMPTY])

    def prepare(self):
        return drain._one(self.vm, OWNER, self.adapter.read, self.adapter.update, 240)

    def write(self, *, fingerprint="YWJj", items=None):
        data = [ATTR, EMPTY, MARK] if items is None else items
        return self.adapter.update(self.vm, fingerprint, data, 10)

    def states(self):
        return [a.state for a, _ in self.events]

    def uncertain(self, reason="metadata"):
        with self.assertRaisesRegex(proof.Refused, reason) as caught:
            self.prepare()
        self.assertNotIn("private text", str(caught.exception))
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(len(self.adapter.unresolved), 1)
        self.assertIn(self.adapter.unresolved[0].state, ("pending", "tracking"))
        with self.assertRaisesRegex(proof.Refused, "unresolved"):
            self.adapter.read(self.vm, 1)
        self.assertEqual(len(self.sent), 1)

    def test_conditional_success(self):
        self.assertEqual(self.prepare().drain, OWNER)
        self.assertEqual(self.states(), ["pending", "tracking", "applied"])
        pending, tracking, applied = (event for event, _ in self.events)
        self.assertEqual(pending, metadata.Attempt(REGION + "-a", NAME, "7", OWNER, pending.request_id))
        self.assertEqual(uuid.UUID(pending.request_id).version, 4)
        self.assertEqual(self.holds, [(pending, 10)] * 2)
        self.assertEqual(tracking, replace(pending, state="tracking", operation="operation-7", operation_id="91"))
        self.assertEqual(applied, replace(tracking, state="applied"))
        self.assertNotIn(NAME, repr(pending))
        self.assertNotIn(pending.request_id, repr(pending))
        self.assertEqual(self.adapter.unresolved, ())
        self.assertEqual(self.sent, [dict(fingerprint="YWJj", items=[ATTR, EMPTY, MARK])])
        get = ("GET", INSTANCE + "?fields=id,name,zone,metadata")
        post = ("POST", INSTANCE + "/setMetadata?requestId=" + pending.request_id)
        self.assertEqual([(method, path) for method, path, *_ in self.calls], [get, get, post, get, get])
        self.assertTrue(all(limit == gate.MAX_BYTES for _, _, _, limit, _ in self.calls))

    def test_existing_drain(self):
        for value in ("", OWNER, "earlier"):
            self.row["metadata"]["items"] = [ATTR, dict(key=gate.DRAIN, value=value)]
            self.assertEqual(self.prepare().drain, value)
        self.assertEqual((self.sent, self.holds, self.events), ([], [], []))

    def test_duplicate_and_malformed_metadata(self):
        for change in (dict(fingerprint="not valid"), dict(items=[ATTR, ATTR]),
                       dict(items=[dict(key="x", value=1)]), dict(items=[dict(key="x", extra="y")])):
            with self.subTest(change=change), self.assertRaises(proof.Refused):
                self.row["metadata"] = dict(fingerprint="YWJj", items=[]) | change
                self.prepare()
        self.assertEqual(self.sent, [])

    def test_identity_on_fresh_read(self):
        for change in (dict(id="8"), dict(name=NAME+"-other"), dict(zone="other/"+REGION+"-a")):
            self.reads = [lambda: response(200, self.row), lambda: response(200, self.row | change)]
            with self.subTest(change=change), self.assertRaisesRegex(proof.Refused, "target changed"):
                self.prepare()
        self.assertEqual((self.sent, self.events), ([], []))

    def test_proposal_may_only_append_the_expected_marker(self):
        for proposal in ([MARK], [ATTR, MARK], [ATTR, EMPTY, dict(key=gate.DRAIN, value="earlier")],
                         [ATTR, EMPTY, MARK, MARK]):
            with self.subTest(proposal=proposal), self.assertRaisesRegex(proof.Refused, "proposal"):
                self.write(items=proposal)
        self.assertEqual((self.sent, self.events), ([], []))

    def test_changed_fingerprint_and_concurrent_marker(self):
        with self.assertRaises(drain.Retry):
            self.write(fingerprint="old")
        self.row["metadata"]["items"].append({"key": gate.DRAIN, "value": ""})
        with self.assertRaises(drain.Retry):
            self.write()
        self.assertEqual((self.sent, self.events), ([], []))

    def test_bad_scope_and_budget(self):
        for change in (dict(instance_id="0"), dict(instance_id="../7"), dict(zone=REGION+"-a/b"),
                       dict(name=NAME+"/other"), dict(name=NAME+"9")):
            with self.subTest(change=change), self.assertRaises(proof.Refused):
                self.adapter.read(replace(self.vm, vm=replace(self.vm.vm, **change)), 5)
        for seconds in (0, -1, float("nan"), float("inf"), gate.READ_SECONDS + 1, True, None):
            with self.subTest(seconds=seconds), self.assertRaises(proof.Refused):
                self.adapter.read(self.vm, seconds)
        for kwargs in (dict(fenced=None), dict(request=None), dict(record=False),
                       dict(started=-10), dict(started=231), dict(started=True), dict(owner="release:0")):
            with self.subTest(kwargs=kwargs), self.assertRaises(proof.Refused):
                self.make(**kwargs)
        self.assertEqual(self.calls, [])

    def test_invalid_inventory_cannot_choose_a_route(self):
        original = self.vm
        for change in (dict(instance_id="00"), dict(instance_id=str(1 << 64)), dict(zone=REGION+"-ab"),
                       dict(name=NAME+"/other"), dict(name=NAME+"-"), dict(name=NAME * 4), dict(name=None)):
            self.vm = replace(original, vm=replace(original.vm, **change))
            with self.subTest(change=change), self.assertRaisesRegex(proof.Refused, "invalid metadata target"):
                self.make().read(self.vm, 1)
        self.assertEqual(self.calls, [])

    def test_direct_write_cannot_replace_a_drain(self):
        self.vm = replace(self.vm, drain="")
        self.adapter = self.make()
        with self.assertRaisesRegex(proof.Refused, "existing metadata drain"):
            self.write()
        self.assertEqual((self.calls, self.events), ([], []))

    def test_invalid_text_never_replaces_an_attribute(self):
        self.row["metadata"]["items"].append(dict(key="text", value="\ud800"))
        with self.assertRaisesRegex(proof.Refused, "invalid metadata text"):
            self.prepare()
        self.assertEqual((self.sent, self.events), ([], []))

    def test_direct_write_cannot_send_oversized_data(self):
        attrs = [{"key": "prior", "value": "z" * 100}]
        self.row["metadata"]["items"] = attrs
        with patch.object(gate, "MAX_BYTES", 120), patch.object(self.adapter, "read", return_value=self.row):
            with self.assertRaisesRegex(proof.Refused, "too large"):
                self.write(items=attrs + [MARK])
        self.assertEqual((self.calls, self.events), ([], []))

    def test_overlapping_attempt_cannot_start_or_replace_the_prior_record(self):
        attempts = []
        def nested():
            attempts.append(metadata.Attempt(REGION + "-a", NAME, "7", OWNER, "prior"))
            self.adapter._note(self.vm, attempts[0], 240)
            return response(200, self.row)
        self.reads.append(nested)
        with self.assertRaisesRegex(proof.Refused, "unresolved"):
            self.write()
        self.assertEqual(self.sent, [])
        self.assertEqual(list(self.adapter.unresolved), attempts)
        self.assertEqual(self.states(), ["pending"])

    def test_a_fence_is_required_before_read_and_before_post(self):
        for stop in (1, 2):
            calls = []
            def fenced(attempt, seconds):
                calls.append(attempt)
                return 1 if len(calls) == stop else True
            self.adapter = self.make(fenced=fenced)
            self.calls.clear()
            with self.assertRaisesRegex(proof.Refused, "not fenced"):
                self.write()
            self.assertEqual(len(self.calls), stop - 1)
            self.assertEqual(len(self.adapter.unresolved), stop - 1)
        self.assertEqual(self.sent, [])

    def test_a_record_is_required_before_and_after_the_write(self):
        for stop in ("pending", "tracking", "applied"):
            def record(attempt, seconds):
                if attempt.state == stop:
                    raise OSError("private text")
                return True
            self.adapter = self.make(record=record)
            self.sent.clear()
            self.row["metadata"] = dict(fingerprint="YWJj", items=[ATTR, EMPTY])
            with self.subTest(stop=stop), self.assertRaisesRegex(proof.Refused, "record unconfirmed"):
                self.write()
            self.assertEqual(len(self.sent), int(stop != "pending"))
            self.assertEqual(len(self.adapter.unresolved), 1)

    def test_only_a_specific_conflict_allows_a_new_attempt(self):
        def conflict():
            self.row["metadata"] = dict(fingerprint="ZGVm", items=[ATTR, EMPTY, dict(key="later")])
            return response(412, CONFLICT)
        self.posts.append(conflict)
        self.prepare()
        self.assertEqual(self.states(), ["pending", "conflict", "pending", "tracking", "applied"])
        self.assertNotEqual(self.events[0][0].request_id, self.events[2][0].request_id)
        self.assertEqual(self.sent[-1], dict(fingerprint="ZGVm", items=[ATTR, EMPTY, dict(key="later"), MARK]))
        self.assertEqual(self.adapter.unresolved, ())

    def test_write_loss_is_never_replayed(self):
        def lost():
            self.apply()
            raise TimeoutError("private text")
        self.posts.append(lost)
        self.uncertain()
        self.assertEqual(self.states(), ["pending"])
        self.assertEqual(self.row["metadata"]["items"], [ATTR, EMPTY, MARK])

    def test_other_post_answers_are_uncertain(self):
        for status in (409, 503, 301):
            self.reset_write()
            self.posts.append(lambda: response(status, CONFLICT))
            with self.subTest(status=status):
                self.uncertain("request unconfirmed")
        error = CONFLICT["error"]
        for data in ({}, CONFLICT | dict(status="DONE"), dict(error=error | dict(code=412.0)),
                     dict(error=error | dict(code=400)), dict(error=error | dict(errors=error["errors"] * 2)),
                     dict(error=error | dict(errors=[dict(reason="other")]))):
            self.reset_write()
            self.posts.append(lambda: response(412, data))
            with self.subTest(data=data):
                self.uncertain("conflict unconfirmed")

    def test_untrusted_transport_outputs(self):
        for answer in ((200.0, b"{}"), (200, b'{"id":"7","id":"8"}'), (200, b"[]"),
                       (200, b" " * (gate.MAX_BYTES + 1)), (200, "private text")):
            self.reset_write()
            self.posts.append(lambda: answer)
            self.uncertain("invalid metadata response")
        self.reads.append(lambda: (503, b" " * (gate.MAX_BYTES + 1)))
        with self.assertRaisesRegex(proof.Refused, "invalid metadata response"):
            self.make().read(self.vm, 1)
        def unavailable():
            raise drain.Retry("private text")
        self.reset_write()
        self.posts.append(unavailable)
        self.uncertain("transport failure")

    def test_late_callbacks(self):
        def late(attempt, seconds):
            self.advance(seconds)
            return True
        self.adapter = self.make(record=late)
        with self.assertRaisesRegex(proof.Refused, "metadata deadline"):
            self.write()
        self.assertEqual(self.sent, [])
        self.assertEqual(self.adapter.unresolved[0].state, "pending")
        self.tick = 230
        self.adapter = self.make(record=lambda a, s: late(a, s) if a.state == "applied" else True)
        self.uncertain("metadata deadline")
        self.tick = 230
        def slow():
            self.advance(2)
            return response(200, self.row)
        self.reads.append(slow)
        with self.assertRaisesRegex(proof.Refused, "metadata deadline"):
            self.make().read(self.vm, 1)

    def test_late_transient_status_cannot_request_a_retry(self):
        def delayed():
            self.advance(2)
            return response(503, {})
        self.reads.append(delayed)
        with self.assertRaisesRegex(proof.Refused, "metadata deadline"):
            self.adapter.read(self.vm, 1)

    def test_response_decoding_consumes_the_same_budget(self):
        parse = gate.check._loads_strict_object
        def slow(*args, **kwargs):
            self.advance(2)
            return parse(*args, **kwargs)
        with patch.object(gate.check, "_loads_strict_object", slow):
            with self.assertRaisesRegex(proof.Refused, "metadata deadline"):
                self.adapter.read(self.vm, 1)

    def test_operation_is_bound_to_the_request_and_target(self):
        for change in (dict(kind="other"), dict(operationType="other"), dict(targetId="8"),
                       dict(clientOperationId="wrong"), dict(zone="other/"+REGION+"-a"),
                       dict(targetLink="other/"+NAME), dict(name="../other"), dict(id=""),
                       dict(status="UNKNOWN"), dict(error={}), dict(httpErrorStatusCode=500),
                       dict(httpErrorMessage="private text")):
            self.reset_write()
            self.posts.append(lambda: self.applied_with(change))
            with self.subTest(field=list(change)):
                self.uncertain()

    def test_polling_rechecks_operation_identity(self):
        for change in (dict(id="81"), dict(name="operation-8"), dict(targetId="8"),
                       dict(clientOperationId="other"), dict(error={})):
            self.reset_write()
            self.posts.append(lambda: self.applied_with(dict(status="PENDING")))
            self.polls.append(lambda: response(200, self.op | change))
            with self.subTest(field=list(change)):
                self.uncertain()
                self.assertEqual(self.adapter.unresolved[0].state, "tracking")

    def test_readback_is_required_before_resolution(self):
        for after in (dict(id="9"), dict(metadata=dict(fingerprint="ZGVm", items=[MARK])),
                      dict(metadata=dict(fingerprint="ZGVm", items=[ATTR, EMPTY]))):
            self.reset_write()
            self.posts.append(lambda: response(200, self.op))
            self.reads = [lambda: response(200, self.row)] * 2 + [lambda: response(200, self.row | after)]
            with self.subTest(fields=list(after)):
                self.uncertain()
            self.assertNotIn("applied", self.states())

    def test_transient_reads_and_polling_share_the_budget(self):
        def start():
            self.apply()
            return response(200, self.op | dict(status="RUNNING"))
        def unavailable():
            raise OSError("private text")
        self.reads.extend([unavailable, lambda: response(503, {})])
        self.posts.append(start)
        self.polls = [lambda: response(503, {}), lambda: response(200, self.op | dict(status="RUNNING"))]
        self.prepare()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.tick, 235)
        self.assertEqual([p for _, p, *_ in self.calls if "/operations/" in p],
                         [ZONE + "/operations/operation-7"] * 3)
        for _, _, seconds, _, tick in self.calls:
            self.assertEqual(seconds, 240 - tick)

    def test_timeout_and_late_results_cannot_complete(self):
        def late():
            self.advance(10)
            return response(200, self.op)
        self.posts.append(late)
        self.uncertain()
        self.assertEqual(self.states(), ["pending"])
        self.assertEqual(self.adapter.unresolved[0].state, "pending")

    def test_polling_stops_at_the_deadline(self):
        self.posts.append(lambda: self.applied_with(dict(status="PENDING")))
        self.polls = [lambda: response(503, {})] * 20
        self.uncertain("deadline")
        self.assertEqual(self.tick, 240)
        self.assertEqual(len(self.polls), 11)


class RehearsalTests(unittest.TestCase):
    def rehearse(self, lose_reply=False):
        from tools import test_replacement_proof as scenario

        case = scenario.Rehearsal()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.prepare(wave=True, seconds=10)
        self.enterContext(patch.object(metadata, "time", proof.time))
        routes = {}
        for vm in case.vms:
            case.record(vm)
            zone = f"/compute/v1/projects/{gate.release.PROJECT}/zones/{vm.vm.zone}"
            routes[zone + "/instances/" + vm.vm.name] = (vm, zone)
            row = case.objects[vm.key]
            row["zone"] = ORIGIN + zone
            row["metadata"]["fingerprint"] = "YWJj"
        journal = {vm.key: [] for vm in case.vms}
        both = threading.Barrier(2)

        def record(attempt, seconds):
            journal[attempt.zone + "/" + attempt.instance_id].append(attempt.state)
            return True

        def request(method, path, data, seconds, limit):
            instance, _, suffix = path.partition("/setMetadata?requestId=")
            vm, zone = routes[instance.split("?")[0]]
            row = case.read(vm, seconds)
            if method == "GET":
                return response(200, row)
            self.assertEqual(method, "POST")
            self.assertTrue(suffix)
            both.wait(timeout=3)
            proposal = json.loads(data)
            case.update(vm, proposal["fingerprint"], proposal["items"], seconds)
            row["metadata"]["fingerprint"] = "ZGVm"
            if lose_reply and vm == case.vms[1]:
                raise TimeoutError()
            return response(200, operation(zone, vm.vm.name, vm.vm.instance_id, suffix))

        adapter = metadata.ConditionalMetadata(case.step, case.prepared, case.keep, set(), OWNER, 0,
                                               request=request, fenced=lambda *_: True, record=record)
        if lose_reply:
            with self.assertRaisesRegex(proof.Refused, "write unconfirmed"):
                case.run_prepared(adapter.read, adapter.update)
            self.assertEqual((case.calls, case.nonces), ([], []))
            self.assertEqual([a.instance_id for a in adapter.unresolved], [case.vms[1].vm.instance_id])
        else:
            case.run_prepared(adapter.read, adapter.update)
            self.assertEqual((len(case.calls), len(case.nonces)), (1, 1))
            self.assertEqual(adapter.unresolved, ())
        wave = case.vms[1:3]
        self.assertCountEqual(case.writes, [vm.key for vm in wave])
        self.assertEqual([case.marker(vm) for vm in case.vms], [None, OWNER, OWNER, None])
        for vm in wave:
            done = not lose_reply or vm != wave[0]
            self.assertEqual(journal[vm.key], ["pending", "tracking", "applied"] if done else ["pending"])

    def test_parallel_wave_reaches_proof(self):
        self.rehearse()

    def test_lost_reply_blocks_proof_and_dispatch(self):
        self.rehearse(lose_reply=True)
