"""Private, offline lifecycle checks for the conditional drain journal."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools import replacement_journal as journal
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof
from tools import test_replacement_metadata as fixture
from tools import test_replacement_proof as scenario
from tools.test_release_possession import fleet, member


def bind(step, before, keep):
    return journal.Action.bind(42, 1, "a" * 40, "b" * 64, 2, step, before, keep, set())


class Ledger(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.root / "action/events"
        self.vm = member(7)
        self.scope = bind(fixture.STEP, fleet(self.vm), fixture.KEEP)
        self.start = time.monotonic()
        self.pending = metadata.Attempt(self.vm.vm.zone, self.vm.vm.name, "7", fixture.OWNER,
                                        str(uuid.uuid4()))
        self.tracking = replace(self.pending, state="tracking", operation="operation-7", operation_id="91")
        self.applied = replace(self.tracking, state="applied")

    def begin(self, scope=None, root=None):
        log = journal._Journal(root or self.root, scope or self.scope, self.start)
        self.addCleanup(log.close)
        return log

    def test_binds_release_and_action(self):
        for args in ((0, 1, "a"*40, "b"*64, 1), (7, True, "a"*40, "b"*64, 1),
                     (7, 1, "x"*40, "b"*64, 1), (7, 1, "a"*40, "", 1), (7, 1, "a"*40, "b"*64, 0)):
            with self.subTest(args=args), self.assertRaises(proof.Refused):
                journal.Action.bind(*args, fixture.STEP, fleet(self.vm), fixture.KEEP, set())
        self.assertNotIn(self.vm.vm.name, repr(self.scope))
        self.assertNotEqual(self.scope, bind(fixture.STEP, fleet(self.vm), {fixture.REGION: "other"}))

    def test_ambiguous_target_or_bad_identity(self):
        for attrs in (dict(name="../other"), dict(instance_id="00"), dict(zone=fixture.REGION+"-abc")):
            with self.subTest(attrs=attrs), self.assertRaises(proof.Refused):
                bind(fixture.STEP, fleet(replace(self.vm, vm=replace(self.vm.vm, **attrs))), fixture.KEEP)
        duplicate = replace(self.vm, vm=replace(self.vm.vm, instance_id="8"))
        with self.assertRaises(proof.Refused):
            bind(fixture.STEP, fleet(self.vm, duplicate), fixture.KEEP)

    def test_wrong_attempt_refused(self):
        for change in (dict(owner="release:8"), dict(zone="us-east4-a"),
                       dict(name=self.pending.name+"-other"), dict(instance_id="9"),
                       dict(state="seen"), dict(operation="unexpected"), dict(request_id="short"),
                       dict(state="applied"), dict(state="tracking"), dict(state="conflict")):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as root:
                log = self.begin(root=root)
                with self.assertRaises(proof.Refused):
                    log.record(replace(self.pending, **change), 5)
                self.assertEqual((Path(root)/"action/events").read_bytes(), self.scope.header())

    def test_no_pending_on_existing_drain(self):
        scope = bind(fixture.STEP, fleet(replace(self.vm, drain="")), fixture.KEEP)
        with self.assertRaises(proof.Refused):
            self.begin(scope).record(self.pending, 5)

    def test_overlap_is_serialized(self):
        log = self.begin()
        barrier = threading.Barrier(2)
        def submit():
            barrier.wait(timeout=2)
            try:
                return log.record(replace(self.pending, request_id=str(uuid.uuid4())), 5)
            except proof.Refused:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            calls = [pool.submit(submit) for _ in range(2)]
            self.assertLessEqual(sum(call.result() for call in calls), 1)
        self.assertEqual(self.file.read_bytes().count(b'"pending"'), 1)

    def test_transition_identity(self):
        for event in (replace(self.tracking, request_id=str(uuid.uuid4())), replace(self.tracking, operation="../x"),
                      replace(self.tracking, operation_id="0"), replace(self.applied, operation_id="92"),
                      replace(self.applied, request_id=str(uuid.uuid4())), replace(self.applied, operation="other"),
                      replace(self.pending, state="conflict", request_id=str(uuid.uuid4()))):
            with self.subTest(state=event.state), tempfile.TemporaryDirectory() as root:
                log = self.begin(root=root)
                log.record(self.pending, 5)
                if event.state == "applied":
                    log.record(self.tracking, 5)
                with self.assertRaises(proof.Refused):
                    log.record(event, 5)

    def test_conflict_requires_a_new_request(self):
        log = self.begin()
        log.record(self.pending, 5)
        log.record(replace(self.pending, state="conflict"), 5)
        with self.assertRaises(proof.Refused):
            log.record(self.pending, 5)

    def test_unfinished_cannot_be_observed_or_proved(self):
        for state in ("pending", "tracking"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as root:
                log = self.begin(root=root)
                log.record(self.pending, 5)
                if state == "tracking":
                    log.record(self.tracking, 5)
                with self.assertRaises(proof.Refused):
                    log.observe(self.vm, log.deadline)
        log = self.begin()
        log.record(self.pending, 5)
        with self.assertRaises(proof.Refused):
            log._send(["proved", "c"*64], log.deadline)

    def test_restarts_blocked_even_when_file_is_missing(self):
        log = self.begin()
        log.record(self.pending, 5)
        log.close()
        with self.assertRaises(proof.Refused):
            self.begin(replace(self.scope, attempt=2))
        self.file.unlink()
        with self.assertRaises(proof.Refused):
            self.begin()
        self.assertFalse(self.file.exists())

    def test_bad_permissions_or_symlink(self):
        self.root.chmod(0o755)
        with self.assertRaises(proof.Refused):
            self.begin()
        self.root.chmod(0o700)
        alias = self.root / "alias"
        alias.symlink_to(self.root)
        with self.assertRaises(proof.Refused):
            self.begin(root=alias)
        self.assertFalse(self.file.exists())

    def test_partial_append_or_failed_sync_stops_process(self):
        write = os.write
        for method, effect in (("fsync", OSError("private value")),
                               ("write", lambda fd, data: write(fd, data[:3]))):
            with self.subTest(method=method), tempfile.TemporaryDirectory() as root:
                log = self.begin(root=root)
                with patch.object(os, method, side_effect=effect):
                    with self.assertRaises(proof.Refused) as result:
                        log.record(self.pending, 5)
                self.assertNotIn("private value", str(result.exception))
                with self.assertRaises(proof.Refused):
                    log.record(self.tracking, 5)
                with self.assertRaises(proof.Refused):
                    self.begin(root=root)

    def test_late_sync_never_authorizes_write(self):
        log = self.begin()
        thaw = threading.Event()
        returned = threading.Event()
        def slow(fd):
            thaw.wait(1)
            returned.set()
        try:
            with patch.object(os, "fsync", side_effect=slow):
                with self.assertRaises(proof.Refused):
                    log.record(self.pending, 0.1)
                self.assertFalse(returned.is_set())
        finally:
            thaw.set()
        self.assertTrue(returned.wait(2))
        with self.assertRaises(proof.Refused):
            log.record(self.tracking, 5)

    def test_same_length_corruption_stops_the_next_attempt(self):
        log = self.begin()
        altered = self.scope.header().replace(b"begin-v1", b"begin-v0")
        self.file.write_bytes(altered)
        with self.assertRaises(proof.Refused):
            log.record(self.pending, 5)
        self.assertEqual(self.file.read_bytes(), altered)

    def test_closed_journal_cannot_issue_another_write(self):
        log = self.begin()
        log.close()
        with self.assertRaises(proof.Refused):
            log.record(self.pending, 5)

    def test_invalid_deadlines(self):
        for seconds in (0, 21, float("nan"), True):
            with self.subTest(seconds=seconds), tempfile.TemporaryDirectory() as root:
                with self.assertRaises(proof.Refused):
                    self.begin(root=root).record(self.pending, seconds)
        self.start = time.monotonic() - proof.gate.GATE_SECONDS
        with self.assertRaises(proof.Refused):
            self.begin()


class SignedWave(unittest.TestCase):
    def setUp(self):
        r = self.r = scenario.Rehearsal()
        self.addCleanup(r.doCleanups)
        r.setUp()
        r.prepare(wave=True, seconds=15)
        self.enterContext(patch.object(metadata, "time", proof.time))
        self.enterContext(patch.object(journal, "time", proof.time))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.root / "action/events"
        self.routes = {}
        self.sent = []
        for vm in r.vms:
            r.record(vm)
            zone = metadata._zone(vm)
            self.routes[metadata._instance(vm)] = (vm, zone)
            row = r.objects[vm.key]
            row["zone"] = fixture.ORIGIN + zone
            row["metadata"]["fingerprint"] = "YWJj"
        self.mode = "normal"
        self.dispatches = []
        self.reserved = r.reserved
        self.author = Ed25519PrivateKey.generate()

    def held(self, value):
        r = self.r
        vm = r.vms[1] = replace(r.vms[1], drain=value)
        r.objects[vm.key]["metadata"]["items"].append({"key": proof.gate.DRAIN, "value": value})
        r.prepared = fleet(*r.vms)

    def request(self, method, path, body, seconds, limit):
        name, _, suffix = path.partition("/setMetadata?requestId=")
        vm, zone = self.routes[name.split("?")[0]]
        row = self.r.read(vm, seconds)
        if method == "GET":
            return fixture.response(200, row)
        self.assertEqual(method, "POST")
        self.assertIn(suffix.encode(), self.file.read_bytes())
        self.sent.append(suffix)
        if self.mode == "conflict" and vm == self.r.vms[1]:
            self.mode = "normal"
            return fixture.response(412, fixture.CONFLICT)
        data = json.loads(body)
        self.r.update(vm, data["fingerprint"], data["items"], seconds)
        row["metadata"]["fingerprint"] = "ZGVm"
        if self.mode == "lost" and vm == self.r.vms[1]:
            raise TimeoutError
        return fixture.response(200, fixture.operation(zone, vm.vm.name, vm.vm.instance_id, suffix))

    def dispatch(self, evidence):
        self.dispatches.append(evidence)
        return self.mode != "uncertain"

    def attempt(self, scope=None):
        r = self.r
        self.scope = scope or bind(r.step, r.prepared, r.keep)
        return journal.rehearse(self.root, self.scope, r.prepared, r.keep, set(), 0, request=self.request,
                                 fenced=lambda *_: True, still_reserved=self.reserved, dispatch=self.dispatch)

    def test_signed_wave_and_private_audit(self):
        receipt = self.attempt()
        raw = self.file.read_bytes()
        self.assertEqual(len(self.dispatches), 1)
        self.assertEqual(sorted(self.sent), sorted({s for s in self.sent}))
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(raw.count(b'"seen"'), 2)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b"YWJj", raw)
        self.assertNotIn(b"prior", raw)
        self.assertEqual(receipt, sha256(raw).hexdigest())
        self.assertTrue(self.verify(raw))

    def test_existing_drain_is_observed_without_recording_its_value(self):
        self.held("preexisting-private")
        self.attempt()
        raw = self.file.read_bytes()
        self.assertNotIn(b"preexisting-private", raw)
        self.assertEqual(raw.count(b'"seen"'), 1)
        self.assertEqual(raw.count(b'"kept"'), 1)
        self.assertTrue(self.verify(raw))
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(len(self.dispatches), 1)

    def test_conflict_then_new_attempt(self):
        self.mode = "conflict"
        # The fake sleep advances the entire wave in one step. Let the
        # other worker finish its readback before moving that clock so a
        # timeout already passed to its transport is checked at issue time.
        peer = threading.Event()
        original = journal._Journal.observe

        def observed(log, vm, deadline):
            original(log, vm, deadline)
            if vm == self.r.vms[2]:
                peer.set()

        def retry(seconds):
            self.assertTrue(peer.wait(5))
            self.assertEqual(seconds, 1)
            self.r.advance(seconds)

        start = self.r.tick
        with patch.object(journal._Journal, "observe", observed), patch.object(proof.time, "sleep", retry):
            self.attempt()
        self.assertTrue(peer.is_set())
        self.assertEqual(self.r.tick, start + 1)
        raw = self.file.read_bytes()
        self.assertIn(b'"conflict"', raw)
        self.assertEqual(len(set(self.sent)), 3)
        self.assertTrue(self.verify(raw))

    def test_lost_reply_existing_marker_on_restart(self):
        self.mode = "lost"
        with self.assertRaises(proof.Refused):
            self.attempt()
        self.assertIn("pending", self.file.read_text())
        self.assertEqual((self.r.nonces, self.dispatches), ([], []))
        self.assertEqual(self.r.marker(self.r.vms[1]), fixture.OWNER)
        self.r.prepared = self.r.observe(strict=True)
        self.mode = "normal"
        calls = list(self.sent)
        with self.assertRaises(proof.Refused):
            self.attempt()
        self.assertEqual((self.sent, self.r.nonces, self.dispatches), (calls, [], []))

    def test_wrong_cohort_never_issues_a_request(self):
        r = self.r
        action = bind(r.step, r.prepared, r.keep)
        with self.assertRaises(proof.Refused):
            self.attempt(replace(action, targets=action.targets[:-1]))
        self.assertFalse(self.file.exists())
        self.assertEqual(self.sent, [])

    def test_reserved_callback_cannot_replace_history(self):
        def change(*args):
            raw = self.file.read_bytes()
            self.file.write_bytes(raw.replace(b'proved', b'xxxxxx'))
            return True
        self.reserved = change
        with self.assertRaises(proof.Refused):
            self.attempt()
        self.assertEqual(self.dispatches, [])

    def test_no_dispatch_after_record_loss(self):
        def lose(*args):
            self.file.unlink()
            return True
        self.reserved = lose
        with self.assertRaises(proof.Refused):
            self.attempt()
        self.assertEqual(self.dispatches, [])

    def test_last_inventory_change_blocks_dispatch(self):
        def reserve(*_):
            original = self.r.observe
            count = 0
            def read(*, strict):
                nonlocal count
                count += 1
                if count == 1:
                    return original(strict=True)
                return fleet(*self.r.vms[1:])
            self.r.inventory.side_effect = read
            return True
        self.reserved = reserve
        with self.assertRaises(proof.Refused):
            self.attempt()
        self.assertEqual(self.dispatches, [])

    def test_reordered_signed_history_cannot_transfer(self):
        self.attempt()
        lines = self.file.read_bytes().splitlines(keepends=True)
        events = [json.loads(line) for line in lines[1:-2]]
        # Reorder complete per-VM histories without breaking either local
        # sequence. A newly signed but reassembled copy must still fail.
        reordered = sorted(events, key=lambda item: item[1])
        if reordered == events:
            reordered = sorted(events, key=lambda item: -item[1])
        data = lines[0] + b"".join(map(journal._line, reordered)) + b"".join(lines[-2:])
        self.assertFalse(self.verify(data))

    def test_replaced_journal_cannot_dispatch(self):
        def swap(*_):
            new = self.file.with_name("copy")
            new.write_bytes(self.file.read_bytes())
            new.chmod(0o600)
            os.replace(new, self.file)
            return True
        self.reserved = swap
        with self.assertRaises(proof.Refused):
            self.attempt()
        self.assertEqual(self.dispatches, [])

    def test_unconfirmed_submission_cannot_transfer(self):
        self.mode = "uncertain"
        with self.assertRaises(proof.Refused):
            self.attempt()
        self.assertEqual(len(self.dispatches), 1)
        self.assertFalse(self.verify(self.file.read_bytes()))

    def verify(self, raw, *, signer=None, scope=None, digest=None, signature=None):
        if signature is None:
            signature = self.author.sign(journal.DOMAIN + raw)
        return journal.verify_audit(scope or self.scope, raw, signature, signer or self.author.public_key(),
                                    digest or sha256(raw).hexdigest())

    def test_refuse_unsigned_unpinned_or_incomplete_transfer(self):
        self.attempt()
        raw = self.file.read_bytes()
        self.assertFalse(self.verify(raw, signature=b""))
        self.assertFalse(self.verify(raw, signer=Ed25519PrivateKey.generate().public_key()))
        self.assertFalse(self.verify(raw, digest="0"*64))
        for change in (dict(run=6), dict(attempt=8), dict(source="c"*40), dict(ordinal=7),
                       dict(reservation_sha256="f"*64), dict(name="other"), dict(targets=self.scope.targets[:-1]),
                       dict(plan_sha256="d"*64)):
            with self.subTest(change=change):
                self.assertFalse(self.verify(raw, scope=replace(self.scope, **change)))
        lines = raw.splitlines(keepends=True)
        for i in range(len(lines)):
            partial = b"".join(lines[:i] + lines[i+1:])
            with self.subTest(missing=i):
                self.assertFalse(self.verify(partial))
        variants = (raw[:-1], raw + lines[-1], raw.replace(b'"tracking"', b'"unknown"'),
                    raw.replace(b'"pending"', b'"pending" '), raw[:-6] + b'zzz"]\n')
        for changed in variants:
            with self.subTest(size=len(changed)):
                self.assertFalse(self.verify(changed))
