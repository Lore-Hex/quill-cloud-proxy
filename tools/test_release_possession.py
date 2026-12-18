"""Offline reporting gate verification, lifecycle, and workflow contracts."""
import contextlib
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

import yaml
from tools import release_possession as gate
from tools import release_custody as release
from tools import test_sealing_key_proof as vectors

ROOT = Path(__file__).resolve().parents[1]
EPOCH = "ab" * 16
# Imports one module the way the release's test job runs it, with
# cryptography made unimportable, as it is in that job.
IMPORT_PROBE = """
import importlib, importlib.util, os, sys
sys.modules["cryptography"] = None
kind, name = sys.argv[1:3]
if kind == "module":
    sys.path.insert(0, os.getcwd())
    importlib.import_module(name)
else:
    # As a script runs, without its main block: registered, then executed.
    sys.path.insert(0, os.path.dirname(os.path.abspath(name)))
    spec = importlib.util.spec_from_file_location("release_test_probe", name)
    sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sys.modules[spec.name])
"""


def member(number, region="us-central1", template="old", action="NONE", drain=None):
    vm = release.Instance("quill-enclave-mig-unit-" + str(number), "192.0.2." + str(number),
                          str(number), region + "-a")
    return gate.Member(vm, region, template, action, drain)


def fleet(*members, targets=None, stable=True):
    return gate.Fleet({m.key: m for m in members}, targets or {r: "old" for r in gate.REGIONS},
                      {r: stable for r in gate.REGIONS})


# How much longer than its time a read that is ended may take, on a slow
# machine; a hanging read's grandchild writes its marker after its time, this
# and a half second more.
READ_SLACK = 2.0


@contextlib.contextmanager
def hanging_gcloud(hangs, seconds, answer=b"[]\n", *, fail=False):
    """A stand-in for gcloud, first on PATH while this lasts. A read whose
    first argument is ``hangs`` starts a grandchild that would write a marker
    file once a read of ``seconds`` should have ended, and then sleeps for
    far longer than any read may take (or exits 1 at once with ``fail``).
    Any other read prints ``answer``.
    Yields the marker's path and the processes started, as Popen made them."""
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        marker = directory / "marker"
        (directory / "answer").write_bytes(answer)
        script = directory / "gcloud"
        finish = "exit 1" if fail else "exec /bin/sleep 60"
        script.write_text(
            "#!/bin/sh\n"
            f'if [ "$1" != {shlex.quote(hangs)} ]; then exec /bin/cat {shlex.quote(str(directory / "answer"))}; fi\n'
            f': > {shlex.quote(str(directory / "started"))}\n'
            f"(/bin/sleep {seconds + READ_SLACK + 0.5}; : > {shlex.quote(str(marker))}) &\n"
            f"{finish}\n")
        script.chmod(0o700)
        started = []
        popen = subprocess.Popen

        def start(*args, **kwargs):
            started.append(popen(*args, **kwargs))
            return started[-1]

        try:
            with patch.dict(os.environ, {"PATH": f"{directory}{os.pathsep}{os.environ.get('PATH', '')}"}), \
                    patch.object(gate.subprocess, "Popen", side_effect=start):
                yield marker, started
        finally:
            # A gcloud that the code under test left running is ended here,
            # with its group, while its number still names them.
            for child in started:
                if child.poll() is None:
                    with contextlib.suppress(OSError):
                        os.killpg(child.pid, signal.SIGKILL)
                    child.kill()
                    child.wait()


@contextlib.contextmanager
def gcloud_leaving_a_helper(leader):
    """A stand-in for gcloud, first on PATH while this lasts, that starts a
    helper in its own process group and then ends as ``leader`` says: "exit
    0" after printing an empty list, "exit 1", or "hang" until far past any
    read's time. The helper writes a marker file once gcloud itself is gone,
    that is, reaped. Yields the marker's path and the processes started."""
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        marker = directory / "marker"
        script = directory / "gcloud"
        ends = "exec /bin/sleep 60" if leader == "hang" else "printf '[]\\n'; " + leader
        script.write_text(
            "#!/bin/sh\n"
            "leader=$$\n"
            "(while kill -0 \"$leader\" 2>/dev/null; do /bin/sleep 0.02; done; "
            f": > {shlex.quote(str(marker))}) &\n"
            f"{ends}\n")
        script.chmod(0o700)
        started = []
        popen = subprocess.Popen

        def start(*args, **kwargs):
            started.append(popen(*args, **kwargs))
            return started[-1]

        try:
            with patch.dict(os.environ, {"PATH": f"{directory}{os.pathsep}{os.environ.get('PATH', '')}"}), \
                    patch.object(gate.subprocess, "Popen", side_effect=start):
                yield marker, started
        finally:
            for child in started:
                # Whatever the code under test left of the group is ended
                # here, while gcloud's number still names it.
                if child.returncode is None:
                    with contextlib.suppress(OSError):
                        os.killpg(child.pid, signal.SIGKILL)
                    child.kill()
                    child.wait()


@contextlib.contextmanager
def lone_gcloud(seconds):
    """A stand-in for gcloud, first on PATH while this lasts, that starts no
    process and sleeps for ``seconds``. Yields the processes started."""
    with tempfile.TemporaryDirectory() as directory:
        script = Path(directory) / "gcloud"
        script.write_text(f"#!/bin/sh\nexec /bin/sleep {seconds}\n")
        script.chmod(0o700)
        started = []
        popen = subprocess.Popen

        def start(*args, **kwargs):
            started.append(popen(*args, **kwargs))
            return started[-1]

        try:
            with patch.dict(os.environ, {"PATH": f"{directory}{os.pathsep}{os.environ.get('PATH', '')}"}), \
                    patch.object(gate.subprocess, "Popen", side_effect=start):
                yield started
        finally:
            # A gcloud that the code under test left running is ended here.
            for child in started:
                if child.poll() is None:
                    child.kill()
                    child.wait()


def assert_the_group_is_gone(test, child):
    """No process of the group that ``child`` led is left."""
    gone_by = time.monotonic() + 5
    while True:
        try:
            os.killpg(child.pid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            # Some systems answer so for a group whose processes have been
            # ended but not reaped yet: it is not gone either.
            pass
        test.assertLess(time.monotonic(), gone_by, "a process of the read's group outlived it")
        time.sleep(0.05)


def assert_the_read_ended_with_all_it_started(test, marker, started, began, seconds):
    """The read took its time and little more, was ended with every process
    of its group, and the grandchild it started never wrote its marker."""
    took = time.monotonic() - began
    test.assertGreaterEqual(took, seconds)
    test.assertLess(took, seconds + READ_SLACK)
    test.assertTrue(started)
    for child in started:
        # gcloud itself was waited for.
        test.assertIsNotNone(child.returncode)
        assert_the_group_is_gone(test, child)
    time.sleep(max(0.0, began + seconds + READ_SLACK + 1.0 - time.monotonic()))
    test.assertFalse(marker.exists())


def answer(*epochs, draining=1):
    return dict(verification="ok", epochs=list(epochs), draining=draining, collected_at=100)


def job(name=release.CENTRAL_STEP, status="in_progress", conclusion=None, complete=False):
    return dict(status="completed" if complete else "in_progress", steps=[
        dict(name=name, status=status, conclusion=conclusion, started_at="1970-01-01T00:00:50Z")])


class GateTests(unittest.TestCase):
    def returned(self, call, *args):
        """What ``call`` returns: that it raises instead fails the test."""
        try:
            return call(*args)
        except Exception as raised:
            self.fail(f"{call.__name__} raised {raised!r}")

    def setUp(self):
        self.real_cloud = gate.cloud
        self.real_template_changes = gate.template_changes
        self.real_current_drain = gate.current_drain
        self.enterContext(patch.object(gate, "template_changes", return_value={r: [] for r in gate.REGIONS}))
        # The read just before a drain write finds what the inventory found.
        self.enterContext(patch.object(gate, "current_drain", side_effect=lambda m: m.drain))
        self.output = io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.output))
        self.enterContext(patch.object(gate, "cloud", side_effect=AssertionError("unexpected cloud call")))
        self.enterContext(patch.object(release, "list_attempt", side_effect=AssertionError("unexpected list read")))
        self.enterContext(patch.object(gate.check, "fetch_sealing_key", side_effect=AssertionError("unexpected document read")))
        self.enterContext(patch.object(gate.check, "fetch_possession", side_effect=AssertionError("unexpected proof read")))
        self.a, self.b, self.c = member(1, drain="release:42"), member(2, "us-east4"), member(3, "us-west1")
        self.fleet = fleet(self.a, self.b, self.c)
        self.answers = {m.key: answer(EPOCH) for m in (self.a, self.b, self.c)}
        self.records = []
        self.reporter = gate.Reporter(None, None)
        self.enterContext(patch.object(self.reporter, "save", side_effect=lambda record, name: self.records.append(record)))

    def judge(self, answers=None, members=None, replaced=None):
        return gate.verdict({self.a.key: self.a}, members or self.fleet.members,
                            self.answers if answers is None else answers,
                            replaced or {"us-central1"}, {self.a.key: 90})

    def test_complete_partial_invalid_and_non_draining_verdicts(self):
        self.assertTrue(self.judge()[0])
        for bad in (None, {"verification": "unverified"}, answer(EPOCH, draining=0)):
            self.assertFalse(self.judge({**self.answers, self.a.key: bad})[0])
        self.assertTrue(self.judge({self.a.key: answer()})[0])
        passed, reasons, _ = gate.verdict({self.a.key: self.a}, self.fleet.members,
                                         self.answers, {"us-central1"}, {})
        self.assertFalse(passed)
        self.assertIn("drain_not_set", [r["reason"] for r in reasons])

    def test_two_distinct_vms_outside_every_replaced_group(self):
        self.assertFalse(self.judge({self.a.key: self.answers[self.a.key], self.b.key: self.answers[self.b.key]})[0])
        self.assertFalse(self.judge(replaced={"us-central1", "us-east4"})[0])
        moving = {**self.fleet.members, self.c.key: replace(self.c, action="DELETING")}
        self.assertFalse(self.judge(members=moving)[0])
        self.assertEqual(self.judge()[2][EPOCH], sorted((self.b.key, self.c.key)))

    def test_cohorts_cover_wave_outgoing_and_recovery(self):
        eu = member(4, "europe-west4")
        fresh = member(5, "europe-west4", "new")
        rows = fleet(self.a, self.b, self.c, eu, fresh)
        wave = gate.ACTIONS[release.ROLLOUT_STEPS[1]]
        # A forward action keeps only its incoming template.
        self.assertEqual(set(gate.cohort(rows, wave, {r: "new" for r in wave})), {eu.key, self.b.key})
        rows.targets["europe-west4"] = "old"
        # A recovery keeps its restored target.
        self.assertEqual(set(gate.cohort(rows, ("europe-west4",), rows.targets)), {fresh.key})
        self.assertEqual(gate.ACTIONS[release.CENTRAL_STEP], ("us-central1",))
        self.assertEqual(gate.ACTIONS[release.ROLLOUT_STEPS[2]], ("us-west1",))
        self.assertEqual(gate.ACTIONS["Recover us-central1 after any failed rollout step"], ("us-central1",))

    def observer(self):
        obs = gate.Observer("42", self.reporter)
        obs.previous = self.fleet
        obs.original_targets = dict(self.fleet.targets)
        return obs

    def test_drain_only_selected_cohort_and_nonce_is_fresh(self):
        obs = self.observer()
        absent = member(4)
        obs.previous = fleet(self.a, self.b, self.c, absent)
        with patch.object(gate, "metadata") as write:
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 60)
        self.assertEqual([c.args for c in write.call_args_list], [(self.a, "release:42")] * 2)
        self.assertEqual(set(obs.gates[0].drain_set), {self.a.key})
        self.assertIn(absent.key, obs.gates[0].members)
        self.assertNotEqual(obs.gates[0].nonce, obs.gates[1].nonce)
        self.assertRegex(obs.gates[0].nonce, r"^[0-9a-f]{64}$")

    def test_observer_drain_workers(self):
        rows = fleet(self.a, *(member(i) for i in range(4, 11)), self.b, self.c)
        obs = self.observer()
        barrier = threading.Barrier(4, timeout=3)
        lock = threading.Lock()
        workers, calls = set(), []

        def write(m, owner):
            with lock:
                workers.add(threading.current_thread())
                calls.append((m.key, owner, len(self.records)))
            barrier.wait()

        with patch.object(gate, "metadata", side_effect=write):
            obs.start(release.CENTRAL_STEP, ("us-central1",), rows, 50)
        expected = [m.key for m in rows.members.values() if m.region == "us-central1"]
        self.assertEqual(sorted(calls), sorted((k, "release:42", 1) for k in expected))
        self.assertEqual({c["vm"] for c in self.records[0]["cohort"]}, set(expected))
        self.assertEqual(len(workers), 4)
        self.assertFalse(any(t.is_alive() for t in workers))
        self.assertEqual(list(obs.gates[0].drain_set), expected)

    def test_observer_drain_reads(self):
        def reply(value=None, vm=None):
            items = [] if value is None else [{"key": gate.DRAIN, "value": value}]
            return {"id": vm or self.a.vm.instance_id, "metadata": {"items": items}}

        timeout = subprocess.TimeoutExpired("private example", 20)
        changed = reply(vm="9")
        repeated = reply("release:5")
        repeated["metadata"]["items"].append({"key": gate.DRAIN, "value": "private example"})
        invalid = {"id": self.a.vm.instance_id, "metadata": {"items": {}}}
        null = reply("release:5")
        null["metadata"]["items"][0]["value"] = None
        for reads, written, kept in (
            ([timeout, reply()], True, None),
            ([timeout, reply("")], False, ""),
            ([timeout, reply("private example")], False, "private example"),
            ([timeout, changed], False, None),
            ([timeout, timeout], False, None),
            ([changed], False, None),
            ([repeated], False, None),
            ([invalid], False, None),
            ([null], False, None),
            ([reply(1)], False, None),
            ([subprocess.CalledProcessError(1, "private example")], False, None),
        ):
            obs = self.observer()
            with self.subTest(count=len(reads)), patch.object(gate, "current_drain", self.real_current_drain), \
                    patch.object(gate, "cloud", side_effect=reads) as cloud, \
                    patch.object(gate.time, "sleep") as pause, patch.object(gate, "metadata") as write:
                obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
                self.assertEqual(cloud.call_count, len(reads))
                self.assertEqual(pause.call_count, len(reads) - 1)
                self.assertEqual(write.call_count, int(written))
                current = obs.gates[0]
                self.assertEqual(self.a.key in current.drain_set, written or kept is not None)
                self.assertEqual(current.drain_kept, {} if kept is None else {self.a.key: kept})
                expected = [] if written or kept is not None else ["drain_write_unconfirmed", "drain_read_unconfirmed"]
                self.assertEqual([r["reason"] for r in self.records[-1]["reasons"]], expected)
                self.assertNotIn("private example", json.dumps(self.records))

    def test_observer_drain_uncertain(self):
        for failure in (subprocess.TimeoutExpired("private example", 20), TimeoutError("private example")):
            obs = self.observer()
            with patch.object(gate, "metadata", side_effect=failure) as write, \
                    patch.object(gate, "inventory", return_value=self.fleet), \
                    patch.object(gate, "deletions", return_value={}), \
                    patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
                obs.tick(job())
                obs.tick(job())
            write.assert_called_once_with(self.a, "release:42")
            current = obs.gates[0]
            self.assertEqual(current.drain_set, {})
            self.assertFalse(current.passed)
            self.assertEqual(obs.status(), 0)
            reasons = self.records[-1]["reasons"]
            self.assertEqual([r["reason"] for r in reasons],
                             ["drain_write_unconfirmed", "drain_not_set", "drain_write_indeterminate"])
            self.assertNotIn("private example", json.dumps(self.records))

    def test_observer_drain_deadline(self):
        # A worker can start with less than two whole command slots left.
        # A slow read must still leave a full slot for the write.
        for remaining, read_time, write_time, reads, writes, counted in (
            (39, 1, 1, 1, 1, True), (20, 0, 0, 0, 0, False),
            (21, 1, 0, 1, 0, False), (39, 39, 0, 1, 0, False),
            (45, 10, 35, 1, 1, False),
        ):
            obs = self.observer()
            clock = [0]

            def save(record, name):
                clock[0] = gate.GATE_SECONDS - remaining

            def read(m):
                clock[0] += read_time
                return "hold" if read_time == remaining else None

            def write(m, owner):
                clock[0] += write_time

            with self.subTest(left=remaining, delay=read_time), \
                    patch.object(gate.time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(self.reporter, "save", side_effect=save), \
                    patch.object(gate, "current_drain", side_effect=read) as describe, \
                    patch.object(gate, "metadata", side_effect=write) as update:
                obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
                current = obs.gates[0]
                self.assertEqual(current.deadline, 240)
                self.assertEqual((describe.call_count, update.call_count), (reads, writes))
                self.assertEqual(self.a.key in current.drain_set, counted)
                if not counted:
                    self.assertEqual(current.record()["reasons"][-1]["reason"], "drain_budget_exhausted")

    def test_observer_drain_queue(self):
        obs = self.observer()
        clock = [0]
        second = member(5)
        rows = fleet(self.a, second, self.b, self.c)

        def finish(m, owner):
            clock[0] = gate.GATE_SECONDS - gate.READ_SECONDS

        with patch.object(gate, "DRAIN_WORKERS", 1), \
                patch.object(gate.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(gate, "current_drain", return_value=None) as describe, \
                patch.object(gate, "metadata", side_effect=finish) as write:
            obs.start(release.CENTRAL_STEP, ("us-central1",), rows, 50)
        describe.assert_called_once_with(self.a)
        write.assert_called_once_with(self.a, "release:42")
        self.assertEqual(set(obs.gates[0].drain_set), {self.a.key})
        self.assertEqual(self.records[-1]["reasons"][-1],
                         dict(instance=second.vm.name, reason="drain_budget_exhausted"))

    def test_observer_drain_retry_budget(self):
        obs = self.observer()
        clock = [0]

        def read(m):
            clock[0] = gate.GATE_SECONDS - 2 * gate.READ_SECONDS - gate.ROUND_SECONDS - 1
            raise subprocess.TimeoutExpired("example", 20)

        with patch.object(gate.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(gate.time, "sleep") as pause, \
                patch.object(gate, "current_drain", side_effect=read) as describe, \
                patch.object(gate, "metadata") as write:
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        describe.assert_called_once()
        pause.assert_not_called()
        write.assert_not_called()
        self.assertEqual(self.records[-1]["reasons"][-1]["reason"], "drain_read_unconfirmed")

    def test_observer_drain_exclusions(self):
        obs = self.observer()
        moving = [member(n, action=a) for n, a in enumerate(("DELETING", "RECREATING", "ABANDONING"), 1)]
        rows = fleet(*moving, self.b, self.c)
        rows.without_vm[self.a.region] = ["not-created"]
        with patch.object(gate, "current_drain") as read, patch.object(gate, "metadata") as write:
            obs.start(release.CENTRAL_STEP, ("us-central1",), rows, 50)
        read.assert_not_called()
        write.assert_not_called()
        current = obs.gates[0]
        self.assertTrue(current.void)
        self.assertEqual(current.reasons, [dict(instance=m.vm.name, reason="deletion_already_started")
                                           for m in moving])

    def test_missing_baseline_never_drains_a_possible_new_instance(self):
        obs = gate.Observer("42", self.reporter)
        with patch.object(gate, "metadata") as write:
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        write.assert_not_called()
        self.assertTrue(obs.gates[0].void)

    def test_failed_cancelled_and_timed_out_actions_void_before_cleanup(self):
        for conclusion in ("failure", "cancelled", "timed_out", "success"):
            obs = self.observer()
            with patch.object(gate, "metadata"), patch.object(gate, "inventory", return_value=self.fleet), \
                    patch.object(gate, "deletions", return_value={}), patch.object(gate, "cleanup") as clean:
                obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
                obs.tick(job(status="completed", conclusion=conclusion, complete=True))
            self.assertTrue(obs.gates[0].void)
            self.assertIn({"reason": "action_ended_before_verdict"}, obs.gates[0].reasons)
            self.assertTrue(obs.gates[0].finished)
            # Once the rollout has completed, the final job clears what remains.
            clean.assert_not_called()
            self.assertEqual(self.records[-1]["verdict"], "void")
        # An action that ends while the rollout continues is cleaned once.
        obs = self.observer()
        progress = job(status="completed", conclusion="failure")
        progress["steps"].append(dict(name="Wait for us-central1 MIG to be stable", status="completed",
                                      conclusion="skipped"))
        with patch.object(gate, "metadata"), patch.object(gate, "inventory", return_value=self.fleet), \
                patch.object(gate, "deletions", return_value={}), patch.object(gate, "cleanup") as clean:
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
            obs.tick(progress)
        self.assertTrue(obs.gates[0].finished)
        self.assertEqual(clean.call_count, 1)
        self.assertEqual(clean.call_args.kwargs["regions"], ("us-central1",))

    def test_cleanup_waits_for_quiescence_and_names_every_uncleared_vm(self):
        own = replace(self.a, drain="release:42")
        other = replace(self.b, drain="release:99")
        for stable, target, action in ((False, "old", "NONE"), (True, "new", "NONE"), (True, "old", "DELETING")):
            rows = fleet(replace(own, action=action), other, stable=stable)
            rows.targets["us-central1"] = target
            with patch.object(gate, "metadata") as write:
                gate.cleanup("release:42", self.reporter, fleet=rows)
            write.assert_not_called()
            self.assertEqual(self.records[-1]["uncleared"], [own.vm.name])
        with patch.object(gate, "metadata") as write:
            gate.cleanup("release:42", self.reporter, fleet=fleet(own, other))
        self.assertEqual(write.call_args.args, (own, None))
        self.assertEqual(self.records[-1]["cleared"], [own.vm.name])
        with patch.object(gate, "metadata", side_effect=TimeoutError):
            gate.cleanup("release:42", self.reporter, fleet=fleet(own))
        self.assertEqual(self.records[-1]["uncleared"], [own.vm.name])

    def test_late_deletion_voids_previously_passing_gate(self):
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        current.passed = True
        current.proofs_collected = 100
        current.holders = {EPOCH: [self.b.key, self.c.key]}
        with patch.object(gate, "inventory", return_value=self.fleet), \
                patch.object(gate, "deletions", return_value={self.a.vm.instance_id: 99}):
            obs.tick(job())
        self.assertTrue(current.void)
        self.assertEqual(current.first_deletion, 99)
        self.assertEqual(self.records[-1]["verdict"], "void")
        self.assertIn({"reason": "gate_late"}, current.reasons)

    def test_reported_gate_collects_draining_proofs_and_wait_duration(self):
        obs = self.observer()
        with patch.object(gate, "metadata"), patch.object(gate, "inventory", return_value=self.fleet), \
                patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)) as collect:
            obs.tick(job())
        self.assertEqual(collect.call_count, 1)
        current = obs.gates[0]
        self.assertTrue(current.passed)
        self.assertEqual(set(current.drain_applied), {self.a.key})
        self.assertLessEqual(self.records[-1]["waited_seconds"], gate.GATE_SECONDS)
        self.assertEqual(current.holders[EPOCH], sorted((self.b.key, self.c.key)))

    def test_spreading_retries_within_deadline_and_empty_answers_do_not_pass(self):
        obs = self.observer()
        with patch.object(gate, "metadata"), patch.object(gate, "inventory", return_value=self.fleet), \
                patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=({self.a.key: answer(EPOCH)}, "ab" * 32)):
            obs.tick(job())
        current = obs.gates[0]
        self.assertFalse(current.passed)
        self.assertIn("spreading_or_missing", [r["reason"] for r in current.reasons])
        current.spreading_since[EPOCH] = time.monotonic() - 12
        waiting = next(r for r in current.record()["reasons"] if r["reason"] == "spreading_or_missing")
        self.assertGreaterEqual(waiting["waited_seconds"], 12)
        self.assertLessEqual(waiting["waited_seconds"], gate.GATE_SECONDS)
        current.deadline = time.monotonic() - 1
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect") as collect:
            obs.tick(job())
        collect.assert_not_called()

    def test_wave_recovery_has_own_nonce_and_cohort(self):
        self.wave_recovery(lose_drain=False)

    def test_wave_recovery_after_drain_loss_voids_the_forward_gate(self):
        self.wave_recovery(lose_drain=True)

    def wave_recovery(self, *, lose_drain):
        eu = member(4, "europe-west4")
        fresh = member(5, "europe-west4", "new")
        original = fleet(self.a, self.b, self.c, eu)
        obs = self.observer()
        obs.previous = original
        wave = release.ROLLOUT_STEPS[1]
        drains = {}

        def write(m, value):
            drains[m.key] = value

        with patch.object(gate, "metadata", side_effect=write), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=({}, None)):
            with patch.object(gate, "inventory", return_value=original):
                obs.tick(job(wave))
            self.assertEqual(drains, {eu.key: "release:42", self.b.key: "release:42"})
            if lose_drain:
                drains.clear()
            east = replace(self.b, drain=drains.get(self.b.key))
            eu = replace(eu, drain=drains.get(eu.key))
            forward = fleet(self.a, east, self.c, eu, fresh)
            forward.targets["europe-west4"] = "new"
            with patch.object(gate, "inventory", return_value=forward):
                obs.tick(job(wave))
            restored = fleet(self.a, east, self.c, eu, fresh)
            with patch.object(gate, "inventory", return_value=restored):
                obs.tick(job(wave))
        self.assertEqual(len(obs.gates), 2)
        self.assertEqual(set(obs.gates[0].members), {eu.key, self.b.key})
        self.assertEqual(set(obs.gates[1].members), {fresh.key})
        if lose_drain:
            self.assertTrue(obs.gates[0].void)
            self.assertIn({"reason": "drain_no_longer_set"}, obs.gates[0].reasons)
        else:
            self.assertFalse(obs.gates[0].void)
            self.assertEqual(list(obs.gates[0].record()["superseded_at"]), ["europe-west4"])
            self.assertGreater(obs.gates[0].superseded["europe-west4"], 50)
        self.assertNotEqual(obs.gates[0].nonce, obs.gates[1].nonce)
        self.assertEqual(obs.gates[1].started, 50)

    def test_primary_recovery_selects_outgoing_before_target_is_restored(self):
        obs = self.observer()
        fresh = replace(self.a, template="new")
        current = fleet(fresh, self.b, self.c)
        current.targets["us-central1"] = "new"
        with patch.object(gate, "metadata") as write:
            obs.start("Recover us-central1 after any failed rollout step", ("us-central1",), current, 50, recovery=True)
        self.assertEqual(write.call_args.args, (fresh, "release:42"))
        self.assertEqual(set(obs.gates[-1].members), {fresh.key})

    def test_evidence_has_hashes_and_public_fields_in_summary_and_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary"
            reporter = gate.Reporter(release.Evidence(directory), summary)
            current = gate.Gate(1, ("us-central1",), release.CENTRAL_STEP, 50, {self.a.key: self.a})
            current.answers = self.answers
            reporter.save(current.record(), "possession-01")
            saved = (Path(directory) / "possession-01.json").read_text()
            self.assertIn(saved.strip(), summary.read_text())
            data = json.loads(saved)
            self.assertNotIn("nonce", data)
            self.assertIn("nonce_sha256", data)
            for field in ("cohort", "outside_holders", "drain_set", "drain_applied", "proofs_collected", "first_deletion_seen"):
                self.assertIn(field, data)

    def test_metadata_commands_are_instance_scoped(self):
        with patch.object(gate, "cloud", return_value=None) as cloud:
            gate.metadata(self.a, "release:42")
            gate.metadata(self.a, None)
        self.assertEqual(cloud.call_args_list[0].args[0], ["instances", "add-metadata", self.a.vm.name,
                         "--zone=us-central1-a", "--metadata=tr-sealing-drain=release:42"])
        self.assertEqual(cloud.call_args_list[1].args[0][-1], "--keys=tr-sealing-drain")

    def test_cleanup_total_bound(self):
        tick = [0]
        def write(*args):
            tick[0] += gate.READ_SECONDS
        rows = fleet(*(replace(member(n), drain="release:42") for n in range(1, 10)))
        with patch.object(gate.time, "monotonic", side_effect=lambda: tick[0]), patch.object(gate, "metadata", side_effect=write):
            gate.cleanup("release:42", self.reporter, fleet=rows)
        self.assertLessEqual(tick[0], gate.CLEANUP_SECONDS)
        self.assertTrue(self.records[-1]["uncleared"])

    def test_cloud_command_and_response_are_bounded(self):
        def run(args, **kwargs):
            self.assertEqual(kwargs["timeout"], gate.READ_SECONDS)
            self.assertTrue(kwargs["check"])
            self.assertIn("--format=json", args)
            kwargs["stdout"].write(b"[]")
        with patch.object(gate.subprocess, "run", side_effect=run):
            self.assertEqual(self.real_cloud(["instances", "list"]), [])
        def large(args, **kwargs):
            kwargs["stdout"].write(b" " * (gate.MAX_BYTES + 1))
        with patch.object(gate.subprocess, "run", side_effect=large):
            with self.assertRaisesRegex(ValueError, "cloud response bound"):
                self.real_cloud(["instances", "list"])

    def test_runtime_install_uses_locked_hashes_and_fits_existing_step(self):
        calls = []
        def run(args, **kwargs):
            calls.append((args, kwargs["timeout"]))
            if "pip" in args:
                self.assertIn("--require-hashes", args)
                self.assertIn("--no-deps", args)
                self.assertIn("--isolated", args)
                text = Path(args[-1]).read_text()
                self.assertEqual(len(text.splitlines()), 3)
                for name in ("cryptography", "cffi", "pycparser"):
                    self.assertRegex(text, name + r"==[0-9.]+ --hash=sha256:[0-9a-f]{64}")
        with patch.object(gate.subprocess, "run", side_effect=run):
            gate.prepare_runtime("fixture-runtime")
        self.assertEqual(len(calls), 2)
        self.assertLess(sum(limit for _, limit in calls), gate.RUNTIME_SECONDS)
        self.assertEqual(gate.RUNTIME_SECONDS, release.OBSERVER_RUNTIME_SECONDS)

    def test_final_audit_voids_unfinished_missing_and_late_recovery_gates(self):
        changes = {r: [] for r in gate.REGIONS}
        changes["us-central1"] = [60, 70]
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "possession-02.json").write_text("{")
            with patch.object(gate, "template_changes", return_value=changes):
                gate.final_audit(job(status="completed", conclusion="success", complete=True), directory, self.reporter)
            self.assertEqual([r["action"] for r in self.records], [release.CENTRAL_STEP, "recovery:us-central1"])
            self.assertTrue(all(r["verdict"] == "void" for r in self.records))
            self.records.clear()
            record = gate.Gate(1, ("us-central1",), release.CENTRAL_STEP, 50, {self.a.key: self.a})
            record.parent, record.passed = release.CENTRAL_STEP, True
            (Path(directory) / "possession-01.json").write_text(json.dumps(record.record()))
            gate.final_audit(job(status="completed", conclusion="success", complete=True), directory, self.reporter)
            self.assertEqual(self.records[0]["reasons"], [{"reason": "final_action_result_not_observed"}])

    def test_final_history_retry_preserves_coverage_and_budget(self):
        changes = {r: [] for r in gate.REGIONS}
        changes["us-central1"] = [60, 70]
        with tempfile.TemporaryDirectory() as directory:
            done = job(status="completed", conclusion="success", complete=True)
            with patch.object(gate, "template_changes", side_effect=[TimeoutError, changes]) as read:
                gate.final_audit(done, directory, self.reporter)
            self.assertEqual(read.call_count, 2)
            self.assertEqual(self.records[-1]["action"], "recovery:us-central1")
            self.assertEqual(self.records[-1]["reasons"], [{"reason": "recovery_outside_observation_window"}])
            self.records.clear()
            with patch.object(gate, "template_changes", side_effect=TimeoutError) as read:
                gate.final_audit(done, directory, self.reporter)
            self.assertEqual(read.call_count, 2)
            self.assertEqual(self.records[-1]["reasons"], [{"reason": "final_template_history_unavailable"}])

        with patch.object(gate.time, "monotonic", side_effect=[0, 20, 29]), \
                patch.object(gate, "template_changes", side_effect=[TimeoutError, changes]) as read:
            self.assertEqual(gate.final_template_changes(50, 30), changes)
        self.assertEqual([c.kwargs["timeout"] for c in read.call_args_list], [20, 10])
        for ticks, expected in (([30], 0), ([0, 30], 1), ([0, 20, 30], 2)):
            with self.subTest(ticks=ticks), patch.object(gate.time, "monotonic", side_effect=ticks), \
                    patch.object(gate, "template_changes", side_effect=[TimeoutError, changes]) as read:
                with self.assertRaises(TimeoutError):
                    gate.final_template_changes(50, 30)
                self.assertEqual(read.call_count, expected)

    def test_the_reads_about_other_machines_are_whole_bounded_and_leave_no_file(self):
        args = ["compute", "instances", "list", "--limit=3"]
        command = ["gcloud", *args, "--project=quill-cloud-proxy", "--quiet"]

        def gcloud(answer=b"[]\n", *, code=0, waiting=None, signalling=None, signalling_gcloud=None,
                   clock=None, reaping=0, reaped=True):
            """Stands in for starting gcloud, for waiting until it has exited,
            for signalling it, and for the clock. It writes ``answer`` to the
            stdout it is given and ends with ``code``; the wait for its exit
            raises ``waiting`` instead. Signalling its group raises
            ``signalling``, and signalling gcloud alone ``signalling_gcloud``.
            Reaping it takes ``reaping`` seconds; one that is not ``reaped``
            takes all the time the reap is given and then fails, and a reap
            given no bound fails the test. What was started, and every wait,
            signal and reaping, are kept in order."""
            events, started = [], []
            now = clock if clock is not None else [1000.0]

            class Child:
                pid = 4242
                returncode = None

                def wait(child, timeout=None):
                    events.append(("reap", timeout))
                    if reaped:
                        now[0] += reaping
                        child.returncode = code
                        return code
                    if timeout is None:
                        self.fail("gcloud is waited for without a bound")
                    now[0] += timeout
                    raise subprocess.TimeoutExpired("gcloud", timeout)

            def start(started_command, **options):
                started.append((started_command, options))
                options["stdout"].write(answer)
                return Child()

            def await_exit(pid, deadline):
                events.append(("await", pid, deadline))
                if waiting is not None:
                    raise waiting

            def signal_group(pid, sig):
                events.append(("signal", pid, sig))
                if signalling is not None:
                    raise signalling

            def signal_gcloud(pid, sig):
                events.append(("signal gcloud", pid, sig))
                if signalling_gcloud is not None:
                    raise signalling_gcloud

            stack = contextlib.ExitStack()
            stack.enter_context(patch.object(gate.subprocess, "Popen", side_effect=start))
            stack.enter_context(patch.object(gate, "_await_exit", side_effect=await_exit))
            stack.enter_context(patch.object(gate.os, "killpg", side_effect=signal_group))
            stack.enter_context(patch.object(gate.os, "kill", side_effect=signal_gcloud))
            stack.enter_context(patch.object(gate, "time", types.SimpleNamespace(monotonic=lambda: now[0])))
            return stack, events, started

        ended = [("signal", 4242, signal.SIGKILL), ("reap", gate.REAP_SECONDS)]
        # Both attempts to signal the group failed. After the leader is
        # reaped only a query, never another signal, is safe.
        ended_alone = [ended[0], ("signal gcloud", 4242, signal.SIGKILL), *ended, ("signal", 4242, 0)]
        # Whatever the job's environment says, a listing that cannot reach a
        # zone fails, and gcloud writes no file of what it read and sends no
        # usage report. Nothing else of the environment is changed. gcloud
        # reads nothing on stdin, and runs in a session of its own.
        for said in ({}, {"CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR": "true", "CLOUDSDK_CORE_DISABLE_FILE_LOGGING": "false",
                          "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "false"}):
            stack, events, started = gcloud()
            with self.subTest(said=said), patch.dict(os.environ, {"KEPT": "as it is", **said}, clear=True), stack:
                self.assertEqual(gate._observe(args, 1007.0), b"[]\n")
                self.assertEqual(len(started), 1)
                self.assertEqual(started[0][0], command)
                options = dict(started[0][1])
                options.pop("stdout")
                self.assertEqual(options, {
                    "stdin": subprocess.DEVNULL,
                    "stderr": subprocess.DEVNULL,
                    "env": {
                        "KEPT": "as it is",
                        "CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR": "false",
                        "CLOUDSDK_CORE_DISABLE_FILE_LOGGING": "true",
                        "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "true",
                    },
                    "start_new_session": True,
                })
                # A read that ends in its time is waited for until its
                # deadline at most, and then its whole group is ended, and
                # only then is gcloud reaped, while its number still names
                # the group: a process that gcloud left behind in it ends too.
                self.assertEqual(events, [("await", 4242, 1007.0), *ended])
        # A group that is gone already changes nothing of the answer. Any
        # other persistent error refuses the read even with a successful
        # leader and regardless of the signal to that leader alone.
        for signalling, signalling_gcloud, expected in (
            (ProcessLookupError(), None, ended),
            (PermissionError(), None, ended_alone),
            (PermissionError(), ProcessLookupError(), ended_alone),
            (OSError(), PermissionError(), ended_alone),
        ):
            stack, events, _ = gcloud(signalling=signalling, signalling_gcloud=signalling_gcloud)
            with self.subTest(signalling=type(signalling).__name__,
                              signalling_gcloud=type(signalling_gcloud).__name__), stack:
                if isinstance(signalling, ProcessLookupError):
                    self.assertEqual(self.returned(gate._observe, args, 1007), b"[]\n")
                else:
                    with self.assertRaisesRegex(OSError, "cleanup unconfirmed"):
                        gate._observe(args, 1007)
            self.assertEqual(events, [("await", 4242, 1007), *expected])
        # A gcloud that is not reaped in the time a reap is given fails the
        # read, whatever it answered, and is not waited for any longer.
        stack, events, _ = gcloud(reaped=False)
        with stack, self.assertRaises(subprocess.TimeoutExpired):
            gate._observe(args, 1007)
        self.assertEqual(events, [("await", 4242, 1007), *ended])
        self.assertEqual(gate.OBSERVER_SETTINGS, {
            "CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR": "false",
            "CLOUDSDK_CORE_DISABLE_FILE_LOGGING": "true",
            "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "true",
        })
        # A read is over by the deadline it is given, and never later than
        # one read may take from its start.
        for given, waited in ((1000.25, 1000.25), (1007, 1007), (1000 + gate.READ_SECONDS, 1000 + gate.READ_SECONDS),
                              (1000.5 + gate.READ_SECONDS, 1000 + gate.READ_SECONDS),
                              (10 ** 6, 1000 + gate.READ_SECONDS), (float("inf"), 1000 + gate.READ_SECONDS)):
            stack, events, _ = gcloud()
            with self.subTest(given=given), stack:
                gate._observe(args, given)
                self.assertEqual(events, [("await", 4242, waited), *ended])
        # With no time left, nothing is started.
        for given in (1000, 1000.0, 999, 0, -1, float("-inf"), float("nan")):
            stack, events, started = gcloud()
            with self.subTest(given=given), stack, self.assertRaises(subprocess.TimeoutExpired):
                gate._observe(args, given)
            self.assertEqual((started, events), ([], []))
        # An answer may fill the bound, and not pass it by one byte.
        stack, _, _ = gcloud(b"x" * gate.MAX_BYTES)
        with stack:
            self.assertEqual(len(gate._observe(args, 1007)), gate.MAX_BYTES)
        stack, _, _ = gcloud(b"x" * (gate.MAX_BYTES + 1))
        with stack, self.assertRaisesRegex(ValueError, "cloud response bound"):
            gate._observe(args, 1007)
        # A read that fails is a failure, not an empty answer, and its group
        # is ended as that of any other read.
        stack, events, _ = gcloud(code=1)
        with stack, self.assertRaises(subprocess.CalledProcessError) as failed:
            gate._observe(args, 1007)
        self.assertEqual((failed.exception.returncode, events), (1, [("await", 4242, 1007), *ended]))
        stack, events, _ = gcloud()
        with stack, patch.object(gate.subprocess, "Popen", side_effect=OSError("no gcloud")), \
                self.assertRaises(OSError):
            gate._observe(args, 1007)
        self.assertEqual(events, [])
        # A read whose time is over, and one that anything interrupts while
        # it is waited for: its whole group is ended too, before gcloud is
        # reaped. Then what happened is raised. A group that is gone already
        # changes nothing of that.
        for waiting in (subprocess.TimeoutExpired("gcloud", 7), KeyboardInterrupt(), RuntimeError("wait")):
            for signalling in (None, ProcessLookupError(), PermissionError()):
                stack, events, _ = gcloud(waiting=waiting, signalling=signalling)
                with self.subTest(waiting=type(waiting).__name__, signalling=type(signalling).__name__), stack:
                    try:
                        gate._observe(args, 1007)
                    except BaseException as raised:
                        self.assertIs(type(raised), type(waiting))
                    else:
                        self.fail("nothing was raised")
                self.assertEqual(
                    events, [("await", 4242, 1007), *(ended_alone if type(signalling) is PermissionError else ended)])
        # An answer that is whole only after the deadline came too late,
        # whatever it says; one whole at the deadline did not.
        for code in (0, 1):
            stack, events, _ = gcloud(code=code, clock=[1005.5], reaping=1.75)
            with self.subTest(late=code), stack:
                try:
                    gate._observe(args, 1007)
                except Exception as raised:
                    self.assertIs(type(raised), subprocess.TimeoutExpired)
                else:
                    self.fail("an answer that came too late was taken")
            self.assertEqual(events, [("await", 4242, 1007), *ended])
        stack, _, _ = gcloud(clock=[1005.5], reaping=1.5)
        with stack:
            self.assertEqual(gate._observe(args, 1007), b"[]\n")

    def test_a_read_counts_the_time_it_takes_to_start(self):
        """A read is over by its deadline however long its setup takes: what
        is left is reckoned again right before gcloud starts, and again
        before it is waited for."""
        args = ["compute", "instances", "list"]
        clock = [1000.0]
        events = []

        class Child:
            pid = 4242
            returncode = None

            def wait(child, timeout=None):
                events.append(("reap", clock[0]))
                child.returncode = 0
                return 0

        def setup(takes, *, starts=0.0, runs=0.5):
            """The file for the answer takes ``takes`` seconds to make, gcloud
            ``starts`` seconds to start, and it exits ``runs`` seconds after
            that. Time passes only while something is made, started or slept."""
            events.clear()
            clock[0] = 1000.0
            temporary = tempfile.TemporaryFile

            def make(*a, **k):
                clock[0] += takes
                return temporary(*a, **k)

            def start(command, **options):
                clock[0] += starts
                exits_at.append(clock[0] + runs)
                events.append(("start", clock[0]))
                options["stdout"].write(b"[]\n")
                return Child()

            def waitid(kind, pid, options):
                events.append(("ask", clock[0]))
                self.assertEqual((kind, pid, options), (os.P_PID, 4242, os.WEXITED | os.WNOHANG | os.WNOWAIT))
                return object() if clock[0] >= exits_at[-1] else None

            def sleep(seconds):
                self.assertGreater(seconds, 0)
                clock[0] += seconds

            def signal_group(pid, sig):
                events.append(("signal", clock[0]))

            exits_at = []
            stack = contextlib.ExitStack()
            stack.enter_context(patch.object(gate.tempfile, "TemporaryFile", side_effect=make))
            stack.enter_context(patch.object(gate.subprocess, "Popen", side_effect=start))
            stack.enter_context(patch.object(gate.os, "waitid", side_effect=waitid))
            stack.enter_context(patch.object(gate.os, "killpg", side_effect=signal_group))
            stack.enter_context(patch.object(gate, "time", types.SimpleNamespace(
                monotonic=lambda: clock[0], sleep=sleep)))
            return stack

        # Setup that uses up the time starts nothing.
        with setup(1.0), self.assertRaises(subprocess.TimeoutExpired):
            gate._observe(args, 1001.0)
        self.assertEqual(events, [])
        # A start that uses up the time: gcloud is not waited for at all, and
        # its group is ended at once.
        with setup(0.25, starts=0.75), self.assertRaises(subprocess.TimeoutExpired):
            gate._observe(args, 1001.0)
        self.assertEqual(events, [("start", 1001.0), ("signal", 1001.0), ("reap", 1001.0)])
        # A start that itself takes longer than all the read's time: nothing
        # cuts the start short, so the read ends as soon as it returns, past
        # its deadline by what the start took beyond it. It is not waited
        # for, and its group is ended then.
        with setup(0.0, starts=2.0), self.assertRaises(subprocess.TimeoutExpired):
            gate._observe(args, 1001.0)
        self.assertEqual(events, [("start", 1002.0), ("signal", 1002.0), ("reap", 1002.0)])
        # A slow start, after which gcloud would answer in half a second, past
        # the deadline: it is waited for what is left of the second and no
        # more, and nothing it says is taken.
        with setup(0.0, starts=0.875), self.assertRaises(subprocess.TimeoutExpired):
            gate._observe(args, 1001.0)
        self.assertEqual(events[0], ("start", 1000.875))
        self.assertEqual(events[-2:], [("signal", 1001.0), ("reap", 1001.0)])
        self.assertEqual({name for name, _ in events[1:-2]}, {"ask"})
        self.assertTrue(all(at < 1001.0 for _, at in events[1:-2]))
        # The same start, and an answer inside the second, is taken.
        with setup(0.0, starts=0.875, runs=0.0625):
            self.assertEqual(gate._observe(args, 1001.0), b"[]\n")
        self.assertEqual(events[0], ("start", 1000.875))
        self.assertEqual([name for name, _ in events[-3:]], ["ask", "signal", "reap"])
        self.assertTrue(1000.9375 <= events[-1][1] <= 1001.0)

    def test_a_read_that_does_not_end_in_its_time_is_ended_with_all_it_started(self):
        for args in (["compute", "instances", "list"], ["artifacts", "docker", "images", "describe"]):
            with self.subTest(args=args[0]), hanging_gcloud(args[0], 0.5) as (marker, started):
                began = time.monotonic()
                with self.assertRaises(subprocess.TimeoutExpired):
                    gate._observe(args, began + 0.5)
                assert_the_read_ended_with_all_it_started(self, marker, started, began, 0.5)
                self.assertEqual(len(started), 1)
                self.assertEqual(started[0].args[:3], ["gcloud", *args[:2]])
        # A read that ends in its time: its answer is read.
        with hanging_gcloud("artifacts", 0.5, b"answered\n") as (marker, started):
            self.assertEqual(gate._observe(["compute", "instances", "list"], time.monotonic() + 5), b"answered\n")
            self.assertEqual(started[0].returncode, 0)

    def test_gcloud_is_ended_by_its_own_number_when_its_group_cannot_be_signalled(self):
        # The signal to the group fails while gcloud still runs: gcloud is
        # ended by its own number, and the read is over in its time and the
        # time a reap takes, not when gcloud would have ended by itself.
        with lone_gcloud(gate.REAP_SECONDS + READ_SLACK + 3) as started, \
                patch.object(gate.os, "killpg", side_effect=PermissionError()):
            began = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                gate._observe(["compute", "instances", "list"], began + 0.35)
            took = time.monotonic() - began
        self.assertEqual(len(started), 1)
        self.assertEqual(started[0].returncode, -signal.SIGKILL)
        self.assertGreaterEqual(took, 0.35)
        self.assertLess(took, 0.35 + READ_SLACK)

    def test_a_successful_leader_does_not_speak_for_its_helper(self):
        for retry_works in (True, False):
            with self.subTest(retry_works=retry_works), gcloud_leaving_a_helper("exit 0") as (marker, started):
                signals = []
                signal_group = os.killpg

                def group(pid, sig):
                    self.assertEqual(pid, started[0].pid)
                    signals.append(sig)
                    if sig:
                        self.assertIsNone(started[0].returncode)
                        if len(signals) == 2 and retry_works:
                            return signal_group(pid, sig)
                    raise PermissionError()

                with patch.object(gate.os, "killpg", side_effect=group), \
                        patch.object(gate.os, "kill", side_effect=ProcessLookupError()) as leader:
                    args = ["compute", "instances", "list"]
                    deadline = time.monotonic() + 5
                    if retry_works:
                        self.assertEqual(gate._observe(args, deadline), b"[]\n")
                    else:
                        with self.assertRaisesRegex(OSError, "cleanup unconfirmed"):
                            gate._observe(args, deadline)
                    leader.assert_called_once_with(started[0].pid, signal.SIGKILL)
                self.assertEqual(started[0].returncode, 0)
                self.assertEqual(signals, [signal.SIGKILL] * 2 + ([] if retry_works else [0]))
                assert_the_group_is_gone(self, started[0])
                self.assertEqual(marker.exists(), not retry_works)

    def test_an_answer_parsed_only_after_its_deadline_is_not_taken(self):
        """The bytes of an answer are there before its deadline, but it is
        whole only once they are parsed: an answer parsed after the deadline
        came too late, for the listing and for the registry alike."""
        clock = [1000.0]

        class Slow(bytes):
            """Bytes whose parsing takes fifty milliseconds of the clock."""

            def decode(self, *args, **kwargs):
                clock[0] += 0.05
                return bytes.decode(self, *args, **kwargs)

        def answered(raw, early):
            def observe(args, deadline):
                clock[0] = deadline - early
                return Slow(raw)
            return observe

        listing = json.dumps([{
            "zone": "https://www.googleapis.com/compute/v1/projects/quill-cloud-proxy/zones/us-central1-b",
            "id": "900",
            "metadata": {"items": {"key": gate.IMAGE_KEY, "value": "registry.example/quill/gateway:1"}},
        }]).encode()
        digest = "sha256:" + "9" * 64
        tag = "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi:gcp-release-5ca1ab1e"
        with patch.object(gate, "time", types.SimpleNamespace(monotonic=lambda: clock[0])):
            # Parsed ten milliseconds before the deadline: taken.
            with patch.object(gate, "read_observer_group", side_effect=answered(listing, 0.06)):
                self.assertEqual(gate.workload_machines(1001.0),
                                 {"us-central1-b/900": "registry.example/quill/gateway:1"})
            with patch.object(gate, "read_observer_group", side_effect=answered(digest.encode() + b"\n", 0.06)):
                self.assertEqual(gate.image_digest(tag, 1001.0), digest)
            # There ten milliseconds before it, and parsed forty after it.
            with patch.object(gate, "read_observer_group", side_effect=answered(listing, 0.01)), \
                    self.assertRaises(subprocess.TimeoutExpired):
                gate.workload_machines(1001.0)
            with patch.object(gate, "read_observer_group", side_effect=answered(digest.encode() + b"\n", 0.01)):
                self.assertIsNone(gate.image_digest(tag, 1001.0))

    def test_no_process_of_a_read_outlives_it_however_gcloud_ends(self):
        # gcloud exits with 0 or with 1, or its time is over: either way the
        # helper it left in its group is ended with it, before the read
        # returns, and never writes its marker.
        for leader, raised, seconds in (("exit 0", None, 10), ("exit 1", subprocess.CalledProcessError, 10),
                                        ("hang", subprocess.TimeoutExpired, 0.5)):
            with self.subTest(leader=leader), gcloud_leaving_a_helper(leader) as (marker, started):
                deadline = time.monotonic() + seconds
                if raised is None:
                    self.assertEqual(gate._observe(["compute", "instances", "list"], deadline), b"[]\n")
                else:
                    with self.assertRaises(raised):
                        gate._observe(["compute", "instances", "list"], deadline)
                returned = time.monotonic()
                self.assertEqual(len(started), 1)
                self.assertIsNotNone(started[0].returncode)
                assert_the_group_is_gone(self, started[0])
                # The helper would write within a few of its pauses of gcloud
                # being reaped.
                time.sleep(max(0.0, returned + 1.5 - time.monotonic()))
                self.assertFalse(marker.exists(), "a helper outlived the read")

    def test_workload_machines_are_read_once_whole_and_by_the_one_key(self):
        def row(zone, identity, value="registry.example/quill/gateway:1", key=gate.IMAGE_KEY):
            return dict(id=identity, zone="https://compute.example/zones/" + zone,
                        metadata={"items": {"key": key, "value": value}})

        def listing(rows):
            answer = rows if isinstance(rows, (bytes, Exception)) else json.dumps(rows).encode()
            return patch.object(gate, "read_observer_group", side_effect=[answer])

        rows = [row("us-central1-b", "11"), row("us-west1-a", 12, "registry.example/other@sha256:" + "a" * 64),
                # A region's number may have two digits, and an id fills 64 bits.
                row("europe-west10-a", str(2 ** 64 - 1))]
        with listing(rows) as read, patch.object(gate, "time", types.SimpleNamespace(monotonic=lambda: 1000.0)):
            self.assertEqual(self.returned(gate.workload_machines), {
                "us-central1-b/11": "registry.example/quill/gateway:1",
                "us-west1-a/12": "registry.example/other@sha256:" + "a" * 64,
                f"europe-west10-a/{2 ** 64 - 1}": "registry.example/quill/gateway:1",
            })
        # One read of the whole project: no name filter, one row for each
        # metadata item, only the items of the one key, and of each machine
        # only its zone, its number and that item.
        # The key is asked for by a pattern anchored at both ends: gcloud's
        # '=' takes the key in another case too.
        read.assert_called_once_with([
            "gcloud", "compute", "instances", "list", "--flatten=metadata.items[]",
            "--filter=metadata.items.key~^tee-image-reference$",
            "--format=json(zone,id,metadata.items.key,metadata.items.value)", "--limit=257",
            "--project=quill-cloud-proxy", "--quiet"], 1000.0 + gate.READ_SECONDS)
        # The deadline it is given is the read's, on the clock it is read by;
        # without one, the read has what one read may take.
        with listing(rows) as read, patch.object(gate, "time", types.SimpleNamespace(monotonic=lambda: 1000.0)):
            gate.workload_machines(1007.5)
        self.assertEqual(read.call_args.args[1], 1007.5)
        with listing([]):
            self.assertEqual(gate.workload_machines(), {})
        full = [row("us-central1-b", str(n)) for n in range(1, 258)]
        with listing(full[:256]):
            self.assertEqual(len(gate.workload_machines()), 256)
        bad = {
            "inventory bound": (full, None, {}, "rows", b"", b"null"),
            "duplicate VM": ([rows[0], dict(rows[0])], [row("us-central1-b", "11"), row("us-central1-b", 11)]),
            "inventory identity": (
                [row("us-central1", "11")], [row("us-central1-b", "x1")], [row("us-central1-b", "")],
                [row("US-central1-b", "11")], [row("us-central-b", "11")], [row("us-central1-bb", "11")],
                # A number is a decimal of ASCII digits without a leading
                # zero, above zero and inside 64 bits.
                [row("us-central1-b", "0")], [row("us-central1-b", "011")], [row("us-central1-b", "١١")],
                [row("us-central1-b", "-1")], [row("us-central1-b", "1.0")], [row("us-central1-b", 1.0)],
                [row("us-central1-b", True)], [row("us-central1-b", str(2 ** 64))],
                [row("us-central1-b", "1" * 21)], [row("us-central1-b", "11\n")],
                # The whole list of items, as an unflattened listing has it.
                [dict(rows[0], metadata={"items": [{"key": gate.IMAGE_KEY, "value": "r"}]})],
                [row("us-central1-b", "11", key="tee-env-x")], [row("us-central1-b", "11", value=None)],
                # The key in another case, or with more around it: if gcloud
                # ever lets one through, the whole listing fails.
                [row("us-central1-b", "11", key="TEE-IMAGE-REFERENCE")],
                [row("us-central1-b", "11", key="Tee-Image-Reference")],
                [rows[0], row("us-central1-b", "12", key="tee-image-Reference")],
                [row("us-central1-b", "11", key="tee-image-reference ")],
                [row("us-central1-b", "11", key="tee-image-reference-other")],
                [row("us-central1-b", "11", key="prefix-tee-image-reference")],
                [row("us-central1-b", "11", value=["r"])], [row("us-central1-b", "11", value=7)],
            ),
        }
        for message, cases in bad.items():
            for answer in cases:
                with self.subTest(message=message, answer=str(answer)[:60]), listing(answer), \
                        self.assertRaisesRegex(ValueError, message):
                    gate.workload_machines()
        for answer in ([{}], [dict(rows[0], metadata={})], [dict(id="1", zone="zones/us-central1-b")]):
            with self.subTest(answer=answer), listing(answer), self.assertRaises(KeyError):
                gate.workload_machines()
        # What is no JSON, and a read that failed, are failures of the listing.
        for answer, error in ((b"not json", ValueError), (b"[" + b" " * 10, ValueError),
                              (subprocess.CalledProcessError(1, "gcloud"), subprocess.CalledProcessError),
                              (subprocess.TimeoutExpired("gcloud", gate.READ_SECONDS), subprocess.TimeoutExpired),
                              (ValueError("cloud response bound"), ValueError)):
            with self.subTest(answer=str(answer)[:40]), listing(answer), self.assertRaises(error):
                gate.workload_machines()

    def test_a_reference_carries_its_digest_or_none(self):
        digest = "sha256:" + "b" * 64
        # A reference that ends in a digest is judged by that digest alone.
        # What stands before the '@' need not be a well-formed name: of the
        # reference alphabet, and no longer than a repository name of 255
        # characters and a tag of 128 can be with their ':'.
        repository = "registry.example/" + "r" * 144
        self.assertEqual(len(repository), 161)
        for reference in ("registry.example/quill/gateway@" + digest, "registry.example/quill/gateway:tag@" + digest,
                          "r" * 255 + "@" + digest,
                          # A long repository with a long tag.
                          repository + ":" + "t" * 100 + "@" + digest,
                          "r" * 255 + ":" + "t" * 128 + "@" + digest, "r" * 384 + "@" + digest,
                          # Names that are not well formed.
                          "registry.example/a//b@" + digest, "-registry.example/quill@" + digest,
                          "@" + digest, "Registry.example/Quill:@" + digest, "../..@" + digest, ":@" + digest):
            with self.subTest(reference=reference[:60]):
                self.assertEqual(gate.pinned_digest(reference), digest)
        for reference in (
                None, b"registry.example/quill@" + digest.encode(), "", "registry.example/quill:tag",
                "--project=other@" + digest,
                "registry.example/quill@" + digest + "\n", "registry.example/quill @" + digest,
                "registry.example/quill\t@" + digest, "registry.example/quill%2F@" + digest,
                "registry.example/quill@sha256:" + "b" * 63, "registry.example/quill@sha256:" + "B" * 64,
                "registry.example/quill@sha256:" + "b" * 65, "registry.example/quill@sha256:" + "٩" * 64,
                "registry.example/quill@" + digest + "@" + digest, "registry.example/quill@" + digest + "@",
                "registry.example/quill@md5:" + "b" * 32, "registry.example/quill@SHA256:" + "b" * 64,
                digest, "r" * 385 + "@" + digest, "r" * 255 + ":" + "t" * 129 + "@" + digest,
                # Forms that a registry's own parser takes and the release's
                # references never have: a registry written as a bracketed
                # address with its port, and 385 characters before the '@'
                # where that parser counts the registry apart from the name.
                "[2001:db8::1]:5000/quill@" + digest,
                "registry.example/" + "r" * 240 + ":" + "t" * 127 + "@" + digest):
            with self.subTest(reference=str(reference)[:60]):
                self.assertIsNone(gate.pinned_digest(reference))

    def test_image_digest_asks_the_registry_about_a_releases_tag_and_about_nothing_else(self):
        digest = "sha256:" + "b" * 64
        image = "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi"
        tag = image + ":gcp-release-0a1b2c3d"

        def registry(answer):
            return patch.object(gate, "read_observer_group", side_effect=[answer])

        # Only a release's own tag is asked about. Nothing else reaches a
        # command: not another tag, another image or another registry, not a
        # reference with a digest, and nothing that is no reference.
        with patch.object(gate, "_observe") as read:
            for reference in (
                    None, tag.encode(), "", image, image + ":latest", image + ":gcp-release-",
                    image + ":gcp-release-0a1b2c", image + ":gcp-release-0A1B2C3D", image + ":gcp-release-0a1b2c3g",
                    image + ":gcp-release-" + "a" * 41, tag + "\n", tag + " ", " " + tag, "-" + tag,
                    tag + " --flag", tag + ";true", tag + "$(true)", "x" + tag, "https://" + tag,
                    tag + "@" + digest, image + "@" + digest,
                    tag.replace("quill-cloud-proxy", "another-project"),
                    tag.replace("us-central1", "europe-west4"), tag.replace("pkg.dev", "pkgxdev"),
                    tag.replace("/quill/", "/another/"), tag.replace("enclave-multi", "another-image"),
                    "registry.example/quill/gateway:gcp-release-0a1b2c3d", "--project=other"):
                with self.subTest(reference=str(reference)[:90]):
                    self.assertIsNone(gate.image_digest(reference))
            read.assert_not_called()
        for reference in (tag, image + ":gcp-release-0a1b2c3", image + ":gcp-release-" + "a" * 40):
            with self.subTest(reference=reference), registry(digest.encode() + b"\n") as read, \
                    patch.object(gate, "time", types.SimpleNamespace(monotonic=lambda: 1000.0)):
                self.assertEqual(gate.image_digest(reference), digest)
                # One read, of the digest alone.
                read.assert_called_once_with([
                    "gcloud", "artifacts", "docker", "images", "describe", reference,
                    "--format=value(image_summary.digest)", "--project=quill-cloud-proxy", "--quiet"],
                    1000.0 + gate.READ_SECONDS)
        # The deadline it is given is the read's, on the clock it is read by.
        with registry(digest.encode() + b"\n") as read, \
                patch.object(gate, "time", types.SimpleNamespace(monotonic=lambda: 1000.0)):
            self.assertEqual(gate.image_digest(tag, 1003.5), digest)
        self.assertEqual(read.call_args.args[1], 1003.5)
        with registry(digest.encode()):
            self.assertEqual(gate.image_digest(tag), digest)
        unresolved = [
            subprocess.CalledProcessError(1, "gcloud"), subprocess.TimeoutExpired("gcloud", gate.READ_SECONDS),
            OSError("no gcloud"), ValueError("cloud response bound"),
            b"", b"\n", b"null", b"not a digest", digest.encode() + b"\n\n", b"\n" + digest.encode(),
            b" " + digest.encode(), digest.encode() + b" \n", digest.encode() + b"\r\n",
            digest.encode() + b"\n" + digest.encode() + b"\n", digest[:-1].encode() + b"\n",
            digest.upper().encode() + b"\n", ("sha256:" + "٩" * 64).encode() + b"\n",
            b"sha256:" + b"\xff" * 64, json.dumps({"image_summary": {"digest": digest}}).encode(),
        ]
        for answer in unresolved:
            with self.subTest(answer=str(answer)[:60]), registry(answer) as read:
                self.assertIsNone(self.returned(gate.image_digest, tag))
                self.assertEqual(read.call_count, 1)

    def test_the_runbook_lists_the_machines_as_the_reader_does(self):
        text = (ROOT / "docs" / "runbooks" / "enclave-deploy-debugging.md").read_text(encoding="utf-8")
        # The fenced blocks, by their fence lines.
        blocks, block = [], None
        for line in text.splitlines():
            if not line.startswith("```"):
                if block is not None:
                    block.append(line)
            elif block is None:
                block = []
            else:
                blocks.append("\n".join(block))
                block = None
        self.assertIsNone(block)
        blocks = [block for block in blocks if "gcloud compute instances list" in block and gate.IMAGE_KEY in block]
        self.assertEqual(len(blocks), 1)
        words = shlex.split(blocks[0].replace("\\\n", " "))
        settings = {}
        while "=" in words[0] and not words[0].startswith("-"):
            name, value = words.pop(0).split("=", 1)
            settings[name] = value
        # Both of the reader's settings, for that one command, and nothing else.
        self.assertEqual(settings, gate.OBSERVER_SETTINGS)
        self.assertEqual(words[:4], ["gcloud", "compute", "instances", "list"])
        with patch.object(gate, "read_observer_group", return_value=b"[]") as read:
            gate.workload_machines()
        reader = read.call_args.args[0][1:-2]
        flags = {word.split("=", 1)[0]: word for word in reader if word.startswith("--")}
        # The project, the reader's own flattening and filter, and a format
        # that prints only the zone, the number and the reference.
        self.assertEqual(sorted(words[4:]), sorted([
            f"--project={release.PROJECT}", "--quiet", flags["--flatten"], flags["--filter"],
            "--format=table(zone.basename(),id,metadata.items.value)",
        ]))

    def test_inventory_refuses_duplicate_vm_rows_before_joining(self):
        row = dict(name=self.a.vm.name, id=self.a.vm.instance_id, zone="zones/us-central1-a")
        def read_rows(args):
            if args[:2] == ["instances", "list"]:
                return [row, {**row, "id": "99"}]
            if args[2] == "describe":
                return {"instanceTemplate": "old"}
            return []

        with patch.object(gate, "cloud", side_effect=read_rows) as read:
            with self.assertRaisesRegex(ValueError, "duplicate VM"):
                gate.inventory(strict=True)
            self.assertEqual(read.call_count, 1)

    def test_inventory_uses_group_membership_and_retains_names_on_group_read_failure(self):
        row = dict(name=self.a.vm.name, id=self.a.vm.instance_id, zone="zones/us-central1-a",
                   metadata={"items": [{"key": gate.DRAIN, "value": "release:42"}]})
        def cloud(args):
            if args[:2] == ["instances", "list"]:
                return [row]
            if args[2] == "describe":
                return {"instanceTemplate": "old", "status": {"isStable": True}}
            return ([{"instance": "zones/us-central1-a/instances/" + self.a.vm.name,
                      "version": {"instanceTemplate": "old"}, "currentAction": "NONE"}]
                    if "--region=us-central1" in args else [])
        with patch.object(gate, "cloud", side_effect=cloud):
            result = gate.inventory()
        self.assertEqual(result.members[self.a.key].drain, "release:42")
        self.assertEqual(result.members[self.a.key].region, "us-central1")
        with patch.object(gate, "cloud", return_value=[row]), \
                patch.object(release, "parallel", return_value={r: None for r in gate.REGIONS}):
            with self.assertRaises(ValueError):
                gate.inventory()
            partial = gate.inventory(strict=False)
        self.assertEqual(partial.members[self.a.key].vm.name, self.a.vm.name)
        self.assertFalse(partial.stable["us-central1"])

    def test_deleting_vm_stays_in_the_inventory_through_its_last_tick(self):
        row = dict(name=self.a.vm.name, id=self.a.vm.instance_id, zone="zones/" + self.a.vm.zone,
                   metadata={"items": [{"key": gate.DRAIN, "value": self.a.drain}]})
        entry = dict(instance=f"zones/{self.a.vm.zone}/instances/{self.a.vm.name}",
                     currentAction="DELETING", instanceStatus="STOPPING")
        group = dict(instanceTemplate="old", status={"isStable": True})

        def listing(region, _):
            return group, [entry] if region == self.a.region else []

        obs = self.observer()
        with patch.object(gate, "cloud", return_value=[row]), patch.object(gate, "read_group", side_effect=listing):
            for version in (None, {}, {"instanceTemplate": "old"}):
                if version is not None:
                    entry["version"] = version
                with self.subTest(version=version):
                    rows = gate.inventory()
                    current = rows.members[self.a.key]
                    self.assertEqual((current.vm.name, current.region, current.drain, current.action),
                                     (self.a.vm.name, self.a.region, self.a.drain, "DELETING"))
                    self.assertEqual(current.template, "old" if version else "")
                    self.assertFalse(rows.stable[self.a.region])
                    self.assertIn(self.a.key, gate.cohort(rows, (self.a.region,), rows.targets))
                    members = {**self.fleet.members, self.a.key: current}
                    passed, _, holders = gate.verdict({self.b.key: self.b}, members, self.answers,
                                                      {self.b.region}, {self.b.key: 90})
                    self.assertFalse(passed)
                    self.assertEqual(holders[EPOCH], [self.c.key])
            del entry["version"]
            with patch.object(gate, "metadata") as write, patch.object(gate, "deletions",
                    return_value={self.a.vm.instance_id: 100}), patch.object(obs.reader, "collect") as collect:
                obs.tick(job())
            write.assert_not_called()
            collect.assert_not_called()
            self.assertTrue(obs.gates[0].void)
            self.assertEqual(obs.gates[0].first_deletion, 100)
            self.assertIn(dict(instance=self.a.vm.name, reason="deletion_already_started"), obs.gates[0].reasons)
            # A gate that passed before deletion still reads the operation
            # on this tick, while the VM and its drain are visible.
            earlier = self.observer()
            with patch.object(gate, "metadata"):
                earlier.start(release.CENTRAL_STEP, (self.a.region,), self.fleet, 50)
            current = earlier.gates[0]
            current.passed, current.proofs_collected = True, 90
            with patch.object(gate, "deletions", return_value={self.a.vm.instance_id: 100}):
                earlier.tick(job())
            self.assertEqual((current.first_deletion, current.outcome()), (100, "pass"))
            entry["currentAction"] = "NONE"
            for version in (None, {}, {"instanceTemplate": ""}):
                if version is not None:
                    entry["version"] = version
                with self.subTest(version=version), self.assertRaisesRegex(ValueError, "missing instance template"):
                    gate.inventory()
            with patch.object(gate, "read_group", return_value=(group, [])):
                with self.assertRaisesRegex(ValueError, "unmapped gateway"):
                    gate.inventory()

    def test_strict_inventory_needs_every_existing_group(self):
        for pending in (False, True):
            listed = []
            def cloud(args):
                if args[:2] == ["instances", "list"]:
                    return []
                if args[2] == "list":
                    listed.append(args)
                    return [{"name": "unit-group"}]
                raise subprocess.CalledProcessError(1, "gcloud")
            with self.subTest(pending=pending), patch.object(gate, "cloud", side_effect=cloud), \
                    patch.object(gate, "REGIONS", {"us-west1": "unit-group"}), \
                    patch.object(gate, "PENDING_REGIONS", {"us-west1"} if pending else set()):
                with self.assertRaisesRegex(ValueError, "group inventory incomplete"):
                    gate.inventory()
                self.assertEqual(bool(listed), pending)

    def test_prior_evidence_names_uncleared_instances_and_voids_survivors(self):
        with tempfile.TemporaryDirectory() as directory:
            record = gate.Gate(1, ("us-central1",), release.CENTRAL_STEP, 50, {self.a.key: self.a}).record()
            (Path(directory) / "possession-01.json").write_text(json.dumps(record))
            with patch.object(gate, "inventory", side_effect=TimeoutError):
                gate.cleanup("release:42", self.reporter, prior=directory)
            self.assertEqual(self.records[-1]["uncleared"], [self.a.vm.name])
            self.assertEqual(self.records[-1]["gate_results"], "void_without_final_inventory")
            self.assertIn(self.a.vm.name, self.output.getvalue())
        with patch.object(gate, "metadata"):
            gate.cleanup("release:42", self.reporter, fleet=fleet(replace(self.a, drain="release:42")))
        self.assertEqual(self.records[-1]["gate_results"], "void_for_surviving_cohorts")

    def test_changed_drain_voids_a_previous_pass(self):
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        current.passed, current.proofs_collected = True, 100
        with patch.object(gate, "inventory", return_value=fleet(replace(self.a, drain=None), self.b, self.c)), patch.object(gate, "deletions", return_value={}):
            obs.tick(job())
        self.assertTrue(current.void)
        self.assertIn({"reason": "drain_no_longer_set"}, current.reasons)

    def test_completed_action_missed_by_observer_is_void_without_writes(self):
        obs = self.observer()
        with patch.object(gate, "metadata") as write, patch.object(gate, "inventory", return_value=self.fleet), \
                patch.object(gate, "deletions", return_value={}), patch.object(gate, "cleanup"):
            obs.tick(job(status="completed", conclusion="success", complete=True))
        write.assert_not_called()
        self.assertEqual(len(obs.gates), 1)
        self.assertEqual(self.records[-1]["verdict"], "void")

    def test_forward_selection_keeps_original_template_when_api_is_late(self):
        obs = self.observer()
        fresh = member(4, template="new")
        current = fleet(self.a, self.b, self.c, fresh)
        current.targets["us-central1"] = "new"
        obs.previous = current
        with patch.object(gate, "metadata") as write:
            obs.start(release.CENTRAL_STEP, ("us-central1",), current, 50)
        self.assertEqual(write.call_args_list[0].args[0], self.a)
        self.assertEqual(write.call_count, 1)

    def test_delete_history_is_bounded_and_uses_operation_time(self):
        row = dict(targetId=self.a.vm.instance_id, targetLink="zones/us-central1-a/instances/" + self.a.vm.name,
                   insertTime="1970-01-01T00:01:40Z")
        with patch.object(gate, "cloud", return_value=[row]) as cloud:
            self.assertEqual(gate.deletions(50), {self.a.vm.instance_id: 100})
        self.assertIn("--limit=1025", cloud.call_args.args[0])
        with patch.object(gate, "cloud", return_value=[dict(row, insertTime="1970-01-01T00:01:30Z"), row]):
            self.assertEqual(gate.deletions(50), {self.a.vm.instance_id: 90})
        with patch.object(gate, "cloud", return_value=[row] * 1025):
            with self.assertRaises(ValueError):
                gate.deletions(50)

    def test_recovery_between_reads_is_void_and_does_not_drain_kept_instances(self):
        obs = self.observer()
        changes = {r: [] for r in gate.REGIONS}
        changes["us-central1"] = [60, 70]
        with patch.object(gate, "metadata") as write, patch.object(gate, "inventory", return_value=self.fleet), \
                patch.object(gate, "deletions", return_value={}), patch.object(gate, "template_changes", return_value=changes):
            obs.tick(job())
        self.assertEqual(len(obs.gates), 2)
        self.assertTrue(all(g.void for g in obs.gates))
        self.assertEqual(obs.gates[1].reasons[0]["reason"], "recovery_transition_not_observed")
        self.assertEqual(write.call_count, 1)

    def test_template_operation_history_maps_groups_and_bounds_rows(self):
        row = dict(targetLink="projects/example/regions/us-central1/instanceGroupManagers/" + gate.REGIONS["us-central1"],
                   insertTime="1970-01-01T00:01:40Z")
        with patch.object(gate, "cloud", return_value=[row]):
            self.assertEqual(self.real_template_changes(50)["us-central1"], [100])
        with patch.object(gate, "cloud", return_value=[row] * 1025):
            with self.assertRaises(ValueError):
                self.real_template_changes(50)

    def test_deleted_cohort_keeps_drain_until_absent(self):
        obs = self.observer()
        with patch.object(gate, "metadata") as write:
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
            current = obs.gates[0]
            current.passed, current.proofs_collected = True, 100
            with patch.object(gate, "inventory", return_value=fleet(self.b, self.c)), \
                    patch.object(gate, "deletions", return_value={self.a.vm.instance_id: 110}):
                obs.tick(job(status="completed", conclusion="success", complete=True))
        self.assertEqual(write.call_args_list[0].args, (self.a, "release:42"))
        self.assertEqual(write.call_count, 1)
        self.assertTrue(current.passed)
        self.assertFalse(current.void)
        self.assertEqual(current.first_deletion, 110)

    def test_primary_action_remains_open_through_the_cloud_stable_wait(self):
        obs = self.observer()
        progress = job(status="completed", conclusion="success")
        progress["steps"].append(dict(name="Wait for us-central1 MIG to be stable", status="queued"))
        with patch.object(gate, "metadata"), patch.object(gate, "inventory", return_value=self.fleet), \
                patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(progress)
        self.assertEqual(len(obs.gates), 1)
        self.assertFalse(obs.gates[0].finished)
        self.assertTrue(obs.gates[0].passed)

    def test_one_cleanup_and_one_deletion_read_per_tick(self):
        eu = member(4, "europe-west4")
        rows = fleet(self.a, self.b, self.c, eu)
        obs = self.observer()
        obs.previous = rows
        wave = release.ROLLOUT_STEPS[1]
        with patch.object(gate, "metadata"):
            # An open gate elsewhere, whose VMs the cleanup must never touch.
            obs.start(release.CENTRAL_STEP, ("us-central1",), rows, 50)
            obs.start(wave, gate.ACTIONS[wave], rows, 50)
            obs.start("recovery:europe-west4", ("europe-west4",), rows, 50, recovery=True, parent=wave)
        with patch.object(gate, "inventory", return_value=rows), \
                patch.object(gate, "deletions", return_value={}) as read, patch.object(gate, "cleanup") as clean, \
                patch.object(obs.reader, "collect", return_value=({}, None)):
            obs.tick(job(wave, status="completed", conclusion="failure"))
        self.assertEqual([g.finished for g in obs.gates], [False, True, True])
        self.assertEqual(read.call_count, 1)
        self.assertEqual(clean.call_count, 1)
        self.assertEqual(clean.call_args.kwargs["regions"], ("europe-west4", "us-east4"))
        self.assertEqual(clean.call_args.kwargs["exclude"], {self.a.key})
        own = replace(self.a, drain="release:42")
        with patch.object(gate, "metadata") as write:
            gate.cleanup("release:42", self.reporter, fleet=fleet(own), exclude={own.key})
        write.assert_not_called()
        self.assertEqual(self.records[-1]["cleared"], [])

    def test_final_cleanup_reports_every_drain_and_clears_ended_releases_when_quiescent(self):
        own = replace(self.a, drain="release:42")
        ended = replace(self.b, drain="release:7")
        stuck = replace(member(4, "europe-west4"), drain="release:7")
        manual = replace(self.c, drain="hold")
        rows = fleet(own, ended, stuck, manual)
        rows.stable["europe-west4"] = False
        with patch.object(gate, "inventory", return_value=rows), patch.object(gate, "metadata") as write:
            self.assertEqual(release.main(["drain-cleanup", "--run-id", "42"]), 0)
        self.assertEqual(sorted(c.args[0].vm.name for c in write.call_args_list), sorted([own.vm.name, ended.vm.name]))
        self.assertTrue(all(c.args[1] is None for c in write.call_args_list))
        lines = self.output.getvalue().splitlines()
        record = next(json.loads(line) for line in lines if line.startswith("{") and '"cleanup"' in line)
        self.assertEqual(record["phase"], "final")
        self.assertEqual(record["uncleared"], [stuck.vm.name])
        self.assertEqual({r["instance"]: (r["writer"], r["cleared"]) for r in record["drained"]},
                         {own.vm.name: ("this_release", True), ended.vm.name: ("ended_release", True),
                          stuck.vm.name: ("ended_release", False), manual.vm.name: ("unrecognized", False)})
        warnings = [line for line in lines if line.startswith("::warning::")]
        for name in (stuck.vm.name, manual.vm.name):
            self.assertTrue(any(name in line for line in warnings), name)

    def test_first_read_reports_drains_and_clears_only_where_the_release_has_not_begun(self):
        begun = replace(self.a, drain="release:7")
        ended = replace(member(4, "europe-west4"), drain="release:7")
        earlier = replace(self.b, drain="release:42")  # an earlier attempt of this run
        manual = replace(self.c, drain="hold")
        rows = fleet(begun, ended, earlier, manual)
        queued = dict(status="in_progress", steps=[dict(name=release.CENTRAL_STEP, status="queued")])
        for progress, cleared in ((job(), {ended, earlier}), (queued, {begun, ended, earlier})):
            obs = gate.Observer("42", self.reporter)
            self.records.clear()
            with patch.object(gate, "inventory", return_value=rows), patch.object(gate, "metadata") as write, \
                    patch.object(gate, "deletions", return_value={}):
                obs.tick(progress)
                # Only the first read of the release clears.
                obs.tick(progress)
            # Removals only: the action that had begun before the first read
            # has no baseline, so its gate is void and drains nothing.
            self.assertEqual(sorted(c.args[0].vm.name for c in write.call_args_list),
                             sorted(m.vm.name for m in cleared))
            self.assertTrue(all(c.args[1] is None for c in write.call_args_list))
            self.assertTrue(all(g.void for g in obs.gates))
            report = [r for r in self.records if r.get("phase") == "start"]
            self.assertEqual(len(report), 1)
            self.assertEqual({r["instance"] for r in report[0]["drained"]},
                             {m.vm.name for m in (begun, ended, earlier, manual)})

    def test_final_refusal_before_deletion_stays_a_refusal(self):
        kept = member(4, drain="release:42")
        rows = fleet(self.a, kept, self.b, self.c)
        obs = self.observer()
        obs.previous = rows
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), rows, 50)
        current = obs.gates[0]
        spreading = {self.a.key: answer(EPOCH), kept.key: answer(EPOCH)}
        with patch.object(gate, "inventory", return_value=rows), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(spreading, "ab" * 32)):
            obs.tick(job())
        self.assertEqual(self.records[-1]["verdict"], "pending")
        current.deadline = time.monotonic() - 1
        with patch.object(gate, "inventory", return_value=rows), patch.object(gate, "deletions", return_value={}):
            obs.tick(job())
        refused = current.refused_at
        self.assertIsNotNone(refused)
        self.assertEqual(self.records[-1]["verdict"], "fail")
        # The cohort's first deletion follows the final refusal; one VM survives.
        with patch.object(gate, "inventory", return_value=fleet(kept, self.b, self.c)), \
                patch.object(gate, "deletions", return_value={self.a.vm.instance_id: refused + 30}):
            obs.tick(job(status="completed", conclusion="failure", complete=True))
        self.assertFalse(current.void)
        self.assertTrue(current.finished)
        record = self.records[-1]
        self.assertEqual(record["verdict"], "fail")
        self.assertEqual(record["refused_at"], refused)
        self.assertEqual(record["first_deletion_seen"], refused + 30)
        self.assertEqual(record["surviving_cohort"], [kept.vm.name])

    def test_failed_deletion_read_keeps_a_pass_and_a_refusal_a_later_read_covers(self):
        # A recorded pass. The read after it fails, the next one finds the
        # cohort's deletion after the pass, and the action ends on a failed read.
        gone = fleet(self.b, self.c)
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        passed_at = current.proofs_collected
        self.assertTrue(current.passed)
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", side_effect=TimeoutError):
            obs.tick(job())
        self.assertFalse(current.void)
        with patch.object(gate, "inventory", return_value=gone), \
                patch.object(gate, "deletions", return_value={self.a.vm.instance_id: passed_at + 60}):
            obs.tick(job())
        with patch.object(gate, "inventory", return_value=gone), patch.object(gate, "deletions", side_effect=TimeoutError):
            obs.tick(job(status="completed", conclusion="success", complete=True))
        self.assertTrue(current.finished)
        record = self.records[-1]
        self.assertEqual((record["verdict"], record["passed_at"]), ("pass", passed_at))
        self.assertEqual(record["first_deletion_seen"], passed_at + 60)
        self.assertGreater(record["deletion_history_read_at"], passed_at)
        # A final refusal. Its deadline passes on a failed read, the next read
        # finds the deletion after it, and the action ends on a failed read.
        kept = member(4, drain="release:42")
        rows, survivors = fleet(self.a, kept, self.b, self.c), fleet(kept, self.b, self.c)
        obs = self.observer()
        obs.previous = rows
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), rows, 50)
        current = obs.gates[0]
        current.deadline = time.monotonic() - 100
        with patch.object(gate, "inventory", return_value=rows), patch.object(gate, "deletions", side_effect=TimeoutError):
            obs.tick(job())
        refused = current.refused_at
        self.assertIsNotNone(refused)
        self.assertEqual(self.records[-1]["verdict"], "fail")
        with patch.object(gate, "inventory", return_value=survivors), \
                patch.object(gate, "deletions", return_value={self.a.vm.instance_id: refused + 30}):
            obs.tick(job())
        with patch.object(gate, "inventory", return_value=survivors), patch.object(gate, "deletions", side_effect=TimeoutError):
            obs.tick(job(status="completed", conclusion="failure", complete=True))
        self.assertTrue(current.finished)
        record = self.records[-1]
        self.assertEqual((record["verdict"], record["refused_at"]), ("fail", refused))
        self.assertEqual(record["first_deletion_seen"], refused + 30)
        self.assertEqual(record["surviving_cohort"], [kept.vm.name])

    def test_closing_read_accounts_for_each_missing_member(self):
        other = member(4, drain="release:42")
        initial = fleet(self.a, other, self.b, self.c)
        gone = fleet(self.b, self.c)
        first = {self.a.vm.instance_id: 110}
        for passed in (True, False):
            for name, retry, verdict, reason in (
                    ("unavailable", TimeoutError, "void", "deletion_history_unavailable"),
                    ("incomplete", first, "void", "deletion_time_unavailable"),
                    ("before_action", {**first, other.vm.instance_id: 49}, "void", "deletion_time_unavailable"),
                    ("early", {**first, other.vm.instance_id: 99}, "void", "gate_late"),
                    ("complete", {**first, other.vm.instance_id: 120}, "pass" if passed else "fail", None)):
                with self.subTest(passed=passed, history=name):
                    obs = self.observer()
                    obs.previous = initial
                    with patch.object(gate, "metadata"):
                        obs.start(release.CENTRAL_STEP, ("us-central1",), initial, 50)
                    current = obs.gates[0]
                    if passed:
                        current.passed, current.proofs_collected = True, 100
                    else:
                        current.expired_reported, current.refused_at = True, 100
                    # The earlier post-verdict read covered only the first VM.
                    with patch.object(gate, "inventory", side_effect=[fleet(other, self.b, self.c), gone]), \
                            patch.object(gate, "deletions", side_effect=[first, TimeoutError, retry]) as read:
                        obs.tick(job())
                        self.assertFalse(current.void)
                        obs.tick(job(status="completed", conclusion="success", complete=True))
                    record = self.records[-1]
                    self.assertEqual(record["verdict"], verdict)
                    if reason:
                        self.assertIn({"reason": reason}, record["reasons"])
                    self.assertEqual(read.call_count, 3)
                    self.assertTrue(record["action_finished"])
                    self.assertEqual(record["first_deletion_seen"], 99 if name == "early" else 110)

    def test_missing_on_a_failed_read_still_needs_evidence_if_seen_again(self):
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        current.passed, current.proofs_collected = True, 100
        # The last read sees the original VM again. It cannot explain the gap.
        with patch.object(gate, "inventory", side_effect=[self.fleet, fleet(self.b, self.c), self.fleet]), \
                patch.object(gate, "deletions", side_effect=[{}, TimeoutError, {}]) as read:
            obs.tick(job())
            obs.tick(job())
            self.assertFalse(current.void)
            obs.tick(job(status="completed", conclusion="success", complete=True))
        self.assertEqual(self.records[-1]["verdict"], "void")
        self.assertIn({"reason": "deletion_time_unavailable"}, current.reasons)
        self.assertEqual(read.call_count, 3)

    def test_later_history_cannot_move_the_first_deletion_forward(self):
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        current.passed, current.proofs_collected = True, 100
        with patch.object(gate, "inventory", return_value=fleet(self.b, self.c)), \
                patch.object(gate, "deletions", side_effect=[{self.a.vm.instance_id: 110},
                                                            {self.a.vm.instance_id: 120}]) as read:
            obs.tick(job())
            obs.tick(job(status="completed", conclusion="success", complete=True))
        self.assertEqual(self.records[-1]["first_deletion_seen"], 110)
        self.assertEqual(self.records[-1]["verdict"], "pass")
        self.assertEqual(read.call_count, 2)

    def test_action_that_ends_without_a_good_read_after_the_verdict_is_void(self):
        gone = fleet(self.b, self.c)
        # The read of the passing tick came before the pass; every later one fails.
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        self.assertTrue(current.passed)
        with patch.object(gate, "inventory", return_value=gone), patch.object(gate, "deletions", side_effect=TimeoutError):
            obs.tick(job())
            self.assertFalse(current.void)
            obs.tick(job(status="completed", conclusion="success", complete=True))
        self.assertTrue(current.void)
        self.assertIn({"reason": "deletion_history_unavailable"}, current.reasons)
        self.assertEqual(self.records[-1]["verdict"], "void")
        # A refusal with no good read at all.
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        current.deadline = time.monotonic() - 1
        with patch.object(gate, "inventory", return_value=gone), patch.object(gate, "deletions", side_effect=TimeoutError):
            obs.tick(job())
            self.assertEqual(self.records[-1]["verdict"], "fail")
            obs.tick(job(status="completed", conclusion="failure", complete=True))
        self.assertIn({"reason": "deletion_history_unavailable"}, current.reasons)
        self.assertEqual(self.records[-1]["verdict"], "void")
        # An empty cohort deletes nothing, so its pass needs no read.
        empty = fleet(self.b, self.c)
        obs = self.observer()
        obs.previous = empty
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), empty, 50)
        self.assertEqual(obs.gates[0].members, {})
        with patch.object(gate, "inventory", return_value=empty), patch.object(gate, "deletions") as read, \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
            obs.tick(job(status="completed", conclusion="success", complete=True))
        read.assert_not_called()
        self.assertTrue(obs.gates[0].finished)
        self.assertEqual(self.records[-1]["verdict"], "pass")

    def test_drain_value_no_release_wrote_is_kept_counted_and_never_cleared(self):
        # The drain values the platform holds, written and read through fakes.
        state = {self.a.key: "kept by hand"}

        def write(target, value):
            if value is None:
                state.pop(target.key, None)
            else:
                state[target.key] = value

        def current(strict=True):
            return fleet(*(replace(m, drain=state.get(m.key)) for m in (self.a, self.b, self.c)))
        obs = self.observer()
        obs.previous = current()
        with patch.object(gate, "metadata", side_effect=write):
            obs.start(release.CENTRAL_STEP, ("us-central1",), current(), 50)
        result = obs.gates[0]
        self.assertEqual(state, {self.a.key: "kept by hand"})
        self.assertEqual(self.records[-1]["drain_kept"], [self.a.key])
        self.assertIn(self.a.key, self.records[-1]["drain_set"])
        # It counts as draining once the signed answer says so, not before.
        not_draining = {**self.answers, self.a.key: answer(EPOCH, draining=0)}
        for answers, reasons in ((not_draining, [dict(instance=self.a.vm.name, reason="drain_not_applied")]),
                                 (self.answers, [])):
            with patch.object(gate, "inventory", side_effect=current), patch.object(gate, "deletions", return_value={}), \
                    patch.object(obs.reader, "collect", return_value=(answers, "ab" * 32)):
                obs.tick(job())
            self.assertEqual(result.reasons, reasons)
            self.assertEqual(result.passed, not reasons)
            self.assertFalse(result.void)
        # The action fails and the VM survives: neither the cleanup at its
        # end nor the final one clears the value.
        progress = job(status="completed", conclusion="failure")
        progress["steps"].append(dict(name="Wait for us-central1 MIG to be stable", status="completed",
                                      conclusion="skipped"))
        with patch.object(gate, "inventory", side_effect=current), patch.object(gate, "deletions", return_value={}), \
                patch.object(gate, "metadata", side_effect=write):
            obs.tick(progress)
            self.assertEqual(release.main(["drain-cleanup", "--run-id", "42"]), 0)
        self.assertTrue(result.finished)
        self.assertEqual(state, {self.a.key: "kept by hand"})
        # Both cleanups ran and saw the value: the action's, saved here, and
        # the final one, printed by its own reporter.
        printed = [json.loads(line) for line in self.output.getvalue().splitlines() if line.startswith("{")]
        cleanups = [r for r in self.records + printed if "cleanup" in r]
        row = dict(instance=self.a.vm.name, region="us-central1", writer="unrecognized", cleared=False)
        self.assertEqual([(r["phase"], r["drained"], r["cleared"]) for r in cleanups],
                         [("action_end", [row], []), ("final", [row], [])])
        self.assertNotIn("by hand", json.dumps(self.records) + self.output.getvalue())
        # Removing a kept value voids the gate, as removing the release's own does.
        obs = self.observer()
        obs.previous = current()
        with patch.object(gate, "metadata", side_effect=write):
            obs.start(release.CENTRAL_STEP, ("us-central1",), current(), 50)
        state.clear()
        with patch.object(gate, "inventory", side_effect=current), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        self.assertIn({"reason": "drain_no_longer_set"}, obs.gates[0].reasons)
        self.assertEqual(self.records[-1]["verdict"], "void")

    def test_empty_drain_value_is_kept_as_found(self):
        # Any present value drains, an empty one too, and no release wrote it.
        empty = replace(self.a, drain="")
        rows = fleet(empty, self.b, self.c)
        obs = self.observer()
        obs.previous = rows
        with patch.object(gate, "metadata") as write:
            obs.start(release.CENTRAL_STEP, ("us-central1",), rows, 50)
        write.assert_not_called()
        self.assertEqual(self.records[-1]["drain_kept"], [empty.key])
        with patch.object(gate, "inventory", return_value=rows), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        self.assertTrue(obs.gates[0].passed)
        self.assertFalse(obs.gates[0].void)

    def test_drain_value_set_after_the_inventory_read_is_kept(self):
        # The inventory read shows no value on the VM; what the read just
        # before the write finds decides.
        bare = replace(self.a, drain=None)
        identity = self.a.vm.instance_id

        def described(value=None, vm=identity):
            items = [] if value is None else [{"key": gate.DRAIN, "value": value}]
            return {"id": vm, "metadata": {"fingerprint": "f", "items": items}}
        unconfirmed = [dict(instance=bare.vm.name, reason="drain_write_unconfirmed")]
        for reply, written, reasons in ((described("hold"), False, []), (described(""), False, []),
                                        (described(), True, []), (described("release:7"), True, []),
                                        (described("hold", vm="999"), False, unconfirmed),
                                        (TimeoutError(), False, unconfirmed)):
            with self.subTest(reply=reply):
                obs = self.observer()
                with patch.object(gate, "current_drain", self.real_current_drain), \
                        patch.object(gate, "cloud", side_effect=[reply]) as cloud, \
                        patch.object(gate, "metadata") as write:
                    obs.start(release.CENTRAL_STEP, ("us-central1",), fleet(bare, self.b, self.c), 50)
                self.assertEqual(cloud.call_args.args[0], ["instances", "describe", bare.vm.name, "--zone=us-central1-a"])
                self.assertEqual(write.called, written)
                current = obs.gates[0]
                self.assertEqual(current.reasons, reasons)
                kept = not written and not reasons
                self.assertEqual(current.drain_kept, {bare.key: reply["metadata"]["items"][0]["value"]} if kept else {})
                self.assertEqual(bare.key in current.drain_set, written or kept)

    def test_failed_template_read_keeps_a_pass_and_a_refusal_whose_end_is_read(self):
        # A recorded pass. One template read after it times out, every other
        # read succeeds, and the cohort goes ten minutes after the verdict.
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        passed_at = current.proofs_collected
        self.assertTrue(current.passed)
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(gate, "template_changes", side_effect=TimeoutError):
            obs.tick(job())
        self.assertFalse(current.void)
        with patch.object(gate, "inventory", return_value=fleet(self.b, self.c)), \
                patch.object(gate, "deletions", return_value={self.a.vm.instance_id: passed_at + 600}):
            obs.tick(job(status="completed", conclusion="success", complete=True))
        record = self.records[-1]
        self.assertEqual((record["verdict"], record["passed_at"], record["action_finished"]), ("pass", passed_at, True))
        self.assertEqual(record["first_deletion_seen"], passed_at + 600)
        self.assertGreater(record["template_history_read_at"], passed_at)
        # A final refusal whose own tick's template read times out.
        kept = member(4, drain="release:42")
        rows = fleet(self.a, kept, self.b, self.c)
        obs = self.observer()
        obs.previous = rows
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), rows, 50)
        current = obs.gates[0]
        current.deadline = time.monotonic() - 1
        with patch.object(gate, "inventory", return_value=rows), patch.object(gate, "deletions", return_value={}), \
                patch.object(gate, "template_changes", side_effect=TimeoutError):
            obs.tick(job())
        refused = current.refused_at
        self.assertEqual(self.records[-1]["verdict"], "fail")
        with patch.object(gate, "inventory", return_value=fleet(kept, self.b, self.c)), \
                patch.object(gate, "deletions", return_value={self.a.vm.instance_id: refused + 600}):
            obs.tick(job(status="completed", conclusion="failure", complete=True))
        record = self.records[-1]
        self.assertEqual((record["verdict"], record["refused_at"], record["action_finished"]), ("fail", refused, True))
        self.assertEqual(record["first_deletion_seen"], refused + 600)

    def test_failed_template_read_keeps_an_observed_recovery_pass(self):
        eu = member(4, "europe-west4", drain="release:42")
        fresh = member(5, "europe-west4", "new", drain="release:42")
        wave = release.ROLLOUT_STEPS[1]
        original = fleet(self.a, self.b, self.c, eu)
        forward = fleet(self.a, self.b, self.c, eu, fresh)
        forward.targets["europe-west4"] = "new"
        restored = fleet(self.a, self.b, self.c, eu, fresh)
        held = {k: answer(EPOCH) for k in (fresh.key, self.a.key, self.c.key)}
        obs = self.observer()
        obs.previous = original
        with patch.object(gate, "metadata"), patch.object(gate, "deletions", return_value={}):
            for rows in (original, forward, restored):
                with patch.object(gate, "inventory", return_value=rows), \
                        patch.object(obs.reader, "collect", return_value=({}, None)):
                    obs.tick(job(wave))
            recovery = obs.gates[1]
            self.assertEqual((recovery.step, set(recovery.members)), ("recovery:europe-west4", {fresh.key}))
            with patch.object(gate, "inventory", return_value=restored), \
                    patch.object(obs.reader, "collect", return_value=(held, "ab" * 32)):
                obs.tick(job(wave))
            self.assertTrue(recovery.passed)
            with patch.object(gate, "inventory", return_value=restored), \
                    patch.object(gate, "template_changes", side_effect=TimeoutError):
                obs.tick(job(wave))
            self.assertFalse(recovery.void)
            with patch.object(gate, "inventory", return_value=restored):
                obs.tick(job(wave, status="completed", conclusion="failure", complete=True))
        self.assertTrue(recovery.finished)
        self.assertEqual([r["verdict"] for r in self.records if r.get("gate") == recovery.number][-1], "pass")

    def test_failed_template_read_at_the_action_end_keeps_the_verdict(self):
        # The central action ends on a template read that fails, the wave keeps
        # the observer going, and the next read succeeds. A recovery no longer
        # voids a verdict, so the end needs no template read: the pass stands.
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        self.assertTrue(current.passed)
        progress = dict(status="in_progress", steps=[
            dict(name=release.CENTRAL_STEP, status="completed", conclusion="success",
                 started_at="1970-01-01T00:00:50Z"),
            dict(name="Wait for us-central1 MIG to be stable", status="completed", conclusion="success"),
            dict(name=release.ROLLOUT_STEPS[1], status="in_progress", started_at="1970-01-01T00:01:40Z")])
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(gate, "metadata"), patch.object(gate, "cleanup"), \
                patch.object(obs.reader, "collect", return_value=({}, None)):
            with patch.object(gate, "template_changes", side_effect=TimeoutError):
                obs.tick(progress)
            self.assertTrue(current.finished)
            obs.tick(progress)
        self.assertEqual(obs.gates[1].step, release.ROLLOUT_STEPS[1])
        self.assertIsNotNone(obs.gates[1].template_read)
        self.assertFalse(current.void)
        self.assertEqual([r["verdict"] for r in self.records if r.get("gate") == current.number][-1], "pass")
        # The recovery step of its own has no template read; its gate keeps
        # its pass.
        fresh = replace(self.a, template="new")
        rows = fleet(fresh, self.b, self.c)
        rows.targets["us-central1"] = "new"
        obs = self.observer()
        obs.previous = rows
        with patch.object(gate, "metadata"):
            obs.start(gate.PRIMARY_RECOVERY, ("us-central1",), rows, 50, recovery=True)
        with patch.object(gate, "inventory", return_value=rows), patch.object(gate, "deletions", return_value={}), \
                patch.object(gate, "template_changes") as read, \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job(gate.PRIMARY_RECOVERY))
            obs.tick(job(gate.PRIMARY_RECOVERY, status="completed", conclusion="success", complete=True))
        read.assert_not_called()
        self.assertTrue(obs.gates[0].finished)
        self.assertEqual(self.records[-1]["verdict"], "pass")

    def test_refusal_whose_deadline_passes_during_the_closing_tick_stays_a_refusal(self):
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        # A clock the test moves: wall time is 1000 s ahead of monotonic time.
        clock, reads = [0.0], []

        def read(since, zones):
            reads.append(time.time())
            if len(reads) == 1:
                # The 240 s deadline passes half way through this tick's read.
                current.deadline = clock[0] + 0.5
                clock[0] += 1
            return {}
        with patch.object(gate.time, "time", side_effect=lambda: 1000 + clock[0]), \
                patch.object(gate.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", side_effect=read):
            obs.tick(job(status="completed", conclusion="failure", complete=True))
        record = self.records[-1]
        self.assertEqual((record["verdict"], record["action_finished"]), ("fail", True))
        # The tick's read began before the refusal; the fresh one after it.
        self.assertEqual((reads, record["refused_at"], record["deletion_history_read_at"]), ([1000, 1001], 1000.5, 1001))
        # A pass whose closing tick's read fails: the fresh read decides.
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        passed_at = current.proofs_collected
        gone = fleet(self.b, self.c)
        with patch.object(gate, "inventory", return_value=gone), \
                patch.object(gate, "deletions", side_effect=[TimeoutError, {self.a.vm.instance_id: passed_at + 60}]):
            obs.tick(job(status="completed", conclusion="success", complete=True))
        record = self.records[-1]
        self.assertEqual((record["verdict"], record["first_deletion_seen"]), ("pass", passed_at + 60))
        # And one that finds the cohort's deletion before the pass voids it.
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        with patch.object(gate, "inventory", return_value=gone), \
                patch.object(gate, "deletions", side_effect=[TimeoutError, {self.a.vm.instance_id: 60}]):
            obs.tick(job(status="completed", conclusion="success", complete=True))
        self.assertIn({"reason": "gate_late"}, current.reasons)
        self.assertEqual(self.records[-1]["verdict"], "void")

    def test_secondary_recovery_keeps_the_wave_pass_and_records_when_it_ended(self):
        # The wave passes before any deletion, Europe's old VM goes under that
        # pass, then US East fails late and restores its template.
        eu, east = member(4, "europe-west4", drain="release:42"), replace(self.b, drain="release:42")
        new_eu, new_east = member(5, "europe-west4", "new"), member(6, "us-east4", "new")
        rolled = {r: "old" for r in gate.REGIONS} | {"europe-west4": "new", "us-east4": "new"}
        before = fleet(self.a, east, self.c, eu)
        forward = fleet(self.a, east, self.c, eu, new_eu, new_east, targets=dict(rolled))
        europe_done = fleet(self.a, east, self.c, new_eu, new_east, targets=dict(rolled))
        restored = fleet(self.a, east, self.c, new_eu, new_east, targets=rolled | {"us-east4": "old"})
        held = {k: answer(EPOCH) for k in (eu.key, east.key, self.a.key, self.c.key)}
        wave = release.ROLLOUT_STEPS[1]
        obs = self.observer()
        obs.previous = before
        with patch.object(gate, "metadata"), patch.object(gate, "inventory", return_value=before), \
                patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(held, "ab" * 32)):
            obs.tick(job(wave))
        current = obs.gates[0]
        passed_at = current.proofs_collected
        self.assertTrue(current.passed)
        gone = {eu.vm.instance_id: passed_at + 60}
        with patch.object(gate, "metadata"), patch.object(obs.reader, "collect", return_value=({}, None)):
            for rows, deleted, progress in ((forward, {}, job(wave)), (europe_done, gone, job(wave)),
                                            (restored, gone, job(wave)),
                                            (restored, gone, job(wave, status="completed", conclusion="failure",
                                                                 complete=True))):
                with patch.object(gate, "inventory", return_value=rows), \
                        patch.object(gate, "deletions", return_value=deleted):
                    obs.tick(progress)
        record = [r for r in self.records if r.get("gate") == current.number][-1]
        self.assertEqual((record["verdict"], record["passed_at"], record["action_finished"]), ("pass", passed_at, True))
        self.assertEqual(list(record["superseded_at"]), ["us-east4"])
        self.assertGreater(record["superseded_at"]["us-east4"], passed_at)
        self.assertEqual(record["first_deletion_seen"], passed_at + 60)
        self.assertEqual(record["surviving_cohort"], [east.vm.name])
        # The recovery has a gate of its own, for the VMs it replaces.
        self.assertEqual((obs.gates[1].step, set(obs.gates[1].members)), ("recovery:us-east4", {new_east.key}))

    def test_recovery_found_in_history_keeps_the_verdict_and_voids_only_its_own_gate(self):
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        passed_at = current.proofs_collected
        self.assertTrue(current.passed)
        # The forward change and its restoration, both between two reads, the
        # restoration after the pass.
        changes = {r: [] for r in gate.REGIONS} | {"us-central1": [60, passed_at + 30]}
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(gate, "template_changes", return_value=changes):
            obs.tick(job())
        self.assertFalse(current.void)
        self.assertEqual(current.superseded, {"us-central1": passed_at + 30})
        missed = obs.gates[1]
        self.assertEqual((missed.step, missed.void, missed.reasons),
                         ("recovery:us-central1", True, [{"reason": "recovery_transition_not_observed"}]))
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}):
            obs.tick(job(status="completed", conclusion="failure", complete=True))
        self.assertEqual([r["verdict"] for r in self.records if r.get("gate") == current.number][-1], "pass")

    def test_pass_survives_later_instability_of_holder_regions(self):
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        current = obs.gates[0]
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        self.assertTrue(current.passed)
        passed_at = current.proofs_collected
        unstable = fleet(self.a, self.b, self.c)
        unstable.stable["us-east4"] = False
        with patch.object(gate, "inventory", return_value=unstable), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)) as collect:
            obs.tick(job())
        collect.assert_not_called()
        self.assertTrue(current.passed)
        gone = fleet(self.b, self.c)
        gone.stable["us-east4"] = False
        with patch.object(gate, "inventory", return_value=gone), \
                patch.object(gate, "deletions", return_value={self.a.vm.instance_id: passed_at + 60}):
            obs.tick(job(status="completed", conclusion="success", complete=True))
        self.assertFalse(current.void)
        self.assertEqual(self.records[-1]["verdict"], "pass")
        self.assertEqual(self.records[-1]["passed_at"], passed_at)

    def test_genuinely_late_gates_are_void(self):
        # The first deletion came before the pass.
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
            obs.tick(job())
        before = obs.gates[0].proofs_collected - 1
        with patch.object(gate, "inventory", return_value=fleet(self.b, self.c)), \
                patch.object(gate, "deletions", return_value={self.a.vm.instance_id: before}):
            obs.tick(job())
        self.assertEqual(self.records[-1]["verdict"], "void")
        self.assertIn({"reason": "gate_late"}, obs.gates[0].reasons)
        # The first deletion came while the gate had no final word: no more proofs are read.
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        with patch.object(gate, "inventory", return_value=fleet(self.b, self.c)), \
                patch.object(gate, "deletions", return_value={self.a.vm.instance_id: 60}), \
                patch.object(obs.reader, "collect") as collect:
            obs.tick(job())
        collect.assert_not_called()
        self.assertIn({"reason": "gate_late"}, obs.gates[0].reasons)
        self.assertEqual(self.records[-1]["verdict"], "void")
        # The first deletion came before the refusal became final.
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        obs.gates[0].deadline = time.monotonic() - 1
        with patch.object(gate, "inventory", return_value=self.fleet), patch.object(gate, "deletions", return_value={}):
            obs.tick(job())
        refused = obs.gates[0].refused_at
        with patch.object(gate, "inventory", return_value=fleet(self.b, self.c)), \
                patch.object(gate, "deletions", return_value={self.a.vm.instance_id: refused - 1}):
            obs.tick(job())
        self.assertIn({"reason": "gate_late"}, obs.gates[0].reasons)
        self.assertEqual(self.records[-1]["verdict"], "void")

    def test_managed_instance_without_vm_marks_region_unstable_without_raising(self):
        row = dict(name=self.a.vm.name, id=self.a.vm.instance_id, zone="zones/us-central1-a",
                   metadata={"items": [{"key": gate.DRAIN, "value": "release:42"}]})

        def cloud(args, ambiguous=()):
            if args[:2] == ["instances", "list"]:
                return [row]
            region = next(a.split("=", 1)[1] for a in args if a.startswith("--region="))
            if args[2] == "describe":
                return {"instanceTemplate": "old", "status": {"isStable": True},
                        "versions": [{}, {}] if region in ambiguous else [{}]}
            if region == "us-central1":
                return [{"instance": "zones/us-central1-a/instances/" + self.a.vm.name,
                         "version": {"instanceTemplate": "old"}, "currentAction": "NONE"}]
            if region == "us-east4":
                # Created by the group, its VM not there yet.
                return [{"instance": "zones/us-east4-a/instances/quill-enclave-mig-unit-9", "currentAction": "CREATING"}]
            return []
        with patch.object(gate, "cloud", side_effect=cloud):
            result = gate.inventory()
        self.assertEqual(set(result.members), {self.a.key})
        self.assertEqual(result.without_vm, {"us-east4": ["quill-enclave-mig-unit-9"]})
        self.assertFalse(result.stable["us-east4"])
        self.assertTrue(result.stable["us-central1"])
        # Without strict reads one region's problem stays in that region, and
        # the final cleanup still clears drains everywhere else.
        with patch.object(gate, "cloud", side_effect=lambda args: cloud(args, ambiguous=("europe-west4",))):
            with self.assertRaises(ValueError):
                gate.inventory()
            partial = gate.inventory(strict=False)
        self.assertFalse(partial.stable["europe-west4"])
        self.assertFalse(partial.stable["us-east4"])
        self.assertTrue(partial.stable["us-central1"])
        with patch.object(gate, "inventory", return_value=partial), patch.object(gate, "metadata") as write:
            gate.cleanup("release:42", self.reporter, phase="final")
        self.assertEqual(write.call_args.args, (partial.members[self.a.key], None))
        self.assertEqual(self.records[-1]["managed_without_vm"], {"us-east4": ["quill-enclave-mig-unit-9"]})

    def test_forward_cohort_includes_vms_left_on_a_third_template(self):
        older = member(4, template="older")
        fresh = member(5, template="new")
        before = fleet(self.a, older, self.b, self.c)
        after = fleet(self.a, older, fresh, self.b, self.c)
        after.targets["us-central1"] = "new"
        for rows in (before, after):
            obs = self.observer()
            obs.previous = rows
            with patch.object(gate, "metadata") as write:
                obs.start(release.CENTRAL_STEP, ("us-central1",), rows, 50)
            self.assertEqual({c.args[0].vm.name for c in write.call_args_list}, {self.a.vm.name, older.vm.name})
            self.assertEqual(set(obs.gates[0].members), {self.a.key, older.key})

    def test_history_reads_are_scoped_at_the_server(self):
        with patch.object(gate, "cloud", return_value=[]) as cloud:
            self.real_template_changes(50)
            gate.deletions(50, {"us-central1-b", "us-central1-a"})
        template, deletion = (c.args[0] for c in cloud.call_args_list)
        self.assertIn("--regions=" + ",".join(gate.REGIONS), template)
        self.assertIn("--zones=us-central1-a,us-central1-b", deletion)
        for args in (template, deletion):
            query = next(a for a in args if a.startswith("--filter="))
            self.assertIn("targetLink~quill-enclave-mig-", query)
            self.assertIn("insertTime>=1970-01-01T00:00:50+00:00", query)
            self.assertIn("--limit=1025", args)

    def test_regions_come_from_the_inventory_and_every_region_has_an_action(self):
        lines = (ROOT / "tools/gcp-enclave-migs.txt").read_text().split()
        pending = (ROOT / "tools/gcp-enclave-migs-pending.txt").read_text().split()
        self.assertEqual(gate.REGIONS, dict(line.split(":") for line in (*lines, *pending)))
        self.assertEqual(gate.PENDING_REGIONS, {line.split(":")[0] for line in pending})
        self.assertEqual({r for regions in gate.ACTIONS.values() for r in regions}, set(gate.REGIONS))
        with tempfile.TemporaryDirectory() as directory:
            path, none = Path(directory) / "migs.txt", Path(directory) / "pending.txt"
            none.write_text("")
            path.write_text("\n".join([*lines, "asia-east1:quill-enclave-mig-asia"]) + "\n")
            self.assertEqual(gate.serving_groups(path, none)["asia-east1"], "quill-enclave-mig-asia")
            path.write_text("us-central1:quill-enclave-mig-us\nus-central1:quill-enclave-mig-us\n")
            with self.assertRaises(ValueError):
                gate.serving_groups(path, none)

    def test_pending_region_whose_group_appears_mid_release_is_observed(self):
        # us-west1 is being bootstrapped: listed in the pending inventory, its
        # group created by the release's own US West step.
        lines = (ROOT / "tools/gcp-enclave-migs.txt").read_text().split()
        with tempfile.TemporaryDirectory() as directory:
            main, pending = Path(directory) / "main.txt", Path(directory) / "pending.txt"
            main.write_text("".join(line + "\n" for line in lines if not line.startswith("us-west1:")))
            pending.write_text("us-west1:quill-enclave-mig-uswest1\n")
            regions = gate.serving_groups(main, pending)
            waiting = frozenset(mig.region for mig in gate.read_groups(pending, "pending"))
        self.assertEqual((regions, waiting), (dict(line.split(":") for line in lines), {"us-west1"}))
        eu, west = member(4, "europe-west4"), member(7, "us-west1", "new")
        created, listed = [], []

        def cloud(args):
            vms = [self.a, self.b, eu, *([west] if created else [])]
            if args[:2] == ["instances", "list"]:
                return [dict(name=m.vm.name, id=m.vm.instance_id, zone="zones/" + m.vm.zone) for m in vms]
            region = next(a.split("=", 1)[1] for a in args if a.startswith(("--region=", "--regions=")))
            if region == "us-west1" and not created:
                if args[2] == "list":
                    listed.append(args)
                    return []
                raise subprocess.CalledProcessError(1, "gcloud")
            if args[2] == "describe":
                return {"instanceTemplate": "new" if region == "us-west1" else "old", "status": {"isStable": True}}
            return [{"instance": f"zones/{m.vm.zone}/instances/{m.vm.name}", "currentAction": "NONE",
                     "version": {"instanceTemplate": m.template}} for m in vms if m.region == region]
        step = dict(name=release.ROLLOUT_STEPS[2], started_at="1970-01-01T00:00:50Z")
        progress = [dict(status="in_progress", steps=[dict(step, status="queued")]),
                    dict(status="in_progress", steps=[dict(step, status="in_progress")]),
                    dict(status="in_progress", steps=[dict(step, status="in_progress")]),
                    dict(status="completed", steps=[dict(step, status="completed", conclusion="success")])]
        obs = gate.Observer("42", self.reporter)
        with patch.object(gate, "REGIONS", regions), patch.object(gate, "PENDING_REGIONS", waiting), \
                patch.object(gate, "cloud", side_effect=cloud), patch.object(gate, "metadata") as write, \
                patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=({}, "ab" * 32)):
            for number, state in enumerate(progress):
                if number == 2:
                    created.append(True)
                obs.tick(state)
                if number == 0:
                    self.assertEqual((obs.previous.targets["us-west1"], obs.previous.stable["us-west1"]), ("", True))
        self.assertTrue(listed)
        write.assert_not_called()
        self.assertEqual(obs.previous.members[west.key].region, "us-west1")
        # A new region replaces nothing: its first rollout's cohort is empty.
        self.assertEqual((obs.gates[0].step, obs.gates[0].members), (release.ROLLOUT_STEPS[2], {}))
        self.assertEqual([r["verdict"] for r in self.records if r.get("gate") == 1][-1], "pass")

    def test_primary_recovery_step_is_not_an_unobserved_recovery(self):
        steps = [dict(name=release.CENTRAL_STEP, status="completed", conclusion="failure",
                      started_at="1970-01-01T00:00:50Z"),
                 dict(name="Wait for us-central1 MIG to be stable", status="completed", conclusion="skipped"),
                 dict(name=gate.PRIMARY_RECOVERY, status="in_progress", started_at="1970-01-01T00:02:00Z")]
        changes = {r: [] for r in gate.REGIONS}
        changes["us-central1"] = [60, 200]
        obs = self.observer()
        with patch.object(gate, "metadata"):
            obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
        with patch.object(gate, "metadata"), patch.object(gate, "inventory", return_value=self.fleet), \
                patch.object(gate, "deletions", return_value={}), patch.object(gate, "cleanup"), \
                patch.object(gate, "template_changes", return_value=changes), \
                patch.object(obs.reader, "collect", return_value=({}, None)):
            obs.tick(dict(status="in_progress", steps=steps))
        self.assertEqual([g.step for g in obs.gates], [release.CENTRAL_STEP, gate.PRIMARY_RECOVERY])
        self.assertNotIn({"reason": "replacement_history_gap"}, obs.gates[0].reasons)
        done = [dict(s, status="completed", conclusion=s.get("conclusion") or "failure") for s in steps]
        for second, missed in ((200, []), (100, ["recovery:us-central1"])):
            changes["us-central1"] = [60, second]
            with tempfile.TemporaryDirectory() as directory:
                for g in obs.gates:
                    g.finished = True
                    (Path(directory) / f"possession-{g.number:02d}.json").write_text(json.dumps(g.record()))
                self.records.clear()
                with patch.object(gate, "template_changes", return_value=changes):
                    gate.final_audit(dict(status="completed", steps=done), directory, self.reporter)
            # A change before the recovery step began is still an unobserved recovery.
            self.assertEqual([r["action"] for r in self.records], missed)

    def _deleting_running_inventory(self, *, present=True, action="DELETING", status="RUNNING", version=None):
        vms = [self.a, self.b, self.c] if present else [self.b, self.c]
        rows = [dict(name=m.vm.name, id=m.vm.instance_id, zone="zones/" + m.vm.zone,
                     metadata={"items": [{"key": gate.DRAIN, "value": m.drain}]} if m.drain is not None else {})
                for m in vms]
        group = dict(instanceTemplate="old", status={"isStable": True})

        def listing(region, _):
            entries = []
            for m in vms:
                if m.region != region:
                    continue
                if m.key == self.a.key:
                    entry = dict(instance=f"zones/{m.vm.zone}/instances/{m.vm.name}",
                                 currentAction=action, instanceStatus=status)
                    if version is not None:
                        entry["version"] = version
                    elif action != "DELETING":
                        entry["version"] = {"instanceTemplate": m.template}
                    entries.append(entry)
                else:
                    entries.append(dict(instance=f"zones/{m.vm.zone}/instances/{m.vm.name}",
                                        currentAction="NONE", instanceStatus="RUNNING",
                                        version={"instanceTemplate": m.template}))
            return group, entries

        return rows, listing

    def _run_deleting_closure(self, *, earlier_proof, deleting_rows, close_rows, mid_del, close_del):
        clock = [60.0]

        def tick_time():
            clock[0] += 1.0
            return clock[0]

        obs = self.observer()
        self.records.clear()
        done = job(status="completed", conclusion="success", complete=True)
        with patch.object(gate.time, "time", side_effect=tick_time):
            with patch.object(gate, "metadata"):
                obs.start(release.CENTRAL_STEP, ("us-central1",), self.fleet, 50)
            current = obs.gates[0]
            if earlier_proof:
                with patch.object(gate, "inventory", return_value=self.fleet), \
                        patch.object(gate, "deletions", return_value={}), \
                        patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
                    obs.tick(job())
                passed_at = current.proofs_collected
                self.assertTrue(current.passed)
                with patch.object(gate, "cloud", return_value=deleting_rows[0]), \
                        patch.object(gate, "read_group", side_effect=deleting_rows[1]), \
                        patch.object(gate, "deletions", side_effect=[mid_del]), \
                        patch.object(obs.reader, "collect") as collect:
                    obs.tick(job())
                collect.assert_not_called()
            else:
                self.assertEqual(current.outcome(), "pending")
                with patch.object(gate, "cloud", return_value=deleting_rows[0]), \
                        patch.object(gate, "read_group", side_effect=deleting_rows[1]), \
                        patch.object(gate, "deletions", side_effect=[mid_del]), \
                        patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
                    obs.tick(job())
                passed_at = current.proofs_collected
            self.assertTrue(current.passed)
            self.assertFalse(current.void)
            self.assertFalse(current.finished)
            self.assertEqual(self.records[-1]["verdict"], "pass")
            self.assertFalse(self.records[-1]["action_finished"])
            closing_calls = close_del(passed_at)
            with patch.object(gate, "cloud", return_value=close_rows[0]), \
                    patch.object(gate, "read_group", side_effect=close_rows[1]), \
                    patch.object(gate, "deletions", side_effect=closing_calls) as read:
                obs.tick(done)
        self.assertEqual(read.call_count, len(closing_calls))
        self.assertEqual(obs.status(), 0)
        return current, self.records[-1], passed_at

    def test_versionless_deleting_running_pending_cohort_and_closure_evidence(self):
        rows, listing = self._deleting_running_inventory(present=True)
        with patch.object(gate, "cloud", return_value=rows), patch.object(gate, "read_group", side_effect=listing):
            parsed = gate.inventory()
        deleting_a = parsed.members[self.a.key]
        self.assertEqual((deleting_a.template, deleting_a.action, deleting_a.drain), ("", "DELETING", self.a.drain))
        self.assertFalse(parsed.stable[self.a.region])
        for pending_label, pending_del in (("lag", {}), ("fail", TimeoutError())):
            for name, present, closing_del, expected_reason in (
                    ("late_before_pass_still_deleting", True, lambda t: [{self.a.vm.instance_id: t - 1}], "gate_late"),
                    ("late_equal_pass_absent", False, lambda t: [{self.a.vm.instance_id: t}], "gate_late"),
                    ("late_via_closing_retry", False, lambda t: [TimeoutError(), {self.a.vm.instance_id: t}], "gate_late"),
                    ("missing_history_fails_deleting", True, lambda _: [TimeoutError(), TimeoutError()], "deletion_history_unavailable"),
                    ("missing_history_fails_absent", False, lambda _: [TimeoutError(), TimeoutError()], "deletion_history_unavailable"),
                    ("missing_time_lags_absent", False, lambda _: [{}], "deletion_time_unavailable"),
                    ("missing_time_still_deleting", True, lambda _: [{}, {}], "deletion_time_unavailable")):
                with self.subTest(pending=pending_label, case=name):
                    current, record, passed_at = self._run_deleting_closure(
                        earlier_proof=False, deleting_rows=(rows, listing),
                        close_rows=self._deleting_running_inventory(present=present),
                        mid_del=pending_del, close_del=closing_del)
                    self.assertTrue(current.finished)
                    self.assertTrue(current.void)
                    self.assertEqual(record["verdict"], "void")
                    self.assertIn({"reason": expected_reason}, record["reasons"])
                    if expected_reason == "gate_late":
                        self.assertLessEqual(record["first_deletion_seen"], passed_at)

    def test_versionless_deleting_running_preserves_valid_earlier_proof(self):
        deleting = self._deleting_running_inventory(present=True)
        gone = self._deleting_running_inventory(present=False)
        for mid_label, mid_del, close_del in (
                ("lag_then_post_pass", {}, lambda t: [{self.a.vm.instance_id: t + 10}]),
                ("fail_then_post_pass", TimeoutError(), lambda t: [{self.a.vm.instance_id: t + 10}]),
                ("fail_then_retry_post_pass", TimeoutError(), lambda t: [TimeoutError(), {self.a.vm.instance_id: t + 10}])):
            with self.subTest(case=mid_label):
                current, record, passed_at = self._run_deleting_closure(
                    earlier_proof=True, deleting_rows=deleting, close_rows=gone,
                    mid_del=mid_del, close_del=close_del)
                self.assertTrue(current.finished)
                self.assertFalse(current.void)
                self.assertEqual((record["verdict"], record["passed_at"]), ("pass", passed_at))
                self.assertEqual(record["first_deletion_seen"], passed_at + 10)

    def test_observed_deleting_member_closure_evidence_pairs(self):
        deleting = self._deleting_running_inventory(present=True)
        restored = self._deleting_running_inventory(present=True, action="NONE")
        pairs = (
            ("missing_after_retry", lambda _: [{}, {}], "void", "deletion_time_unavailable", None),
            ("before_action_after_retry", lambda _: [{}, {self.a.vm.instance_id: 49}], "void",
             "deletion_time_unavailable", None),
            ("late_equal_after_retry", lambda t: [{}, {self.a.vm.instance_id: t}], "void",
             "gate_late", lambda t: t),
            ("valid_after_retry", lambda t: [{}, {self.a.vm.instance_id: t + 10}], "pass",
             None, lambda t: t + 10),
            ("valid_first_read", lambda t: [{self.a.vm.instance_id: t + 10}], "pass",
             None, lambda t: t + 10),
        )

        def assert_outcome(current, record, passed_at, expected_verdict, expected_reason, expected_deletion):
            self.assertTrue(current.finished)
            self.assertEqual(current.void, expected_verdict == "void")
            self.assertEqual(record["verdict"], expected_verdict)
            if expected_reason is not None:
                self.assertIn({"reason": expected_reason}, record["reasons"])
            else:
                self.assertEqual(record["passed_at"], passed_at)
                self.assertGreater(record["deletion_history_read_at"], passed_at)
            expected_time = expected_deletion(passed_at) if expected_deletion else None
            self.assertEqual(record["first_deletion_seen"], expected_time)

        for earlier_proof in (False, True):
            for close_label, close_rows in (("still_deleting", deleting), ("back_to_none", restored)):
                for name, close_del, expected_verdict, expected_reason, expected_deletion in pairs:
                    with self.subTest(earlier_proof=earlier_proof, close=close_label, case=name):
                        current, record, passed_at = self._run_deleting_closure(
                            earlier_proof=earlier_proof, deleting_rows=deleting, close_rows=close_rows,
                            mid_del={}, close_del=close_del)
                        assert_outcome(current, record, passed_at, expected_verdict, expected_reason, expected_deletion)
        # Closure coverage applies irrespective of version or instanceStatus.
        for status, version in (
                ("STOPPING", None),
                ("RUNNING", {}),
                ("RUNNING", {"instanceTemplate": "old"}),
                ("STOPPING", {"instanceTemplate": "old"})):
            variant = self._deleting_running_inventory(present=True, status=status, version=version)
            for name, close_del, expected_verdict, expected_reason, expected_deletion in pairs[:4]:
                with self.subTest(status=status, version=version, case=name):
                    current, record, passed_at = self._run_deleting_closure(
                        earlier_proof=True, deleting_rows=variant, close_rows=variant,
                        mid_del={}, close_del=close_del)
                    assert_outcome(current, record, passed_at, expected_verdict, expected_reason, expected_deletion)

    def _iso(self, seconds):
        return gate.datetime.fromtimestamp(seconds, gate.timezone.utc).isoformat().replace("+00:00", "Z")

    def _delete_op(self, target, insert_at, end_at=None, **overrides):
        project = release.PROJECT
        base = "https://www.googleapis.com/compute/v1/"
        end_at = insert_at + 10 if end_at is None else end_at
        start_at = min(insert_at + 1, end_at) if end_at >= insert_at else insert_at
        op_name = "op-delete-unit-" + target.vm.instance_id
        row = {
            "id": "9000" + target.vm.instance_id,
            "kind": "compute#operation",
            "name": op_name,
            "operationType": "delete",
            "status": "DONE",
            "progress": 100,
            "targetId": target.vm.instance_id,
            "targetLink": f"{base}projects/{project}/zones/{target.vm.zone}/instances/{target.vm.name}",
            "zone": f"{base}projects/{project}/zones/{target.vm.zone}",
            "selfLink": f"{base}projects/{project}/zones/{target.vm.zone}/operations/{op_name}",
            "insertTime": self._iso(insert_at),
            "startTime": self._iso(start_at),
            "endTime": self._iso(end_at),
        }
        row.update(overrides)
        return row

    def _instance_row(self, m, *, keep_ip=True, items=None):
        row = dict(name=m.vm.name, id=m.vm.instance_id, zone="zones/" + m.vm.zone)
        if keep_ip and m.vm.ip is not None:
            row["networkInterfaces"] = [{"accessConfigs": [{"natIP": m.vm.ip}]}]
        if items is not None:
            row["metadata"] = {"items": items}
        elif m.drain is not None:
            row["metadata"] = {"items": [{"key": gate.DRAIN, "value": m.drain}]}
        return row

    def _group_listing(self, mapped, targets, *, without_vm=None, stable=True):
        without_vm = without_vm or {}

        def listing(region, _):
            group = dict(instanceTemplate=targets[region], status={"isStable": stable})
            entries = []
            for m in mapped:
                if m.region != region:
                    continue
                entry = dict(instance=f"zones/{m.vm.zone}/instances/{m.vm.name}", currentAction=m.action)
                if m.template:
                    entry["version"] = {"instanceTemplate": m.template}
                elif m.action != "DELETING":
                    entry["version"] = {"instanceTemplate": targets[region]}
                entries.append(entry)
            for zone, name in without_vm.get(region, ()):
                entries.append(dict(instance=f"zones/{zone}/instances/{name}", currentAction="CREATING",
                                    version={"instanceTemplate": targets[region]}))
            return group, entries

        return listing

    def _cloud_with_ops(self, instance_rows, op_rows, calls=None):
        def fake_cloud(args, **kwargs):
            if calls is not None:
                calls.append(list(args))
            if args[:2] == ["instances", "list"]:
                return instance_rows
            if args[:2] == ["operations", "list"]:
                if isinstance(op_rows, BaseException):
                    raise op_rows
                return op_rows
            raise AssertionError(f"unexpected cloud args: {args}")
        return fake_cloud

    def _assert_plain_unmapped(self, fn):
        with self.assertRaises(ValueError) as ctx:
            fn()
        exc = ctx.exception
        self.assertIs(type(exc), ValueError)
        self.assertEqual(exc.args, ("unmapped gateway",))
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)
        self.assertEqual(release.observation_error(exc),
                         dict(error="ValueError", message="unmapped gateway"))

    def _setup_rolled_open_gate(self, *, drain_val="release:42", prev_action="NONE", passed=True,
                                clock_after=130.0):
        clock = [60.0]

        def tick_time():
            clock[0] += 1.0
            return clock[0]

        a_vm = replace(self.a, drain=drain_val)
        fresh = member(5, "us-central1", "new")
        initial = fleet(a_vm, self.b, self.c)
        rolled = {r: "old" for r in gate.REGIONS} | {"us-central1": "new"}
        prev_a = replace(a_vm, action=prev_action, template="" if prev_action == "DELETING" else "old")
        mid_strict = fleet(prev_a, fresh, self.b, self.c, targets=rolled)
        obs = self.observer()
        obs.previous = initial
        self.records.clear()
        with patch.object(gate.time, "time", side_effect=tick_time):
            first_answers = (self.answers, "ab" * 32) if passed else ({}, None)
            with patch.object(gate, "metadata"), patch.object(gate, "inventory", return_value=initial), \
                    patch.object(gate, "deletions", return_value={}), \
                    patch.object(obs.reader, "collect", return_value=first_answers):
                obs.tick(job())
            with patch.object(gate, "inventory", return_value=mid_strict), \
                    patch.object(gate, "deletions", return_value={}), \
                    patch.object(obs.reader, "collect", return_value=({}, None)):
                obs.tick(job())
        if clock_after is not None:
            clock[0] = clock_after
        return obs, obs.gates[0], a_vm, fresh, rolled, tick_time, clock

    def test_unmapped_deleting_member_recovers_strict_observation_and_closes(self):
        for label, drain_val, prev_action, drop_ip in (
            ("owned_from_none", "release:42", "NONE", False),
            ("owned_from_deleting_no_ip", "release:42", "DELETING", True),
            ("preserved_value", "kept by hand", "NONE", False),
            ("preserved_empty", "", "NONE", False),
        ):
            with self.subTest(case=label):
                obs, current, a_vm, fresh, rolled, tick_time, _ = self._setup_rolled_open_gate(
                    drain_val=drain_val, prev_action=prev_action, passed=True, clock_after=130.0)
                passed_at = current.proofs_collected
                saved_previous = obs.previous
                inst_rows = [self._instance_row(a_vm, keep_ip=not drop_ip),
                             *(self._instance_row(m) for m in (fresh, self.b, self.c))]
                listing = self._group_listing([fresh, self.b, self.c], rolled)
                # Direct strict inventory() always raises plain ValueError("unmapped gateway").
                with patch.object(gate, "cloud", return_value=inst_rows), \
                        patch.object(gate, "read_group", side_effect=listing):
                    self._assert_plain_unmapped(gate.inventory)
                del_at = passed_at + 20
                op = self._delete_op(a_vm, del_at, del_at + 10)
                calls = []
                changes = {r: [60] if r == "us-central1" else [] for r in gate.REGIONS}
                with patch.object(gate.time, "time", side_effect=tick_time):
                    with patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, [op], calls)), \
                            patch.object(gate, "read_group", side_effect=listing), \
                            patch.object(gate, "template_changes", return_value=changes) as tpl_read, \
                            patch.object(gate, "metadata") as write, \
                            patch.object(gate, "cleanup") as clean, \
                            patch.object(obs.reader, "collect") as collect:
                        obs.tick(job())
                    write.assert_not_called()
                    clean.assert_not_called()
                    collect.assert_not_called()
                    self.assertEqual(tpl_read.call_count, 1)
                    self.assertEqual(len([c for c in calls if c[:2] == ["operations", "list"]]), 1)
                    self.assertTrue(current.passed)
                    self.assertFalse(current.void)
                    self.assertEqual(current.first_deletion, del_at)
                    self.assertEqual(current.deleting, {a_vm.key})
                    self.assertEqual(current.unresolved_unmapped, set())
                    self.assertIs(obs.previous, saved_previous)
                    self.assertNotIn(op["name"], json.dumps(self.records))
                    self.assertNotIn("by hand", json.dumps(self.records))
                    # Carry first deletion timing through strict closure even if the closing history read fails.
                    done = job(status="completed", conclusion="success", complete=True)
                    with patch.object(gate, "inventory", return_value=fleet(fresh, self.b, self.c, targets=rolled)), \
                            patch.object(gate, "deletions", side_effect=TimeoutError):
                        obs.tick(done)
                self.assertTrue(current.finished)
                self.assertFalse(current.void)
                record = self.records[-1]
                self.assertEqual((record["verdict"], record["passed_at"], record["first_deletion_seen"]),
                                 ("pass", passed_at, del_at))
                self.assertEqual(record["surviving_cohort"], [])
                self.assertTrue(record["action_finished"])

    def test_unmapped_deleting_member_early_deletion_voids_gate_late(self):
        # Early deletion on a previously passed gate voids with gate_late and carries through closure.
        for offset in (-5, 0):
            with self.subTest(state="passed", offset=offset):
                obs, current, a_vm, fresh, rolled, tick_time, _ = self._setup_rolled_open_gate(
                    passed=True, clock_after=130.0)
                passed_at = current.proofs_collected
                del_at = passed_at + offset
                inst_rows = [self._instance_row(m) for m in (a_vm, fresh, self.b, self.c)]
                listing = self._group_listing([fresh, self.b, self.c], rolled)
                op = self._delete_op(a_vm, del_at, del_at + 5)
                with patch.object(gate.time, "time", side_effect=tick_time):
                    with patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, [op])), \
                            patch.object(gate, "read_group", side_effect=listing), \
                            patch.object(gate, "metadata") as write, \
                            patch.object(obs.reader, "collect") as collect:
                        obs.tick(job())
                    write.assert_not_called()
                    collect.assert_not_called()
                    self.assertTrue(current.void)
                    self.assertEqual(current.first_deletion, del_at)
                    self.assertIn({"reason": "gate_late"}, current.reasons)
                    with patch.object(gate, "inventory", return_value=fleet(fresh, self.b, self.c, targets=rolled)), \
                            patch.object(gate, "deletions", return_value={a_vm.vm.instance_id: del_at}):
                        obs.tick(job(status="completed", conclusion="success", complete=True))
                self.assertEqual((self.records[-1]["verdict"], self.records[-1]["first_deletion_seen"]),
                                 ("void", del_at))

        # Pending non-expired gate voids immediately without collecting proofs or gaining a pass.
        obs, current, a_vm, fresh, rolled, tick_time, _ = self._setup_rolled_open_gate(
            passed=False, clock_after=130.0)
        inst_rows = [self._instance_row(m) for m in (a_vm, fresh, self.b, self.c)]
        listing = self._group_listing([fresh, self.b, self.c], rolled)
        op = self._delete_op(a_vm, 60.0, 65.0)
        with patch.object(gate.time, "time", side_effect=tick_time), \
                patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, [op])), \
                patch.object(gate, "read_group", side_effect=listing), \
                patch.object(gate, "metadata") as write, \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)) as collect:
            obs.tick(job())
        write.assert_not_called()
        collect.assert_not_called()
        self.assertTrue(current.void)
        self.assertFalse(current.passed)
        self.assertEqual(current.first_deletion, 60.0)
        self.assertIn({"reason": "gate_late"}, current.reasons)

        # Early deletion on an ended reconciled tick closes immediately as void without cleanup writes.
        obs, current, a_vm, fresh, rolled, tick_time, _ = self._setup_rolled_open_gate(
            passed=True, clock_after=130.0)
        del_at = current.proofs_collected - 2
        inst_rows = [self._instance_row(m) for m in (a_vm, fresh, self.b, self.c)]
        listing = self._group_listing([fresh, self.b, self.c], rolled)
        op = self._delete_op(a_vm, del_at, del_at + 5)
        with patch.object(gate.time, "time", side_effect=tick_time), \
                patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, [op])), \
                patch.object(gate, "read_group", side_effect=listing), \
                patch.object(gate, "cleanup") as clean, \
                patch.object(gate, "metadata") as write:
            obs.tick(job(status="completed", conclusion="success", complete=True))
        clean.assert_not_called()
        write.assert_not_called()
        self.assertTrue(current.void)
        self.assertTrue(current.finished)
        self.assertEqual(self.records[-1]["verdict"], "void")
        self.assertEqual(self.records[-1]["first_deletion_seen"], del_at)

    def test_unmapped_gateway_refuses_invalid_deletion_history_evidence(self):
        project = release.PROJECT
        base_op = self._delete_op(self.a, 110.0, 120.0)
        cases = (
            ("empty", []),
            ("pending_status", [self._delete_op(self.a, 110.0, 120.0, status="PENDING")]),
            ("running_status", [self._delete_op(self.a, 110.0, 120.0, status="RUNNING")]),
            ("missing_status", [{k: v for k, v in base_op.items() if k != "status"}]),
            ("error_payload", [self._delete_op(self.a, 110.0, 120.0, error={"errors": [{"code": "NOT_FOUND"}]})]),
            ("empty_error_dict", [self._delete_op(self.a, 110.0, 120.0, error={})]),
            ("http_error_code", [self._delete_op(self.a, 110.0, 120.0, httpErrorStatusCode=404)]),
            ("http_error_bool", [self._delete_op(self.a, 110.0, 120.0, httpErrorStatusCode=False)]),
            ("http_error_message", [self._delete_op(self.a, 110.0, 120.0, httpErrorMessage="NOT FOUND")]),
            ("incomplete_progress", [self._delete_op(self.a, 110.0, 120.0, progress=50)]),
            ("wrong_operation_type", [self._delete_op(self.a, 110.0, 120.0, operationType="insert")]),
            ("missing_operation_type", [{k: v for k, v in base_op.items() if k != "operationType"}]),
            ("wrong_project_link", [self._delete_op(
                self.a, 110.0, 120.0,
                targetLink=f"https://www.googleapis.com/compute/v1/projects/other-project/zones/{self.a.vm.zone}/instances/{self.a.vm.name}")]),
            ("missing_project_link", [self._delete_op(
                self.a, 110.0, 120.0, targetLink=f"zones/{self.a.vm.zone}/instances/{self.a.vm.name}")]),
            ("wrong_zone_link", [self._delete_op(
                self.a, 110.0, 120.0,
                targetLink=f"https://www.googleapis.com/compute/v1/projects/{project}/zones/us-central1-b/instances/{self.a.vm.name}")]),
            ("extra_path_segment", [self._delete_op(
                self.a, 110.0, 120.0, targetLink=base_op["targetLink"] + "/extra")]),
            ("wrong_host_link", [self._delete_op(
                self.a, 110.0, 120.0,
                targetLink=f"https://example.com/compute/v1/projects/{project}/zones/{self.a.vm.zone}/instances/{self.a.vm.name}")]),
            ("wrong_zone_field", [self._delete_op(
                self.a, 110.0, 120.0,
                zone=f"https://www.googleapis.com/compute/v1/projects/{project}/zones/us-central1-b")]),
            ("missing_project_zone", [self._delete_op(
                self.a, 110.0, 120.0, zone=f"zones/{self.a.vm.zone}")]),
            ("missing_zone_field", [{k: v for k, v in base_op.items() if k != "zone"}]),
            ("wrong_target_id", [self._delete_op(self.a, 110.0, 120.0, targetId="999")]),
            ("non_string_target_id", [self._delete_op(self.a, 110.0, 120.0, targetId=int(self.a.vm.instance_id))]),
            ("malformed_op_id", [self._delete_op(self.a, 110.0, 120.0, id="not-numeric")]),
            ("missing_op_name", [{k: v for k, v in base_op.items() if k != "name"}]),
            ("empty_op_name", [self._delete_op(self.a, 110.0, 120.0, name="")]),
            ("malformed_op_name", [self._delete_op(self.a, 110.0, 120.0, name="../bad")]),
            ("missing_self_link", [{k: v for k, v in base_op.items() if k != "selfLink"}]),
            ("wrong_self_link", [self._delete_op(
                self.a, 110.0, 120.0,
                selfLink=f"https://www.googleapis.com/compute/v1/projects/other/zones/{self.a.vm.zone}/operations/{base_op['name']}")]),
            ("mismatched_self_link_name", [self._delete_op(
                self.a, 110.0, 120.0,
                selfLink=f"https://www.googleapis.com/compute/v1/projects/{project}/zones/{self.a.vm.zone}/operations/other-op")]),
            ("regional_field_present", [self._delete_op(self.a, 110.0, 120.0, region="us-central1")]),
            ("wrong_kind", [self._delete_op(self.a, 110.0, 120.0, kind="compute#instance")]),
            ("missing_end_time", [{k: v for k, v in base_op.items() if k != "endTime"}]),
            ("missing_insert_time", [{k: v for k, v in base_op.items() if k != "insertTime"}]),
            ("naive_insert_time", [self._delete_op(self.a, 110.0, 120.0, insertTime="1970-01-01T00:01:50")]),
            ("naive_end_time", [self._delete_op(self.a, 110.0, 120.0, endTime="1970-01-01T00:02:00")]),
            ("end_before_insert", [self._delete_op(self.a, 110.0, 109.0)]),
            ("start_before_insert", [self._delete_op(self.a, 110.0, 120.0, startTime=self._iso(109.0))]),
            ("start_after_end", [self._delete_op(self.a, 110.0, 120.0, startTime=self._iso(121.0))]),
            ("before_action_start", [self._delete_op(self.a, 49.0, 49.0)]),
            ("future_end_time", [self._delete_op(self.a, 110.0, 150.0)]),
            ("future_insert_and_end_time", [self._delete_op(self.a, 145.0, 150.0)]),
            ("duplicate_done_ops", [base_op, self._delete_op(self.a, 112.0, 122.0, name="op-delete-unit-1-b",
                                                             selfLink=f"https://www.googleapis.com/compute/v1/projects/{project}/zones/{self.a.vm.zone}/operations/op-delete-unit-1-b")]),
            ("failed_plus_done", [self._delete_op(self.a, 108.0, 109.0, error={"errors": []}), base_op]),
            ("name_reuse_in_ops", [base_op, self._delete_op(self.a, 111.0, 115.0, targetId="999", name="op-reuse")]),
            ("truncated_history", [base_op] * 1025),
            ("history_read_timeout", TimeoutError("cloud read timed out")),
        )
        for name, op_rows in cases:
            with self.subTest(case=name):
                obs, current, a_vm, fresh, rolled, tick_time, _ = self._setup_rolled_open_gate(
                    passed=True, clock_after=130.0)
                inst_rows = [self._instance_row(m) for m in (a_vm, fresh, self.b, self.c)]
                listing = self._group_listing([fresh, self.b, self.c], rolled)
                with patch.object(gate.time, "time", side_effect=tick_time), \
                        patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, op_rows)), \
                        patch.object(gate, "read_group", side_effect=listing), \
                        patch.object(gate, "metadata") as write, \
                        patch.object(obs.reader, "collect") as collect:
                    self._assert_plain_unmapped(lambda: obs.tick(job()))
                write.assert_not_called()
                collect.assert_not_called()
                self.assertIsNone(current.first_deletion)
                self.assertIn(a_vm.key, current.unresolved_unmapped)

    def test_unmapped_gateway_refuses_identity_membership_target_and_action_mismatches(self):
        def run_case(mutate):
            obs, current, a_vm, fresh, rolled, tick_time, clock = self._setup_rolled_open_gate(
                passed=True, clock_after=130.0)
            inst_rows = [self._instance_row(m) for m in (a_vm, fresh, self.b, self.c)]
            mapped = [fresh, self.b, self.c]
            targets = dict(rolled)
            without_vm = {}
            op_rows = [self._delete_op(a_vm, 110.0, 120.0)]
            changes = {r: [60] if r == "us-central1" else [] for r in gate.REGIONS}
            state = dict(obs=obs, current=current, a_vm=a_vm, fresh=fresh, inst_rows=inst_rows,
                         mapped=mapped, targets=targets, without_vm=without_vm, op_rows=op_rows,
                         changes=changes, progress=job(), time_fn=tick_time, clock=clock)
            mutate(state)
            listing = self._group_listing(state["mapped"], state["targets"], without_vm=state["without_vm"])
            tpl_patch = (patch.object(gate, "template_changes", side_effect=state["changes"])
                         if isinstance(state["changes"], BaseException)
                         else patch.object(gate, "template_changes", return_value=state["changes"]))
            with patch.object(gate.time, "time", side_effect=state["time_fn"]), \
                    patch.object(gate, "cloud", side_effect=self._cloud_with_ops(state["inst_rows"], state["op_rows"])), \
                    patch.object(gate, "read_group", side_effect=listing), \
                    tpl_patch, patch.object(gate, "metadata") as write, \
                    patch.object(obs.reader, "collect") as collect:
                self._assert_plain_unmapped(lambda: obs.tick(state["progress"]))
            write.assert_not_called()
            collect.assert_not_called()
            self.assertIsNone(current.first_deletion)

        def unknown_vm(s):
            stranger = member(9, "us-central1", drain="release:42")
            s["inst_rows"] = [self._instance_row(m) for m in (stranger, s["fresh"], self.b, self.c)]
            s["op_rows"] = [self._delete_op(stranger, 110.0, 120.0)]

        def no_previous(s):
            s["obs"].previous = None

        def gate_finished(s):
            s["current"].finished = True

        def changed_id(s):
            s["inst_rows"][0]["id"] = "999"

        def changed_zone(s):
            s["inst_rows"][0]["zone"] = "zones/us-central1-b"

        def changed_name(s):
            s["inst_rows"][0]["name"] = "quill-enclave-mig-unit-99"

        def changed_ip(s):
            s["inst_rows"][0]["networkInterfaces"] = [{"accessConfigs": [{"natIP": "192.0.2.99"}]}]

        def missing_drain(s):
            s["inst_rows"][0].pop("metadata", None)

        def changed_drain(s):
            s["inst_rows"][0]["metadata"] = {"items": [{"key": gate.DRAIN, "value": "release:99"}]}

        def duplicate_drain(s):
            s["inst_rows"][0]["metadata"] = {"items": [{"key": gate.DRAIN, "value": "release:42"},
                                                        {"key": gate.DRAIN, "value": "release:42"}]}

        def drain_not_confirmed(s):
            s["current"].drain_set.clear()

        def other_cohort_member_drain_changed(s):
            other = member(4, "us-central1", "old", drain="release:42")
            s["current"].members[other.key] = other
            s["current"].drain_set[other.key] = 63.0
            s["obs"].previous = fleet(s["a_vm"], other, s["fresh"], self.b, self.c, targets=s["targets"])
            cleared = replace(other, drain=None)
            s["inst_rows"].append(self._instance_row(cleared))
            s["mapped"].append(cleared)

        def target_changed(s):
            s["targets"]["us-central1"] = "newer"

        def target_restored(s):
            s["targets"]["us-central1"] = "old"

        def no_known_keep_target_unchanged(s):
            base_targets = {r: "old" for r in gate.REGIONS}
            s["targets"] = base_targets
            s["obs"].previous = fleet(s["a_vm"], self.b, self.c, targets=base_targets)
            s["inst_rows"] = [self._instance_row(m) for m in (s["a_vm"], self.b, self.c)]
            s["mapped"] = [self.b, self.c]

        def no_known_keep_target_missing_baseline(s):
            s["obs"].original_targets["us-central1"] = None

        def unexpected_outgoing_newcomer(s):
            extra = member(8, "us-central1", "old")
            s["inst_rows"].append(self._instance_row(extra))
            s["mapped"].append(extra)

        def unexpected_deleting_newcomer(s):
            extra = member(8, "us-central1", "new", action="DELETING")
            s["inst_rows"].append(self._instance_row(extra))
            s["mapped"].append(extra)

        def name_reuse_in_without_vm(s):
            s["without_vm"] = {"us-central1": [("us-central1-b", s["a_vm"].vm.name)]}

        def name_reuse_other_zone(s):
            reused = gate.Member(
                release.Instance(s["a_vm"].vm.name, "192.0.2.88", "88", "us-central1-b"),
                "us-central1", "new", "NONE", None)
            s["inst_rows"].append(self._instance_row(reused))
            s["mapped"].append(reused)

        def prev_recreating(s):
            s["obs"].previous = fleet(replace(s["a_vm"], action="RECREATING"), s["fresh"], self.b, self.c,
                                      targets=s["targets"])

        def superseded_owner(s):
            s["current"].superseded["us-central1"] = 75.0

        def conflicting_open_gate(s):
            other = gate.Gate(2, ("us-central1",), "recovery:us-central1", 70.0, {s["fresh"].key: s["fresh"]})
            other.parent = release.CENTRAL_STEP
            s["obs"].gates.append(other)

        def expired_pending_owner(s):
            s["current"].passed = False
            s["current"].proofs_collected = None
            s["current"].deadline = time.monotonic() - 1

        def refused_owner(s):
            s["current"].passed = False
            s["current"].proofs_collected = None
            s["current"].expired_reported = True
            s["current"].refused_at = 80.0

        def void_owner(s):
            s["current"].void = True

        def passed_owner_without_proof_time(s):
            s["current"].proofs_collected = None

        def step_status_queued(s):
            s["progress"] = job(status="queued")

        def step_conclusion_skipped(s):
            s["progress"] = job(status="completed", conclusion="skipped")

        def step_start_differs_from_owner(s):
            s["progress"] = dict(status="in_progress", steps=[
                dict(name=release.CENTRAL_STEP, status="in_progress", started_at="1970-01-01T00:00:55Z")])

        def step_start_missing(s):
            s["progress"] = dict(status="in_progress", steps=[
                dict(name=release.CENTRAL_STEP, status="in_progress")])

        def clock_regression_before_previous(s):
            s["time_fn"] = iter([s["obs"].previous_started - 1.0])

        def clock_regression_before_proof(s):
            s["obs"].previous_started = None
            s["time_fn"] = iter([s["current"].proofs_collected - 1.0])

        def clock_regression_before_deletion_read(s):
            s["time_fn"] = iter([131.0, 132.0, 133.0, 132.5, 134.0])

        def clock_regression_during_deletion_read(s):
            s["time_fn"] = iter([131.0, 132.0, 133.0, 134.0, 133.5])

        def primary_recovery_step_running(s):
            s["progress"] = dict(status="in_progress", steps=[
                dict(name=release.CENTRAL_STEP, status="completed", conclusion="failure",
                     started_at="1970-01-01T00:00:50Z"),
                dict(name="Wait for us-central1 MIG to be stable", status="completed", conclusion="skipped"),
                dict(name=gate.PRIMARY_RECOVERY, status="in_progress", started_at="1970-01-01T00:01:20Z")])

        def primary_recovery_step_seen_completed(s):
            s["obs"].seen.add(gate.PRIMARY_RECOVERY)
            s["progress"] = dict(status="in_progress", steps=[
                dict(name=release.CENTRAL_STEP, status="in_progress", started_at="1970-01-01T00:00:50Z"),
                dict(name=gate.PRIMARY_RECOVERY, status="completed", conclusion="success",
                     started_at="1970-01-01T00:01:20Z")])

        def preserved_drain_changed(s):
            s["current"].drain_kept[s["a_vm"].key] = "kept by hand"
            s["inst_rows"][0]["metadata"] = {"items": [{"key": gate.DRAIN, "value": "other"}]}

        def unobserved_recovery_overlap(s):
            s["changes"] = {r: [60, 70] if r == "us-central1" else [] for r in gate.REGIONS}

        def template_history_unavailable(s):
            s["changes"] = TimeoutError("template read timed out")

        def unseen_new_action_starting(s):
            s["progress"]["steps"].append(
                dict(name=release.ROLLOUT_STEPS[1], status="in_progress", started_at="1970-01-01T00:01:30Z"))

        def partial_second_unknown_unmapped(s):
            stranger = member(9, "us-central1", drain="release:42")
            s["inst_rows"].append(self._instance_row(stranger))
            s["op_rows"].append(self._delete_op(stranger, 110.0, 120.0))

        for name, mutate in (
            ("unknown_vm", unknown_vm), ("no_previous", no_previous), ("gate_finished", gate_finished),
            ("changed_id", changed_id), ("changed_zone", changed_zone), ("changed_name", changed_name),
            ("changed_ip", changed_ip), ("missing_drain", missing_drain), ("changed_drain", changed_drain),
            ("duplicate_drain", duplicate_drain), ("drain_not_confirmed", drain_not_confirmed),
            ("other_cohort_member_drain_changed", other_cohort_member_drain_changed),
            ("target_changed", target_changed), ("target_restored", target_restored),
            ("no_known_keep_target_unchanged", no_known_keep_target_unchanged),
            ("no_known_keep_target_missing_baseline", no_known_keep_target_missing_baseline),
            ("unexpected_outgoing_newcomer", unexpected_outgoing_newcomer),
            ("unexpected_deleting_newcomer", unexpected_deleting_newcomer),
            ("name_reuse_in_without_vm", name_reuse_in_without_vm),
            ("name_reuse_other_zone", name_reuse_other_zone),
            ("prev_recreating", prev_recreating), ("superseded_owner", superseded_owner),
            ("conflicting_open_gate", conflicting_open_gate),
            ("expired_pending_owner", expired_pending_owner), ("refused_owner", refused_owner),
            ("void_owner", void_owner), ("passed_owner_without_proof_time", passed_owner_without_proof_time),
            ("step_status_queued", step_status_queued), ("step_conclusion_skipped", step_conclusion_skipped),
            ("step_start_differs_from_owner", step_start_differs_from_owner),
            ("step_start_missing", step_start_missing),
            ("clock_regression_before_previous", clock_regression_before_previous),
            ("clock_regression_before_proof", clock_regression_before_proof),
            ("clock_regression_before_deletion_read", clock_regression_before_deletion_read),
            ("clock_regression_during_deletion_read", clock_regression_during_deletion_read),
            ("primary_recovery_step_running", primary_recovery_step_running),
            ("primary_recovery_step_seen_completed", primary_recovery_step_seen_completed),
            ("preserved_drain_changed", preserved_drain_changed),
            ("unobserved_recovery_overlap", unobserved_recovery_overlap),
            ("template_history_unavailable", template_history_unavailable),
            ("unseen_new_action_starting", unseen_new_action_starting),
            ("partial_second_unknown_unmapped", partial_second_unknown_unmapped),
        ):
            with self.subTest(case=name):
                run_case(mutate)

        # Strict group row/target diagnostics still surface directly before unmapped reconciliation.
        obs, _, a_vm, fresh, rolled, tick_time, _ = self._setup_rolled_open_gate(passed=True, clock_after=130.0)
        inst_rows = [self._instance_row(m) for m in (a_vm, fresh, self.b, self.c)]
        op_rows = [self._delete_op(a_vm, 110.0, 120.0)]

        def missing_template_listing(region, _):
            group = dict(instanceTemplate=rolled[region], status={"isStable": True})
            if region == "us-central1":
                return group, [dict(instance=f"zones/{fresh.vm.zone}/instances/{fresh.vm.name}", currentAction="NONE")]
            return self._group_listing([fresh, self.b, self.c], rolled)(region, _)

        with patch.object(gate.time, "time", side_effect=tick_time), \
                patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, op_rows)), \
                patch.object(gate, "read_group", side_effect=missing_template_listing):
            with self.assertRaisesRegex(ValueError, "missing instance template"):
                obs.tick(job())

        bad_targets = dict(rolled)
        bad_targets["us-central1"] = ""
        with patch.object(gate.time, "time", side_effect=tick_time), \
                patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, op_rows)), \
                patch.object(gate, "read_group", side_effect=self._group_listing([fresh, self.b, self.c], bad_targets)):
            with self.assertRaisesRegex(ValueError, "ambiguous target"):
                obs.tick(job())

    def test_unmapped_reconciliation_grants_no_outside_credit_proofs_cleanup_or_new_action_use(self):
        # Reconstructed DELETING member never receives outside holder credit.
        reconstructed_a = gate.Member(self.a.vm, "us-central1", "", "DELETING", "release:42")
        passed, _, holders = gate.verdict(
            {self.b.key: self.b}, {self.a.key: reconstructed_a, self.b.key: self.b, self.c.key: self.c},
            self.answers, {"us-east4", "us-central1"}, {self.b.key: 90})
        self.assertFalse(passed)
        self.assertEqual(holders[EPOCH], [self.c.key])

        # Another pending open gate (properly observed via strict ticks with reflected drain)
        # does not collect proofs or pass on a reconciled tick.
        obs, central_gate, a_vm, fresh, rolled, tick_time, clock = self._setup_rolled_open_gate(
            passed=True, clock_after=None)
        both_steps = dict(status="in_progress", steps=[
            dict(name=release.CENTRAL_STEP, status="in_progress", started_at="1970-01-01T00:00:50Z"),
            dict(name=release.ROLLOUT_STEPS[2], status="in_progress", started_at="1970-01-01T00:00:55Z")])
        west_drained = replace(self.c, drain="release:42")
        with patch.object(gate.time, "time", side_effect=tick_time):
            with patch.object(gate, "metadata"), \
                    patch.object(gate, "inventory", return_value=fleet(a_vm, fresh, self.b, self.c, targets=rolled)), \
                    patch.object(gate, "deletions", return_value={}), \
                    patch.object(obs.reader, "collect", return_value=({}, None)):
                obs.tick(both_steps)
            with patch.object(gate, "inventory",
                              return_value=fleet(a_vm, fresh, self.b, west_drained, targets=rolled)), \
                    patch.object(gate, "deletions", return_value={}), \
                    patch.object(obs.reader, "collect", return_value=({}, None)):
                obs.tick(both_steps)
        west_gate = obs.gates[1]
        self.assertIn(release.ROLLOUT_STEPS[2], obs.seen)
        self.assertEqual(west_gate.outcome(), "pending")
        self.assertFalse(west_gate.void)
        clock[0] = 130.0
        inst_rows = [self._instance_row(m) for m in (a_vm, fresh, self.b, west_drained)]
        listing = self._group_listing([fresh, self.b, west_drained], rolled)
        op = self._delete_op(a_vm, 110.0, 120.0)
        with patch.object(gate.time, "time", side_effect=tick_time), \
                patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, [op])), \
                patch.object(gate, "read_group", side_effect=listing), \
                patch.object(gate, "metadata") as write, \
                patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)) as collect:
            obs.tick(both_steps)
        write.assert_not_called()
        collect.assert_not_called()
        self.assertEqual(west_gate.outcome(), "pending")
        self.assertFalse(west_gate.void)
        self.assertEqual(central_gate.first_deletion, 110.0)

        # Reconstructed reads never finalize a pass without a subsequent strict poll to confirm closure,
        # perform no competing cleanup writes, and leak no reconstructed membership into later recovery.
        obs, central_gate, a_vm, fresh, rolled, tick_time, _ = self._setup_rolled_open_gate(
            passed=True, clock_after=130.0)
        inst_rows = [self._instance_row(m) for m in (a_vm, fresh, self.b, self.c)]
        listing = self._group_listing([fresh, self.b, self.c], rolled)
        op = self._delete_op(a_vm, 110.0, 120.0)
        ended_mid_job = dict(status="in_progress", steps=[
            dict(name=release.CENTRAL_STEP, status="completed", conclusion="failure",
                 started_at="1970-01-01T00:00:50Z"),
            dict(name="Wait for us-central1 MIG to be stable", status="completed", conclusion="skipped")])
        with patch.object(gate.time, "time", side_effect=tick_time):
            with patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, [op])), \
                    patch.object(gate, "read_group", side_effect=listing), \
                    patch.object(gate, "cleanup") as clean, \
                    patch.object(gate, "metadata") as write:
                obs.tick(ended_mid_job)
            clean.assert_not_called()
            write.assert_not_called()
            self.assertFalse(central_gate.finished)
            self.assertFalse(self.records[-1]["action_finished"])
            self.assertEqual(central_gate.first_deletion, 110.0)
            # Subsequent strict poll confirms closure and starts PRIMARY_RECOVERY with only strict cohort (fresh).
            recovery_steps = dict(status="in_progress", steps=[
                *ended_mid_job["steps"],
                dict(name=gate.PRIMARY_RECOVERY, status="in_progress", started_at="1970-01-01T00:02:00Z")])
            strict_after = fleet(fresh, self.b, self.c, targets=rolled)
            with patch.object(gate, "inventory", return_value=strict_after), \
                    patch.object(gate, "deletions", return_value={a_vm.vm.instance_id: 110.0}), \
                    patch.object(gate, "cleanup"), \
                    patch.object(gate, "metadata") as write, \
                    patch.object(obs.reader, "collect", return_value=({}, None)):
                obs.tick(recovery_steps)
        self.assertTrue(central_gate.finished)
        self.assertEqual(central_gate.outcome(), "pass")
        self.assertEqual(central_gate.survivors, [])
        self.assertEqual(obs.gates[1].step, gate.PRIMARY_RECOVERY)
        self.assertEqual(set(obs.gates[1].members), {fresh.key})
        self.assertEqual([c.args for c in write.call_args_list], [(fresh, "release:42")])

        # When the job completes on a reconstructed tick with no subsequent strict poll,
        # the pass stays unfinished and final_audit voids it explicitly.
        obs, central_gate, a_vm, fresh, rolled, tick_time, _ = self._setup_rolled_open_gate(
            passed=True, clock_after=130.0)
        done = job(status="completed", conclusion="success", complete=True)
        with patch.object(gate.time, "time", side_effect=tick_time), \
                patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, [op])), \
                patch.object(gate, "read_group", side_effect=listing):
            obs.tick(done)
        self.assertFalse(central_gate.finished)
        self.assertFalse(self.records[-1]["action_finished"])
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "possession-01.json").write_text(json.dumps(self.records[-1]))
            self.records.clear()
            gate.final_audit(done, directory, self.reporter)
        self.assertEqual(self.records[0]["verdict"], "void")
        self.assertEqual(self.records[0]["reasons"], [{"reason": "final_action_result_not_observed"}])

        # Cleanup still uses strict=False inventory unchanged and refuses to clear unmapped VMs.
        with patch.object(gate, "cloud", return_value=inst_rows), \
                patch.object(gate, "read_group", side_effect=listing), \
                patch.object(gate, "metadata") as write:
            self._assert_plain_unmapped(gate.inventory)
            gate.cleanup("release:42", self.reporter, phase="final")
        write.assert_not_called()
        self.assertEqual(self.records[-1]["uncleared"], [a_vm.vm.name])

    def test_unresolved_unmapped_mismatch_persists_and_refuses_later_pass(self):
        # Case 1: failed evidence read on unmapped tick cannot later keep a pass via ordinary insertion history.
        obs, current, a_vm, fresh, rolled, tick_time, _ = self._setup_rolled_open_gate(
            passed=True, clock_after=130.0)
        inst_rows = [self._instance_row(m) for m in (a_vm, fresh, self.b, self.c)]
        listing = self._group_listing([fresh, self.b, self.c], rolled)
        with patch.object(gate.time, "time", side_effect=tick_time):
            with patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, TimeoutError("read timed out"))), \
                    patch.object(gate, "read_group", side_effect=listing):
                self._assert_plain_unmapped(lambda: obs.tick(job()))
            self.assertEqual(current.unresolved_unmapped, {a_vm.key})
            with patch.object(gate, "inventory", return_value=fleet(fresh, self.b, self.c, targets=rolled)), \
                    patch.object(gate, "deletions", return_value={a_vm.vm.instance_id: 110.0}), \
                    patch.object(gate, "metadata") as write, \
                    patch.object(obs.reader, "collect") as collect:
                obs.tick(job(status="completed", conclusion="success", complete=True))
        write.assert_not_called()
        collect.assert_not_called()
        self.assertTrue(current.void)
        self.assertTrue(current.finished)
        self.assertEqual(self.records[-1]["verdict"], "void")
        self.assertEqual(self.records[-1]["first_deletion_seen"], 110.0)
        self.assertIn({"reason": "unmapped_gateway_unresolved"}, self.records[-1]["reasons"])

        # Case 2: unresolved mismatch is not hidden on repeated unmapped ticks, voids on strict reappearance,
        # excludes the mismatched VM from cleanup, and withholds stale outside credit from other gates.
        obs, current, a_vm, fresh, rolled, tick_time, clock = self._setup_rolled_open_gate(
            passed=True, clock_after=130.0)
        pending_op = self._delete_op(a_vm, 110.0, 120.0, status="PENDING")
        done_op = self._delete_op(a_vm, 110.0, 120.0)
        with patch.object(gate.time, "time", side_effect=tick_time):
            with patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, [pending_op])), \
                    patch.object(gate, "read_group", side_effect=listing):
                self._assert_plain_unmapped(lambda: obs.tick(job()))
            self.assertEqual(current.unresolved_unmapped, {a_vm.key})
            # Repeated observation cannot hide the earlier unresolved mismatch even with a terminal op.
            with patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, [done_op])), \
                    patch.object(gate, "read_group", side_effect=listing):
                self._assert_plain_unmapped(lambda: obs.tick(job()))
            self.assertEqual(current.unresolved_unmapped, {a_vm.key})
            # Strict reappearance while CENTRAL_STEP ends and wave runs: voids central gate,
            # excludes a_vm from action_end cleanup, and denies stale outside credit to wave gate.
            reappeared = fleet(a_vm, fresh, replace(self.b, drain="release:42"), self.c, targets=rolled)
            wave = release.ROLLOUT_STEPS[1]
            wave_steps = dict(status="in_progress", steps=[
                dict(name=release.CENTRAL_STEP, status="completed", conclusion="failure",
                     started_at="1970-01-01T00:00:50Z"),
                dict(name="Wait for us-central1 MIG to be stable", status="completed", conclusion="skipped"),
                dict(name=wave, status="in_progress", started_at="1970-01-01T00:02:20Z")])
            clock[0] = 150.0
            with patch.object(gate, "inventory", return_value=reappeared), \
                    patch.object(gate, "deletions", return_value={}), \
                    patch.object(gate, "metadata"), \
                    patch.object(gate, "cleanup") as clean, \
                    patch.object(obs.reader, "collect", return_value=(self.answers, "ab" * 32)):
                obs.tick(wave_steps)
        self.assertTrue(current.void)
        self.assertTrue(current.finished)
        self.assertIn({"reason": "unmapped_gateway_unresolved"}, current.reasons)
        self.assertIn(a_vm.key, clean.call_args.kwargs["exclude"])
        wave_gate = obs.gates[1]
        self.assertFalse(wave_gate.passed)
        self.assertEqual(wave_gate.holders[EPOCH], [self.c.key])

        # Case 3: earlier observed deletion timing is preserved through unresolved mismatch and closure.
        obs, current, a_vm, fresh, rolled, tick_time, clock = self._setup_rolled_open_gate(
            passed=True, prev_action="DELETING", clock_after=None)
        with patch.object(gate.time, "time", side_effect=tick_time):
            with patch.object(gate, "inventory", return_value=obs.previous), \
                    patch.object(gate, "deletions", return_value={a_vm.vm.instance_id: 85.0}):
                obs.tick(job())
            self.assertEqual(current.first_deletion, 85.0)
            clock[0] = 130.0
            with patch.object(gate, "cloud", side_effect=self._cloud_with_ops(inst_rows, TimeoutError("read timed out"))), \
                    patch.object(gate, "read_group", side_effect=listing):
                self._assert_plain_unmapped(lambda: obs.tick(job()))
            self.assertEqual(current.first_deletion, 85.0)
            self.assertEqual(current.unresolved_unmapped, {a_vm.key})
            with patch.object(gate, "inventory", return_value=fleet(fresh, self.b, self.c, targets=rolled)), \
                    patch.object(gate, "deletions", side_effect=TimeoutError):
                obs.tick(job(status="completed", conclusion="success", complete=True))
        self.assertTrue(current.void)
        self.assertTrue(current.finished)
        self.assertEqual(self.records[-1]["verdict"], "void")
        self.assertEqual(self.records[-1]["first_deletion_seen"], 85.0)
        self.assertIn({"reason": "unmapped_gateway_unresolved"}, self.records[-1]["reasons"])


class ProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = vectors.PossessionTests()
        cls.fixture.setUp()

    def collect(self, raw=None, *, nonce=None, identity=None, slow=False):
        f = self.fixture
        listing = release.VerifiedList(f.list_bytes, f.now, gate.check.parse_custody_list(f.list_bytes))
        obj = json.loads(f.answer)
        obj["card"]["token"] = f.token()
        envelope = f.envelope
        claims = gate.check.check_envelope(envelope, custody_list=f.list_bytes,
                  custody_list_integrated_time=f.now, keys=f.keys, clock=lambda: f.now).claims
        m = gate.Member(release.Instance("quill-enclave-mig-proof", "192.0.2.1", identity or claims.instance_id, claims.zone),
                        "us-central1", "old")
        raw = f.encoded(obj) if raw is None else raw
        reader = gate.ProofReader()
        reader.keys = f.keys
        tick = [0.0]
        def fetch(*args):
            if slow:
                tick[0] += 2
            return gate.check.FetchResponse(200, raw)
        with (patch.object(gate.time, "monotonic", side_effect=lambda: tick[0]) if slow else contextlib.nullcontext()), \
                patch.object(release, "list_attempt", return_value=listing), \
                patch.object(gate.check, "fetch_sealing_key", return_value=gate.check.FetchResponse(200, envelope)), \
                patch.object(gate.check, "fetch_possession", side_effect=fetch), \
                patch.object(gate.time, "time", return_value=f.now):
            result, digest = reader.collect({m.key: m}, nonce or f.nonce, 1 if slow else 3)
        return result.get(m.key), digest

    def test_real_verifier_accepts_valid_rejects_partial_invalid_nonce_and_wrong_vm(self):
        answer, digest = self.collect()
        self.assertEqual(answer["verification"], "ok")
        self.assertEqual(len(digest), 64)
        self.assertNotIn("token", json.dumps(answer))
        for kwargs in ({"raw": b"{"}, {"raw": b'{"proofs":[]}'}, {"nonce": "00" * 32}, {"identity": "999"}):
            self.assertIsNone(self.collect(**kwargs)[0])

    def test_late_read_is_not_counted(self):
        self.assertIsNone(self.collect(slow=True)[0])

    def test_unverified_or_different_lists_are_not_used(self):
        reader = gate.ProofReader()
        with patch.object(release, "list_attempt", return_value=release.ListFailure("verification_failed")), \
                patch.object(gate.check, "fetch_possession") as fetch:
            self.assertEqual(reader.collect({}, "00" * 32, 1), ({}, None))
        fetch.assert_not_called()

    def test_one_inflight_answer_per_vm_even_across_rounds(self):
        reader = gate.ProofReader()
        f = self.fixture
        listing = release.VerifiedList(f.list_bytes, f.now, gate.check.parse_custody_list(f.list_bytes))
        m = member(1)
        reader.locks[m.key] = threading.Lock()
        reader.locks[m.key].acquire()
        with patch.object(release, "list_attempt", return_value=listing), \
                patch.object(gate.check, "fetch_sealing_key", side_effect=ValueError), \
                patch.object(gate.check, "fetch_possession") as fetch:
            results, _ = reader.collect({m.key: m}, f.nonce, 1)
        self.assertIsNone(results[m.key])
        fetch.assert_not_called()

    def test_custody_collection_ends_when_verified_documents_disagree_about_an_epoch(self):
        f = self.fixture
        parsed_list = gate.check.parse_custody_list(f.list_bytes)
        listing = release.VerifiedList(f.list_bytes, f.now, parsed_list)
        claims = f.verified.claims
        m1 = gate.Member(
            release.Instance("quill-enclave-mig-proof-1", "192.0.2.1", claims.instance_id, claims.zone),
            "us-central1",
            "old",
        )
        m2 = gate.Member(
            release.Instance("quill-enclave-mig-proof-2", "192.0.2.2", "9999", claims.zone),
            "us-central1",
            "old",
        )
        obj = json.loads(f.answer)
        obj["card"]["token"] = f.token()
        raw = f.encoded(obj)
        doc_obj = json.loads(f.document)
        doc_obj["custody_list"] = {"issued_at": parsed_list.issued_at, "sha256": parsed_list.sha256_hex}
        own = f.envelope_for(f.encoded(doc_obj))

        def others(change=None):
            changed = json.loads(json.dumps(doc_obj))
            if change is not None:
                change(changed)
            return f.envelope_for(f.encoded(changed), instance_id="9999")

        def later(group):
            def change(document):
                document[group][0]["open_not_after"] += 1
            return change

        def another_key(document):
            document["pending"][0]["possession_key"] = dict(doc_obj["open_only"][0]["possession_key"])

        def exchanged(change=None):
            """What is pending in one document only opens in the other: an
            epoch is one epoch whichever list of a document has it."""
            def apply(document):
                document["pending"], document["open_only"] = document["open_only"], document["pending"]
                if change is not None:
                    change(document)
            return apply

        def advertised_as_pending(change=None):
            """What one document advertises is pending in the other: the
            comparison does not ask which list of a document an epoch is in,
            the list of advertised epochs included."""
            def apply(document):
                advertised = document["epochs"].pop(0)
                document["pending"].insert(0, {name: advertised[name] for name in
                                               ("epoch_id", "open_not_after", "possession_key")})
                if change is not None:
                    change(document)
            return apply

        def run_collect(other, **options):
            reader = gate.ProofReader()
            reader.keys = f.keys
            documents = {m1.vm.ip: own, m2.vm.ip: other}
            with patch.object(release, "list_attempt", return_value=listing), \
                    patch.object(gate.check, "fetch_sealing_key",
                                 side_effect=lambda ip, host: gate.check.FetchResponse(200, documents[ip])), \
                    patch.object(gate.check, "fetch_possession",
                                 side_effect=lambda ip, host, nonce: gate.check.FetchResponse(200, raw)) as asked, \
                    patch.object(gate.time, "time", return_value=f.now):
                try:
                    return reader.collect({m1.key: m1, m2.key: m2}, f.nonce, 3, **options)[0], asked
                except gate.EpochConflict:
                    return gate.EpochConflict, asked

        # Two documents that agree: the member whose answer it is has one.
        # They agree as well when each has an epoch in another list.
        for label, same in (("the same lists", None), ("exchanged lists", exchanged()),
                            ("an advertised epoch that is pending in the other document",
                             advertised_as_pending())):
            with self.subTest(agree=label):
                other = others(same)
                answers, _ = run_collect(other, custody=True)
                self.assertEqual(answers[m1.key]["verification"], "ok")
        # The epoch that is moved is one the first document advertises, and
        # the other document has it in its pending list after the move.
        moved = json.loads(json.dumps(doc_obj))
        advertised_as_pending()(moved)
        self.assertEqual(moved["pending"][0]["epoch_id"], doc_obj["epochs"][0]["epoch_id"])
        self.assertNotIn(moved["pending"][0]["epoch_id"], [entry["epoch_id"] for entry in moved["epochs"]])
        self.assertNotEqual(json.loads(f.document)["pending"][0]["epoch_id"],
                            json.loads(f.document)["open_only"][0]["epoch_id"])

        changes = {
            "open window of an epoch": later("epochs"),
            "open window of a pending epoch": later("pending"),
            "open window of an epoch that only opens": later("open_only"),
            "possession key": another_key,
            # The same, where the two documents have the epoch in two lists.
            "open window of an epoch that is pending in the other document": exchanged(later("open_only")),
            "open window of an epoch that only opens in the other document": exchanged(later("pending")),
            "possession key of an epoch that is pending in the other document": exchanged(
                lambda document: document["open_only"][0].update(
                    possession_key=dict(doc_obj["open_only"][0]["possession_key"]))),
            "possession key of an epoch that only opens in the other document": exchanged(
                lambda document: document["pending"][0].update(
                    possession_key=dict(doc_obj["pending"][0]["possession_key"]))),
            # The same, where one document advertises the epoch and the other
            # has it pending.
            "open window of an epoch that the other document advertises": advertised_as_pending(later("pending")),
            "possession key of an epoch that the other document advertises": advertised_as_pending(
                lambda document: document["pending"][0].update(
                    possession_key=dict(doc_obj["open_only"][0]["possession_key"]))),
        }
        for label, change in changes.items():
            with self.subTest(differs=label):
                other = others(change)
                # The other document alone is a document like any other.
                gate.check.check_envelope(other, custody_list=f.list_bytes,
                                          custody_list_integrated_time=f.now, keys=f.keys, clock=lambda: f.now)
                outcome, asked = run_collect(other, custody=True)
                self.assertIs(outcome, gate.EpochConflict)
                # It is found before any instance is asked for an answer.
                asked.assert_not_called()
                # Without the custody fields nothing is raised: the verifier
                # refuses each answer, as it did.
                answers, asked = run_collect(other)
                self.assertEqual(answers, {m1.key: None, m2.key: None})
                self.assertEqual(asked.call_count, 2)

    def test_collect_custody_fields_and_default_omission(self):
        default_answer, _ = self.collect()
        self.assertEqual(default_answer["verification"], "ok")
        self.assertNotIn("names_list", default_answer)
        self.assertNotIn("open_not_after", default_answer)

        f = self.fixture
        parsed_list = gate.check.parse_custody_list(f.list_bytes)
        listing = release.VerifiedList(f.list_bytes, f.now, parsed_list)
        expected_expiries = {
            e.epoch_id: e.open_not_after
            for e in (*f.verified.document.epochs, *f.verified.document.pending, *f.verified.document.open_only)
        }
        doc_obj = json.loads(f.document)
        doc_obj["custody_list"] = {
            "issued_at": parsed_list.issued_at,
            "sha256": parsed_list.sha256_hex,
        }
        matching_envelope = f.envelope_for(f.encoded(doc_obj))
        other_vm_envelope = f.envelope_for(f.encoded(doc_obj), instance_id="9999")
        obj = json.loads(f.answer)
        obj["card"]["token"] = f.token()
        raw = f.encoded(obj)
        claims = f.verified.claims
        m1 = gate.Member(
            release.Instance("quill-enclave-mig-proof-1", "192.0.2.1", claims.instance_id, claims.zone),
            "us-central1",
            "old",
        )
        m2 = gate.Member(
            release.Instance("quill-enclave-mig-proof-2", "192.0.2.2", "9999", claims.zone),
            "us-central1",
            "old",
        )

        def run_collect(members, doc_fn, proof_fn):
            reader = gate.ProofReader()
            reader.keys = f.keys
            with patch.object(release, "list_attempt", return_value=listing), \
                    patch.object(gate.check, "fetch_sealing_key", side_effect=doc_fn), \
                    patch.object(gate.check, "fetch_possession", side_effect=proof_fn), \
                    patch.object(gate.time, "time", return_value=f.now):
                return reader.collect(members, f.nonce, 3, custody=True)[0]

        # Document names the verified list -> names_list is True.
        ans_match = run_collect(
            {m1.key: m1},
            lambda ip, host: gate.check.FetchResponse(200, matching_envelope),
            lambda ip, host, nonce: gate.check.FetchResponse(200, raw),
        )[m1.key]
        self.assertIs(ans_match["names_list"], True)
        self.assertEqual(ans_match["open_not_after"], expected_expiries)

        # Document names an older list -> names_list is False.
        ans_older = run_collect(
            {m1.key: m1},
            lambda ip, host: gate.check.FetchResponse(200, f.envelope),
            lambda ip, host, nonce: gate.check.FetchResponse(200, raw),
        )[m1.key]
        self.assertIs(ans_older["names_list"], False)
        self.assertEqual(ans_older["open_not_after"], expected_expiries)

        # Member has no document of its own (peer provides epoch keys) -> names_list is False.
        ans_missing_own = run_collect(
            {m1.key: m1, m2.key: m2},
            lambda ip, host: (
                gate.check.FetchResponse(404)
                if ip == m1.vm.ip
                else gate.check.FetchResponse(200, matching_envelope)
            ),
            lambda ip, host, nonce: (
                gate.check.FetchResponse(200, raw)
                if ip == m1.vm.ip
                else gate.check.FetchResponse(503)
            ),
        )[m1.key]
        self.assertIs(ans_missing_own["names_list"], False)
        self.assertEqual(ans_missing_own["open_not_after"], expected_expiries)

        # Member's own document names another VM -> names_list is False.
        ans_wrong_vm = run_collect(
            {m1.key: m1},
            lambda ip, host: gate.check.FetchResponse(200, other_vm_envelope),
            lambda ip, host, nonce: gate.check.FetchResponse(200, raw),
        )[m1.key]
        self.assertIs(ans_wrong_vm["names_list"], False)
        self.assertEqual(ans_wrong_vm["open_not_after"], expected_expiries)

        # One thing at a time: the list's hash at another issue time, and the
        # member's instance in another zone. Neither document names the list.
        def named(issued_at, digest):
            other = dict(doc_obj, custody_list={"issued_at": issued_at, "sha256": digest})
            return f.envelope_for(f.encoded(other))

        self.assertNotEqual(claims.zone, "us-central1-f")
        alone = {
            "another issue time": named(parsed_list.issued_at - 1, parsed_list.sha256_hex),
            "another zone": f.envelope_for(f.encoded(doc_obj), zone="us-central1-f"),
        }
        for label, envelope in alone.items():
            with self.subTest(document=label):
                answer = run_collect(
                    {m1.key: m1},
                    lambda ip, host, envelope=envelope: gate.check.FetchResponse(200, envelope),
                    lambda ip, host, nonce: gate.check.FetchResponse(200, raw),
                )[m1.key]
                self.assertIs(answer["names_list"], False)
                self.assertEqual(answer["open_not_after"], expected_expiries)

        # The list's issue time with another hash is no document at all: the
        # verifier refuses it, and the member has no answer.
        conflicting = named(parsed_list.issued_at, "5" * 64)
        self.assertIsNone(
            run_collect(
                {m1.key: m1},
                lambda ip, host: gate.check.FetchResponse(200, conflicting),
                lambda ip, host, nonce: gate.check.FetchResponse(200, raw),
            )[m1.key]
        )


class WorkflowTests(unittest.TestCase):
    def test_follow_dispatches_completed_job_to_gate_observer(self):
        observer = unittest.mock.Mock()
        with patch.object(release, "snapshot"), \
                patch.object(release, "parallel", return_value={"job": job(complete=True)}), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(release.follow("fixture/repo", "42", "fixture", possession=observer), 0)
        observer.tick.assert_called_once()

    def test_reporting_switch_off_cleanup_always_and_no_rollout_dependency(self):
        self.assertIs(gate.POSSESSION_BLOCKING, False)
        jobs = yaml.safe_load((ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text())["jobs"]
        observer = jobs["custody-report"]
        follow = next(s for s in observer["steps"] if s.get("name") == "Follow rollout custody boundaries")
        self.assertIn('--possession --summary "$GITHUB_STEP_SUMMARY"', follow["run"])
        self.assertIs(observer["continue-on-error"], True)
        self.assertEqual(follow["timeout-minutes"], 348)
        self.assertIn("180s", follow["run"])
        self.assertNotIn("custody-report", jobs["rollout"]["needs"])
        final = jobs["possession-final"]
        self.assertIn("custody-report", final["needs"])
        audit = next(s for s in final["steps"] if "gate-audit" in s.get("run", ""))
        self.assertEqual(audit["if"], "always()")
        self.assertIs(audit["continue-on-error"], True)
        clean = next(s for s in final["steps"] if "drain-cleanup" in s.get("run", ""))
        self.assertEqual(clean["if"], "always()")
        self.assertIs(clean["continue-on-error"], True)
        self.assertEqual(clean["timeout-minutes"], 2)
        self.assertIn("110s", clean["run"])
        self.assertLess(gate.CLEANUP_SECONDS, 110)
        for name in ("custody-report", "custody-final-report", "possession-final"):
            self.assertEqual(jobs[name]["steps"][-1]["with"]["retention-days"], 14)

    def test_observer_error_cannot_change_release_result(self):
        with patch.object(release, "follow", side_effect=RuntimeError), \
                patch.object(release.sys, "stdin", io.StringIO("fixture")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(release.main(["follow", "--repository", "fixture/repo", "--run-id", "42",
                                          "--token-stdin", "--possession"]), 0)

    def test_blocking_switch_is_read_where_the_verdicts_become_the_observer_outcome(self):
        self.assertIs(gate.POSSESSION_BLOCKING, False)
        observer = gate.Observer("42", gate.Reporter(None, None))
        passed = gate.Gate(1, ("us-central1",), release.CENTRAL_STEP, 50, {})
        passed.passed, passed.proofs_collected = True, 100
        refused = gate.Gate(2, ("us-west1",), release.ROLLOUT_STEPS[2], 60, {})
        refused.refused_at = 300
        voided = gate.Gate(3, ("us-west1",), release.ROLLOUT_STEPS[2], 60, {}, void=True)
        pending = gate.Gate(4, ("us-west1",), release.ROLLOUT_STEPS[2], 60, {})

        def run(*gates):
            observer.gates = list(gates)
            with patch.object(gate, "Observer", return_value=observer), \
                    patch.object(release, "follow", return_value=0) as follow, \
                    patch.object(release.sys, "stdin", io.StringIO("fixture")), \
                    contextlib.redirect_stdout(io.StringIO()):
                status = release.main(["follow", "--repository", "fixture/repo", "--run-id", "42",
                                       "--token-stdin", "--possession"])
            self.assertIs(follow.call_args.kwargs["possession"], observer)
            return status
        # Reporting only: no verdict changes the observer's outcome, and the
        # release does not wait for the observer's job or take its result.
        for gates in ((passed,), (passed, refused), (voided,), (pending,)):
            self.assertEqual(run(*gates), 0, [g.outcome() for g in gates])
        jobs = self.jobs()
        self.assertNotIn("custody-report", jobs["rollout"]["needs"])
        self.assertIs(jobs["custody-report"]["continue-on-error"], True)
        # The switch is read there: blocking, anything but a pass refuses.
        with patch.object(gate, "POSSESSION_BLOCKING", True):
            self.assertEqual(run(passed), 0)
            for gates in ((passed, refused), (voided,), (pending,)):
                self.assertEqual(run(*gates), 1, [g.outcome() for g in gates])

    def test_blocking_needs_a_gate_step_the_rollout_waits_for(self):
        # The observer runs beside the rollout: its job continues on error,
        # its step swallows its status, and the rollout never waits for it,
        # so the switch there blocks nothing. Blocking needs a step of the
        # rollout job, before the first replacement, that runs the gate and
        # whose failure stops the job.
        jobs = self.jobs()
        follow = next(s for s in jobs["custody-report"]["steps"] if s.get("name") == "Follow rollout custody boundaries")
        self.assertRegex(follow["run"], r"--possession [^|]*\|\|\s+echo '::warning::")
        self.assertIs(jobs["custody-report"]["continue-on-error"], True)
        self.assertNotIn("custody-report", jobs["rollout"]["needs"])

        def gate_steps(steps):
            first = next(i for i, s in enumerate(steps) if s.get("name") == release.CENTRAL_STEP)
            return [s for s in steps[:first] if re.search(r"tools/release_(possession|custody)\.py", s.get("run", ""))
                    and not s.get("continue-on-error") and "||" not in s.get("run", "")
                    and s.get("if", "success()") == "success()"]
        steps = jobs["rollout"]["steps"]
        # The check finds such a step where one is.
        first = next(i for i, s in enumerate(steps) if s.get("name") == release.CENTRAL_STEP)
        interlock = dict(name="Possession gate", run="python3 tools/release_possession.py gate")
        self.assertEqual(gate_steps([*steps[:first], interlock, *steps[first:]]), [interlock])
        self.assertTrue(gate.POSSESSION_BLOCKING is False or gate_steps(steps),
                        "POSSESSION_BLOCKING is on, but no rollout step runs the gate before replacing instances")

    def test_gate_setup_failure_still_follows_the_boundaries(self):
        with patch.object(gate, "Observer", side_effect=RuntimeError), \
                patch.object(release, "follow", return_value=0) as follow, \
                patch.object(release.sys, "stdin", io.StringIO("fixture")), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(release.main(["follow", "--repository", "fixture/repo", "--run-id", "42",
                                          "--token-stdin", "--possession"]), 0)
        follow.assert_called_once()
        self.assertNotIn("possession", follow.call_args.kwargs)
        self.assertIn("possession gate setup", output.getvalue())

    def jobs(self):
        return yaml.safe_load((ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text())["jobs"]

    def test_release_test_job_modules_import_without_cryptography(self):
        # The release's own test job has no cryptography: its custody step
        # installs PyYAML alone. ci.yml runs the possession suite, which needs it.
        test = self.jobs()["test"]
        default = test.get("defaults", {}).get("run", {}).get("working-directory", ".")
        targets = []
        for step in test["steps"]:
            cwd = ROOT / step.get("working-directory", default)
            for line in str(step.get("run", "")).splitlines():
                words = shlex.split(line)
                if "python3" not in words:
                    self.assertNotIn("python", line)
                    continue
                args = words[words.index("python3") + 1:]
                if args[:2] == ["-m", "unittest"]:
                    self.assertTrue(args[2:], line)
                    for name in args[2:]:
                        self.assertRegex(name, r"^tools\.[a-z0-9_]+$")
                        targets.append(("module", name, cwd))
                else:
                    self.assertRegex(args[0], r"^tools/[a-z0-9_]+\.py$")
                    targets.append(("path", args[0], cwd))
        self.assertIn(("module", "tools.test_release_custody", ROOT), targets)
        self.assertGreaterEqual(len(targets), 7)
        for kind, name, cwd in targets:
            with self.subTest(target=name):
                result = subprocess.run([sys.executable, "-I", "-c", IMPORT_PROBE, kind, name], cwd=cwd,
                                        capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace")[-2000:])

    def test_stage_1b_final_report_never_waits_for_the_observer_and_the_tail_is_pinned(self):
        jobs = self.jobs()
        final = jobs["custody-final-report"]
        self.assertEqual(final["needs"], ["rollout", "admit-cloud"])
        self.assertEqual(final["timeout-minutes"], 8)
        self.assertNotIn("custody-report", json.dumps(final))
        self.assertNotIn("possession", json.dumps(final).lower())
        tail = jobs["possession-final"]
        self.assertEqual(tail["needs"], ["rollout", "custody-report"])
        self.assertEqual(tail["if"], "${{ always() && github.repository == 'Lore-Hex/quill-cloud-proxy' "
                                     "&& needs.custody-report.result != 'skipped' }}")
        self.assertIs(tail["continue-on-error"], True)
        self.assertEqual(tail["permissions"], {"actions": "read", "contents": "read", "id-token": "write"})
        self.assertNotIn("secrets.", json.dumps(tail))
        # The run holds the concurrency group until its last job ends: these
        # limits are what the possession tail adds after the observer stops.
        self.assertTrue(all("timeout-minutes" in s for s in tail["steps"]))
        self.assertFalse(any(s.get("run", "").startswith("sleep ") for s in tail["steps"]))
        self.assertEqual(sum(s["timeout-minutes"] for s in tail["steps"]), 8)
        self.assertEqual(tail["timeout-minutes"], 9)
        for name, other in jobs.items():
            self.assertNotIn("possession-final", other.get("needs", []), name)
            self.assertNotIn("needs.possession-final", json.dumps(other), name)
        audit = next(s for s in tail["steps"] if "gate-audit" in s.get("run", ""))
        clean = next(s for s in tail["steps"] if "drain-cleanup" in s.get("run", ""))
        for step, seconds in ((audit, release.API_SECONDS + gate.AUDIT_SECONDS), (clean, gate.CLEANUP_SECONDS)):
            outer = int(re.search(r"timeout -s 9 (\d+)s", step["run"])[1])
            self.assertLess(seconds, outer)
            self.assertLess(outer, step["timeout-minutes"] * 60)
            self.assertIn('--prior-evidence-dir "${{ runner.temp }}/possession-evidence"', step["run"])
            self.assertIn('--evidence-dir "${{ runner.temp }}/release-evidence"', step["run"])
            for status in (1, 124, 127, 137):
                script = (f"timeout() {{ return {status}; }}\n" + step["run"]
                          .replace("${{ runner.temp }}", "/nonexistent").replace("${{ github.run_id }}", "42"))
                result = subprocess.run(["bash", "-e", "-c", script], capture_output=True, stdin=subprocess.DEVNULL)
                self.assertEqual(result.returncode, 0)
                self.assertIn(b"::warning::", result.stdout)
        read = next(s for s in tail["steps"] if s.get("name") == "Read the observer's possession evidence")
        self.assertRegex(read["uses"], r"^actions/download-artifact@[0-9a-f]{40}$")
        self.assertEqual(read["with"], {"name": jobs["custody-report"]["steps"][-1]["with"]["name"],
                                        "path": "${{ runner.temp }}/possession-evidence"})
        upload = tail["steps"][-1]
        self.assertRegex(upload["uses"], r"^actions/upload-artifact@[0-9a-f]{40}$")
        self.assertEqual((upload["if"], upload["continue-on-error"]), ("always()", True))
        self.assertEqual(upload["with"]["name"], "release-evidence-possession-${{ github.run_attempt }}")
        self.assertEqual(upload["with"]["path"], "${{ runner.temp }}/release-evidence/*.json")
        # The tail runs on the runner's own Python, which has no cryptography.
        for step in (audit, clean):
            self.assertIn(" python3 tools/release_custody.py ", step["run"])
        for name in ("tools/release_custody.py", "tools/release_possession.py"):
            result = subprocess.run([sys.executable, "-I", "-c", IMPORT_PROBE, "path", name], cwd=ROOT,
                                    capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace")[-2000:])

    def test_boundaries_are_followed_without_the_proof_runtime(self):
        report = self.jobs()["custody-report"]
        follow = next(s for s in report["steps"] if s.get("name") == "Follow rollout custody boundaries")
        for runtime in (1, 0):
            with tempfile.TemporaryDirectory() as directory:
                calls = Path(directory) / "calls"
                stub = ('timeout() { printf "%s\\n" "$*" >> "$CALLS"; cat >/dev/null; '
                        f'case "$*" in *prepare-runtime*) return {runtime};; esac; }}\n')
                result = subprocess.run(
                    ["bash", "-e", "-c", stub + follow["run"].replace("${{ runner.temp }}", directory)],
                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "CALLS": str(calls),
                         "GH_TOKEN": "fixture", "RELEASE_REPOSITORY": "fixture/repo", "RELEASE_RUN_ID": "42",
                         "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary")},
                    capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
                self.assertEqual(result.returncode, 0)
                made = calls.read_text().splitlines()
            self.assertEqual(len(made), 2, made)
            self.assertIn("prepare-runtime", made[0])
            self.assertTrue(made[1].startswith("-s 9 20680s "), made[1])
            if runtime:
                self.assertIn(" python3 tools/release_custody.py follow ", made[1])
                self.assertNotIn("--possession", made[1])
                self.assertIn(b"without possession gates", result.stdout)
            else:
                self.assertIn("/proof-verifier/bin/python tools/release_custody.py follow ", made[1])
                self.assertIn("--possession", made[1])


if __name__ == "__main__":
    unittest.main()
