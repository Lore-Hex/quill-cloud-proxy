"""Offline reporting gate verification, lifecycle, and workflow contracts."""
import contextlib
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import yaml
from tools import release_possession as gate
from tools import release_custody as release
from tools import test_sealing_key_proof as vectors

ROOT = Path(__file__).resolve().parents[1]
EPOCH = "ab" * 16


def member(number, region="us-central1", template="old", action="NONE", drain=None):
    vm = release.Instance("quill-enclave-mig-unit-" + str(number), "192.0.2." + str(number),
                          str(number), region + "-a")
    return gate.Member(vm, region, template, action, drain)


def fleet(*members, targets=None, stable=True):
    return gate.Fleet({m.key: m for m in members}, targets or {r: "old" for r in gate.REGIONS},
                      {r: stable for r in gate.REGIONS})


def answer(*epochs, draining=1):
    return dict(verification="ok", epochs=list(epochs), draining=draining, collected_at=100)


def job(name=release.CENTRAL_STEP, status="in_progress", conclusion=None, complete=False):
    return dict(status="completed" if complete else "in_progress", steps=[
        dict(name=name, status=status, conclusion=conclusion, started_at="1970-01-01T00:00:50Z")])


class GateTests(unittest.TestCase):
    def setUp(self):
        self.real_cloud = gate.cloud
        self.real_template_changes = gate.template_changes
        self.enterContext(patch.object(gate, "template_changes", return_value={r: [] for r in gate.REGIONS}))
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
        self.assertEqual(set(gate.cohort(rows, wave, rows.targets)), {eu.key, self.b.key})
        rows.targets["europe-west4"] = "old"
        self.assertEqual(set(gate.cohort(rows, ("europe-west4",))), {fresh.key})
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
            self.assertTrue(obs.gates[0].finished)
            self.assertEqual(clean.call_count, 1)
            self.assertEqual(self.records[-1]["verdict"], "void")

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
        eu = member(4, "europe-west4")
        fresh = member(5, "europe-west4", "new")
        original = fleet(self.a, self.b, self.c, eu)
        obs = self.observer()
        obs.previous = original
        wave = release.ROLLOUT_STEPS[1]
        with patch.object(gate, "metadata"), patch.object(gate, "deletions", return_value={}), \
                patch.object(obs.reader, "collect", return_value=({}, None)):
            with patch.object(gate, "inventory", return_value=original):
                obs.tick(job(wave))
            forward = fleet(self.a, self.b, self.c, eu, fresh)
            forward.targets["europe-west4"] = "new"
            with patch.object(gate, "inventory", return_value=forward):
                obs.tick(job(wave))
            restored = fleet(self.a, self.b, self.c, eu, fresh)
            with patch.object(gate, "inventory", return_value=restored):
                obs.tick(job(wave))
        self.assertEqual(len(obs.gates), 2)
        self.assertEqual(set(obs.gates[0].members), {eu.key, self.b.key})
        self.assertEqual(set(obs.gates[1].members), {fresh.key})
        self.assertTrue(obs.gates[0].void)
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
        final = jobs["custody-final-report"]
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
        for name in ("custody-report", "custody-final-report"):
            self.assertEqual(jobs[name]["steps"][-1]["with"]["retention-days"], 14)

    def test_observer_error_cannot_change_release_result(self):
        with patch.object(release, "follow", side_effect=RuntimeError), \
                patch.object(release.sys, "stdin", io.StringIO("fixture")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(release.main(["follow", "--repository", "fixture/repo", "--run-id", "42",
                                          "--token-stdin", "--possession"]), 0)


if __name__ == "__main__":
    unittest.main()
