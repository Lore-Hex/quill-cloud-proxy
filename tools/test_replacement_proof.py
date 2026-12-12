"""Offline replacement rehearsal. Only signed answers can reach the recorder."""
from dataclasses import replace
import hashlib
import threading
import types
import unittest
from unittest.mock import patch

from tools import release_custody as release
from tools import release_possession as gate
from tools import replacement_proof as proof
from tools import replacement_drain as drain
from tools import test_sealing_key_proof as vectors
from tools.test_release_possession import fleet, member


class Rehearsal(unittest.TestCase):
    def setUp(self):
        regions = ("us-central1", "europe-west4", "us-east4", "us-west1")
        self.vms = [member(i, region, drain="release:42") for i, region in enumerate(regions, 1)]
        self.reserved = lambda evidence, replacing, deadline: True
        self.prepared = fleet(*self.vms)
        self.calls = []
        self.tick = 0
        self.enterContext(patch.object(gate, "cloud", side_effect=AssertionError("unexpected cloud operation")))
        self.enterContext(patch.object(proof, "time", types.SimpleNamespace(
            monotonic=lambda: self.tick, sleep=self.advance)))
        self.inventory = self.enterContext(patch.object(gate, "inventory", return_value=self.prepared))
        self.fixture = vectors.PossessionTests()
        f = self.fixture
        f.setUp()
        self.reader = gate.ProofReader()
        self.reader.keys = f.keys
        self.enterContext(patch.object(gate, "ProofReader", return_value=self.reader))
        self.enterContext(patch.object(gate.time, "time", return_value=f.now))
        self.listing = release.VerifiedList(f.list_bytes, f.now, gate.check.parse_custody_list(f.list_bytes))
        self.lists = self.enterContext(patch.object(release, "list_attempt", return_value=self.listing))
        self.enterContext(patch.object(gate.check, "fetch_sealing_key", side_effect=self.envelope))
        self.enterContext(patch.object(gate.check, "fetch_possession", side_effect=self.fetch))
        self.answers = {}
        self.nonces = []
        self.documents = {}
        self.enterContext(patch.object(proof.secrets, "token_hex", side_effect=self.challenge))

    def advance(self, seconds):
        self.tick += seconds

    def challenge(self, size):
        self.assertEqual(size, 32)
        round_number = len(self.nonces) + 1
        nonce = f"{round_number:064x}"
        self.nonces.append(nonce)
        return nonce

    def record(self, vm, *, empty=False, draining=1, wrong_identity=False, round_number=1):
        f = self.fixture
        f.nonce = f.obj["nonce"] = f"{round_number:064x}"
        f.obj["draining"] = draining
        f.obj["card"]["boot_id"] = f"{int(vm.vm.instance_id):032x}"
        with patch.object(f, "verify_doc", wraps=f.verify_doc) as verify:
            raw, docs = f.signed_answer(f.now, empty=empty, zone=vm.vm.zone,
                                        instance_id="999" if wrong_identity else vm.vm.instance_id)
        self.answers[(vm.vm.ip, f.nonce)] = raw
        if docs:
            self.documents[vm.vm.ip] = verify.call_args.args[0]

    def envelope(self, ip, host):
        return gate.check.FetchResponse(200, self.documents[ip])

    def fetch(self, ip, host, nonce):
        return gate.check.FetchResponse(200, self.answers[(ip, nonce)])

    def attempt(self, step=release.CENTRAL_STEP, *, excluding=(), keep=None):
        if keep is None:
            keep = {r: "incoming" for r in gate.ACTIONS[step]}
        return proof.with_proof(step, self.prepared, keep, excluding, 0, self.reserved, self.calls.append)

    def refused(self, *args, **kwargs):
        with self.assertRaises(proof.Refused):
            self.attempt(*args, **kwargs)
        self.assertEqual(self.calls, [])

    def test_refusal_before_the_first_replacement(self):
        central, *others = self.vms
        self.record(central)
        self.record(others[0], draining=0)
        for vm in others[1:]:
            self.record(vm, empty=True, draining=0)
        self.tick = gate.GATE_SECONDS - 5
        self.refused()
        self.assertEqual(self.tick, gate.GATE_SECONDS)
        self.assertEqual(len(self.nonces), 1)

    def test_two_outside_holders_then_new_proof_for_recovery(self):
        for vm in self.vms:
            self.record(vm)
            self.record(vm, round_number=2)
        self.attempt()
        self.attempt(gate.PRIMARY_RECOVERY)
        self.assertEqual([e.action for e in self.calls], [release.CENTRAL_STEP, gate.PRIMARY_RECOVERY])
        self.assertEqual(len(set(self.nonces)), 2)
        self.assertEqual([e.nonce_sha256 for e in self.calls],
                         [hashlib.sha256(n.encode()).hexdigest() for n in self.nonces])
        self.assertEqual(self.inventory.call_count, 6)
        for call in self.inventory.call_args_list:
            self.assertEqual(call.kwargs, {"strict": True})
        for e in self.calls:
            self.assertEqual(len(e.proofs), 4)
            self.assertEqual(e.outgoing, (self.vms[0].key,))
            self.assertEqual(e.kept_templates, (("us-central1", "incoming"),))
            self.assertEqual({p[1] for p in e.proofs}, {self.fixture.digest})
            expected = tuple(sorted(m.key for m in self.vms[1:]))
            self.assertEqual(e.holders, tuple((p["epoch_id"], expected) for p in self.fixture.obj["proofs"]))
            self.assertNotIn("card", repr(e))

    def test_joint_wave_cannot_use_its_peer_or_another_replacement(self):
        wave = release.ROLLOUT_STEPS[1]
        for vm in self.vms:
            self.record(vm)
        self.tick = gate.GATE_SECONDS - 5
        self.refused(wave, excluding={"us-west1"})
        self.tick = 0
        self.refused(wave, keep={"us-east4": "incoming"})

    def test_proofs_are_never_combined_across_rounds(self):
        for n in [1, 2]:
            self.record(self.vms[0], round_number=n)
            self.record(self.vms[n], round_number=n)
        self.tick = gate.GATE_SECONDS - 10
        self.refused()
        self.assertEqual(len(set(self.nonces)), 2)

    def test_unapplied_drain_wrong_identity_and_missing_proof(self):
        for n in [1, 2, 3]:
            for vm in self.vms[1:]:
                self.record(vm, round_number=n)
        self.record(self.vms[0], draining=0)
        self.record(self.vms[0], wrong_identity=True, round_number=2)
        self.tick = gate.GATE_SECONDS - 15
        self.refused()
        self.assertEqual(len(self.nonces), 3)

    def test_after_proof_membership_and_drain_must_still_match(self):
        for vm in self.vms:
            self.record(vm)
        for changed in (fleet(*self.vms[1:]), fleet(replace(self.vms[0], drain=None), *self.vms[1:])):
            self.inventory.side_effect = [self.prepared, changed]
            self.nonces.clear()
            self.refused()
            self.assertEqual(len(self.nonces), 1)

    def test_final_read_cannot_extend_the_deadline(self):
        for vm in self.vms:
            self.record(vm)
        def inventory(*, strict):
            if self.nonces:
                self.tick = gate.GATE_SECONDS
            return self.prepared
        self.inventory.side_effect = inventory
        self.reserved = lambda *args: self.fail("reservation checked after deadline")
        self.refused()

    def test_absent_list_cannot_pass_even_for_empty_holdings(self):
        self.record(self.vms[0], empty=True)
        self.lists.side_effect = lambda host: self.listing if host == release.TRUST_HOSTS[0] else None
        self.tick = gate.GATE_SECONDS - 5
        self.refused()

    def test_missing_list_hash_even_with_signed_answers(self):
        self.record(self.vms[0], empty=True)
        self.tick = gate.GATE_SECONDS - 5
        collect = self.reader.collect

        def no_hash(*args):
            answers, _ = collect(*args)
            return answers, None

        with patch.object(self.reader, "collect", side_effect=no_hash):
            self.refused()

    def test_every_epoch_needs_two_holders(self):
        self.record(self.vms[0])
        self.record(self.vms[1])
        self.fixture.obj["proofs"].pop()
        self.record(self.vms[2])
        self.record(self.vms[3])
        self.tick = gate.GATE_SECONDS - 5
        self.refused()

    def test_scope_and_drain_before_the_first_proof(self):
        self.tick = gate.GATE_SECONDS - 5
        self.refused("no such action", keep={"us-central1": "incoming"})
        self.refused(keep={"us-central1": ""})
        self.refused(keep={"us-central1": "old"})
        self.refused(excluding={"unknown"})
        for changed in (fleet(*self.vms[1:]), fleet(replace(self.vms[0], drain=None), *self.vms[1:]),
                        fleet(replace(self.vms[0], action="DELETING"), *self.vms[1:]),
                        fleet(self.vms[0], replace(self.vms[1], region="us-west1"), *self.vms[2:]),
                        replace(self.prepared, targets={"us-central1": "old"}),
                        replace(self.prepared, without_vm={"us-central1": ["absent"]})):
            with self.subTest(groups=len(changed.targets)):
                self.prepared = changed
                self.inventory.return_value = changed
                self.refused()
        self.prepared = self.inventory.return_value = fleet(self.vms[0], *self.vms[2:])
        self.refused(release.ROLLOUT_STEPS[1])
        self.assertEqual(self.nonces, [])

    def test_deletion_and_uncertain_membership_exclude_a_whole_group(self):
        for vm in self.vms[:3]:
            self.record(vm)
        for rows in (fleet(*self.vms, member(9, self.vms[1].region, action="DELETING")),
                     replace(self.prepared, stable={**self.prepared.stable, self.vms[1].region: False})):
            self.nonces.clear()
            self.tick = gate.GATE_SECONDS - 5
            self.prepared = self.inventory.return_value = rows
            self.refused()

    def test_lost_reservation_and_slow_reservation_check(self):
        for vm in self.vms:
            self.record(vm)
        for result in (False, None, "unknown", True):
            def reserved(record, replacing, deadline):
                self.assertEqual(record.action, release.CENTRAL_STEP)
                self.assertEqual(replacing, {"us-west1"})
                self.assertEqual(deadline, gate.GATE_SECONDS)
                if result is True:
                    self.tick = deadline
                return result
            with self.subTest(result=result):
                self.reserved = reserved
                self.nonces.clear()
                with patch.object(proof, "_unchanged", wraps=proof._unchanged) as check:
                    self.refused(excluding={"us-west1"})
                    self.assertEqual(check.call_count, 2)
                self.assertEqual(len(self.nonces), 1)

    def test_signed_empty_outgoing_and_existing_drain(self):
        vm = replace(self.vms[0], drain="")
        self.prepared = self.inventory.return_value = fleet(vm, *self.vms[1:])
        self.record(vm, empty=True)
        self.attempt()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0].holders, ())
        self.assertEqual(self.calls[0].outgoing, (vm.key,))

    def test_missing_inventory_before_first_read(self):
        self.tick = gate.GATE_SECONDS - 5
        self.inventory.side_effect = TimeoutError
        self.refused()
        self.assertEqual(self.nonces, [])

    def test_west_joint_wave_and_secondary_recovery(self):
        for n in range(1, 4):
            for vm in self.vms:
                self.record(vm, round_number=n)
        wave, west = release.ROLLOUT_STEPS[1:3]
        self.attempt(wave)
        self.attempt(west)
        self.attempt("recovery:us-east4", keep={"us-east4": "restored"})
        self.assertEqual([c.outgoing for c in self.calls], [
            tuple(sorted(m.key for m in self.vms[1:3])), (self.vms[3].key,), (self.vms[2].key,)])
        self.assertEqual(len({c.nonce_sha256 for c in self.calls}), 3)

    def test_refusal_on_wave_west_and_recovery(self):
        for action, keep in ((release.ROLLOUT_STEPS[1], None), (release.ROLLOUT_STEPS[2], None),
                             (gate.PRIMARY_RECOVERY, None), ("recovery:us-east4", {"us-east4": "restored"})):
            with self.subTest(action=action):
                self.nonces.clear()
                self.answers.clear()
                regions = set(keep or gate.ACTIONS[action])
                outside = [vm for vm in self.vms if vm.region not in regions]
                for vm in self.vms:
                    self.record(vm, empty=vm in outside[1:])
                self.tick = gate.GATE_SECONDS - 5
                self.refused(action, keep=keep)
                self.assertEqual(len(self.nonces), 1)

    def test_affected_group_needs_positive_stability(self):
        for vm in self.vms:
            self.record(vm)
        original = self.prepared
        for step, region in ((release.CENTRAL_STEP, "us-central1"),
                             (gate.PRIMARY_RECOVERY, "us-central1"),
                             (release.ROLLOUT_STEPS[1], "us-east4")):
            with self.subTest(action=step):
                unstable = replace(original, stable={**original.stable, region: False})
                self.prepared = self.inventory.return_value = unstable
                self.refused(step)
                self.assertEqual(self.nonces, [])

    def test_no_two_actions_on_one_region(self):
        for vm in self.vms:
            self.record(vm)
        self.refused(excluding={"us-central1"})
        self.assertEqual(self.nonces, [])

    def test_drain_lost_during_reservation_check(self):
        for vm in self.vms:
            self.record(vm)

        def reserve(record, replacing, deadline):
            self.advance(60)
            self.inventory.return_value = fleet(replace(self.vms[0], drain=None), *self.vms[1:])
            return True

        self.reserved = reserve
        self.refused()
        self.assertEqual(self.tick, 60)
        self.assertEqual(self.inventory.call_count, 3)

    def prepare(self, *, wave=False, seconds=15):
        self.tick = gate.GATE_SECONDS - seconds
        self.enterContext(patch.object(drain, "time", proof.time))
        self.step = release.ROLLOUT_STEPS[1] if wave else release.CENTRAL_STEP
        self.keep = {r: "incoming" for r in gate.ACTIONS[self.step]}
        self.vms = [replace(vm, drain=None) for vm in self.vms]
        self.prepared = fleet(*self.vms)
        self.objects = {vm.key: dict(name=vm.vm.name, id=vm.vm.instance_id, zone="zones/" + vm.vm.zone,
                                      metadata=dict(fingerprint="before", items=[dict(key="prior", value="kept")]))
                        for vm in self.vms}
        self.writes = []
        self.inventory.side_effect = self.observe

    def observe(self, *, strict):
        self.assertTrue(strict)
        return fleet(*(replace(vm, drain=self.marker(vm)) for vm in self.vms))

    def marker(self, vm):
        return next((i["value"] for i in self.objects[vm.key]["metadata"]["items"]
                     if i["key"] == gate.DRAIN), None)

    def read(self, member, timeout):
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, min(gate.READ_SECONDS, gate.GATE_SECONDS - self.tick))
        return self.objects[member.key]

    def update(self, member, fingerprint, items, timeout):
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, min(gate.READ_SECONDS, gate.GATE_SECONDS - self.tick))
        self.writes.append(member.key)
        row = self.objects[member.key]
        self.assertEqual(fingerprint, row["metadata"]["fingerprint"])
        self.assertEqual(items[:-1], row["metadata"]["items"])
        self.assertEqual(items[-1], dict(key=gate.DRAIN, value="release:42"))
        row["metadata"] = dict(fingerprint="after", items=items)
        return member.vm.instance_id

    def run_prepared(self, read=None, update=None, owner="release:42"):
        return drain.prepare_and_prove(self.step, self.prepared, self.keep, set(), owner, 0, read or self.read,
                                       update or self.update, self.reserved, self.calls.append)

    def test_parallel_drains_with_less_than_two_read_intervals(self):
        self.prepare(wave=True)
        for vm in self.vms:
            self.record(vm)
        start = threading.Barrier(2)
        finish = threading.Barrier(2)
        def read(m, timeout):
            row = self.read(m, timeout)
            if self.marker(m) is None:
                start.wait(timeout=3)
            return row
        def update(*args):
            finish.wait(timeout=3)
            return self.update(*args)
        self.run_prepared(read, update)
        self.assertCountEqual(self.writes, [vm.key for vm in self.vms[1:3]])
        self.assertEqual(len(self.calls), 1)

    def test_drains_stay_on_refusal(self):
        self.prepare()
        for vm in self.vms:
            self.record(vm, empty=vm in self.vms[2:])
        with self.assertRaises(proof.Refused):
            self.run_prepared()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.marker(self.vms[0]), "release:42")
        self.assertEqual(self.writes, [self.vms[0].key])
        self.assertEqual(self.tick, gate.GATE_SECONDS)

    def test_retry_and_preserve_a_new_marker_even_when_empty(self):
        self.prepare()
        for vm in self.vms:
            self.record(vm)
        def conflict(m, fingerprint, items, timeout):
            row = self.objects[m.key]
            row["metadata"] = dict(fingerprint="different", items=[*items[:-1], dict(key=gate.DRAIN, value="")])
            raise drain.Retry
        try:
            self.run_prepared(update=conflict)
        except proof.Refused as exc:
            self.fail(f"the existing empty marker must be kept: {exc}")
        self.assertEqual(self.writes, [])
        self.assertEqual(self.marker(self.vms[0]), "")
        self.assertEqual(len(self.calls), 1)

    def test_transient_read_and_write_retry_with_fresh_fingerprint(self):
        self.prepare()
        for vm in self.vms:
            self.record(vm)
        reads = []
        def read(m, timeout):
            reads.append(timeout)
            if len(reads) == 1:
                raise drain.Retry
            return self.read(m, timeout)
        def update(m, fingerprint, items, timeout):
            if fingerprint == "before":
                self.objects[m.key]["metadata"] = dict(fingerprint="new", items=[*items[:-1], dict(key="extra")])
                raise drain.Retry
            return self.update(m, fingerprint, items, timeout)
        self.run_prepared(read, update)
        self.assertEqual(reads, [15, 14, 13, 13])
        self.assertEqual(self.writes, [self.vms[0].key])
        self.assertEqual(len(self.calls), 1)

    def test_unconfirmed_operation_does_not_repeat_or_dispatch(self):
        self.prepare()
        def uncertain(*args):
            self.update(*args)
            raise TimeoutError
        with self.assertRaisesRegex(proof.Refused, "drain operation unconfirmed"):
            self.run_prepared(update=uncertain)
        self.assertEqual(self.writes, [self.vms[0].key])
        self.assertEqual(self.calls, [])
        self.assertEqual(self.nonces, [])

    def test_drain_refuses_changed_identity_or_missing_confirmation(self):
        self.prepare()
        for change, reason in ((dict(id="99"), "identity changed"),
                               (dict(zone="wrong"), "identity changed"),
                               (dict(name="wrong"), "identity changed"),
                               (dict(metadata={}), "conditional metadata"),
                               (dict(metadata=dict(fingerprint="before", items=[dict(key="x")]*2)),
                                "ambiguous metadata")):
            with self.subTest(field=list(change)), self.assertRaisesRegex(proof.Refused, reason):
                self.run_prepared(read=lambda m, timeout: {**self.read(m, timeout), **change})
        with self.assertRaisesRegex(proof.Refused, "operation identity changed"):
            self.run_prepared(update=lambda *args: "99")
        with self.assertRaisesRegex(proof.Refused, "write not confirmed"):
            self.run_prepared(update=lambda m, *args: m.vm.instance_id)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.nonces, [])
        self.assertEqual(self.calls, [])

    def test_owner_and_existing_drain_are_checked_before_writing(self):
        self.prepare()
        with self.assertRaisesRegex(proof.Refused, "invalid drain owner"):
            self.run_prepared(owner="release:")
        self.vms[0] = replace(self.vms[0], drain="earlier")
        self.objects[self.vms[0].key]["metadata"]["items"].append(dict(key=gate.DRAIN, value="earlier"))
        self.prepared = fleet(*self.vms)

        def changed(m, timeout):
            row = self.read(m, timeout)
            row["metadata"]["items"].pop()
            return row

        with self.assertRaisesRegex(proof.Refused, "existing drain changed"):
            self.run_prepared(read=changed)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.calls, [])

    def test_retries_stop_at_the_absolute_deadline(self):
        self.prepare(seconds=3)
        reads = []
        def unavailable(m, timeout):
            reads.append(timeout)
            raise drain.Retry
        with self.assertRaisesRegex(proof.Refused, "drain deadline"):
            self.run_prepared(read=unavailable)
        self.assertEqual(reads, [3, 2, 1])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.calls, [])
