"""Signed rehearsal of a complete forward rollout and donor retention."""
from dataclasses import replace
import unittest
from unittest.mock import patch

from tools import replacement_final as final
from tools import replacement_proof as proof
from tools import test_replacement_proof as fixture
from tools.test_release_possession import fleet, member


class FinalRehearsal(unittest.TestCase):
    def setUp(self):
        r = self.r = fixture.Rehearsal()
        self.addCleanup(r.doCleanups)
        r.setUp()
        self.enterContext(patch.object(final, "time", proof.time))
        self.narrowed = []
        self.actions = []
        self.epochs = frozenset(e["epoch_id"] for e in r.fixture.obj["proofs"])
        targets = tuple((m.region, "new-" + m.region) for m in r.vms)
        self.plan = final.Transition(7, 2, "a" * 40, r.fixture.digest, targets, self.epochs)
        self.initial = self.plan
        self.reserved = lambda coverage, deadline: True
        self.current = [replace(m, drain=None) for m in r.vms]

    def roll(self, *, withhold=False):
        r = self.r
        targets = dict(self.plan.targets)
        for n, step in enumerate(final.FORWARD, 1):
            regions = proof.gate.ACTIONS[step]
            group = {region: targets[region] for region in regions}
            self.current = [replace(vm, drain="release:7") if vm.region in group else vm
                            for vm in self.current]
            r.prepared = fleet(*self.current, targets={m.region: m.template for m in self.current})
            r.inventory.return_value = r.prepared
            for vm in self.current:
                held_back = withhold and n == 2 and vm.region == "us-west1"
                r.record(vm, empty=held_back, draining=int(vm.drain is not None), round_number=n)
            r.attempt(step, keep=group)
            self.actions.append(final.Completed(self.initial, r.calls[-1]))
            self.current = [member(int(m.vm.instance_id) + 4, m.region, group[m.region])
                            if m.region in group else m for m in self.current]
        self.fleet = fleet(*self.current, targets=targets)
        r.inventory.return_value = self.fleet

    def record(self, *, missing=None, empty=None, draining=None, round_number=4):
        for i, vm in enumerate(self.current):
            if i != missing:
                self.r.record(vm, empty=i == empty, draining=int(i == draining), round_number=round_number)

    def finish(self):
        self.r.tick = proof.gate.GATE_SECONDS - 5
        final.with_coverage(self.plan, self.actions, self.fleet, 0, self.reserved, self.narrowed.append)

    def refused(self):
        with self.assertRaises(proof.Refused):
            self.finish()
        self.assertEqual(self.narrowed, [])

    def release(self, *, withhold=False):
        self.roll(withhold=withhold)
        self.record()
        self.finish()

    def test_complete_handoff(self):
        self.release()
        self.assertEqual(len(self.r.calls), 3)
        self.assertEqual(len(self.narrowed), 1)
        coverage = self.narrowed[0]
        self.assertEqual(coverage.actions, tuple(self.actions))
        self.assertEqual(set(coverage.epochs), self.epochs)
        self.assertEqual({k for k, _ in coverage.answers}, self.fleet.members.keys())
        self.assertEqual(len(set(self.r.nonces)), 4)
        self.assertNotIn("card", repr(coverage))

    def test_wave_refusal_stops_rollout_and_retains_donors(self):
        self.r.tick = proof.gate.GATE_SECONDS - 5
        with self.assertRaises(proof.Refused):
            self.release(withhold=True)
        self.assertEqual(len(self.r.calls), 1)
        self.assertEqual([vm.region for vm in self.current if vm.drain is not None],
                         ["europe-west4", "us-east4"])
        self.assertEqual(self.narrowed, [])

    def test_missing_action(self):
        self.roll()
        self.record()
        self.actions.pop(1)
        self.refused()

    def test_run_attempt(self):
        self.roll()
        self.record()
        self.actions[0] = replace(self.actions[0], transition=replace(self.plan, attempt=1))
        self.refused()

    def test_wrong_template_in_record(self):
        self.roll()
        self.record()
        self.actions[0] = replace(self.actions[0], evidence=replace(self.actions[0].evidence,
                                                                 kept_templates=()))
        self.refused()

    def test_duplicate_gate_nonce(self):
        self.roll()
        self.record()
        self.actions[1] = replace(self.actions[1], evidence=replace(
            self.actions[1].evidence, nonce_sha256=self.actions[0].evidence.nonce_sha256))
        self.refused()

    def test_repeated_final_nonce(self):
        self.roll()
        self.record(round_number=3)
        self.r.nonces.pop()
        self.refused()

    def test_initial_epoch_missing(self):
        self.plan = self.initial = replace(self.plan, initial_epochs=self.epochs | {"aa" * 16})
        self.roll()
        self.record()
        self.refused()

    def test_epoch_only_seen_in_wave(self):
        self.roll()
        self.record()
        wave = self.actions[1].evidence
        extra = ("cc" * 16, wave.holders[0][1])
        self.actions[1] = replace(self.actions[1], evidence=replace(wave, holders=(*wave.holders, extra)))
        self.refused()

    def test_wrong_incoming_image(self):
        self.plan = self.initial = replace(self.plan, incoming="sha256:" + "0" * 64)
        self.roll()
        self.record()
        self.refused()

    def test_unsettled_group(self):
        self.roll()
        self.record()
        self.fleet.stable["us-west1"] = False
        self.refused()

    def test_unsettled_member(self):
        self.roll()
        self.record()
        m = self.current[1]
        self.fleet.members[m.key] = replace(m, drain="")
        self.refused()

    def test_signed_drain(self):
        self.roll()
        self.record(draining=2)
        self.refused()

    def test_missing_response(self):
        self.roll()
        self.record(missing=0)
        self.refused()

    def test_one_member_lost_epoch(self):
        self.roll()
        self.record(empty=3)
        self.refused()

    def test_lost_reservation(self):
        self.roll()
        self.record()
        self.reserved = lambda *_: False
        self.refused()

    def test_membership_change_at_dispatch(self):
        self.roll()
        self.record()

        def change(*_):
            self.r.inventory.return_value = fleet(*self.current[1:])
            return True

        self.reserved = change
        self.refused()

    def two_rounds(self, *, spread):
        r = self.r
        proofs = r.fixture.obj["proofs"]
        extra = proofs.pop()
        self.plan = self.initial = replace(self.plan, initial_epochs=self.epochs - {extra["epoch_id"]})
        self.roll()
        for i, vm in enumerate(self.current):
            if not i:
                proofs.append(extra)
            r.record(vm, draining=int(i == 0), round_number=4)
            if not i:
                proofs.pop()
        if spread:
            proofs.append(extra)
        self.record(round_number=5)
        r.tick = proof.gate.GATE_SECONDS - 10
        final.with_coverage(self.plan, self.actions, self.fleet, 0, self.reserved, self.narrowed.append)

    def test_epoch_on_draining_member_cannot_be_forgotten(self):
        with self.assertRaises(proof.Refused):
            self.two_rounds(spread=False)
        self.assertEqual(len(self.r.nonces), 5)
        self.assertEqual(self.narrowed, [])

    def test_epoch_on_draining_member_spreads(self):
        self.two_rounds(spread=True)
        self.assertEqual(len(self.r.nonces), 5)
        self.assertEqual(len(self.narrowed), 1)
        self.assertEqual(set(self.narrowed[0].epochs), self.epochs)
