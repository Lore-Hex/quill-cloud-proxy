"""One signed round from observed metadata to a synchronous fake setter."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools import release_possession as gate
from tools import replacement_action as action
from tools import replacement_admission as admission
from tools import replacement_drain as drain
from tools import replacement_final as final
from tools import replacement_journal as journal
from tools import replacement_metadata as metadata
from tools import replacement_proof as proof
from tools import test_replacement_admission as signed
from tools import test_replacement_metadata as fake
from tools.test_release_possession import member


class Unified(unittest.TestCase):
    def setUp(self):
        self.f = signed.RequiredList()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        clock = admission.time
        clock.time_ns = lambda: self.f.wall * 10**9
        clock.sleep = lambda _: self.fail("unexpected retry")
        for module in (action, journal, metadata, drain, final, gate, gate.release):
            self.enterContext(patch.object(module, "time", clock))
        old = self.enterContext(patch.object(proof, "with_proof", side_effect=AssertionError("second proof")))
        self.addCleanup(old.assert_not_called)
        self.f.inventory.side_effect = self.inventory
        self.author = Ed25519PrivateKey.generate()
        self.sent, self.pinned, self.calls, self.history, self.narrowed = [], [], [], [], []
        self.mode = ""
        self.setup_action(final.FORWARD[1])

    def setup_action(self, name, *, replacing=(), current=None):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.events = self.root / "action/events"
        f = self.f
        f.bind(name, replacing)
        if current is not None:
            f.before.targets.update(current)
        scope = f.plan.action
        regions = gate.ACTIONS.get(name, (name.removeprefix("recovery:"),))
        destination = f.targets if name in final.FORWARD else f.names
        keep = {r: destination[r] for r in regions}
        self.plan = replace(f.plan, action=journal.Action.bind(
            scope.run, scope.attempt, scope.source, scope.reservation_sha256,
            len(self.calls) + 1, name, f.before, keep, replacing))
        self.original = deepcopy(f.before)
        self.live = deepcopy(f.before)
        self.routes = {metadata._instance(m): m for m in f.vms}
        self.after_pin = False
        self.abort = False
        self.queries = 0
        self.checked = False

    def inventory(self, *, strict):
        self.assertIs(strict, True)
        self.queries += 1
        if self.after_pin and self.mode == "late abort":
            self.abort = True
        return deepcopy(self.live)

    def request(self, method, path, body, seconds, limit):
        name, _, request = path.partition("/setMetadata?requestId=")
        vm = self.routes[name.split("?")[0]]
        marker = self.live.members[vm.key].drain
        items = [fake.ATTR, fake.EMPTY]
        if marker is not None:
            items.append({"key": gate.DRAIN, "value": marker})
        zone = metadata._zone(vm)
        if method == "GET":
            return fake.response(200, dict(name=vm.vm.name, id=vm.vm.instance_id, zone=fake.ORIGIN + zone,
                                           metadata=dict(items=items, fingerprint="YWJj" if marker is None else "ZGVm")))
        self.sent.append(vm.key)
        self.assertEqual(method, "POST")
        self.assertIn(request.encode(), self.events.read_bytes())
        self.assertEqual(json.loads(body), dict(fingerprint="YWJj", items=items + [fake.MARK]))
        self.live.members[vm.key] = replace(vm, drain=fake.OWNER)
        if self.mode == "lost metadata":
            raise TimeoutError("private")
        return fake.response(200, fake.operation(zone, vm.vm.name, vm.vm.instance_id, request))

    def reserved(self, deadline):
        self.f.reserved(deadline)
        if self.mode == "early abort" or (self.mode == "changed plan" and self.after_pin):
            return replace(self.plan, replacing=frozenset({signed.WEST}))
        return self.plan

    def fenced(self, attempt, seconds):
        if self.mode == "abort pending" and attempt.request_id.encode() in self.events.read_bytes():
            self.abort = True
        return self.mode != "no hold"

    def active(self, plan, deadline):
        if self.mode == "last clock" and self.after_pin:
            def last_wall():
                self.f.tick = deadline
                return self.f.wall
            admission.time.time = last_wall
        return not self.abort

    def retain(self, decision, digest, prefix, deadline):
        raw = self.events.read_bytes()
        self.assertEqual(json.loads(raw.splitlines()[-1]), ["proved", digest])
        self.assertEqual(prefix, sha256(raw).hexdigest())
        self.assertEqual(digest, action._digest(decision))
        self.pinned.append((decision, digest, raw, self.author.sign(journal.DOMAIN + raw)))
        self.after_pin = True
        if self.mode == "corrupt":
            self.events.write_bytes(raw.replace(b"proved", b"change"))
        if self.mode == "drift":
            self.live.members.pop(next(iter(self.live.members)))
        if self.mode == "late journal":
            self.f.tick = gate.GATE_SECONDS
        if self.mode == "expired":
            self.f.wall = decision.expires_at
        if self.mode == "clock reversal":
            self.f.wall -= 1
        return "0"*64 if self.mode == "wrong pin" else prefix

    def dispatch(self, decision, preflight):
        preflight()
        self.calls.append(decision)
        self.assertIs(threading.current_thread(), threading.main_thread())
        self.assertIs(self.pinned[-1][0], decision)
        self.assertEqual(self.pinned[-1][2], self.events.read_bytes())
        self.checked = True
        if self.mode == "lost submit":
            raise TimeoutError("private")
        if self.mode == "lost journal":
            self.events.unlink()
        if self.mode == "late submit":
            self.f.tick = decision.deadline
        return 1 if self.mode == "invalid ack" else True

    def attempt(self):
        return action.rehearse(self.root, self.plan, self.original, 0, request=self.request,
                                fenced=self.fenced, read_reserved=self.reserved, active=self.active,
                                retain=self.retain, dispatch=self.dispatch)

    def refused(self):
        n = len(self.calls)
        with self.assertRaisesRegex(proof.Refused, "^reserved action refused$"):
            try:
                self.attempt()
            finally:
                self.assertEqual(len(self.calls), n)
        self.no_narrowing()

    def no_narrowing(self):
        with self.assertRaisesRegex(proof.Refused, "incomplete replacement history"):
            final.with_coverage(self.plan.transition, self.history, self.live, 0,
                                lambda *_: True, self.narrowed.append)
        self.assertEqual(self.narrowed, [])

    def audit(self, receipt):
        raw = self.events.read_bytes()
        sig = self.author.sign(journal.DOMAIN + raw)
        return action.verify_submission(self.plan, receipt.decision, raw, sig,
                                        self.author.public_key(), receipt.audit_sha256)

    def test_wave_uses_one_signed_round(self):
        result = self.attempt()
        self.assertTrue(self.checked)
        self.assertEqual(self.calls, [result.decision])
        self.assertTrue(self.audit(result))
        self.assertEqual(self.queries, 4)
        self.assertEqual(self.f.challenges, [f"{1:064x}"])
        self.assertEqual(self.f.verify.call_count, 4)
        self.assertEqual(self.f.reservations, [(240, 0), (240, 0), (240, 2), (240, 4), (240, 4)])
        decision, digest, raw, sig = self.pinned[0]
        self.author.public_key().verify(sig, journal.DOMAIN + raw)
        self.assertEqual(self.events.read_bytes(), raw + journal._line(
            ["submitted", digest, sha256(raw).hexdigest()]))
        self.assertEqual(raw.count(b'"seen"'), 2)
        self.assertNotIn(signed.INCOMING.encode(), raw)
        self.assertNotIn(signed.INCOMING, repr(result))
        evidence = decision.evidence
        self.assertEqual(set(evidence.outgoing), set(self.sent))
        self.assertEqual(len(self.sent), 2)
        self.assertEqual({k: d for k, d, _ in evidence.proofs}, self.f.images)
        self.assertEqual(evidence.custody_list_sha256, sha256(self.f.raw).hexdigest())
        self.assertEqual({e for e, _ in evidence.holders}, {p["epoch_id"] for p in self.f.fixture.obj["proofs"]})
        self.assertEqual(len(evidence.holders), 3)
        for _, holders in evidence.holders:
            self.assertEqual(set(holders), self.f.images.keys() - set(self.sent))
        self.no_narrowing()

    def test_existing_marker(self):
        self.f.vms[1] = replace(self.f.vms[1], drain="")
        self.setup_action(final.FORWARD[1])
        self.assertTrue(self.audit(self.attempt()))
        self.assertEqual(self.sent, [self.f.vms[2].key])
        self.assertEqual(self.live.members[self.f.vms[1].key].drain, "")
        self.assertIn(b'"kept"', self.events.read_bytes())

    def test_one_holder_stops_both_peers(self):
        self.f.record(self.f.vms[-1], empty=True)
        self.refused()
        self.assertEqual(self.pinned, [])
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.events.read_bytes().count(b'"seen"'), 2)
        self.assertTrue(all(self.live.members[key].drain == fake.OWNER for key in self.sent))

    def test_concurrent_peer_is_not_outside(self):
        self.setup_action(final.FORWARD[1], replacing={signed.WEST})
        self.refused()

    def test_missing_nonessential_donor(self):
        self.setup_action(signed.CENTRAL)
        del self.f.proofs[self.f.vms[-1].vm.ip, f"{1:064x}"]
        self.refused()

    def test_proof_image_does_not_match_resolution(self):
        self.f.record(self.f.vms[-1], image=signed.INCOMING)
        self.refused()

    def test_unapplied_drain(self):
        self.f.record(self.f.vms[1], draining=0)
        self.refused()

    def test_host_change_before_pin(self):
        host = gate.release.TRUST_HOSTS[1]
        self.f.pairs[host, 2] = self.f.signed(self.f.list_bytes(issued=-1))
        self.refused()
        self.assertEqual(len(self.f.challenges), 1)

    def test_restoration_missing(self):
        self.f.both(self.f.list_bytes(images=[self.f.fixture.digest, signed.INCOMING, signed.THIRD]))
        self.refused()

    def test_incoming_missing(self):
        self.f.both(self.f.list_bytes(images=[self.f.fixture.digest, signed.RESTORE, signed.THIRD]))
        self.refused()

    def later(self, number, regions):
        # Simulate independently confirmed settlement. A receipt alone never
        # establishes that the outgoing members have disappeared.
        f = self.f
        live = []
        current = dict(self.live.targets)
        for m in self.live.members.values():
            if m.region in regions:
                current[m.region] = f.targets[m.region]
                m = member(int(m.vm.instance_id) + 10, m.region, current[m.region])
                f.images[m.key] = signed.INCOMING
            f.record(m, number=number, draining=0 if m.template == f.targets[m.region] else 1)
            live.append(m)
        f.vms = live
        for host in gate.release.TRUST_HOSTS:
            for offset in (1, 2):
                f.pairs[host, f.reads[host] + offset] = f.signed(f.raw)
        return current

    def test_recovery_needs_a_separate_round(self):
        first = self.attempt()
        region, peer = gate.ACTIONS[final.FORWARD[1]]
        current = self.later(2, (region,))
        self.setup_action("recovery:" + region, replacing={peer}, current=current)
        vm = next(m for m in self.f.vms if m.region == region)
        self.f.record(vm, number=2)
        second = self.attempt()
        self.assertNotEqual(first.decision.evidence.nonce_sha256, second.decision.evidence.nonce_sha256)
        self.assertEqual(second.decision.evidence.kept_templates, ((region, self.f.names[region]),))
        self.assertEqual(second.decision.evidence.outgoing, (vm.key,))
        self.assertEqual(len(self.f.challenges), 2)
        self.assertEqual(len(self.calls), 2)
        self.assertTrue(self.audit(second))
        self.no_narrowing()

    def test_recovery_cannot_reuse_prior_proof(self):
        self.attempt()
        region, peer = gate.ACTIONS[final.FORWARD[1]]
        current = self.later(2, (region,))
        self.setup_action("recovery:" + region, replacing={peer}, current=current)
        vm = next(m for m in self.f.vms if m.region == region)
        self.f.record(vm, number=2)
        other = self.f.vms[0]
        self.f.proofs[other.vm.ip, f"{2:064x}"] = self.f.proofs[other.vm.ip, f"{1:064x}"]
        self.refused()
        self.assertEqual(len(self.calls), 1)

    def test_coverage_after_three_completed_actions(self):
        current = {}
        for number, step in enumerate(final.FORWARD, 1):
            self.setup_action(step, current=current)
            result = self.attempt()
            self.assertTrue(self.audit(result))
            current = self.later(number+1, gate.ACTIONS[step])
            self.history.append(final.Completed(result.decision.reserved.transition, result.decision.evidence))
        self.live = signed.fleet(*self.f.vms, targets=current)
        final.with_coverage(self.plan.transition, self.history, self.live, 0, lambda *_: True, self.narrowed.append)
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(len(self.narrowed), 1)
        self.assertEqual(len(self.narrowed[0].epochs), 3)
        self.assertEqual(len(set(self.f.challenges)), 4)

    def test_early_abort(self):
        self.mode = "early abort"
        self.refused()
        self.assertFalse(self.events.exists())
        self.assertFalse(self.sent)

    def test_fence_required(self):
        self.mode = "no hold"
        self.refused()
        self.assertFalse(self.sent)

    def test_abort_after_pending(self):
        self.setup_action(signed.CENTRAL)
        self.mode = "abort pending"
        self.refused()
        self.assertIn(b'"pending"', self.events.read_bytes())
        self.assertFalse(self.sent)

    def restart(self):
        # Supply a current plan and proofs. The slot alone must still
        # prevent reuse, even after loss of the events file.
        root = self.root
        self.f.vms = list(self.live.members.values())
        self.setup_action(self.plan.action.name)
        self.root = root
        self.events = root / "action/events"
        self.mode = ""
        if self.f.challenges:
            self.f.record_all(number=2)
            for host in gate.release.TRUST_HOSTS:
                for n in (3, 4):
                    self.f.pairs[host, n] = self.f.signed(self.f.raw)
        count = len(self.f.challenges)
        self.refused()
        self.assertEqual(len(self.f.challenges), count)

    def test_lost_metadata_does_not_restart(self):
        self.setup_action(signed.CENTRAL)
        self.mode = "lost metadata"
        self.refused()
        self.assertIn(b'"pending"', self.events.read_bytes())
        self.assertEqual(self.live.members[self.sent[0]].drain, fake.OWNER)
        self.assertFalse(self.f.challenges)
        self.restart()
        self.assertEqual(len(self.sent), 1)

    def test_wrong_pin(self):
        self.mode = "wrong pin"
        self.refused()

    def test_changed_reservation_after_pin(self):
        self.mode = "changed plan"
        self.refused()

    def test_corruption_after_pin(self):
        self.mode = "corrupt"
        self.refused()

    def test_inventory_after_pin(self):
        self.mode = "drift"
        self.refused()

    def test_abort_during_final_inventory(self):
        self.mode = "late abort"
        self.refused()

    def test_expiry_during_durable_write(self):
        self.f.tick = gate.GATE_SECONDS - 1
        self.mode = "late journal"
        self.refused()

    def test_last_clock(self):
        self.mode = "last clock"
        self.refused()

    def test_list_expired(self):
        self.mode = "expired"
        self.refused()

    def test_wall_clock_reversal(self):
        self.mode = "clock reversal"
        self.refused()

    def uncertain(self, mode):
        self.mode = mode
        with self.assertRaisesRegex(action.Uncertain, "^replacement submission unconfirmed$"):
            self.attempt()
        self.assertTrue(self.checked)
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(all(self.live.members[k].drain == fake.OWNER for k in self.sent))
        self.no_narrowing()
        self.restart()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(len(self.sent), 2)

    def test_lost_submit(self):
        self.uncertain("lost submit")
        self.assertNotIn(b'"submitted"', self.events.read_bytes())

    def test_wrong_ack_type(self):
        self.uncertain("invalid ack")

    def test_lost_journal_after_submission(self):
        self.uncertain("lost journal")

    def test_late_submit(self):
        self.uncertain("late submit")

    def test_signed_journal_requires_the_mapped_evidence(self):
        r = self.attempt()
        d = r.decision
        p = d.reserved
        for changed in (
            replace(d, evidence=replace(d.evidence, proofs=d.evidence.proofs[:-1])),
            replace(d, evidence=replace(d.evidence, custody_list_sha256="a"*64)),
            replace(d, evidence=replace(d.evidence, holders=())),
            replace(d, issued_at=d.issued_at+1), replace(d, expires_at=d.expires_at+1),
            replace(d, deadline=d.deadline+1),
        ):
            self.assertFalse(self.audit(replace(r, decision=changed)))
        self.assertFalse(self.audit(replace(r, audit_sha256="0"*64)))
        for plan in (replace(p, transition=replace(p.transition, incoming=signed.THIRD)),
                     replace(p, transition=replace(p.transition, initial_epochs=frozenset({"1"*32}))),
                     replace(p, restoration=p.restoration[:-1]), replace(p, extra_templates=()),
                     replace(p, replacing=frozenset({signed.WEST}))):
            self.plan = plan
            self.assertFalse(self.audit(r))
            self.assertFalse(self.audit(replace(r, decision=replace(d, reserved=plan))))

    def test_wall_between_reservation_and_proof(self):
        def read(deadline):
            plan = original(deadline)
            if len(self.f.reservations) == 2:
                self.f.wall += 2
            return plan

        def inventory(*, strict):
            fleet = self.inventory(strict=strict)
            if self.queries == 2:
                self.f.wall -= 1
            return fleet

        self.f.inventory.side_effect = inventory
        original = self.reserved
        self.reserved = read
        self.refused()
        self.assertFalse(self.f.challenges)

    def test_wall_across_admission_handoff(self):
        # Both readings are later than the proof start. Only the shared
        # floor observes that the handoff moved backwards.
        original, admit = self.reserved, admission._admit

        def read(deadline):
            plan = original(deadline)
            if len(self.f.reservations) == 4:
                self.f.wall += 2
            return plan

        def pause(*args):
            result = admit(*args)
            self.f.wall -= 1
            return result

        self.reserved = read
        with patch.object(admission, "_admit", pause):
            self.refused()
        self.assertEqual(len(self.f.reservations), 4)
        self.assertNotIn(b'"proved"', self.events.read_bytes())
        self.assertFalse(self.pinned)

    def test_wall_in_final_reservation(self):
        retain, read = self.retain, self.reserved

        def pin(*args):
            value = retain(*args)
            self.f.wall += 2
            return value

        def changed(deadline):
            if self.after_pin:
                self.f.wall -= 1
            return read(deadline)

        self.retain, self.reserved = pin, changed
        self.refused()
        self.assertEqual(len(self.f.reservations), 5)
        self.assertEqual(self.queries, 3)

    def test_wall_in_final_inventory(self):
        read = self.reserved

        def changed(deadline):
            if self.after_pin:
                self.f.wall += 2
            return read(deadline)

        def inventory(*, strict):
            if self.after_pin:
                self.f.wall -= 1
            return self.inventory(strict=strict)

        self.reserved = changed
        self.f.inventory.side_effect = inventory
        self.refused()
        self.assertEqual(self.queries, 4)

    def shifted_journal(self, kind):
        send = journal._Journal._send
        shifted = False

        def pair(log, event, deadline):
            nonlocal shifted
            answer = send(log, event, deadline)
            if event and event[0] == kind:
                self.f.wall += 2
                shifted = True
            elif shifted and event is None:
                self.f.wall -= 1
                shifted = False
            return answer

        return patch.object(journal._Journal, "_send", pair)

    def test_wall_at_proved_prefix(self):
        with self.shifted_journal("proved"):
            self.refused()
        self.assertIn(b'"proved"', self.events.read_bytes())
        self.assertFalse(self.pinned)

    def test_wall_at_terminal_receipt(self):
        with self.shifted_journal("submitted"):
            self.uncertain("")
        self.assertIn(b'"submitted"', self.events.read_bytes())

    def test_expired_at_acknowledgment(self):
        send = self.dispatch

        def expired(decision, preflight):
            answer = send(decision, preflight)
            self.f.wall = decision.expires_at
            return answer

        self.dispatch = expired
        self.uncertain("")
        self.assertNotIn(b'"submitted"', self.events.read_bytes())

    def at_setter(self, callback):
        self.dispatch = callback
        with self.assertRaisesRegex(action.Uncertain, "^replacement submission unconfirmed$"):
            self.attempt()
        self.assertFalse(self.calls)
        self.assertEqual(len(self.pinned), 1)
        self.assertNotIn(b'"submitted"', self.events.read_bytes())
        self.no_narrowing()

    def delayed_setter(self, change):
        send = self.dispatch

        def delayed(decision, preflight):
            change(decision)
            return send(decision, preflight)

        self.at_setter(delayed)

    def test_preflight_expiry(self):
        self.delayed_setter(lambda d: setattr(self.f, "wall", d.expires_at))

    def test_preflight_reversal(self):
        self.delayed_setter(lambda _: setattr(self.f, "wall", self.f.wall - 1))

    def test_preflight_elapsed(self):
        self.delayed_setter(lambda d: setattr(self.f, "tick", d.deadline))

    def test_preflight_abort(self):
        self.delayed_setter(lambda _: setattr(self, "abort", True))

    def test_preflight_missing(self):
        self.at_setter(lambda *_: True)

    def test_preflight_repeated(self):
        caught = []

        def repeated(_, preflight):
            preflight()
            try:
                preflight()
            except proof.Refused:
                caught.append(True)
            return True

        self.at_setter(repeated)
        self.assertEqual(caught, [True])

    def test_preflight_failure_consumes_call(self):
        caught = []

        def retry(_, preflight):
            for self.abort in (True, False):
                try:
                    preflight()
                except proof.Refused:
                    caught.append(True)
            return True

        self.at_setter(retry)
        self.assertEqual(caught, [True, True])

    def test_preflight_wrong_thread(self):
        caught = []

        def off_thread(_, preflight):
            def worker():
                try:
                    preflight()
                except proof.Refused:
                    caught.append(True)

            thread = threading.Thread(target=worker)
            thread.start()
            thread.join()
            return True

        self.at_setter(off_thread)
        self.assertEqual(caught, [True])

    def test_preflight_closed_after_exception(self):
        saved = []

        def lost(_, preflight):
            saved.append(preflight)
            raise TimeoutError

        self.at_setter(lost)
        with self.assertRaises(proof.Refused):
            saved[0]()
