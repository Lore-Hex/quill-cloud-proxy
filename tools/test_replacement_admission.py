"""Signed offline rounds for a single reserved replacement."""
import base64
from dataclasses import replace
from hashlib import sha256
import json
import subprocess
import types
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools import release_custody as release
from tools import release_possession as gate
from tools import replacement_admission as admission
from tools import replacement_final as final
from tools import replacement_journal as journal
from tools import replacement_proof as proof
from tools import test_sealing_key_check as fixtures
from tools import test_sealing_key_proof as vectors
from tools.test_release_possession import member, fleet


INCOMING, RESTORE, THIRD = ("sha256:" + c * 64 for c in "456")
PREFIX = "https://www.googleapis.com/compute/v1/projects/" + release.PROJECT + "/global/instanceTemplates/"
CENTRAL = release.CENTRAL_STEP
WEST = "us-west1"


class RequiredList(unittest.TestCase):
    def setUp(self):
        f = self.fixture = vectors.PossessionTests()
        f.setUp()
        self.wall, self.tick = f.now, 1
        self.calls, self.reservations, self.challenges = [], [], []
        self.names = {r: PREFIX + "prior-" + r for r in gate.REGIONS}
        self.targets = {r: PREFIX + "next-" + r for r in gate.REGIONS}
        self.vms = [member(i, r, PREFIX + "third" if r == WEST else self.names[r])
                    for i, r in enumerate(gate.REGIONS, 1)]
        self.images = {vm.key: THIRD if vm.region == WEST else f.digest for vm in self.vms}
        self.inventory = self.enterContext(patch.object(gate, "inventory"))
        self.bind()
        self.raw = self.list_bytes()
        self.pairs = {(host, n): self.signed(self.raw) for host in release.TRUST_HOSTS for n in (1, 2)}
        self.reads = {h: 0 for h in release.TRUST_HOSTS}
        self.proofs, self.documents = {}, {}
        self.record_all()
        clock = types.SimpleNamespace(time=lambda: self.wall, monotonic=lambda: self.tick)
        self.enterContext(patch.object(admission, "time", clock))
        self.enterContext(patch.object(proof, "time", clock))
        self.enterContext(patch.object(gate.time, "time", side_effect=clock.time))
        self.enterContext(patch.object(admission.secrets, "token_hex", side_effect=self.challenge))
        self.enterContext(patch.object(gate, "cloud", side_effect=AssertionError("unexpected cloud operation")))
        self.enterContext(patch.object(subprocess, "run", side_effect=AssertionError("unexpected command")))
        self.enterContext(patch.object(release, "fetch", side_effect=self.fetch))
        self.enterContext(patch.object(release, "SharedKeys", return_value=f.keys))
        self.enterContext(patch.object(gate.check, "fetch_sealing_key",
                                       side_effect=lambda ip, _: gate.check.FetchResponse(200, self.documents[ip])))
        self.enterContext(patch.object(gate.check, "fetch_possession", side_effect=self.answer))
        # Use the real bounded pair reader, list parser and log-time rules.
        # Only the external certificate and signature tools are substituted.
        self.verify = self.enterContext(patch.object(gate.check, "_verify_custody_list_signature",
                                                     side_effect=self.verify_pair))

    signer = Ed25519PrivateKey.from_private_bytes(bytes(range(64, 96)))

    def bind(self, step=CENTRAL, replacing=()):
        name = step.removeprefix("recovery:")
        regions = gate.ACTIONS.get(step, (name,))
        restore = step not in final.FORWARD
        keep = {r: (self.names if restore else self.targets)[r] for r in regions}
        current = dict(self.names)
        if restore:
            current.update({r: self.targets[r] for r in regions})
        self.before = fleet(*self.vms, targets=current)
        scope = journal.Action.bind(42, 1, "a"*40, "b"*64, 2, step, self.before, keep, replacing)
        transition = final.Transition(42, 1, "a"*40, INCOMING, tuple(self.targets.items()), frozenset())
        previous = tuple((r, t, RESTORE if r == WEST else self.fixture.digest) for r, t in self.names.items())
        extras = ((PREFIX + "third", THIRD),) if any(m.template == PREFIX + "third" for m in self.vms) else ()
        self.plan = admission.Reserved(scope, transition, previous, extras, frozenset(replacing))
        selected = gate.cohort(self.before, regions, keep)
        self.prepared = fleet(*(replace(m, drain="release:42") if m.key in selected and m.drain is None else m
                                for m in self.vms), targets=current)
        self.inventory.return_value = self.prepared

    def list_bytes(self, *, images=None, issued=-30, expires=7200):
        digests = [self.fixture.digest, INCOMING, RESTORE, THIRD] if images is None else images
        return fixtures._make_custody_list_bytes(digests=sorted(digests),
                                                issued_at=self.wall+issued, expires_at=self.wall+expires)

    def signed(self, raw):
        signature = base64.b64encode(self.signer.sign(raw)).decode()
        bundle = dict(mediaType=gate.check.SIGSTORE_BUNDLE_MEDIA_TYPE, messageSignature=dict(signature=signature),
                      verificationMaterial=dict(tlogEntries=[dict(integratedTime=str(self.wall))]))
        return raw, json.dumps(bundle).encode()

    def verify_pair(self, bundle, payload, *, bundle_bytes, **kwargs):
        self.assertEqual(bundle.read_bytes(), bundle_bytes)
        signature = json.loads(bundle_bytes)["messageSignature"]["signature"]
        self.signer.public_key().verify(base64.b64decode(signature, validate=True), payload.read_bytes())

    def fetch(self, url, limit):
        host, path = url.split("/gcp/")
        self.assertIn(host, release.TRUST_HOSTS)
        self.assertRegex(path, r"^custody-accepted\.json(?:\.bundle)?\?release=[0-9]+$")
        bundle = ".bundle?" in path
        if not bundle:
            self.reads[host] += 1
        raw = self.pairs[host, self.reads[host]][int(bundle)]
        self.assertLessEqual(len(raw), limit)
        return raw

    def challenge(self, n):
        self.assertEqual(n, 32)
        self.challenges.append(f"{len(self.challenges)+1:064x}")
        return self.challenges[-1]

    def record(self, vm, *, draining=1, empty=False, number=1, identity=None, image=None):
        f = self.fixture
        f.nonce = f.obj["nonce"] = f"{number:064x}"
        f.obj["card"]["boot_id"] = f"{int(vm.vm.instance_id):032x}"
        f.obj["draining"] = draining
        fields = dict(zone=vm.vm.zone, instance_id=identity or vm.vm.instance_id,
                      image_digest=image or self.images[vm.key])
        with patch.object(f, "verify_doc", wraps=f.verify_doc) as verify:
            raw, _ = f.signed_answer(f.now, empty=empty, **fields)
        self.proofs[vm.vm.ip, f.nonce] = raw
        if not empty:
            document = base64.b64decode(json.loads(verify.call_args.args[0])["document"])
            self.documents[vm.vm.ip] = f.envelope_for(document, **fields)

    def record_all(self, number=1):
        for vm in self.vms:
            self.record(vm, number=number)

    def answer(self, ip, host, nonce):
        self.assertEqual(host, release.HOST)
        return gate.check.FetchResponse(200, self.proofs[ip, nonce])

    def reserved(self, deadline):
        self.reservations.append((deadline, sum(self.reads.values())))
        return self.plan

    def attempt(self):
        return admission.with_admission(self.plan, self.before, 0, read_reserved=self.reserved,
                                        dispatch=self.calls.append)

    def refused(self):
        with self.assertRaisesRegex(proof.Refused, "^custody admission refused$"):
            self.attempt()
        self.assertEqual(self.calls, [])

    def test_reserved_forward_and_reissue(self):
        self.record(self.vms[-1], empty=True)
        self.attempt()
        decision, = self.calls
        self.assertEqual(decision.reserved, self.plan)
        self.assertEqual(decision.evidence.custody_list_sha256, sha256(self.raw).hexdigest())
        self.assertEqual(decision.evidence.kept_templates, (("us-central1", self.targets["us-central1"]),))
        self.assertEqual(dict((k, d) for k, d, _ in decision.evidence.proofs), self.images)
        self.assertEqual(decision.evidence.outgoing, (self.vms[0].key,))
        self.assertEqual(self.reservations, [(240, 0), (240, 2), (240, 4)])
        self.assertEqual(self.verify.call_count, 4)
        self.assertEqual(self.inventory.call_count, 2)
        self.assertTrue(all(call.kwargs == {"strict": True} for call in self.inventory.call_args_list))
        self.assertNotIn(self.fixture.digest, repr(decision))

        self.bind(release.ROLLOUT_STEPS[1])
        self.record_all(number=2)
        newer = self.list_bytes(issued=-10)
        for h in release.TRUST_HOSTS:
            for n in (3, 4):
                self.pairs[h, n] = self.signed(newer)
        self.attempt()
        self.assertEqual(self.calls[1].evidence.custody_list_sha256, sha256(newer).hexdigest())
        self.assertEqual(len(self.calls[1].evidence.outgoing), 2)
        self.assertNotEqual(self.calls[0].evidence.nonce_sha256, self.calls[1].evidence.nonce_sha256)
        self.assertEqual(self.verify.call_count, 8)

    def test_recovery(self):
        self.bind("recovery:" + WEST)
        self.attempt()
        self.assertEqual(self.calls[0].evidence.kept_templates, ((WEST, self.names[WEST]),))

    def both(self, raw):
        self.pairs = {key: self.signed(raw) for key in self.pairs}

    def test_incoming_missing(self):
        self.both(self.list_bytes(images=[self.fixture.digest, RESTORE, THIRD]))
        self.refused()

    def test_restoration_missing_before_forward(self):
        self.both(self.list_bytes(images=[self.fixture.digest, INCOMING, THIRD]))
        self.refused()

    def test_restoration_missing_on_recovery(self):
        self.bind("recovery:" + WEST)
        self.both(self.list_bytes(images=[self.fixture.digest, INCOMING, THIRD]))
        self.refused()

    def test_image_of_an_uncredited_peer_missing(self):
        self.record(self.vms[-1], empty=True)
        self.both(self.list_bytes(images=[self.fixture.digest, INCOMING, RESTORE]))
        self.refused()

    def test_host_disagreement_after_proof(self):
        self.pairs[release.TRUST_HOSTS[1], 2] = self.signed(self.list_bytes(issued=-10))
        self.refused()

    def test_reissue_during_one_round(self):
        for host in release.TRUST_HOSTS:
            self.pairs[host, 2] = self.signed(self.list_bytes(issued=-10))
        self.refused()

    def test_list_signature_required_on_second_host(self):
        # A different, individually signed payload does not sign this one.
        _, other = self.signed(self.list_bytes(issued=-10))
        self.pairs[release.TRUST_HOSTS[1], 2] = self.raw, other
        self.refused()

    def test_missing_host_on_second_read(self):
        del self.pairs[release.TRUST_HOSTS[1], 2]
        self.refused()

    def test_missing_peer_even_with_two_survivors(self):
        del self.proofs[self.vms[-1].vm.ip, f"{1:064x}"]
        self.refused()

    def test_wrong_vm_on_uncredited_peer(self):
        self.record(self.vms[-1], identity="999", empty=True)
        self.refused()

    def test_bad_answer_signature(self):
        key = self.vms[-1].vm.ip, f"{1:064x}"
        obj = json.loads(self.proofs[key])
        obj["sig"] = base64.b64encode(bytes(64)).decode()
        self.proofs[key] = json.dumps(obj).encode()
        self.refused()

    def test_old_challenge(self):
        self.record(self.vms[-1], number=2)
        self.proofs[self.vms[-1].vm.ip, f"{1:064x}"] = self.proofs[self.vms[-1].vm.ip, f"{2:064x}"]
        self.refused()

    def test_template_digest_changed_despite_admission(self):
        self.record(self.vms[1], image=INCOMING)
        self.refused()

    def test_unapplied_drain(self):
        self.record(self.vms[0], draining=0)
        self.refused()

    def test_outside_credit_excludes_concurrent_work(self):
        self.bind(release.ROLLOUT_STEPS[1], replacing={WEST})
        self.refused()

    def test_outside_credit_excludes_unstable_group(self):
        self.before.stable[WEST] = self.prepared.stable[WEST] = False
        self.record(self.vms[2], empty=True)
        self.refused()

    def test_outside_credit_excludes_changing_group(self):
        changing = replace(member(8, WEST, PREFIX + "third"), action="RECREATING")
        self.vms.append(changing)
        self.images[changing.key] = THIRD
        self.record(changing)
        self.bind()
        self.record(self.vms[2], empty=True)
        self.refused()

    def test_missing_third_template(self):
        self.plan = replace(self.plan, extra_templates=())
        self.refused()
        self.assertEqual(self.challenges, [])

    def test_unexpected_extra_template(self):
        extras = self.plan.extra_templates + ((PREFIX + "unrelated", THIRD),)
        self.plan = replace(self.plan, extra_templates=extras)
        self.refused()

    def test_conflicting_extra_template(self):
        extras = ((PREFIX + "third", INCOMING), (PREFIX + "third", THIRD))
        self.plan = replace(self.plan, extra_templates=extras)
        self.refused()

    def test_changed_extra_resolution(self):
        def changed(deadline):
            if sum(self.reads.values()) < 4:
                return self.plan
            return replace(self.plan, extra_templates=((PREFIX + "third", INCOMING),))
        self.reserved = changed
        self.refused()

    def test_proof_disagrees_with_extra_resolution(self):
        self.record(self.vms[-1], image=INCOMING)
        self.refused()

    def test_wrong_drain_type(self):
        zone, name, identity, _ = self.plan.action.targets[0]
        action = replace(self.plan.action, targets=((zone, name, identity, 0),))
        self.plan = replace(self.plan, action=action)
        self.refused()

    def test_duplicate_identity(self):
        self.vms[-1] = replace(self.vms[-1], vm=replace(self.vms[-1].vm, instance_id="1"))
        self.images[self.vms[-1].key] = THIRD
        self.record(self.vms[-1])
        self.bind()
        self.refused()

    def test_missing_candidate(self):
        self.plan = replace(self.plan, restoration=self.plan.restoration[:-1])
        self.refused()

    def test_duplicate_candidate(self):
        self.plan = replace(self.plan, restoration=self.plan.restoration + self.plan.restoration[-1:])
        self.refused()

    def test_conflicting_template_resolution(self):
        regions = list(gate.REGIONS)
        self.targets[regions[1]] = self.names[regions[1]]
        self.bind()
        self.refused()

    def test_unbound_recovery_target(self):
        self.bind("recovery:" + WEST)
        self.plan = replace(self.plan, action=replace(self.plan.action, plan_sha256="0"*64))
        self.refused()

    def test_wrong_transition(self):
        self.plan = replace(self.plan, transition=replace(self.plan.transition, source="9"*40))
        self.refused()

    def test_unresolved_live_target(self):
        self.names[WEST] = PREFIX + "uncaptured"
        previous = self.plan.restoration
        self.bind()
        self.plan = replace(self.plan, restoration=previous)
        self.refused()

    def test_missing_member_group(self):
        self.vms.pop()
        self.bind()
        self.refused()

    def test_incomplete_inventory(self):
        self.before.without_vm[WEST] = self.prepared.without_vm[WEST] = ["missing"]
        self.refused()

    def test_different_project(self):
        self.names[WEST] = self.names[WEST].replace(release.PROJECT, "other")
        self.bind()
        self.refused()

    def test_existing_drain_cannot_change(self):
        self.vms[0] = replace(self.vms[0], drain="")
        self.bind()
        self.prepared.members[self.vms[0].key] = replace(self.vms[0], drain="release:42")
        self.refused()

    def test_changed_inventory_at_dispatch(self):
        self.inventory.side_effect = [self.prepared, replace(self.prepared, members={})]
        self.refused()

    def test_inventory_drift_during_last_host_reads(self):
        def change(url, limit):
            result = self.fetch(url, limit)
            if sum(self.reads.values()) == 4:
                self.inventory.return_value = replace(self.prepared, members={})
            return result
        with patch.object(release, "fetch", side_effect=change):
            self.refused()

    def test_missing_reservation(self):
        self.reserved = lambda deadline: None
        self.refused()
        self.assertEqual(self.challenges, [])

    def test_abort_before_proof(self):
        def fail(deadline):
            raise ValueError("private error")
        self.reserved = fail
        self.refused()
        self.assertEqual(sum(self.reads.values()), 0)

    def test_old_release(self):
        self.reserved = lambda deadline: replace(self.plan, action=replace(self.plan.action, ordinal=7))
        self.refused()
        self.assertEqual(self.challenges, [])

    def test_resolution_changed_at_dispatch(self):
        def changed(deadline):
            if sum(self.reads.values()) < 4:
                return self.plan
            return replace(self.plan, transition=replace(self.plan.transition, incoming=RESTORE))
        self.reserved = changed
        self.refused()

    def test_reservation_lost_after_proof(self):
        self.reserved = lambda deadline: None if sum(self.reads.values()) == 2 else self.plan
        self.refused()
        self.assertEqual(sum(self.reads.values()), 2)

    def test_expired_budget_before_proof(self):
        self.tick = gate.GATE_SECONDS
        self.refused()
        self.assertEqual(self.reservations, [])

    def test_future_start(self):
        self.tick = -1
        self.refused()

    def test_final_reservation_over_budget(self):
        def slow(deadline):
            if sum(self.reads.values()) == 4:
                self.tick = deadline
            return self.plan
        self.reserved = slow
        self.refused()

    def test_list_elapsed_at_dispatch(self):
        self.both(self.list_bytes(expires=5))
        def slow(deadline):
            if sum(self.reads.values()) == 4:
                self.tick += 5
            return self.plan
        self.reserved = slow
        self.refused()

    def test_list_expired_at_dispatch(self):
        self.both(self.list_bytes(expires=5))
        def expiry(deadline):
            if sum(self.reads.values()) == 4:
                self.wall += 5
            return self.plan
        self.reserved = expiry
        self.refused()

    def test_wall_clock_regressed(self):
        def changed(deadline):
            if sum(self.reads.values()) == 4:
                self.wall -= 1
            return self.plan
        self.reserved = changed
        self.refused()
