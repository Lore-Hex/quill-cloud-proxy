"""Real signed offline tests for the two-phase release continuity interlock."""
from __future__ import annotations

import ast
import base64
import copy
from dataclasses import replace
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import threading
import time as real_time
import types
import unittest
from unittest.mock import patch

from tools import release_continuity as continuity
from tools import release_custody as release
from tools import release_possession as gate
from tools import test_replacement_admission as admission_fixtures
from tools import test_sealing_key_check as fixtures
from tools import test_sealing_key_proof as vectors
from tools.test_release_possession import fleet, member


INCOMING = admission_fixtures.INCOMING
THIRD = admission_fixtures.THIRD
PREFIX = admission_fixtures.PREFIX
WEST = admission_fixtures.WEST
SOURCE = "a" * 40
OTHER_SOURCE = "b" * 40
OTHER_INCOMING = "sha256:" + "7" * 64


class ContinuityOfflineBase(unittest.TestCase):
    """Offline signed harness reusing existing possession and admission fixtures."""

    def setUp(self):
        f = self.fixture = vectors.PossessionTests()
        f.setUp()
        self.all_proofs = copy.deepcopy(f.obj["proofs"])
        self.all_epochs = [p["epoch_id"] for p in self.all_proofs]
        self.wall = f.now
        self.tick = 1.0
        self.challenges = []
        self.prior_templates = {r: PREFIX + "prior-" + r for r in gate.REGIONS}
        self.next_templates = {r: PREFIX + "next-" + r for r in gate.REGIONS}
        self.before_vms = [
            member(i, r, self.prior_templates[r])
            for i, r in enumerate(gate.REGIONS, 1)
        ]
        self.after_vms = [
            member(i + 10, r, self.next_templates[r])
            for i, r in enumerate(gate.REGIONS, 1)
        ]
        self.before_images = {
            vm.key: THIRD if vm.region == WEST else f.digest
            for vm in self.before_vms
        }
        self.after_images = {vm.key: INCOMING for vm in self.after_vms}
        self.before_fleet = fleet(*self.before_vms, targets=dict(self.prior_templates))
        self.after_fleet = fleet(*self.after_vms, targets=dict(self.next_templates))

        self.inventory = self.enterContext(
            patch.object(gate, "inventory", return_value=self.before_fleet)
        )
        self.raw = self.list_bytes()
        self.default_pair = self.signed(self.raw)
        self.pair_overrides = {}
        self.reads = {h: 0 for h in release.TRUST_HOSTS}
        self.proofs = {}
        self.documents = {}
        self.record_all(self.before_vms, self.before_images, number=1)

        self.clock = types.SimpleNamespace(
            time=lambda: self.wall,
            monotonic=lambda: self.tick,
            sleep=self.advance,
        )
        self.enterContext(patch.object(continuity, "time", self.clock))
        self.enterContext(patch.object(gate.time, "time", side_effect=lambda: self.wall))
        self.enterContext(patch.object(continuity.secrets, "token_hex", side_effect=self.challenge))
        self.enterContext(patch.object(gate, "cloud", side_effect=AssertionError("unexpected cloud call")))
        self.enterContext(patch.object(subprocess, "run", side_effect=AssertionError("unexpected command")))
        self.enterContext(patch.object(release, "fetch", side_effect=self.fetch))
        self.enterContext(patch.object(release, "SharedKeys", return_value=f.keys))
        self.enterContext(patch.object(gate.check, "fetch_sealing_key", side_effect=self.sealing_key))
        self.enterContext(patch.object(gate.check, "fetch_possession", side_effect=self.answer))
        self.verify = self.enterContext(
            patch.object(gate.check, "_verify_custody_list_signature", side_effect=self.verify_pair)
        )

    signer = admission_fixtures.RequiredList.signer

    def advance(self, seconds):
        self.tick += seconds

    def list_bytes(self, *, images=None, issued=-30, expires=7200):
        digests = [self.fixture.digest, INCOMING, THIRD] if images is None else images
        return fixtures._make_custody_list_bytes(
            digests=sorted(digests),
            issued_at=self.wall + issued,
            expires_at=self.wall + expires,
        )

    def signed(self, raw, *, integrated_at=None):
        signature = base64.b64encode(self.signer.sign(raw)).decode()
        at = self.wall if integrated_at is None else integrated_at
        bundle = dict(
            mediaType=gate.check.SIGSTORE_BUNDLE_MEDIA_TYPE,
            messageSignature=dict(signature=signature),
            verificationMaterial=dict(tlogEntries=[dict(integratedTime=str(at))]),
        )
        return raw, json.dumps(bundle).encode()

    def set_list(self, raw, *, integrated_at=None):
        self.raw = raw
        self.default_pair = self.signed(raw, integrated_at=integrated_at)

    def verify_pair(self, bundle, payload, *, bundle_bytes, **kwargs):
        self.assertEqual(bundle.read_bytes(), bundle_bytes)
        signature = json.loads(bundle_bytes)["messageSignature"]["signature"]
        self.signer.public_key().verify(
            base64.b64decode(signature, validate=True),
            payload.read_bytes(),
        )

    def fetch(self, url, limit):
        host, path = url.split("/gcp/")
        self.assertIn(host, release.TRUST_HOSTS)
        self.assertRegex(path, r"^custody-accepted\.json(?:\.bundle)?\?release=[0-9]+$")
        is_bundle = ".bundle?" in path
        if not is_bundle:
            self.reads[host] += 1
        key = (host, self.reads[host])
        if key in self.pair_overrides:
            pair = self.pair_overrides[key]
            if pair is None:
                raise release.HostUnavailable("host unavailable")
        else:
            pair = self.default_pair
        raw = pair[int(is_bundle)]
        self.assertLessEqual(len(raw), limit)
        return raw

    def challenge(self, n):
        self.assertEqual(n, 32)
        self.challenges.append(f"{len(self.challenges) + 1:064x}")
        return self.challenges[-1]

    def record(
        self,
        vm,
        *,
        image,
        epochs=None,
        draining=0,
        number=1,
        identity=None,
        at=None,
    ):
        f = self.fixture
        f.nonce = f.obj["nonce"] = f"{number:064x}"
        f.obj["card"]["boot_id"] = f"{int(vm.vm.instance_id):032x}"
        f.obj["draining"] = draining
        chosen = self.all_proofs if epochs is None else [
            p for p in self.all_proofs if p["epoch_id"] in epochs
        ]
        empty = not chosen
        fields = dict(
            zone=vm.vm.zone,
            instance_id=identity or vm.vm.instance_id,
            image_digest=image,
        )
        f.obj["proofs"] = copy.deepcopy(chosen)
        try:
            with patch.object(f, "verify_doc", wraps=f.verify_doc) as verify:
                raw, _ = f.signed_answer(self.wall if at is None else at, empty=empty, **fields)
        finally:
            f.obj["proofs"] = copy.deepcopy(self.all_proofs)
        self.proofs[vm.vm.ip, f.nonce] = raw
        if not empty:
            document = base64.b64decode(json.loads(verify.call_args.args[0])["document"])
            self.documents[vm.vm.ip] = f.envelope_for(document, **fields)

    def record_all(self, vms, images, *, epochs=None, draining=0, number=1):
        for vm in vms:
            self.record(
                vm,
                image=images[vm.key],
                epochs=epochs,
                draining=draining,
                number=number,
            )

    def sealing_key(self, ip, host):
        self.assertEqual(host, release.HOST)
        doc = self.documents.get(ip)
        if doc is None:
            return gate.check.FetchResponse(404)
        return gate.check.FetchResponse(200, doc)

    def answer(self, ip, host, nonce):
        self.assertEqual(host, release.HOST)
        raw = self.proofs.get((ip, nonce))
        if raw is None:
            return gate.check.FetchResponse(503)
        return gate.check.FetchResponse(200, raw)

    def cli_args(self, phase, *, run="42", attempt="1", source=SOURCE, incoming=INCOMING):
        return [
            phase,
            "--run", run,
            "--attempt", attempt,
            "--source", source,
            "--incoming", incoming,
        ]

    def invoke(self, argv, *, stdin_text=""):
        out, err = io.StringIO(), io.StringIO()
        code = continuity.main(argv, stdin=io.StringIO(stdin_text), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def capture_baseline(self):
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        return out

    def switch_to_after(self, *, number=2, epochs=None):
        self.inventory.side_effect = None
        self.inventory.return_value = self.after_fleet
        self.record_all(self.after_vms, self.after_images, epochs=epochs, number=number)

    def make_envelope(self, obj):
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii").hex()


class SignedContinuityTests(ContinuityOfflineBase):
    def test_signed_before_and_after_success_and_opaque_envelope(self):
        code, before_out, before_err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, before_err)
        self.assertEqual(before_err, "")
        self.assertTrue(before_out.endswith("\n"))
        envelope = before_out[:-1]
        self.assertRegex(envelope, r"^[0-9a-f]+$")
        self.assertLess(len(before_out), 16 * 1024)
        self.assertEqual(self.inventory.call_count, 2)
        self.assertTrue(all(c.kwargs == {"strict": True} for c in self.inventory.call_args_list))
        self.assertEqual(self.verify.call_count, 4)
        self.assertEqual(self.reads, {h: 2 for h in release.TRUST_HOSTS})

        # Envelope never contains raw epoch IDs, raw nonce, or VM metadata.
        decoded = json.loads(bytes.fromhex(envelope).decode("ascii"))
        self.assertEqual(decoded["schema"], continuity.SCHEMA)
        self.assertEqual(decoded["phase"], "before")
        self.assertEqual(decoded["donor_digests"], sorted([self.fixture.digest, THIRD]))
        self.assertEqual(decoded["nonce_sha256"], sha256(self.challenges[0].encode()).hexdigest())
        for epoch_id in self.all_epochs:
            self.assertNotIn(epoch_id, envelope)
            self.assertNotIn(epoch_id, json.dumps(decoded))
        self.assertNotIn(self.challenges[0], json.dumps(decoded))
        for vm in self.before_vms:
            self.assertNotIn(vm.vm.name, json.dumps(decoded))
            self.assertNotIn(vm.vm.ip, json.dumps(decoded))

        # Reissue transitional list before after, still listing all committed donors plus incoming.
        self.set_list(self.list_bytes(issued=-10))
        self.switch_to_after(number=2)

        for suffix in ("\n", ""):
            with self.subTest(trailing_newline=bool(suffix)):
                round_num = len(self.challenges) + 1
                self.record_all(self.after_vms, self.after_images, number=round_num)
                code, after_out, after_err = self.invoke(
                    self.cli_args("after"), stdin_text=envelope + suffix
                )
                self.assertEqual(code, 0, after_err)
                self.assertEqual(after_out, continuity.SUCCESS_OUTPUT + "\n")
                self.assertEqual(after_err, "")

        self.assertEqual(len(set(self.challenges)), 3)

    def test_single_holder_and_empty_epochs_refused_at_entry(self):
        # One epoch held by only a single instance must fail.
        for i, vm in enumerate(self.before_vms):
            subset = self.all_epochs if i == 0 else self.all_epochs[:-1]
            self.record(vm, image=self.before_images[vm.key], epochs=subset, number=1)
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (insufficient_holders)\n")

        # Empty epoch set across all instances must also fail.
        self.challenges.clear()
        self.record_all(self.before_vms, self.before_images, epochs=[], number=1)
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (insufficient_holders)\n")

    def test_partial_proofs_never_combine_across_rounds(self):
        # Round 1: only first two VMs answer. Round 2: only last two VMs answer.
        self.proofs.clear()
        for vm in self.before_vms[:2]:
            self.record(vm, image=self.before_images[vm.key], number=1)
        for vm in self.before_vms[2:]:
            self.record(vm, image=self.before_images[vm.key], number=2)
        with patch.object(continuity, "ENTRY_SECONDS", 10):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (proof_incomplete)\n")
        self.assertEqual(len(set(self.challenges)), 2)

    def test_entry_waits_for_list_publication_and_uses_fresh_nonce(self):
        # Round 1 serves donors without incoming; round 2 publishes incoming on both hosts.
        old_list = self.list_bytes(images=[self.fixture.digest, THIRD], issued=-40)
        for h in release.TRUST_HOSTS:
            for n in (1, 2):
                self.pair_overrides[(h, n)] = self.signed(old_list)
        self.record_all(self.before_vms, self.before_images, number=2)
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertRegex(out[:-1], r"^[0-9a-f]+$")
        self.assertEqual(len(set(self.challenges)), 2)

    def test_budgets_and_bounded_wait_when_call_stalls(self):
        self.assertEqual(continuity.ENTRY_SECONDS, 25 * 60)
        self.assertEqual(continuity.EXIT_SECONDS, 4 * 60)

        blocker = threading.Event()
        self.inventory.side_effect = lambda *, strict: blocker.wait(5.0)
        real_clock = types.SimpleNamespace(
            time=lambda: self.wall,
            monotonic=real_time.monotonic,
            sleep=real_time.sleep,
        )
        started = real_time.monotonic()
        try:
            with patch.object(continuity, "time", real_clock), \
                    patch.object(continuity, "ENTRY_SECONDS", 0.05):
                code, out, err = self.invoke(self.cli_args("before"))
        finally:
            blocker.set()
        elapsed = real_time.monotonic() - started
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (deadline_exceeded)\n")
        self.assertLess(elapsed, 1.0)

    def test_chronology_clock_regression_and_nonce_reuse_refused(self):
        # Wall clock regression during final check refuses immediately.
        inv_calls = [0]

        def regress_on_second(*, strict):
            inv_calls[0] += 1
            if inv_calls[0] == 2:
                self.wall -= 1
            return self.before_fleet

        self.inventory.side_effect = regress_on_second
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (clock_error)\n")

        # Monotonic clock regression refuses immediately.
        self.wall = self.fixture.now
        self.inventory.side_effect = None
        mono_ticks = iter([10.0, 9.0])
        bad_mono = types.SimpleNamespace(
            time=lambda: self.wall,
            monotonic=lambda: next(mono_ticks),
            sleep=self.advance,
        )
        with patch.object(continuity, "time", bad_mono):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "release continuity refused (clock_error)\n")

        # Invalid wall clock (NaN / non-positive) refuses immediately.
        for bad_wall in (0, -5, float("nan"), float("inf")):
            with self.subTest(bad_wall=bad_wall):
                self.wall = bad_wall
                code, out, err = self.invoke(self.cli_args("before"))
                self.assertEqual(code, 1)
                self.assertEqual(err, "release continuity refused (clock_error)\n")

        # Reusing the before nonce on after refuses immediately with nonce_reused.
        self.wall = self.fixture.now
        self.challenges.clear()
        baseline = self.capture_baseline()
        self.switch_to_after(number=1)
        reused = self.challenges[0]
        with patch.object(continuity.secrets, "token_hex", return_value=reused):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (nonce_reused)\n")

    def test_expired_list_disagreement_reissue_and_unsupported_shape(self):
        # Expired list at start of round.
        self.set_list(self.list_bytes(issued=-120, expires=0))
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")

        # List expires by wall clock before final inventory check.
        self.set_list(self.list_bytes(issued=-30, expires=5))
        self.challenges.clear()
        self.record_all(self.before_vms, self.before_images, number=1)
        calls = [0]

        def expire_wall(*, strict):
            calls[0] += 1
            if calls[0] == 2:
                self.wall += 5
            return self.before_fleet

        self.inventory.side_effect = expire_wall
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "release continuity refused (list_expired)\n")

        # List expires by monotonic elapsed time while wall clock stays frozen.
        self.wall = self.fixture.now
        self.set_list(self.list_bytes(issued=-30, expires=5))
        self.challenges.clear()
        calls = [0]

        def expire_mono(*, strict):
            calls[0] += 1
            if calls[0] == 2:
                self.tick += 5
            return self.before_fleet

        self.inventory.side_effect = expire_mono
        with patch.object(continuity, "ENTRY_SECONDS", 10):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "release continuity refused (list_expired)\n")

        # Host disagreement on repeated list read.
        self.inventory.side_effect = None
        self.set_list(self.list_bytes())
        self.reads = {h: 0 for h in release.TRUST_HOSTS}
        self.pair_overrides = {
            (release.TRUST_HOSTS[1], 2): self.signed(self.list_bytes(issued=-10)),
        }
        self.challenges.clear()
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "release continuity refused (list_mismatch)\n")

        # Mid-round reissue on both hosts refuses that round.
        self.reads = {h: 0 for h in release.TRUST_HOSTS}
        newer = self.signed(self.list_bytes(issued=-10))
        self.pair_overrides = {(h, 2): newer for h in release.TRUST_HOSTS}
        self.challenges.clear()
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "release continuity refused (list_mismatch)\n")

        # Bad signature on second host on repeated read.
        self.reads = {h: 0 for h in release.TRUST_HOSTS}
        _, other_bundle = newer
        self.pair_overrides = {(release.TRUST_HOSTS[1], 2): (self.raw, other_bundle)}
        self.challenges.clear()
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "release continuity refused (list_unavailable)\n")

        # Missing host on repeated read.
        self.reads = {h: 0 for h in release.TRUST_HOSTS}
        self.pair_overrides = {(release.TRUST_HOSTS[1], 2): None}
        self.challenges.clear()
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "release continuity refused (list_unavailable)\n")

        # Unsupported custody list schema/version rejected.
        self.reads = {h: 0 for h in release.TRUST_HOSTS}
        self.pair_overrides = {}
        bad_list = json.loads(self.list_bytes())
        bad_list["schema"] = "tr.custody-accepted/2"
        self.set_list(json.dumps(bad_list, separators=(",", ":")).encode())
        self.challenges.clear()
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")

    def test_mismatched_images_and_premature_list_narrowing_refused(self):
        baseline = self.capture_baseline()
        self.switch_to_after(number=2)

        # One instance still on a donor image fails after.
        self.record(self.after_vms[0], image=self.fixture.digest, number=2)
        with patch.object(continuity, "EXIT_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (image_mismatch)\n")

        # All instances on incoming, but list was already narrowed (donors removed).
        self.record_all(self.after_vms, self.after_images, number=3)
        self.set_list(self.list_bytes(images=[INCOMING], issued=-10))
        with patch.object(continuity, "EXIT_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_mismatch)\n")

        # Entry also refuses when a donor digest is missing from the list.
        self.inventory.return_value = self.before_fleet
        self.set_list(self.list_bytes(images=[self.fixture.digest, INCOMING], issued=-5))
        self.record_all(self.before_vms, self.before_images, number=4)
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")

    def test_fleet_drift_and_strict_inventory_invariants(self):
        # Post-proof fleet drift refuses round.
        drifted = fleet(*self.before_vms[:-1], targets=dict(self.prior_templates))
        self.inventory.side_effect = [self.before_fleet, drifted]
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "release continuity refused (fleet_changed)\n")

        # Duplicate numeric instance_id across zones refuses immediately without proofs.
        dup_vms = list(self.before_vms)
        dup_vms[-1] = replace(dup_vms[-1], vm=replace(dup_vms[-1].vm, instance_id="1"))
        self.inventory.side_effect = None
        self.inventory.return_value = fleet(*dup_vms, targets=dict(self.prior_templates))
        before_challenges = len(self.challenges)
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "release continuity refused (invalid_fleet)\n")
        self.assertEqual(len(self.challenges), before_challenges)

        # Non-numeric instance_id refuses immediately.
        for bad_id in ("0", "01", "abc", "-1"):
            bad_vms = list(self.before_vms)
            bad_vms[0] = replace(bad_vms[0], vm=replace(bad_vms[0].vm, instance_id=bad_id))
            self.inventory.return_value = fleet(*bad_vms, targets=dict(self.prior_templates))
            code, out, err = self.invoke(self.cli_args("before"))
            self.assertEqual(code, 1)
            self.assertEqual(err, "release continuity refused (invalid_fleet)\n")

        # Unsettled states: unstable group, without_vm, missing target, template mismatch,
        # ongoing action, inventory drain, missing region member, missing IP.
        bad_fleets = [
            ("unstable", replace(self.before_fleet, stable={**self.before_fleet.stable, WEST: False})),
            ("without_vm", replace(self.before_fleet, without_vm={WEST: ["quill-enclave-mig-uswest1-x"]})),
            ("missing_target", replace(self.before_fleet, targets={**self.before_fleet.targets, WEST: ""})),
            ("inconsistent_template", fleet(replace(self.before_vms[0], template=PREFIX + "other"),
                                            *self.before_vms[1:], targets=dict(self.prior_templates))),
            ("recreating", fleet(replace(self.before_vms[0], action="RECREATING"),
                                 *self.before_vms[1:], targets=dict(self.prior_templates))),
            ("drain_release", fleet(replace(self.before_vms[0], drain="release:42"),
                                    *self.before_vms[1:], targets=dict(self.prior_templates))),
            ("drain_empty", fleet(replace(self.before_vms[0], drain=""),
                                  *self.before_vms[1:], targets=dict(self.prior_templates))),
            ("missing_region", fleet(*self.before_vms[:-1], targets=dict(self.prior_templates))),
            ("missing_ip", fleet(replace(self.before_vms[0], vm=replace(self.before_vms[0].vm, ip=None)),
                                 *self.before_vms[1:], targets=dict(self.prior_templates))),
        ]
        for label, bad in bad_fleets:
            with self.subTest(case=label), patch.object(continuity, "ENTRY_SECONDS", 5):
                self.inventory.return_value = bad
                code, out, err = self.invoke(self.cli_args("before"))
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(err, "release continuity refused (invalid_fleet)\n")

        # Signed draining=1 answer refuses even when inventory shows no drain.
        self.inventory.return_value = self.before_fleet
        self.challenges.clear()
        self.record_all(self.before_vms, self.before_images, number=1)
        self.record(self.before_vms[0], image=self.before_images[self.before_vms[0].key], draining=1, number=1)
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "release continuity refused (proof_incomplete)\n")

    def test_epoch_loss_on_retry_refused_in_before_and_after(self):
        # Before: round 1 observes extra epoch on 1 VM only; round 2 loses it -> refused.
        for i, vm in enumerate(self.before_vms):
            subset = self.all_epochs if i == 0 else self.all_epochs[:-1]
            self.record(vm, image=self.before_images[vm.key], epochs=subset, number=1)
        self.record_all(self.before_vms, self.before_images, epochs=self.all_epochs[:-1], number=2)
        with patch.object(continuity, "ENTRY_SECONDS", 10):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (insufficient_holders)\n")
        self.assertEqual(len(self.challenges), 2)

        # After: baseline captures first 2 epochs; round 1 in after observes 3rd epoch on
        # a draining VM; if round 2 loses the 3rd epoch -> refused; if round 2 spreads it -> passes.
        self.challenges.clear()
        self.record_all(self.before_vms, self.before_images, epochs=self.all_epochs[:-1], number=1)
        baseline = self.capture_baseline()
        self.switch_to_after(number=2, epochs=self.all_epochs[:-1])
        self.record(self.after_vms[0], image=INCOMING, epochs=self.all_epochs, draining=1, number=2)
        self.record_all(self.after_vms, self.after_images, epochs=self.all_epochs[:-1], number=3)
        with patch.object(continuity, "EXIT_SECONDS", 10):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (coverage_incomplete)\n")

        # Now spread the newly observed epoch to all incoming VMs on retry round -> passes.
        self.challenges = self.challenges[:1]
        self.record_all(self.after_vms, self.after_images, epochs=self.all_epochs[:-1], number=2)
        self.record(self.after_vms[0], image=INCOMING, epochs=self.all_epochs, draining=1, number=2)
        self.record_all(self.after_vms, self.after_images, epochs=self.all_epochs, number=3)
        with patch.object(continuity, "EXIT_SECONDS", 10):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, continuity.SUCCESS_OUTPUT + "\n")
        self.assertEqual(err, "")

    def test_malformed_or_wrong_binding_and_bad_cli_arguments(self):
        baseline_line = self.capture_baseline()
        envelope = baseline_line[:-1]
        base_obj = json.loads(bytes.fromhex(envelope).decode("ascii"))
        self.inventory.reset_mock()

        def rebuild(mutated, *, update_checksum=True):
            obj = copy.deepcopy(mutated)
            if update_checksum and "checksum" in obj:
                body = {k: v for k, v in obj.items() if k != "checksum"}
                obj["checksum"] = continuity._binding_checksum(body)
            return self.make_envelope(obj)

        malformed_inputs = [
            ("empty", ""),
            ("newline_only", "\n"),
            ("double_newline", envelope + "\n\n"),
            ("crlf", envelope + "\r\n"),
            ("leading_space", " " + envelope),
            ("trailing_space", envelope + " "),
            ("two_values", envelope + "\n" + envelope),
            ("uppercase_hex", envelope.upper()),
            ("odd_hex", envelope[:-1]),
            ("non_hex", "z" * 16),
            ("oversized", "a" * (16 * 1024)),
            ("not_json", b"{bad".hex()),
            ("duplicate_json_key", b'{"schema":"x","schema":"x"}'.hex()),
            ("non_canonical_spaces", json.dumps(base_obj, sort_keys=True).encode("ascii").hex()),
            ("wrong_schema", rebuild({**base_obj, "schema": "tr.release-continuity/2"})),
            ("wrong_phase", rebuild({**base_obj, "phase": "after"})),
            ("extra_field", rebuild({**base_obj, "extra": 1})),
            ("missing_field", rebuild({k: v for k, v in base_obj.items() if k != "nonce_sha256"})),
            ("empty_epochs", rebuild({**base_obj, "epoch_hashes": []})),
            ("raw_epoch_id", rebuild({**base_obj, "epoch_hashes": [self.all_epochs[0]]})),
            ("unsorted_epochs", rebuild({**base_obj, "epoch_hashes": list(reversed(base_obj["epoch_hashes"]))})),
            ("duplicate_epochs", rebuild({**base_obj, "epoch_hashes": [base_obj["epoch_hashes"][0]] * 2})),
            ("empty_donors", rebuild({**base_obj, "donor_digests": []})),
            ("unsorted_donors", rebuild({**base_obj, "donor_digests": list(reversed(base_obj["donor_digests"]))})),
            ("bool_run", rebuild({**base_obj, "run": True})),
            ("bad_checksum", rebuild({**base_obj, "run": 99}, update_checksum=False)),
        ]
        for label, bad in malformed_inputs:
            with self.subTest(binding=label):
                code, out, err = self.invoke(self.cli_args("after"), stdin_text=bad)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(err, "release continuity refused (invalid_binding)\n")

        # Valid checksummed binding with mismatched CLI release identity -> binding_mismatch.
        mismatches = [
            ("run", dict(run="43")),
            ("attempt", dict(attempt="2")),
            ("source", dict(source=OTHER_SOURCE)),
            ("incoming", dict(incoming=OTHER_INCOMING)),
        ]
        for label, overrides in mismatches:
            with self.subTest(mismatch=label):
                code, out, err = self.invoke(self.cli_args("after", **overrides), stdin_text=baseline_line)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(err, "release continuity refused (binding_mismatch)\n")

        # No cloud or network reads occur when binding or arguments are rejected.
        self.inventory.assert_not_called()

        # Invalid CLI arguments never echo raw inputs or usage text.
        sentinel = "PRIVATE_USER_TOKEN_999"
        bad_argvs = [
            [],
            ["invalid-phase", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING],
            ["before", "--run", "0", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING],
            ["before", "--run", "01", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING],
            ["before", "--run", "42", "--attempt", "-1", "--source", SOURCE, "--incoming", INCOMING],
            ["before", "--run", "42", "--attempt", "1", "--source", SOURCE.upper(), "--incoming", INCOMING],
            ["before", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", sentinel],
            ["before", "--run", "42", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING],
            ["before", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING, "--extra", sentinel],
            ["before", "--help"],
        ]
        for argv in bad_argvs:
            with self.subTest(argv=argv):
                code, out, err = self.invoke(argv)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(err, "release continuity refused (invalid_arguments)\n")
                self.assertNotIn(sentinel, out + err)

    def test_missing_data_final_errors_and_no_sensitive_leakage(self):
        baseline = self.capture_baseline()
        self.switch_to_after(number=2)

        # Missing one incoming VM's proof refuses after (envelope never grants permission).
        del self.proofs[self.after_vms[-1].vm.ip, f"{2:064x}"]
        with patch.object(continuity, "EXIT_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (proof_incomplete)\n")

        # One incoming VM missing an initial epoch refuses after.
        self.record_all(self.after_vms, self.after_images, number=3)
        self.record(self.after_vms[-1], image=INCOMING, epochs=self.all_epochs[:-1], number=3)
        with patch.object(continuity, "EXIT_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (coverage_incomplete)\n")

        # Final drift after proofs in after refuses.
        self.record_all(self.after_vms, self.after_images, number=4)
        self.inventory.side_effect = [
            self.after_fleet,
            fleet(*self.after_vms[:-1], targets=dict(self.next_templates)),
        ]
        with patch.object(continuity, "EXIT_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (fleet_changed)\n")

        # Exceptions with private error text never leak to stdout or stderr.
        secret_detail = "https://private.example/DO_NOT_LOG_12345"
        self.inventory.side_effect = RuntimeError(secret_detail)
        with patch.object(continuity, "EXIT_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (invalid_fleet)\n")
        self.assertNotIn(secret_detail, out + err)

        with patch.object(continuity, "run_after", side_effect=RuntimeError(secret_detail)):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (internal_error)\n")
        self.assertNotIn(secret_detail, out + err)

    def test_stalled_or_failed_collection_refuses_and_margin_preserves_partial_epochs(self):
        self.record_all(self.before_vms, self.before_images, epochs=self.all_epochs[:-1], number=1)
        baseline = self.capture_baseline()
        self.switch_to_after(number=2, epochs=self.all_epochs[:-1])
        self.record(self.after_vms[0], image=INCOMING, epochs=self.all_epochs, number=2)
        self.record_all(self.after_vms, self.after_images, epochs=self.all_epochs[:-1], number=3)

        # Stalled collection that verifies a new epoch refuses outright instead
        # of abandoning the round and letting a later round without that epoch pass.
        stalled_reader = gate.ProofReader()
        stalled_orig = stalled_reader.collect
        collect_calls = []
        observed_new_epoch = []
        blocker = threading.Event()
        finished = threading.Event()

        def stalled_collect(members, nonce, seconds):
            collect_calls.append((nonce, seconds))
            if len(collect_calls) == 1:
                try:
                    result = stalled_orig(members, nonce, 5.0)
                    observed_new_epoch.append(
                        self.all_epochs[-1] in result[0][self.after_vms[0].key]["epochs"]
                    )
                    blocker.wait(5.0)
                    return result
                finally:
                    finished.set()
            return stalled_orig(members, nonce, 5.0)

        started = real_time.monotonic()
        try:
            with patch.object(gate, "ProofReader", return_value=stalled_reader), \
                    patch.object(stalled_reader, "collect", side_effect=stalled_collect), \
                    patch.object(gate, "ROUND_SECONDS", 0.05), \
                    patch.object(continuity, "COLLECT_MARGIN_SECONDS", 0.05), \
                    patch.object(continuity, "EXIT_SECONDS", 10):
                code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        finally:
            blocker.set()
            finished.wait(2.0)
        elapsed = real_time.monotonic() - started
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (proof_incomplete)\n")
        self.assertEqual(len(collect_calls), 1)
        self.assertEqual(collect_calls[0][1], 0.05)
        self.assertEqual(observed_new_epoch, [True])
        self.assertEqual(len(self.challenges), 2)
        self.assertLess(elapsed, 1.0)

        # Exception inside collect also refuses outright without retrying into a pass.
        self.challenges = self.challenges[:1]
        exc_reader = gate.ProofReader()
        exc_orig = exc_reader.collect
        exc_calls = []

        def failing_collect(members, nonce, seconds):
            exc_calls.append((nonce, seconds))
            if len(exc_calls) == 1:
                raise RuntimeError("private collect detail")
            return exc_orig(members, nonce, 5.0)

        with patch.object(gate, "ProofReader", return_value=exc_reader), \
                patch.object(exc_reader, "collect", side_effect=failing_collect), \
                patch.object(continuity, "EXIT_SECONDS", 10):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (proof_incomplete)\n")
        self.assertEqual(len(exc_calls), 1)
        self.assertNotIn("private collect detail", out + err)

        # A partial round returning just past round_budget within the bounded margin
        # is retrieved so its newly observed epoch is preserved on retry.
        def run_with_slow_partial(*, spread_on_retry):
            self.challenges = self.challenges[:1]
            self.record_all(self.after_vms, self.after_images, epochs=self.all_epochs[:-1], number=2)
            self.record(self.after_vms[0], image=INCOMING, epochs=self.all_epochs, number=2)
            del self.proofs[self.after_vms[-1].vm.ip, f"{2:064x}"]
            retry_epochs = self.all_epochs if spread_on_retry else self.all_epochs[:-1]
            self.record_all(self.after_vms, self.after_images, epochs=retry_epochs, number=3)
            partial_reader = gate.ProofReader()
            partial_orig = partial_reader.collect
            seen = []

            def slow_partial(members, nonce, seconds):
                seen.append((nonce, seconds))
                result = partial_orig(members, nonce, 5.0)
                if len(seen) == 1:
                    real_time.sleep(0.06)
                return result

            with patch.object(gate, "ProofReader", return_value=partial_reader), \
                    patch.object(partial_reader, "collect", side_effect=slow_partial), \
                    patch.object(gate, "ROUND_SECONDS", 0.05), \
                    patch.object(continuity, "COLLECT_MARGIN_SECONDS", 0.5), \
                    patch.object(continuity, "EXIT_SECONDS", 10):
                result = self.invoke(self.cli_args("after"), stdin_text=baseline)
            return result, seen

        (code, out, err), seen = run_with_slow_partial(spread_on_retry=False)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (coverage_incomplete)\n")
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[0][1], 0.05)
        self.assertEqual(len({nonce for nonce, _ in seen}), 2)

        (code, out, err), seen = run_with_slow_partial(spread_on_retry=True)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, continuity.SUCCESS_OUTPUT + "\n")
        self.assertEqual(err, "")
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[0][1], 0.05)
        self.assertEqual(len({nonce for nonce, _ in seen}), 2)

    def test_cli_bytes_string_non_ascii_and_raw_stdin_buffer_crlf(self):
        baseline_line = self.capture_baseline()
        envelope = baseline_line[:-1]
        env_bytes = envelope.encode("ascii")
        self.switch_to_after(number=2)

        # Valid raw bytes (with and without LF) and actual sys.stdin TextIOWrapper.
        for label, payload, via_sys_stdin in (
            ("bytes_no_nl", env_bytes, False),
            ("bytes_lf", env_bytes + b"\n", False),
            ("sys_stdin_lf", env_bytes + b"\n", True),
        ):
            with self.subTest(valid=label):
                round_num = len(self.challenges) + 1
                self.record_all(self.after_vms, self.after_images, number=round_num)
                out, err = io.StringIO(), io.StringIO()
                if via_sys_stdin:
                    wrapped = io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8")
                    with patch.object(continuity.sys, "stdin", wrapped):
                        code = continuity.main(self.cli_args("after"), stdout=out, stderr=err)
                else:
                    code = continuity.main(
                        self.cli_args("after"),
                        stdin=io.BytesIO(payload),
                        stdout=out,
                        stderr=err,
                    )
                self.assertEqual(code, 0, err.getvalue())
                self.assertEqual(out.getvalue(), continuity.SUCCESS_OUTPUT + "\n")
                self.assertEqual(err.getvalue(), "")

        self.inventory.reset_mock()

        # Raw sys.stdin.buffer rejects CRLF, CR, and non-ASCII bytes even when
        # TextIOWrapper has default universal newlines enabled.
        for label, payload in (
            ("crlf", env_bytes + b"\r\n"),
            ("cr", env_bytes + b"\r"),
            ("utf8_non_ascii", env_bytes + "\u00e9".encode("utf-8")),
            ("invalid_utf8", env_bytes + b"\xff"),
            ("oversized", b"a" * (16 * 1024)),
        ):
            with self.subTest(sys_stdin=label):
                out, err = io.StringIO(), io.StringIO()
                wrapped = io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8")
                with patch.object(continuity.sys, "stdin", wrapped):
                    code = continuity.main(self.cli_args("after"), stdout=out, stderr=err)
                self.assertEqual(code, 1)
                self.assertEqual(out.getvalue(), "")
                self.assertEqual(err.getvalue(), "release continuity refused (invalid_binding)\n")

            with self.subTest(bytes_stream=label):
                out, err = io.StringIO(), io.StringIO()
                code = continuity.main(
                    self.cli_args("after"),
                    stdin=io.BytesIO(payload),
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(code, 1)
                self.assertEqual(out.getvalue(), "")
                self.assertEqual(err.getvalue(), "release continuity refused (invalid_binding)\n")

        # String streams with CRLF, CR, or non-ASCII characters are also refused.
        for label, text in (
            ("str_crlf", envelope + "\r\n"),
            ("str_cr", envelope + "\r"),
            ("str_non_ascii", envelope + "\u00e9"),
            ("str_nel", envelope + "\u0085"),
        ):
            with self.subTest(text_stream=label):
                code, out, err = self.invoke(self.cli_args("after"), stdin_text=text)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(err, "release continuity refused (invalid_binding)\n")

        self.inventory.assert_not_called()

    def test_no_environment_switches_or_top_level_cryptography_import(self):
        source = Path(continuity.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name.split(".")[0], "cryptography")
                    self.assertNotEqual(alias.name.split(".")[0], "os")
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotEqual(node.module.split(".")[0], "cryptography")
                self.assertNotEqual(node.module.split(".")[0], "os")
        self.assertNotIn("environ", source)
        self.assertNotIn("getenv", source)


if __name__ == "__main__":
    unittest.main()
