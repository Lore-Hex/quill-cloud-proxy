"""Real signed offline tests for the two-phase release continuity interlock."""
from __future__ import annotations

import ast
import base64
import contextlib
import copy
from dataclasses import replace
import datetime
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time as real_time
import types
import unittest
from unittest.mock import Mock, call, patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from tools import release_continuity as continuity
from tools import release_custody as release
from tools import release_possession as gate
from tools import test_replacement_admission as admission_fixtures
from tools import test_sealing_key_check as fixtures
from tools import test_sealing_key_proof as vectors
from tools.test_release_possession import (
    assert_the_group_is_gone, assert_the_read_ended_with_all_it_started, fleet,
    hanging_gcloud, member,
)


INCOMING = admission_fixtures.INCOMING
THIRD = admission_fixtures.THIRD
PREFIX = admission_fixtures.PREFIX
WEST = admission_fixtures.WEST
SOURCE = "a" * 40
OTHER_SOURCE = "b" * 40
OTHER_INCOMING = "sha256:" + "7" * 64
OWN_COMMIT = "c" * 40
OTHER_COMMIT = "d" * 40
OWN_POLICY = b'{"schema":"tr.stage-d-accepted/1","kind":"transitional","own":true}\n'
# Machines beside the inventory's, and what their image references name.
IMAGE = "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi"
GATEWAY_REFERENCE = IMAGE + ":gcp-release-0a1b2c3d"
STRAY = "us-central1-b/900"
SECOND_STRAY = "europe-west10-a/901"
STRAY_REFERENCE = IMAGE + ":gcp-release-5ca1ab1e"
SECOND_REFERENCE = IMAGE + ":gcp-release-0ddba11"
# A release's tag that sorts after the stray's.
LATER_REFERENCE = IMAGE + ":gcp-release-fade0001"
THIRD_STRAY = "us-east4-a/902"
UNLISTED = "sha256:" + "9" * 64
FOURTH = "sha256:" + "8" * 64
OTHER_POLICY = b'{"schema":"tr.stage-d-accepted/1","kind":"transitional","own":false}\n'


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
        ] + [
            member(len(gate.REGIONS) + 1, WEST, self.prior_templates[WEST])
        ]
        self.after_vms = [
            member(i + 10, r, self.next_templates[r])
            for i, r in enumerate(gate.REGIONS, 1)
        ] + [
            member(len(gate.REGIONS) + 11, WEST, self.next_templates[WEST])
        ]
        self.before_images = {
            vm.key: THIRD if vm.region == WEST else f.digest
            for vm in self.before_vms
        }
        self.after_images = {vm.key: INCOMING for vm in self.after_vms}
        self.before_fleet = fleet(*self.before_vms, targets=dict(self.prior_templates))
        self.after_fleet = fleet(*self.after_vms, targets=dict(self.next_templates))

        # Tests steer `self.inventory`. What it last gave is kept, because the
        # project's listing of machines shows at least those.
        self.inventory = Mock(return_value=self.before_fleet)
        self.last_fleet = None

        def read_inventory(**kwargs):
            result = self.inventory(**kwargs)
            if isinstance(result, gate.Fleet):
                self.last_fleet = result
            return result

        self.enterContext(patch.object(gate, "inventory", side_effect=read_inventory))
        # Run both report workers with these same signed fixtures and clock.
        self.enterContext(patch.object(continuity, "_read_report_input",
                                       side_effect=lambda kind, deadline: continuity._report_input(kind)))
        # The reads about machines outside the inventory go through the one
        # function that starts gcloud for them, and only that is replaced:
        # what it returns is parsed and judged by the real code.
        # `other_machines` are told a workload image beside the inventory's
        # own. `listings` holds one stand-in for each coming read of the
        # listing (an exception to raise, bytes to return as they are, or
        # {zone/id: reference}). `registry` is what the registry says of a
        # reference (a digest, None for a failed read, an exception, or
        # bytes; a list of these is one answer for each coming read).
        # `read_seconds` is how long each read takes, and `read_waits` the
        # time each read had from its deadline, as the real read reckons it.
        self.other_machines = {}
        self.listings = []
        self.registry = {}
        self.read_seconds = {"listing": 0, "registry": 0}
        self.machine_reads = 0
        self.digest_reads = []
        self.read_waits = []
        self.read_threads = set()
        self.enterContext(patch.object(gate, "read_observer_group", side_effect=self.observe))
        # `observe` reckons the reads' time by the harness's clock. The two
        # functions that parse what a read returns check that time again once
        # they have parsed it, and they do so by the same clock.
        for name in ("workload_machines", "image_digest"):
            self.enterContext(patch.object(gate, name, side_effect=self.on_the_harness_clock(getattr(gate, name))))
        self.own_policy = OWN_POLICY
        self.own_policy_sha256 = sha256(self.own_policy).hexdigest()
        self.policies = {OWN_COMMIT: self.own_policy, OTHER_COMMIT: OTHER_POLICY}
        self.policy_failures = {}
        self.policy_reads = {}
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
        self.enterContext(patch.object(release, "read_policy", side_effect=self.read_policy))
        self.enterContext(patch.object(release, "SharedKeys", return_value=f.keys))
        self.enterContext(patch.object(gate.check, "fetch_sealing_key", side_effect=self.sealing_key))
        self.enterContext(patch.object(gate.check, "fetch_possession", side_effect=self.answer))
        self.verify = self.enterContext(
            patch.object(gate.check, "_verify_custody_list_signature", side_effect=self.verify_pair)
        )

    signer = admission_fixtures.RequiredList.signer
    _cert_cache: dict[str, str] = {}

    @classmethod
    def cert_b64_for(cls, commit: str) -> str:
        cached = cls._cert_cache.get(commit)
        if cached is not None:
            return cached
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "continuity-test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(cls.signer.public_key())
            .serial_number(1)
            .not_valid_before(datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc))
            .not_valid_after(datetime.datetime(2035, 1, 1, tzinfo=datetime.timezone.utc))
            .add_extension(
                x509.UnrecognizedExtension(
                    x509.ObjectIdentifier(gate.check.CUSTODY_LIST_SIGNER_COMMIT_OID),
                    commit.encode("ascii"),
                ),
                critical=False,
            )
            .sign(private_key=cls.signer, algorithm=None)
        )
        encoded = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")
        cls._cert_cache[commit] = encoded
        return encoded

    def advance(self, seconds):
        self.tick += seconds

    @staticmethod
    def listing_bytes(machines):
        """A listing as the installed gcloud prints it for the read's own
        flags (taken from a run against a stand-in for the API)."""
        return json.dumps([
            {
                "id": key.split("/")[1],
                "metadata": {"items": {"key": "tee-image-reference", "value": reference}},
                "zone": "https://www.googleapis.com/compute/v1/projects/quill-cloud-proxy/zones/"
                + key.split("/")[0],
            }
            for key, reference in machines.items()
        ], indent=2).encode() + b"\n"

    def whole_listing(self, **others):
        return {
            **{key: GATEWAY_REFERENCE for key in self.last_fleet.members},
            **self.other_machines,
            **others,
        }

    def observe(self, command, deadline):
        """The read as it is: it has until ``deadline``, and never more than
        one read may take; with no time left nothing is started, and a read
        that takes longer than its time ends when its time is over."""
        self.assertEqual(command[0], "gcloud")
        self.assertEqual(command[-2:], ["--project=quill-cloud-proxy", "--quiet"])
        args = command[1:-2]
        seconds = deadline - self.tick
        self.assertLessEqual(seconds, gate.READ_SECONDS)
        self.read_waits.append(seconds)
        self.read_threads.add(threading.get_ident())
        if not seconds > 0:
            raise subprocess.TimeoutExpired("gcloud", 0)
        if args[:3] == ["compute", "instances", "list"]:
            self.machine_reads += 1
            listing = self.listings.pop(0) if self.listings else self.whole_listing()
            self.take(self.read_seconds["listing"], seconds)
            if isinstance(listing, Exception):
                raise listing
            return listing if isinstance(listing, bytes) else self.listing_bytes(listing)
        self.assertEqual(args[:4], ["artifacts", "docker", "images", "describe"])
        self.assertEqual(args[5:], ["--format=value(image_summary.digest)"])
        self.digest_reads.append(args[4])
        digest = self.registry[args[4]]
        if isinstance(digest, list):
            digest = digest.pop(0)
        self.take(self.read_seconds["registry"], seconds)
        if isinstance(digest, Exception):
            raise digest
        if digest is None:
            raise subprocess.CalledProcessError(1, "gcloud")
        return digest if isinstance(digest, bytes) else digest.encode() + b"\n"

    def on_the_harness_clock(self, read):
        def run(*args, **kwargs):
            with patch.object(gate, "time", self.clock):
                return read(*args, **kwargs)
        return run

    def take(self, needed, given):
        if needed > given:
            self.tick += given
            raise subprocess.TimeoutExpired("gcloud", given)
        self.tick += needed

    def list_bytes(self, *, images=None, issued=-30, expires=7200):
        digests = [self.fixture.digest, INCOMING, THIRD] if images is None else images
        return fixtures._make_custody_list_bytes(
            digests=sorted(digests),
            issued_at=self.wall + issued,
            expires_at=self.wall + expires,
        )

    def signed(self, raw, *, integrated_at=None, commit=OWN_COMMIT):
        signature = base64.b64encode(self.signer.sign(raw)).decode()
        at = self.wall if integrated_at is None else integrated_at
        bundle = dict(
            mediaType=gate.check.SIGSTORE_BUNDLE_MEDIA_TYPE,
            messageSignature=dict(signature=signature),
            verificationMaterial=dict(
                certificate=dict(rawBytes=self.cert_b64_for(commit)),
                tlogEntries=[dict(integratedTime=str(at))],
            ),
        )
        return raw, json.dumps(bundle).encode()

    def set_list(self, raw, *, integrated_at=None, commit=OWN_COMMIT):
        self.raw = raw
        self.default_pair = self.signed(raw, integrated_at=integrated_at, commit=commit)

    def verify_pair(self, bundle, payload, *, bundle_bytes, signer_commit=None, **kwargs):
        self.assertEqual(bundle.read_bytes(), bundle_bytes)
        if signer_commit is not None:
            self.assertEqual(
                signer_commit, gate.check.custody_list_signer_commit(bundle_bytes)
            )
        signature = json.loads(bundle_bytes)["messageSignature"]["signature"]
        self.signer.public_key().verify(
            base64.b64decode(signature, validate=True),
            payload.read_bytes(),
        )

    def read_policy(self, commit):
        self.assertRegex(commit, r"^[0-9a-f]{40}$")
        self.policy_reads[commit] = self.policy_reads.get(commit, 0) + 1
        remaining_failures = self.policy_failures.get(commit, 0)
        if remaining_failures is None:
            raise release.HostUnavailable("policy unavailable")
        if remaining_failures > 0:
            self.policy_failures[commit] = remaining_failures - 1
            raise release.HostUnavailable("policy unavailable")
        if commit not in self.policies or self.policies[commit] is None:
            raise release.HostUnavailable("policy unavailable")
        return self.policies[commit]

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
        custody_list_raw=None,
        epoch_expiries=None,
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
        if empty:
            self.documents.pop(vm.vm.ip, None)
        else:
            document = base64.b64decode(json.loads(verify.call_args.args[0])["document"])
            doc_obj = json.loads(document)
            list_raw = self.raw if custody_list_raw is None else custody_list_raw
            parsed_list = gate.check.parse_custody_list(list_raw)
            doc_obj["custody_list"] = {
                "issued_at": parsed_list.issued_at,
                "sha256": parsed_list.sha256_hex,
            }
            if epoch_expiries is not None:
                for group in ("epochs", "pending", "open_only"):
                    for entry in doc_obj[group]:
                        if entry["epoch_id"] in epoch_expiries:
                            entry["open_not_after"] = epoch_expiries[entry["epoch_id"]]
            document = f.encoded(doc_obj)
            self.documents[vm.vm.ip] = f.envelope_for(document, **fields)

    def record_all(
        self,
        vms,
        images,
        *,
        epochs=None,
        draining=0,
        number=1,
        custody_list_raw=None,
        epoch_expiries=None,
    ):
        for vm in vms:
            self.record(
                vm,
                image=images[vm.key],
                epochs=epochs,
                draining=draining,
                number=number,
                custody_list_raw=custody_list_raw,
                epoch_expiries=epoch_expiries,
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

    def cli_args(
        self,
        phase,
        *,
        run="42",
        attempt="1",
        source=SOURCE,
        incoming=INCOMING,
        policy_sha256=None,
    ):
        args = [
            phase,
            "--run", run,
            "--attempt", attempt,
            "--source", source,
            "--incoming", incoming,
        ]
        if phase == "before":
            args.extend([
                "--policy-sha256",
                self.own_policy_sha256 if policy_sha256 is None else policy_sha256,
            ])
        elif policy_sha256 is not None:
            args.extend(["--policy-sha256", policy_sha256])
        return args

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

    def one_round_of_two_expiries(self, vms, images, odd, epoch, *, number):
        """Record two rounds of signed answers. In the first, ``odd``'s
        document gives ``epoch`` another end of its open window than every
        other document does; in the next, all documents agree. Returns the
        function that serves the documents of the round being asked."""
        agreed = {epoch: self.wall + 1000}
        self.record_all(vms, images, number=number + 1, epoch_expiries=agreed)
        later = dict(self.documents)
        self.record_all(vms, images, number=number, epoch_expiries=agreed)
        self.record(
            odd,
            image=images[odd.key],
            number=number,
            epoch_expiries={epoch: self.wall + 2000},
        )
        first = dict(self.documents)
        self.assertNotEqual(first[odd.vm.ip], later[odd.vm.ip])

        def by_round(ip, host):
            self.assertEqual(host, release.HOST)
            documents = first if len(self.challenges) <= number else later
            return gate.check.FetchResponse(200, documents[ip])

        return by_round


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

        # Empty epoch set across all instances now succeeds with an empty baseline.
        self.challenges.clear()
        self.record_all(self.before_vms, self.before_images, epochs=[], number=1)
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        decoded = json.loads(bytes.fromhex(out[:-1]).decode("ascii"))
        self.assertEqual(decoded["epoch_hashes"], [])
        self.assertEqual(decoded["epoch_expiries"], [])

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
                self.pair_overrides[(h, n)] = self.signed(old_list, commit=OTHER_COMMIT)
        self.record_all(
            self.before_vms, self.before_images, number=1, custody_list_raw=old_list
        )
        old_docs = dict(self.documents)
        self.record_all(self.before_vms, self.before_images, number=2)
        new_docs = dict(self.documents)

        def round_docs(ip, host):
            self.assertEqual(host, release.HOST)
            docs = old_docs if len(self.challenges) <= 1 else new_docs
            return gate.check.FetchResponse(200, docs[ip])

        with patch.object(gate.check, "fetch_sealing_key", side_effect=round_docs):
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
        self.record_all(self.before_vms, self.before_images, number=1)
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
            ("missing_region", fleet(*(vm for vm in self.before_vms if vm.region != WEST),
                                     targets=dict(self.prior_templates))),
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

        hashes, expiries = base_obj["epoch_hashes"], base_obj["epoch_expiries"]
        self.assertGreaterEqual(len(hashes), 2)
        # A raw epoch id in the place of one hash, and one hash twice. Both
        # lists stay in order and keep one expiry for each entry, so that
        # nothing but the form of a hash, or the repeat, is at fault.
        with_raw_id = sorted([self.all_epochs[0], *hashes[1:]])
        with_repeat = sorted([hashes[0], *hashes])
        self.assertEqual(with_raw_id, sorted(set(with_raw_id)))
        self.assertEqual(len(with_raw_id), len(expiries))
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
            ("oversized", "a" * (continuity.MAX_ENVELOPE_CHARS + 1)),
            ("not_json", b"{bad".hex()),
            ("duplicate_json_key", b'{"schema":"x","schema":"x"}'.hex()),
            ("non_canonical_spaces", json.dumps(base_obj, sort_keys=True).encode("ascii").hex()),
            ("wrong_schema", rebuild({**base_obj, "schema": "tr.release-continuity/1"})),
            ("future_schema", rebuild({**base_obj, "schema": "tr.release-continuity/3"})),
            ("wrong_phase", rebuild({**base_obj, "phase": "after"})),
            ("extra_field", rebuild({**base_obj, "extra": 1})),
            ("missing_field", rebuild({k: v for k, v in base_obj.items() if k != "nonce_sha256"})),
            ("empty_epochs", rebuild({**base_obj, "epoch_hashes": []})),
            ("raw_epoch_id", rebuild({**base_obj, "epoch_hashes": with_raw_id})),
            ("unsorted_epochs", rebuild({**base_obj, "epoch_hashes": list(reversed(base_obj["epoch_hashes"]))})),
            ("duplicate_epochs", rebuild({
                **base_obj,
                "epoch_hashes": with_repeat,
                "epoch_expiries": [expiries[0], *expiries],
            })),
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
            ["before", "--run", "0", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING, "--policy-sha256", self.own_policy_sha256],
            ["before", "--run", "01", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING, "--policy-sha256", self.own_policy_sha256],
            ["before", "--run", "42", "--attempt", "-1", "--source", SOURCE, "--incoming", INCOMING, "--policy-sha256", self.own_policy_sha256],
            ["before", "--run", "42", "--attempt", "1", "--source", SOURCE.upper(), "--incoming", INCOMING, "--policy-sha256", self.own_policy_sha256],
            ["before", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", sentinel, "--policy-sha256", self.own_policy_sha256],
            ["before", "--run", "42", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING, "--policy-sha256", self.own_policy_sha256],
            ["before", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING, "--policy-sha256", self.own_policy_sha256, "--extra", sentinel],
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

        def stalled_collect(members, nonce, seconds, *, custody=False):
            collect_calls.append((nonce, seconds))
            if len(collect_calls) == 1:
                try:
                    result = stalled_orig(members, nonce, 5.0, custody=custody)
                    observed_new_epoch.append(
                        self.all_epochs[-1] in result[0][self.after_vms[0].key]["epochs"]
                    )
                    blocker.wait(5.0)
                    return result
                finally:
                    finished.set()
            return stalled_orig(members, nonce, 5.0, custody=custody)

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

        def failing_collect(members, nonce, seconds, *, custody=False):
            exc_calls.append((nonce, seconds))
            if len(exc_calls) == 1:
                raise RuntimeError("private collect detail")
            return exc_orig(members, nonce, 5.0, custody=custody)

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

            def slow_partial(members, nonce, seconds, *, custody=False):
                seen.append((nonce, seconds))
                result = partial_orig(members, nonce, 5.0, custody=custody)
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
            ("oversized", b"a" * (continuity.MAX_ENVELOPE_CHARS + 1)),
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

    def test_entry_succeeds_with_own_two_image_list_and_encodes_epoch_expiries(self):
        two_image_list = self.list_bytes(images=[self.fixture.digest, INCOMING])
        self.set_list(two_image_list, commit=OWN_COMMIT)
        images = {vm.key: self.fixture.digest for vm in self.before_vms}
        self.record_all(self.before_vms, images, number=1)

        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        decoded = json.loads(bytes.fromhex(out[:-1]).decode("ascii"))
        self.assertEqual(decoded["schema"], "tr.release-continuity/2")
        doc = self.fixture.verified.document
        expected = {
            continuity._epoch_hash(e.epoch_id): e.open_not_after
            for e in (*doc.epochs, *doc.pending, *doc.open_only)
        }
        ordered = sorted(expected)
        self.assertEqual(decoded["epoch_hashes"], ordered)
        self.assertEqual(decoded["epoch_expiries"], [expected[h] for h in ordered])
        identity = continuity.ReleaseIdentity(42, 1, SOURCE, INCOMING)
        baseline = continuity.decode_binding(out, identity)
        self.assertEqual(baseline.epoch_hashes, tuple(ordered))
        self.assertEqual(baseline.epoch_expiries, tuple(expected[h] for h in ordered))

    def test_list_not_own_waits_then_succeeds_and_refuses_after_budget(self):
        # Plain refusal after the whole budget when the list's commit names another policy.
        self.set_list(self.raw, commit=OTHER_COMMIT)
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_not_own)\n")

        # Waits on round 1 (other commit) and succeeds on round 2 (own commit).
        self.challenges.clear()
        self.reads = {h: 0 for h in release.TRUST_HOSTS}
        self.policy_reads.clear()
        self.tick = 1.0
        self.set_list(self.raw, commit=OWN_COMMIT)
        self.pair_overrides = {
            (h, n): self.signed(self.raw, commit=OTHER_COMMIT)
            for h in release.TRUST_HOSTS
            for n in (1, 2)
        }
        self.record_all(self.before_vms, self.before_images, number=1)
        self.record_all(self.before_vms, self.before_images, number=2)
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(len(self.challenges), 2)

    def test_policy_read_failure_retries_and_successful_read_is_cached_per_commit(self):
        # Transient policy read failure retries with list_unavailable and succeeds once readable.
        self.policy_failures[OWN_COMMIT] = 1
        self.record_all(self.before_vms, self.before_images, number=2)
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(len(self.challenges), 2)
        self.assertEqual(self.policy_reads[OWN_COMMIT], 2)

        # Persistent policy read failure refuses with list_unavailable.
        self.challenges.clear()
        self.policy_reads.clear()
        self.policy_failures[OWN_COMMIT] = None
        self.tick = 1.0
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_unavailable)\n")
        self.assertEqual(self.policy_reads[OWN_COMMIT], 1)

        # Successful read is remembered per commit across multiple rounds.
        self.challenges.clear()
        self.policy_reads.clear()
        self.policy_failures.clear()
        self.tick = 1.0
        self.set_list(self.raw, commit=OTHER_COMMIT)
        for n in (1, 2, 3):
            self.record_all(self.before_vms, self.before_images, number=n)
        with patch.object(continuity, "ENTRY_SECONDS", 12):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_not_own)\n")
        self.assertEqual(len(self.challenges), 3)
        self.assertEqual(self.policy_reads[OTHER_COMMIT], 1)

    def test_list_single_image_refused_immediately_without_wait(self):
        single = self.list_bytes(images=[INCOMING])
        self.set_list(single, commit=OWN_COMMIT)
        images = {vm.key: INCOMING for vm in self.before_vms}
        self.record_all(self.before_vms, images, number=1)

        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_single_image)\n")
        self.assertEqual(len(self.challenges), 1)
        self.assertEqual(self.tick, 1.0)

    def test_different_signer_commits_across_hosts_refused_as_list_mismatch(self):
        self.pair_overrides = {
            (release.TRUST_HOSTS[1], 2): self.signed(self.raw, commit=OTHER_COMMIT),
        }
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_mismatch)\n")

    def test_list_not_adopted_older_document_waits_and_succeeds_once_adopted(self):
        older = self.list_bytes(issued=-60)
        target_vm = self.before_vms[0]
        self.record(
            target_vm,
            image=self.before_images[target_vm.key],
            number=1,
            custody_list_raw=older,
        )
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_not_adopted)\n")

        # Round 1 serves the older document; round 2 serves the adopted document.
        self.challenges.clear()
        self.tick = 1.0
        older_doc = self.documents[target_vm.vm.ip]
        self.record_all(self.before_vms, self.before_images, number=2)
        adopted_doc = self.documents[target_vm.vm.ip]

        def evolving_doc(ip, host):
            self.assertEqual(host, release.HOST)
            if ip == target_vm.vm.ip and len(self.challenges) <= 1:
                return gate.check.FetchResponse(200, older_doc)
            if ip == target_vm.vm.ip:
                return gate.check.FetchResponse(200, adopted_doc)
            return gate.check.FetchResponse(200, self.documents[ip])

        with patch.object(gate.check, "fetch_sealing_key", side_effect=evolving_doc):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(len(self.challenges), 2)

    def test_list_not_adopted_when_one_member_holds_no_epoch_while_others_do(self):
        non_west = next(vm for vm in self.before_vms if vm.region != WEST)
        self.record(
            non_west,
            image=self.before_images[non_west.key],
            epochs=[],
            number=1,
        )
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_not_adopted)\n")

    def test_insufficient_last_wave_holders_refused_and_passing_counterpart(self):
        west_vms = [vm for vm in self.before_vms if vm.region == WEST]
        self.assertEqual(len(west_vms), 2)
        # Every epoch has >= 2 holders overall, but the last epoch has only 1 holder in WEST.
        self.record(
            west_vms[0],
            image=self.before_images[west_vms[0].key],
            epochs=self.all_epochs[:-1],
            number=1,
        )
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (insufficient_last_wave_holders)\n")

        # Passing counterpart: both WEST members hold every epoch (even when non-WEST
        # members do not hold the last epoch).
        self.challenges.clear()
        self.tick = 1.0
        for vm in self.before_vms:
            subset = self.all_epochs if vm.region == WEST else self.all_epochs[:-1]
            self.record(vm, image=self.before_images[vm.key], epochs=subset, number=1)
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")

    def test_empty_fleet_entry_and_exit_and_single_instance_new_epoch_at_exit(self):
        self.record_all(self.before_vms, self.before_images, epochs=[], number=1)
        baseline = self.capture_baseline()
        decoded = json.loads(bytes.fromhex(baseline[:-1]).decode("ascii"))
        self.assertEqual(decoded["epoch_hashes"], [])
        self.assertEqual(decoded["epoch_expiries"], [])

        # Exit with empty baseline and empty answers succeeds.
        self.switch_to_after(number=2, epochs=[])
        code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, continuity.SUCCESS_OUTPUT + "\n")
        self.assertEqual(err, "")

        # Exit where one instance proves an epoch the others do not is refused.
        self.record_all(self.after_vms, self.after_images, epochs=[], number=3)
        self.record(
            self.after_vms[0],
            image=INCOMING,
            epochs=[self.all_epochs[0]],
            number=3,
        )
        with patch.object(continuity, "EXIT_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (coverage_incomplete)\n")

    def test_expiry_at_exit_boundary(self):
        expiring = json.loads(self.fixture.document)["open_only"][0]["epoch_id"]
        remaining = [e for e in self.all_epochs if e != expiring]
        expiry_at = self.wall + 100
        self.record_all(
            self.before_vms,
            self.before_images,
            number=1,
            epoch_expiries={expiring: expiry_at},
        )
        baseline = self.capture_baseline()

        # One second before open_not_after, the epoch is still required.
        self.wall = expiry_at - 1
        self.switch_to_after(number=2, epochs=remaining)
        with patch.object(continuity, "EXIT_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (coverage_incomplete)\n")

        # At open_not_after, the epoch has expired and is no longer required.
        self.wall = expiry_at
        self.record_all(self.after_vms, self.after_images, epochs=remaining, number=3)
        code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, continuity.SUCCESS_OUTPUT + "\n")
        self.assertEqual(err, "")

    def test_conflicting_epoch_expiry_at_exit_refused(self):
        # An epoch's open_not_after never changes. An answer at exit that gives a
        # baseline epoch another expiry is refused at once and is not waited on.
        epoch = self.all_epochs[0]
        self.record_all(
            self.before_vms,
            self.before_images,
            number=1,
            epoch_expiries={epoch: self.wall + 1000},
        )
        baseline = self.capture_baseline()
        entry_challenges = len(self.challenges)

        # The same expiry at exit passes.
        self.switch_to_after(number=2)
        self.record_all(
            self.after_vms,
            self.after_images,
            number=2,
            epoch_expiries={epoch: self.wall + 1000},
        )
        code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, continuity.SUCCESS_OUTPUT + "\n")
        self.assertEqual(len(self.challenges), entry_challenges + 1)

        # Another expiry for the same epoch does not.
        self.record_all(
            self.after_vms,
            self.after_images,
            number=3,
            epoch_expiries={epoch: self.wall + 2000},
        )
        code, out, err = self.invoke(self.cli_args("after"), stdin_text=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (proof_incomplete)\n")
        self.assertEqual(len(self.challenges), entry_challenges + 2)

    def two_expiries_in_one_round(self, phase):
        # Two verified documents of one round give one epoch two ends of its
        # open window. That is not a round without answers, to be asked again:
        # the next round, in which every document agrees, is never reached.
        epoch = self.all_epochs[0]
        agreed = {epoch: self.wall + 1000}
        vms, images, stdin, number = self.before_vms, self.before_images, "", 1
        if phase == "after":
            self.record_all(vms, images, number=1, epoch_expiries=agreed)
            stdin = self.capture_baseline()
            self.inventory.return_value = self.after_fleet
            vms, images, number = self.after_vms, self.after_images, 2
        by_round = self.one_round_of_two_expiries(vms, images, vms[-1], epoch, number=number)
        started = self.tick
        with patch.object(gate.check, "fetch_sealing_key", side_effect=by_round), \
                patch.object(gate.check, "fetch_possession", side_effect=self.answer) as asked:
            code, out, err = self.invoke(self.cli_args(phase), stdin_text=stdin)
        self.assertEqual(
            (code, out, err),
            (1, "", "release continuity refused (proof_incomplete)\n"),
        )
        # One round, no wait, and no instance was asked for an answer.
        self.assertEqual((len(self.challenges), self.tick), (number, started))
        asked.assert_not_called()

        # The same fleet with documents that agree passes.
        self.record_all(vms, images, number=number + 1, epoch_expiries=agreed)
        code, out, err = self.invoke(self.cli_args(phase), stdin_text=stdin)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(len(self.challenges), number + 1)

    def test_two_expiries_for_one_epoch_in_one_round_are_refused_at_once_at_entry(self):
        self.two_expiries_in_one_round("before")

    def test_two_expiries_for_one_epoch_in_one_round_are_refused_at_once_at_exit(self):
        self.two_expiries_in_one_round("after")

    def test_epoch_that_expires_during_entry_is_passed_over(self):
        expiry_at = self.entry_across_an_expiry(3)
        self.assertGreater(self.wall, expiry_at)

    def test_epoch_is_passed_over_from_the_second_of_its_expiry(self):
        # The wait ends in the very second of open_not_after. From that
        # second on the epoch does not count: entry succeeds on that round.
        expiry_at = self.entry_across_an_expiry(continuity.POLL_SECONDS)
        self.assertEqual(self.wall, expiry_at)

    def entry_across_an_expiry(self, seconds_ahead):
        expiring = json.loads(self.fixture.document)["open_only"][0]["epoch_id"]
        remaining = [e for e in self.all_epochs if e != expiring]
        self.assertEqual(len(remaining), len(self.all_epochs) - 1)
        expiry_at = self.wall + seconds_ahead
        waiting = next(vm for vm in self.before_vms if vm.region != WEST)

        # Round 1: every member proves every epoch, and one document still names
        # an older list, so entry waits. The wait carries the wall clock past
        # the epoch's open_not_after.
        self.record_all(
            self.before_vms,
            self.before_images,
            number=1,
            epoch_expiries={expiring: expiry_at},
        )
        self.record(
            waiting,
            image=self.before_images[waiting.key],
            number=1,
            custody_list_raw=self.list_bytes(issued=-60),
            epoch_expiries={expiring: expiry_at},
        )
        first_docs = dict(self.documents)
        # Round 2: nobody proves the expired epoch any more.
        self.record_all(
            self.before_vms,
            self.before_images,
            epochs=remaining,
            number=2,
            epoch_expiries={expiring: expiry_at},
        )
        second_docs = dict(self.documents)

        def round_docs(ip, host):
            self.assertEqual(host, release.HOST)
            docs = first_docs if len(self.challenges) <= 1 else second_docs
            return gate.check.FetchResponse(200, docs[ip])

        def sleep(seconds):
            self.advance(seconds)
            self.wall += seconds

        with patch.object(gate.check, "fetch_sealing_key", side_effect=round_docs), \
                patch.object(self.clock, "sleep", sleep):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(len(self.challenges), 2)
        self.assertGreaterEqual(self.wall, expiry_at)
        decoded = json.loads(bytes.fromhex(out[:-1]).decode("ascii"))
        self.assertEqual(
            decoded["epoch_hashes"], sorted(continuity._epoch_hash(e) for e in remaining)
        )
        self.assertNotIn(continuity._epoch_hash(expiring), decoded["epoch_hashes"])
        self.assertNotIn(expiry_at, decoded["epoch_expiries"])
        return expiry_at

    def test_entry_waits_while_own_list_of_two_images_lacks_the_incoming_image(self):
        # A list issued from the release's own policy that names two images,
        # the donors', and not the incoming one. Entry waits for the
        # publication that names the incoming image, and refuses if none comes.
        without_incoming = self.list_bytes(images=[self.fixture.digest, THIRD], issued=-40)
        self.record_all(
            self.before_vms, self.before_images, number=1, custody_list_raw=without_incoming
        )
        old_docs = dict(self.documents)
        self.set_list(without_incoming, commit=OWN_COMMIT)
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_mismatch)\n")
        self.assertEqual(self.policy_reads, {})

        self.challenges.clear()
        self.reads = {h: 0 for h in release.TRUST_HOSTS}
        self.tick = 1.0
        self.set_list(self.list_bytes(), commit=OWN_COMMIT)
        for h in release.TRUST_HOSTS:
            for n in (1, 2):
                self.pair_overrides[(h, n)] = self.signed(without_incoming, commit=OWN_COMMIT)
        self.record_all(self.before_vms, self.before_images, number=2)
        new_docs = dict(self.documents)

        def round_docs(ip, host):
            self.assertEqual(host, release.HOST)
            docs = old_docs if len(self.challenges) <= 1 else new_docs
            return gate.check.FetchResponse(200, docs[ip])

        with patch.object(gate.check, "fetch_sealing_key", side_effect=round_docs):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(len(self.challenges), 2)
        self.assertEqual(self.policy_reads, {OWN_COMMIT: 1})

    def test_own_list_of_one_image_is_refused_at_once_while_a_document_lags(self):
        # Whose list it is and how many images it names are settled before
        # adoption is waited for: no wait, one round, one policy read.
        single = self.list_bytes(images=[INCOMING])
        self.set_list(single, commit=OWN_COMMIT)
        images = {vm.key: INCOMING for vm in self.before_vms}
        self.record_all(self.before_vms, images, number=1)
        lagging = self.before_vms[0]
        self.record(
            lagging,
            image=INCOMING,
            number=1,
            custody_list_raw=self.list_bytes(images=[self.fixture.digest, INCOMING], issued=-60),
        )
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_single_image)\n")
        self.assertEqual(len(self.challenges), 1)
        self.assertEqual(self.tick, 1.0)
        self.assertEqual(self.policy_reads, {OWN_COMMIT: 1})

    def test_own_list_of_one_image_is_refused_at_once_while_an_epoch_has_one_holder(self):
        # How many images the list names is settled before holders are
        # counted too: every document names the list, one epoch has a single
        # holder, and nothing is waited for.
        self.set_list(self.list_bytes(images=[INCOMING]), commit=OWN_COMMIT)
        images = {vm.key: INCOMING for vm in self.before_vms}
        self.record_all(self.before_vms, images, epochs=self.all_epochs[:-1], number=1)
        self.record(self.before_vms[0], image=INCOMING, number=1)
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_single_image)\n")
        self.assertEqual(len(self.challenges), 1)
        self.assertEqual(self.tick, 1.0)
        self.assertEqual(self.policy_reads, {OWN_COMMIT: 1})

        # The same fleet under a list of two images waits for a second holder.
        self.set_list(self.list_bytes(images=[INCOMING, THIRD]), commit=OWN_COMMIT)
        self.record_all(self.before_vms, images, epochs=self.all_epochs[:-1], number=2)
        self.record(self.before_vms[0], image=INCOMING, number=2)
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (insufficient_holders)\n")

    def test_policy_read_made_while_a_document_lags_is_remembered(self):
        # Round 1: the list is the release's own and one document still names
        # an older list. The policy can be read then, and no longer once the
        # documents have caught up. The first read serves.
        target_vm = self.before_vms[0]
        self.record(
            target_vm,
            image=self.before_images[target_vm.key],
            number=1,
            custody_list_raw=self.list_bytes(issued=-60),
        )
        older_doc = self.documents[target_vm.vm.ip]
        self.record_all(self.before_vms, self.before_images, number=2)
        adopted_doc = self.documents[target_vm.vm.ip]

        def evolving_doc(ip, host):
            self.assertEqual(host, release.HOST)
            if ip == target_vm.vm.ip and len(self.challenges) <= 1:
                return gate.check.FetchResponse(200, older_doc)
            if ip == target_vm.vm.ip:
                return gate.check.FetchResponse(200, adopted_doc)
            return gate.check.FetchResponse(200, self.documents[ip])

        def readable_in_round_one(commit):
            self.policy_reads[commit] = self.policy_reads.get(commit, 0) + 1
            if len(self.challenges) > 1:
                raise release.HostUnavailable("policy unavailable")
            return self.policies[commit]

        with patch.object(gate.check, "fetch_sealing_key", side_effect=evolving_doc), \
                patch.object(release, "read_policy", side_effect=readable_in_round_one):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(len(self.challenges), 2)
        self.assertEqual(self.policy_reads, {OWN_COMMIT: 1})

    def test_empty_fleet_entry_refuses_a_list_of_another_policy(self):
        self.record_all(self.before_vms, self.before_images, epochs=[], number=1)
        self.set_list(self.raw, commit=OTHER_COMMIT)
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_not_own)\n")

    def test_empty_fleet_entry_refuses_an_own_list_of_one_image(self):
        self.set_list(self.list_bytes(images=[INCOMING]), commit=OWN_COMMIT)
        images = {vm.key: INCOMING for vm in self.before_vms}
        self.record_all(self.before_vms, images, epochs=[], number=1)
        code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (list_single_image)\n")
        self.assertEqual(len(self.challenges), 1)
        self.assertEqual(self.tick, 1.0)

    def test_empty_fleet_entry_needs_an_answer_from_every_instance(self):
        self.record_all(self.before_vms, self.before_images, epochs=[], number=1)
        silent = self.before_vms[0]
        del self.proofs[silent.vm.ip, f"{1:064x}"]
        with patch.object(continuity, "ENTRY_SECONDS", 5):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (proof_incomplete)\n")

    def test_the_envelope_is_read_with_a_bound_and_never_without_one(self):
        class Counting:
            """Serves what it is asked for, and records how much that was."""

            def __init__(self, payload):
                self.payload = payload
                self.asked = []

            def read(self, size=-1):
                self.asked.append(size)
                if size is None or size < 0:
                    raise AssertionError("a read without a bound")
                served, self.payload = self.payload[:size], self.payload[size:]
                return served

        line = self.capture_baseline()
        envelope = line[:-1]
        self.assertEqual(line, envelope + "\n")
        identity = continuity.ReleaseIdentity(42, 1, SOURCE, INCOMING)
        shapes = {
            "text": lambda: Counting(line),
            "bytes": lambda: Counting(line.encode("ascii")),
            "text over bytes": lambda: types.SimpleNamespace(buffer=Counting(line.encode("ascii"))),
        }
        for label, make in shapes.items():
            with self.subTest(stream=label, room="enough"), \
                    patch.object(continuity, "MAX_ENVELOPE_CHARS", len(envelope)):
                stream = make()
                read = continuity._read_bounded_stdin(stream)
                self.assertEqual(read, line)
                self.assertEqual(continuity.decode_binding(read, identity).identity, identity)
                self.assertEqual(getattr(stream, "buffer", stream).asked, [len(envelope) + 2])
            # One character less room: the same valid envelope is refused, and
            # no more of the stream was asked for than the smaller bound.
            with self.subTest(stream=label, room="one short"), \
                    patch.object(continuity, "MAX_ENVELOPE_CHARS", len(envelope) - 1):
                stream = make()
                with self.assertRaises(continuity.Refused) as refused:
                    continuity._read_bounded_stdin(stream)
                self.assertEqual(refused.exception.reason, "invalid_binding")
                self.assertEqual(getattr(stream, "buffer", stream).asked, [len(envelope) + 1])
        # A stream of any length costs one bounded read.
        endless = Counting("a" * (4 * continuity.MAX_ENVELOPE_CHARS))
        with self.assertRaises(continuity.Refused):
            continuity._read_bounded_stdin(endless)
        self.assertEqual(endless.asked, [continuity.MAX_ENVELOPE_CHARS + 2])
        self.assertEqual(len(endless.payload), 3 * continuity.MAX_ENVELOPE_CHARS - 2)

    def test_baseline_envelope_holds_a_full_keyring(self):
        # The most the gateway can hold and the most a custody list can name.
        limits = Path(__file__).resolve().parents[1] / "enclave-go/internal/custody/limits.go"
        # Both are one instance's limits, read from the gateway's source, and
        # the verifier's limit on a list is the gateway's.
        gateway_limits = limits.read_text(encoding="utf-8")
        self.assertRegex(gateway_limits, r"(?m)^\tmaxEpochs = 256$")
        self.assertRegex(gateway_limits, r"(?m)^\tmaxListDigests = 64$")
        self.assertEqual(gate.check.MAX_CUSTODY_LIST_DIGESTS, 64)
        identity = continuity.ReleaseIdentity((1 << 63) - 1, (1 << 63) - 1, SOURCE, INCOMING)
        donors = tuple(sorted("sha256:" + sha256(b"donor %d" % i).hexdigest() for i in range(64)))
        hashes = tuple(sorted(sha256(b"epoch %d" % i).hexdigest() for i in range(256)))
        full = continuity.Baseline(
            identity, donors, hashes, (gate.check.MAX_SAFE_INT,) * 256, "f" * 64
        )
        envelope = continuity.encode_binding(full)
        self.assertEqual(len(envelope), 53400)
        self.assertLessEqual(len(envelope), continuity.MAX_ENVELOPE_CHARS)
        self.assertEqual(continuity.decode_binding(envelope + "\n", identity), full)
        # It also passes the bounded reader of the exit step, as text and as bytes.
        for stream in (io.StringIO(envelope + "\n"), io.BytesIO(envelope.encode("ascii") + b"\n")):
            self.assertEqual(
                continuity.decode_binding(continuity._read_bounded_stdin(stream), identity), full
            )
        # One character less room and the same baseline is refused, by name.
        with patch.object(continuity, "MAX_ENVELOPE_CHARS", len(envelope) - 1):
            with self.assertRaises(continuity.Refused) as refused:
                continuity.encode_binding(full)
        self.assertEqual(refused.exception.reason, "envelope_too_large")

    def test_envelope_epoch_expiries_shapes_and_old_schema_refused(self):
        baseline_line = self.capture_baseline()
        base_obj = json.loads(bytes.fromhex(baseline_line[:-1]).decode("ascii"))
        self.inventory.reset_mock()

        def rebuild(mutated):
            obj = copy.deepcopy(mutated)
            body = {k: v for k, v in obj.items() if k != "checksum"}
            obj["checksum"] = continuity._binding_checksum(body)
            return self.make_envelope(obj)

        expiries = base_obj["epoch_expiries"]
        v1_body = {
            k: v for k, v in base_obj.items() if k not in ("checksum", "epoch_expiries")
        }
        v1_body["schema"] = "tr.release-continuity/1"
        v1_checksum = sha256(
            b"tr.release-continuity/1/binding\x00" + continuity._canonical_json(v1_body)
        ).hexdigest()
        v1_envelope = self.make_envelope({**v1_body, "checksum": v1_checksum})

        bad_envelopes = [
            ("missing_expiries", rebuild({k: v for k, v in base_obj.items() if k != "epoch_expiries"})),
            ("too_few_expiries", rebuild({**base_obj, "epoch_expiries": expiries[:-1]})),
            ("too_many_expiries", rebuild({**base_obj, "epoch_expiries": expiries + [1]})),
            ("bool_expiry", rebuild({**base_obj, "epoch_expiries": [True, *expiries[1:]]})),
            ("float_expiry", rebuild({**base_obj, "epoch_expiries": [1.5, *expiries[1:]]})),
            ("zero_expiry", rebuild({**base_obj, "epoch_expiries": [0, *expiries[1:]]})),
            ("negative_expiry", rebuild({**base_obj, "epoch_expiries": [-1, *expiries[1:]]})),
            ("string_expiry", rebuild({**base_obj, "epoch_expiries": ["100", *expiries[1:]]})),
            ("oversized_expiry", rebuild({**base_obj, "epoch_expiries": [gate.check.MAX_SAFE_INT + 1, *expiries[1:]]})),
            ("non_list_expiry", rebuild({**base_obj, "epoch_expiries": None})),
            ("old_schema_v1", v1_envelope),
            ("old_schema_with_expiries", rebuild({**base_obj, "schema": "tr.release-continuity/1"})),
        ]
        for label, bad in bad_envelopes:
            with self.subTest(case=label):
                code, out, err = self.invoke(self.cli_args("after"), stdin_text=bad)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(err, "release continuity refused (invalid_binding)\n")
        self.inventory.assert_not_called()

    def test_policy_sha256_cli_argument_validation(self):
        base_before = ["before", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING]
        base_after = ["after", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING]
        base_outside = ["outside", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING]
        bad_argvs = [
            ("before_missing", base_before),
            ("before_empty", [*base_before, "--policy-sha256", ""]),
            ("before_short", [*base_before, "--policy-sha256", "a" * 63]),
            ("before_long", [*base_before, "--policy-sha256", "a" * 65]),
            ("before_upper", [*base_before, "--policy-sha256", "A" * 64]),
            ("before_non_hex", [*base_before, "--policy-sha256", "g" * 64]),
            (
                "before_duplicate",
                [*base_before, "--policy-sha256", self.own_policy_sha256, "--policy-sha256", self.own_policy_sha256],
            ),
            ("after_with_valid", [*base_after, "--policy-sha256", self.own_policy_sha256]),
            ("after_with_empty", [*base_after, "--policy-sha256", ""]),
            # The report of the rule that does not block yet is given the
            # release's identity and nothing more.
            ("outside_with_valid", [*base_outside, "--policy-sha256", self.own_policy_sha256]),
            ("outside_with_empty", [*base_outside, "--policy-sha256", ""]),
            ("outside_with_another_digest", [*base_outside[:-1], "sha256:" + "A" * 64]),
        ]
        for label, argv in bad_argvs:
            with self.subTest(case=label):
                code, out, err = self.invoke(argv)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(err, "release continuity refused (invalid_arguments)\n")
        self.inventory.assert_not_called()

    def test_verified_answers_validates_names_list_and_open_not_after(self):
        vm = self.before_vms[0]
        epoch_a = self.all_epochs[0]
        epoch_b = self.all_epochs[1]
        valid = {
            "verification": "ok",
            "epochs": [epoch_a],
            "image_digest": self.fixture.digest,
            "draining": 0,
            "names_list": True,
            "open_not_after": {epoch_a: self.wall + 100},
        }
        self.assertEqual(
            continuity._verified_answers({vm.key: valid}, self.before_fleet),
            {vm.key: valid},
        )

        bad_cases = [
            ("names_list_missing", {k: v for k, v in valid.items() if k != "names_list"}),
            ("names_list_int_1", {**valid, "names_list": 1}),
            ("names_list_int_0", {**valid, "names_list": 0}),
            ("names_list_str", {**valid, "names_list": "true"}),
            ("names_list_none", {**valid, "names_list": None}),
            ("expiries_missing", {k: v for k, v in valid.items() if k != "open_not_after"}),
            ("expiries_none", {**valid, "open_not_after": None}),
            ("expiries_list", {**valid, "open_not_after": [self.wall + 100]}),
            ("expiries_missing_key", {**valid, "open_not_after": {}}),
            ("expiries_extra_key", {**valid, "open_not_after": {epoch_a: self.wall + 100, epoch_b: self.wall + 100}}),
            ("expiries_bool_true", {**valid, "open_not_after": {epoch_a: True}}),
            ("expiries_bool_false", {**valid, "open_not_after": {epoch_a: False}}),
            ("expiries_zero", {**valid, "open_not_after": {epoch_a: 0}}),
            ("expiries_negative", {**valid, "open_not_after": {epoch_a: -1}}),
            ("expiries_float", {**valid, "open_not_after": {epoch_a: 1.5}}),
            ("expiries_str", {**valid, "open_not_after": {epoch_a: "100"}}),
            ("expiries_too_large", {**valid, "open_not_after": {epoch_a: gate.check.MAX_SAFE_INT + 1}}),
        ]
        for label, bad in bad_cases:
            with self.subTest(case=label):
                self.assertEqual(
                    continuity._verified_answers({vm.key: bad}, self.before_fleet),
                    {},
                )

    def test_conflicting_epoch_expiry_and_invalid_last_wave_regions_refused(self):
        # Conflicting open_not_after across answers raises proof_incomplete immediately.
        epoch_a = self.all_epochs[0]
        fake_answers = {
            vm.key: {
                "verification": "ok",
                "epochs": [epoch_a],
                "image_digest": self.before_images[vm.key],
                "draining": 0,
                "names_list": True,
                "open_not_after": {epoch_a: self.wall + (100 if i == 0 else 200)},
            }
            for i, vm in enumerate(self.before_vms)
        }
        reader = gate.ProofReader()
        with patch.object(gate, "ProofReader", return_value=reader), \
                patch.object(
                    reader,
                    "collect",
                    return_value=(fake_answers, sha256(self.raw).hexdigest()),
                ):
            code, out, err = self.invoke(self.cli_args("before"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "release continuity refused (proof_incomplete)\n")
        self.assertEqual(len(self.challenges), 1)

        # Invalid LAST_WAVE_REGIONS refuses at start of phase without reading inventory.
        self.inventory.reset_mock()
        for bad_wave in (
            frozenset(),
            frozenset(gate.REGIONS),
            frozenset({"unknown-region"}),
        ):
            with self.subTest(bad_wave=bad_wave), patch.object(
                continuity, "LAST_WAVE_REGIONS", bad_wave
            ):
                code, out, err = self.invoke(self.cli_args("before"))
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(err, "release continuity refused (invalid_fleet)\n")
        self.inventory.assert_not_called()


class OutsideInventoryTests(ContinuityOfflineBase):
    """Entry's third requirement: no machine that could hold a key is outside
    the inventory. Every case is judged as the rule stands in its first
    release, where entry does not judge it and a step of its own reports it,
    and as it stands once it blocks, where entry judges it in its round."""

    NOTE = "::warning::release continuity: a rule that does not block yet would have refused ({})\n"
    NOTHING = "release continuity: a rule that does not block yet would have refused nothing\n"

    def entry(self, blocks, *, seconds=None):
        """Entry as the job runs it. Returns the exit status, stdout and
        stderr; the reads about other machines that it makes are counted."""
        self.challenges.clear()
        self.tick = 1.0
        self.machine_reads = 0
        self.digest_reads = []
        self.read_waits = []
        budget = continuity.ENTRY_SECONDS if seconds is None else seconds
        out, err = io.StringIO(), io.StringIO()
        with patch.object(continuity, "OUTSIDE_INVENTORY_BLOCKS", blocks), \
                patch.object(continuity, "ENTRY_SECONDS", budget):
            code = continuity.main(self.cli_args("before"), stdin=io.StringIO(""), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def report(self, *, seconds=None):
        """The report as its own step runs it, once entry has passed. Returns
        the exit status, stdout and stderr; its reads are counted as entry's."""
        self.tick = 1.0
        self.machine_reads = 0
        self.digest_reads = []
        self.read_waits = []
        budget = continuity.REPORT_SECONDS if seconds is None else seconds
        out, err = io.StringIO(), io.StringIO()
        with patch.object(continuity, "REPORT_SECONDS", budget):
            code = continuity.main(self.cli_args("outside"), stdin=io.StringIO(""), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def assert_entry_does_not_judge_the_rule(self, *, seconds=None):
        """While the rule reports, entry passes as it does without the rule,
        and asks nothing about other machines. Returns its baseline."""
        with patch.object(continuity, "_outside_reason", side_effect=AssertionError("entry judged the rule")):
            code, out, err = self.entry(False, seconds=seconds)
        self.assertEqual((code, err), (0, ""))
        self.assertRegex(out, r"\A[0-9a-f]+\n\Z")
        self.assertEqual((self.machine_reads, self.digest_reads, self.read_waits), (0, [], []))
        return out

    def assert_passes(self, blocks):
        """Passed by entry once the rule blocks. While it reports, entry does
        not judge it, and the report finds nothing."""
        if blocks:
            code, out, err = self.entry(True)
            self.assertEqual((code, err), (0, ""))
            self.assertRegex(out, r"\A[0-9a-f]+\n\Z")
        else:
            self.assert_entry_does_not_judge_the_rule()
            self.assertEqual(self.report(), (0, self.NOTHING, ""))

    def assert_would_refuse(self, reason, *, reads_take=0):
        """Reported while the rule reports, and refused once it blocks."""
        self.assert_entry_does_not_judge_the_rule()
        self.assertEqual(self.report(), (0, self.NOTE.format(reason), ""))
        reported = (self.machine_reads, list(self.digest_reads))
        # One round, and no time left for another. The blocking rule is
        # judged inside the round, so the round lasts as long as its reads.
        code, out, err = self.entry(True, seconds=reads_take + continuity.POLL_SECONDS)
        self.assertEqual((code, out, err), (1, "", f"release continuity refused ({reason})\n"))
        # Both forms made the same reads.
        self.assertEqual((self.machine_reads, self.digest_reads), reported)

    def test_entry_blocks_by_default(self):
        self.assertIs(continuity.OUTSIDE_INVENTORY_BLOCKS, True)
        self.assertIn("outside_inventory", continuity.REASONS)
        self.assertEqual((continuity.OUTSIDE_SECONDS, continuity.MAX_OUTSIDE_READS), (30, 4))
        self.assertEqual(continuity.REPORT_SECONDS, 90)

        # Use the release's own mode. A listed machine in an otherwise
        # passing round prevents entry from handing the rollout a baseline.
        self.other_machines = {STRAY: STRAY_REFERENCE}
        self.registry = {STRAY_REFERENCE: INCOMING}
        with patch.object(continuity, "ENTRY_SECONDS", continuity.POLL_SECONDS):
            result = self.invoke(self.cli_args("before"))
        self.assertEqual(result, (1, "", "release continuity refused (outside_inventory)\n"))
        self.assertEqual((self.machine_reads, self.digest_reads), (1, [STRAY_REFERENCE]))

    def test_entry_checks_list_freshness_after_outside_reads_by_default(self):
        self.set_list(self.list_bytes(issued=-30, expires=10))
        self.record_all(self.before_vms, self.before_images, number=1)
        self.read_seconds["listing"] = 10
        with patch.object(continuity, "ENTRY_SECONDS", 10 + continuity.POLL_SECONDS):
            result = self.invoke(self.cli_args("before"))
        self.assertEqual(result, (1, "", "release continuity refused (list_expired)\n"))
        self.assertEqual(self.machine_reads, 1)

    def test_the_inventorys_own_machines_are_not_outside_it(self):
        for blocks in (False, True):
            with self.subTest(blocks=blocks):
                self.assert_passes(blocks)
                self.assertEqual((self.machine_reads, self.digest_reads), (1, []))

    def test_a_machine_outside_whose_image_the_list_does_not_name_passes(self):
        for blocks in (False, True):
            with self.subTest(blocks=blocks):
                self.other_machines = {STRAY: STRAY_REFERENCE, SECOND_STRAY: STRAY_REFERENCE}
                self.registry = {STRAY_REFERENCE: UNLISTED}
                self.assert_passes(blocks)
                # Two machines with one reference: it is asked for once.
                self.assertEqual(self.digest_reads, [STRAY_REFERENCE])
                # A digest is compared as it stands: nothing is asked.
                self.other_machines = {
                    STRAY: IMAGE + "@" + UNLISTED,
                    SECOND_STRAY: "registry.example/any/other:tag@" + UNLISTED,
                }
                self.registry = {}
                self.assert_passes(blocks)
                self.assertEqual((self.machine_reads, self.digest_reads), (1, []))

    def test_a_machine_outside_with_an_image_the_list_names_refuses(self):
        # The fourth image is on the list and nothing runs it: the rule is
        # about what the list names, not about what the fleet runs.
        self.set_list(self.list_bytes(images=[self.fixture.digest, INCOMING, THIRD, FOURTH]))
        self.record_all(self.before_vms, self.before_images, number=1)
        for listed in (INCOMING, THIRD, self.fixture.digest, FOURTH):
            with self.subTest(listed=listed):
                self.other_machines = {STRAY: STRAY_REFERENCE}
                self.registry = {STRAY_REFERENCE: listed}
                self.assert_would_refuse("outside_inventory")
                self.assertEqual(self.digest_reads, [STRAY_REFERENCE])
                # The same image, named by its digest: nothing is asked.
                self.other_machines = {STRAY: IMAGE + ":gcp-release-5ca1ab1e@" + listed}
                self.registry = {}
                self.assert_would_refuse("outside_inventory")
                self.assertEqual(self.digest_reads, [])
        # One of two is enough, whichever it is.
        self.other_machines = {STRAY: STRAY_REFERENCE, SECOND_STRAY: SECOND_REFERENCE}
        for first, second in ((UNLISTED, INCOMING), (INCOMING, UNLISTED)):
            with self.subTest(first=first, second=second):
                self.registry = {STRAY_REFERENCE: first, SECOND_REFERENCE: second}
                self.assert_would_refuse("outside_inventory")

    def test_of_two_digests_the_one_the_list_names_refuses_wherever_it_sorts(self):
        # Two machines named by digests, one the list does not name and one
        # it does: the second is judged too, after the first, and before it.
        for unlisted, listed in ((IMAGE + "-a@" + UNLISTED, IMAGE + "-b@" + INCOMING),
                                 (IMAGE + "-b@" + UNLISTED, IMAGE + "-a@" + INCOMING)):
            with self.subTest(unlisted=unlisted):
                self.other_machines = {STRAY: unlisted, SECOND_STRAY: listed}
                self.registry = {}
                self.assert_would_refuse("outside_inventory")
                self.assertEqual(self.digest_reads, [])

    def test_a_reference_that_ends_in_a_digest_is_judged_by_that_digest_alone(self):
        # Whatever the name before the digest: a launcher starts the image of
        # that digest from it, or nothing. Of the grammar only one '@', the
        # reference alphabet, and the length a repository name of 255 and a
        # tag of 128 can have with their ':' are kept.
        repository = "registry.example/" + "r" * 144
        self.assertEqual(len(repository), 161)
        names = (
            repository + ":" + "t" * 100,
            "r" * 255 + ":" + "t" * 128,
            "registry.example/a//b",
            "-" + IMAGE,
            IMAGE + ":gcp-release-5ca1ab1e",
        )
        for name in names:
            with self.subTest(name=name[:40]):
                for blocks in (False, True):
                    self.other_machines = {STRAY: name + "@" + UNLISTED}
                    self.registry = {}
                    self.assert_passes(blocks)
                    self.assertEqual(self.digest_reads, [])
                self.other_machines = {STRAY: name + "@" + INCOMING}
                self.assert_would_refuse("outside_inventory")
                self.assertEqual(self.digest_reads, [])

    def test_a_releases_tag_that_the_registry_does_not_resolve_counts_as_listed(self):
        self.other_machines = {STRAY: STRAY_REFERENCE}
        answers = (
            None, OSError("registry"), subprocess.TimeoutExpired("gcloud", 20), b"", b"\n",
            ("sha256:" + "9" * 63).encode(), b"9" * 64, UNLISTED.upper().encode(),
            UNLISTED.encode() + b"\n\n", b" " + UNLISTED.encode(), UNLISTED.encode() + b"\n" + UNLISTED.encode(),
            json.dumps({"image_summary": {"digest": UNLISTED}}).encode(), "sha256:٩".encode() + b"9" * 63,
        )
        for answer in answers:
            with self.subTest(answer=answer):
                self.registry = {STRAY_REFERENCE: answer}
                self.assert_would_refuse("outside_inventory")
                self.assertEqual(self.digest_reads, [STRAY_REFERENCE])
        # The digest alone, with or without its line end, is an answer.
        for answer in (UNLISTED.encode(), UNLISTED.encode() + b"\n"):
            with self.subTest(answer=answer):
                self.registry = {STRAY_REFERENCE: answer}
                self.assert_passes(True)

    def test_a_reference_that_is_no_releases_tag_and_carries_no_digest_counts_as_listed(self):
        # None of these is asked about: only a release's own tag is resolved.
        # A name that is not well formed before a digest is judged by the
        # digest (the test above).
        references = (
            "registry.example/quill/gateway:standby",
            IMAGE + ":latest",
            IMAGE + ":gcp-release-5ca1ab",
            IMAGE + ":gcp-release-5CA1AB1E",
            IMAGE + ":gcp-release-5ca1ab1e ",
            IMAGE + ":gcp-release-" + "a" * 41,
            IMAGE,
            IMAGE.replace("quill-cloud-proxy", "another-project") + ":gcp-release-5ca1ab1e",
            IMAGE.replace("us-central1", "europe-west4") + ":gcp-release-5ca1ab1e",
            IMAGE.replace("enclave-multi", "another-image") + ":gcp-release-5ca1ab1e",
            "x" + IMAGE + ":gcp-release-5ca1ab1e",
            "--format=json",
            "",
            IMAGE + "@sha256:" + "9" * 63,
            IMAGE + "@" + UNLISTED.upper(),
            IMAGE + "@" + UNLISTED + "@" + UNLISTED,
            IMAGE + "@md5:" + "9" * 32,
            IMAGE + "@" + UNLISTED + "\n",
            IMAGE + " @" + UNLISTED,
            "r" * 385 + "@" + UNLISTED,
        )
        for reference in references:
            with self.subTest(reference=reference[:80]):
                self.other_machines = {STRAY: reference}
                self.registry = {}
                self.assert_would_refuse("outside_inventory")
                self.assertEqual(self.digest_reads, [])

    def test_a_digest_after_a_name_of_a_form_no_release_uses_counts_as_listed(self):
        # The reader takes a digest only after a name of the forms that the
        # release's references have (the runbook names them). A registry's
        # own parser takes more: a registry written as a bracketed address
        # with its port, and 385 characters before the '@' where that parser
        # counts the registry apart from the name. Such a reference cannot be
        # told, and counts as one the list names, whatever its digest: the
        # careful side. Nothing is asked about it.
        for name in ("[2001:db8::1]:5000/quill", "registry.example/" + "r" * 240 + ":" + "t" * 127):
            with self.subTest(name=name[:40]):
                self.other_machines = {STRAY: name + "@" + UNLISTED}
                self.registry = {}
                self.assert_would_refuse("outside_inventory")
                self.assertEqual(self.digest_reads, [])

    def test_a_digest_is_compared_before_anything_is_asked(self):
        pinned = {f"us-central1-b/{950 + n}": f"{IMAGE}:gcp-release-{n:08x}@sha256:{n:064x}" for n in range(1, 7)}
        tags = {f"us-central1-b/{970 + n}": f"{IMAGE}:gcp-release-{n:08x}" for n in range(1, 5)}
        for blocks in (False, True):
            with self.subTest(blocks=blocks):
                # Six machines that carry digests take none of the registry reads.
                self.other_machines = dict(pinned)
                self.registry = {}
                self.assert_passes(blocks)
                self.assertEqual(self.digest_reads, [])
                # And leave all four to the machines that carry none.
                self.other_machines = {**pinned, **tags}
                self.registry = {reference: UNLISTED for reference in tags.values()}
                self.assert_passes(blocks)
                self.assertEqual(self.digest_reads, sorted(tags.values()))
        # A listed digest refuses before any tag is asked about, wherever it sorts.
        for key in ("us-central1-b/949", "us-central1-b/999"):
            for name in ("0", "zz"):
                with self.subTest(key=key, name=name):
                    self.other_machines = {**tags, key: f"{IMAGE[:-13]}{name}@{INCOMING}"}
                    self.assert_would_refuse("outside_inventory")
                    self.assertEqual(self.digest_reads, [])

    def test_more_release_tags_outside_than_one_judgement_reads_refuse(self):
        references = [f"{IMAGE}:gcp-release-{n:08x}" for n in range(1, 6)]
        self.registry = {r: UNLISTED for r in references}
        for blocks in (False, True):
            with self.subTest(blocks=blocks):
                self.other_machines = {f"us-central1-b/{950 + n}": r for n, r in enumerate(references[:4])}
                self.assert_passes(blocks)
                self.assertEqual(self.digest_reads, references[:4])
        # A fifth is one too many, and then none is asked about.
        self.other_machines = {f"us-central1-b/{950 + n}": r for n, r in enumerate(references)}
        self.assert_would_refuse("outside_inventory")
        self.assertEqual(self.digest_reads, [])

    def test_a_listing_that_is_not_read_whole_refuses(self):
        whole = {vm.key: GATEWAY_REFERENCE for vm in self.before_vms}
        without_one = dict(list(whole.items())[1:])
        rows = json.loads(self.listing_bytes({**whole, STRAY: STRAY_REFERENCE}))
        cases = dict(
            # gcloud ends with an error when a zone cannot be listed.
            unread=subprocess.CalledProcessError(1, "gcloud"),
            late=subprocess.TimeoutExpired("gcloud", 20),
            too_large=ValueError("cloud response bound"),
            nothing=b"",
            empty={},
            without_one=without_one,
            # A stray is shown, and one of the inventory's own is not.
            without_one_and_a_stray={**without_one, STRAY: STRAY_REFERENCE},
            not_json=b"not json",
            not_a_listing=json.dumps({"rows": rows}).encode(),
            twice=json.dumps([*rows, rows[-1]]).encode(),
            no_reference=json.dumps([*rows[:-1], {**rows[-1], "metadata": {"items": {"key": "tee-image-reference"}}}]).encode(),
            another_key=json.dumps([*rows[:-1], {**rows[-1], "metadata": {"items": {"key": "tee-env-x", "value": "v"}}}]).encode(),
            # The key in another case: should gcloud ever let one through.
            another_case=json.dumps([*rows[:-1], {**rows[-1], "metadata": {"items": {
                "key": "TEE-IMAGE-REFERENCE", "value": STRAY_REFERENCE}}}]).encode(),
            every_item=json.dumps([*rows[:-1], {**rows[-1], "metadata": {"items": [rows[-1]["metadata"]["items"]]}}]).encode(),
            no_zone=json.dumps([*rows[:-1], {k: v for k, v in rows[-1].items() if k != "zone"}]).encode(),
            no_number=json.dumps([*rows[:-1], {**rows[-1], "id": "0"}]).encode(),
        )
        self.registry = {STRAY_REFERENCE: UNLISTED}
        for name, listing in cases.items():
            with self.subTest(name):
                # One for the report, one for the round that refuses.
                self.listings = [listing, listing]
                self.assert_would_refuse("invalid_fleet")
                self.assertEqual((self.machine_reads, self.digest_reads), (1, []))

    def test_a_read_that_raises_is_a_read_that_failed(self):
        self.other_machines = {STRAY: STRAY_REFERENCE}
        self.registry = {STRAY_REFERENCE: UNLISTED}
        with patch.object(gate, "workload_machines", side_effect=RuntimeError("listing")):
            self.assert_would_refuse("invalid_fleet")
        with patch.object(gate, "image_digest", side_effect=RuntimeError("registry")):
            self.assert_would_refuse("outside_inventory")

    def test_a_blocking_rule_asks_again_and_passes_once_the_machine_is_gone(self):
        self.record_all(self.before_vms, self.before_images, number=2)
        self.registry = {STRAY_REFERENCE: INCOMING}
        whole = {vm.key: GATEWAY_REFERENCE for vm in self.before_vms}
        self.listings = [{**whole, STRAY: STRAY_REFERENCE}, whole]
        code, out, err = self.entry(True)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(len(self.challenges), 2)
        self.assertEqual(self.tick, 1.0 + continuity.POLL_SECONDS)
        self.assertEqual((self.machine_reads, self.digest_reads), (2, [STRAY_REFERENCE]))
        # And the same when it was the listing that could not be read.
        self.listings = [OSError("listing"), whole]
        code, out, err = self.entry(True)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(len(self.challenges), 2)
        self.assertEqual((self.machine_reads, self.digest_reads), (2, []))

    def test_a_round_that_asks_again_asks_the_registry_again(self):
        # The first round reads the stray's tag, which names an image the list
        # does not name, and refuses for another machine whose tag the
        # registry does not resolve. The second round finds the stray alone,
        # and the registry now names a listed image for the same tag: what
        # the first round was told is not taken for it.
        self.record_all(self.before_vms, self.before_images, number=2)
        whole = {vm.key: GATEWAY_REFERENCE for vm in self.before_vms}
        self.listings = [
            {**whole, STRAY: STRAY_REFERENCE, THIRD_STRAY: LATER_REFERENCE},
            {**whole, STRAY: STRAY_REFERENCE},
        ]
        self.registry = {STRAY_REFERENCE: [UNLISTED, INCOMING], LATER_REFERENCE: None}
        code, out, err = self.entry(True, seconds=continuity.POLL_SECONDS + 1)
        self.assertEqual((code, out, err), (1, "", "release continuity refused (outside_inventory)\n"))
        self.assertEqual(len(self.challenges), 2)
        self.assertEqual(self.machine_reads, 2)
        self.assertEqual(self.digest_reads, [STRAY_REFERENCE, LATER_REFERENCE, STRAY_REFERENCE])

    def test_the_machines_are_read_after_everything_else_of_the_round_has_passed(self):
        # A fleet that changed between the round's two inventories is refused
        # as that, in both forms, and the machines are not read at all.
        joined = member(len(gate.REGIONS) + 2, WEST, self.prior_templates[WEST])
        grown = fleet(*self.before_vms, joined, targets=dict(self.prior_templates))
        self.other_machines = {STRAY: STRAY_REFERENCE}
        self.registry = {STRAY_REFERENCE: INCOMING}
        for blocks in (False, True):
            with self.subTest(blocks=blocks):
                self.inventory.side_effect = [self.before_fleet, grown]
                code, out, err = self.entry(blocks, seconds=continuity.POLL_SECONDS)
                self.assertEqual((code, out, err), (1, "", "release continuity refused (fleet_changed)\n"))
                self.assertEqual((self.machine_reads, self.digest_reads), (0, []))
        self.inventory.side_effect = None
        # A gateway that its group made after the round's second inventory is
        # in the listing and not in that inventory. The blocking rule refuses
        # the round and asks again, and the next round's inventory holds it.
        self.record_all(self.before_vms, self.before_images, number=2)
        self.record(joined, image=THIRD, number=2)
        self.other_machines = {}
        self.registry = {GATEWAY_REFERENCE: THIRD}
        whole = {vm.key: GATEWAY_REFERENCE for vm in self.before_vms}
        self.listings = [{**whole, joined.key: GATEWAY_REFERENCE}]
        self.inventory.side_effect = [self.before_fleet, self.before_fleet, grown, grown]
        code, out, err = self.entry(True)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(len(self.challenges), 2)
        self.assertEqual((self.machine_reads, self.digest_reads), (2, [GATEWAY_REFERENCE]))
        # The last thing a round asks is whether its list is still fresh. The
        # blocking rule's reads come before that: a list that ends while they
        # run refuses the round. Entry without the rule makes no such reads.
        self.inventory.side_effect = None
        self.registry = {}
        self.set_list(self.list_bytes(issued=-30, expires=10))
        self.record_all(self.before_vms, self.before_images, number=1)
        self.read_seconds = {"listing": 12, "registry": 0}
        code, out, err = self.entry(True, seconds=12 + continuity.POLL_SECONDS)
        self.assertEqual((code, out, err), (1, "", "release continuity refused (list_expired)\n"))
        self.assertEqual(self.machine_reads, 1)
        self.assert_entry_does_not_judge_the_rule()

    def test_the_reads_take_what_is_left_of_their_time_and_no_more(self):
        self.other_machines = {STRAY: STRAY_REFERENCE, SECOND_STRAY: SECOND_REFERENCE}
        self.registry = {STRAY_REFERENCE: UNLISTED, SECOND_REFERENCE: UNLISTED}
        for blocks in (False, True):
            with self.subTest(blocks=blocks):
                # No read waits longer than one read may. Each is made on
                # entry's own thread, so that none is left running behind it.
                self.read_seconds = {"listing": 0, "registry": 0}
                self.read_threads.clear()
                self.assert_passes(blocks)
                self.assertEqual(self.read_waits, [gate.READ_SECONDS] * 3)
                self.assertEqual(self.read_threads, {threading.get_ident()})
                # Each takes what the ones before it left of the whole.
                self.read_seconds = {"listing": 17, "registry": 6}
                self.assert_passes(blocks)
                self.assertEqual(self.read_waits, [gate.READ_SECONDS, 13, 7])
        # With nothing left the next reference is not asked about, and
        # counts as listed. Both forms: the report, then the round.
        self.read_seconds = {"listing": 17, "registry": 13}
        waits = []
        observe = self.observe

        def kept(args, deadline):
            waits.append(min(gate.READ_SECONDS, deadline - self.tick))
            return observe(args, deadline)

        with patch.object(gate, "read_observer_group", side_effect=kept):
            self.assert_would_refuse("outside_inventory", reads_take=continuity.OUTSIDE_SECONDS)
        self.assertEqual(self.digest_reads, [SECOND_REFERENCE])
        self.assertEqual(waits, [gate.READ_SECONDS, 13, 0] * 2)
        # A read that takes longer than it is given ends when its time is
        # over, and counts as a reference not told.
        self.read_seconds = {"listing": 0, "registry": 25}
        self.assert_would_refuse("outside_inventory", reads_take=gate.READ_SECONDS)
        self.assertEqual(self.read_waits, [gate.READ_SECONDS, gate.READ_SECONDS])
        self.assertEqual(self.digest_reads, [SECOND_REFERENCE])
        # Nor does a read wait past its caller's own time. The report's
        # reads get what is left of the report's time, here its last second.
        self.read_seconds = {"listing": 0, "registry": 0}
        self.assertEqual(self.report(seconds=1), (0, self.NOTHING, ""))
        self.assertEqual(self.read_waits, [1, 1, 1])
        # The rule that blocks reads inside the round, and its reads get
        # what is left of entry's time in the same way. The round ends in
        # entry's last second.
        passes_at = self.tick_when_the_round_passes()
        code, out, err = self.entry(True, seconds=passes_at - 1.0 + 1)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self.read_waits, [1, 1, 1])
        # A read of the round that ends with entry's time ends the entry,
        # whatever it found, as every other read of a round does. Entry
        # without the rule makes no such read, and passes in the same time.
        self.other_machines = {}
        self.read_seconds = {"listing": 1, "registry": 0}
        code, out, err = self.entry(True, seconds=passes_at - 1.0 + 1)
        self.assertEqual((code, out, err), (1, "", "release continuity refused (deadline_exceeded)\n"))
        self.assert_entry_does_not_judge_the_rule(seconds=passes_at - 1.0 + 1)

    def tick_when_the_round_passes(self):
        seen = []
        encode = continuity.encode_binding

        def note(baseline):
            seen.append(self.tick)
            return encode(baseline)

        with patch.object(continuity, "encode_binding", side_effect=note):
            self.entry(False)
        return seen[0]

    def test_a_refusal_for_another_reason_reports_nothing(self):
        self.other_machines = {STRAY: STRAY_REFERENCE}
        self.registry = {STRAY_REFERENCE: INCOMING}
        self.set_list(self.list_bytes(images=[self.fixture.digest, THIRD], issued=-40))
        for blocks in (False, True):
            with self.subTest(blocks=blocks):
                code, out, err = self.entry(blocks, seconds=continuity.POLL_SECONDS)
                self.assertEqual((code, out), (1, ""))
                self.assertNotIn("warning", err)
                self.assertRegex(err, r"\Arelease continuity refused \([a-z_]+\)\n\Z")
                self.assertEqual((self.machine_reads, self.digest_reads), (0, []))

    def test_entry_is_the_same_whatever_is_outside_while_the_rule_reports(self):
        alone = self.assert_entry_does_not_judge_the_rule()
        # A machine outside whose image the list names, a listing that would
        # take far longer than its time, and a registry that would hang:
        # entry reads none of them, and its baseline and exit are the same.
        self.other_machines = {STRAY: STRAY_REFERENCE}
        self.registry = {STRAY_REFERENCE: INCOMING}
        self.read_seconds = {"listing": 10 ** 6, "registry": 10 ** 6}
        self.assertEqual(self.assert_entry_does_not_judge_the_rule(), alone)

    def test_the_report_reads_for_itself_what_the_rule_takes_from_entry(self):
        # The inventory, whose groups must be settled, and the list that both
        # trust hosts serve, alike and naming the release's image, read as
        # entry's round reads them; then the judgement, which ends when the
        # report's own time does.
        handed = []
        judge = continuity._outside_reason

        def judged(fleet_read, listed, phase_end):
            handed.append((fleet_read, set(listed), phase_end))
            return judge(fleet_read, listed, phase_end)

        reads = dict(self.reads)
        with patch.object(continuity, "_outside_reason", side_effect=judged), \
                patch.object(continuity, "_validate_fleet", wraps=continuity._validate_fleet) as validate:
            self.assertEqual(self.report(), (0, self.NOTHING, ""))
        validate.assert_called_once_with(self.before_fleet)
        self.assertEqual(handed, [(frozenset(self.before_fleet.members), {self.fixture.digest, INCOMING, THIRD},
                                   1.0 + continuity.REPORT_SECONDS)])
        self.assertEqual(self.inventory.call_args, call(strict=True))
        self.assertEqual({h: self.reads[h] - reads[h] for h in release.TRUST_HOSTS},
                         {h: 1 for h in release.TRUST_HOSTS})
        self.assertEqual(self.challenges, [])
        # What it cannot read whole it reports by the reason entry's round
        # gives for it, without judging the rule.
        first, second = release.TRUST_HOSTS[:2]
        unsettled = replace(self.before_fleet, stable={**self.before_fleet.stable, WEST: False})

        def late_inventory(**kwargs):
            self.advance(continuity.REPORT_SECONDS)
            return self.before_fleet

        cases = (
            ("inventory_unread", lambda: setattr(self.inventory, "side_effect", RuntimeError("inventory")),
             "invalid_fleet"),
            ("group_unsettled", lambda: setattr(self.inventory, "return_value", unsettled), "invalid_fleet"),
            ("time_over", lambda: setattr(self.inventory, "side_effect", late_inventory), "deadline_exceeded"),
            ("one_host_without_a_list",
             lambda: self.pair_overrides.__setitem__((first, self.reads[first] + 1), None), "list_unavailable"),
            ("hosts_differ", lambda: self.pair_overrides.__setitem__(
                (second, self.reads[second] + 1), self.signed(self.list_bytes(issued=-31))), "list_mismatch"),
            ("list_without_the_release",
             lambda: self.set_list(self.list_bytes(images=[self.fixture.digest, THIRD])), "list_mismatch"),
        )
        default_pair, raw = self.default_pair, self.raw
        for name, arrange, reason in cases:
            with self.subTest(name), patch.object(continuity, "_outside_reason",
                                                  side_effect=AssertionError("judged")):
                arrange()
                self.assertEqual(self.report(), (0, self.NOTE.format(reason), ""))
                self.assertEqual((self.machine_reads, self.digest_reads), (0, []))
            self.inventory.side_effect = None
            self.inventory.return_value = self.before_fleet
            self.default_pair, self.raw = default_pair, raw
        # Whatever the judgement raises, the report says one line of its form
        # and exits 0: a refusal by its reason, and anything else as a fault
        # of the rule's own code, so that it is not first seen when it blocks.
        for failure, said in (
            (RuntimeError("judgement"), "internal_error"),
            (continuity.Refused("clock_error"), "clock_error"),
            (KeyError("fleet"), "internal_error"),
            (KeyboardInterrupt(), "internal_error"),
        ):
            with self.subTest(failure=type(failure).__name__), \
                    patch.object(continuity, "_outside_reason", side_effect=failure):
                self.assertEqual(self.report(), (0, self.NOTE.format(said), ""))
        # Nothing that it read is printed, nor what a machine is told.
        self.other_machines = {STRAY: STRAY_REFERENCE}
        self.registry = {STRAY_REFERENCE: INCOMING}
        code, out, err = self.report()
        self.assertEqual((code, out, err), (0, self.NOTE.format("outside_inventory"), ""))
        for word in (STRAY, STRAY_REFERENCE, INCOMING, "900"):
            self.assertNotIn(word, out)
        # And a stdout that cannot be written changes nothing of its exit.
        class Full(io.StringIO):
            def flush(self):
                raise OSError("full")

        self.assertEqual(continuity.main(self.cli_args("outside"), stdin=io.StringIO(""), stdout=Full(),
                                         stderr=io.StringIO()), 0)

    def test_the_judgement_ends_at_the_instant_its_callers_time_ends(self):
        # Each caller hands the judgement the instant at which its own time
        # ends, never the time it had left when it looked: the report the end
        # of the report's time, and the blocking entry the end of entry's.
        handed = []
        judge = continuity._outside_reason

        def judged(fleet_read, listed, phase_end):
            handed.append(phase_end)
            return judge(fleet_read, listed, phase_end)

        with patch.object(continuity, "_outside_reason", side_effect=judged):
            self.assertEqual(self.report(), (0, self.NOTHING, ""))
            code, out, err = self.entry(True)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(handed, [1.0 + continuity.REPORT_SECONDS, 1.0 + continuity.ENTRY_SECONDS])
        # A judgement that starts after that instant starts no read, and
        # refuses. Here the caller's time ends at 101; the judgement was due
        # at 100, with a second left, and starts at 102.
        self.tick = 102.0
        self.machine_reads, self.read_waits = 0, []
        self.assertEqual(continuity._outside_reason(self.before_fleet.members, (INCOMING,), 101.0), "invalid_fleet")
        self.assertEqual((self.machine_reads, self.read_waits), (0, [-1.0]))
        # So in the round: the time it is called at is past the end of entry's
        # time, and entry ends there, whatever the judgement would have found.
        def starting_late(fleet_read, listed, phase_end):
            self.tick = phase_end + 1
            return judge(fleet_read, listed, phase_end)

        with patch.object(continuity, "_outside_reason", side_effect=starting_late):
            code, out, err = self.entry(True)
        self.assertEqual((code, out, err), (1, "", "release continuity refused (deadline_exceeded)\n"))
        self.assertEqual((self.machine_reads, self.read_waits), (0, [-1.0]))

    def test_an_answer_parsed_only_after_the_judgements_end_is_not_taken(self):
        # The bytes of an answer are there ten milliseconds before the
        # judgement ends, and parsing them takes fifty: the answer is whole
        # only after the end, and counts as a read that came too late. The
        # report's time, and so its judgement, ends at 11 here.
        harness = self

        class Slow(bytes):
            def decode(self, *args, **kwargs):
                harness.advance(0.05)
                return bytes.decode(self, *args, **kwargs)

        whole = {vm.key: GATEWAY_REFERENCE for vm in self.before_vms}
        # The judgement still has time, but this read's own twenty seconds
        # end during decoding. The report warns and entry emits no baseline.
        self.read_seconds = {"listing": 19.99, "registry": 0}
        self.listings = [Slow(self.listing_bytes({**whole, STRAY: "x@" + UNLISTED}))] * 2
        self.assert_would_refuse("invalid_fleet", reads_take=20)
        self.assertEqual(self.machine_reads, 1)
        for early, said in ((0.06, self.NOTHING), (0.01, self.NOTE.format("invalid_fleet"))):
            with self.subTest(listing_early=early):
                self.read_seconds = {"listing": 10 - early, "registry": 0}
                self.listings = [Slow(self.listing_bytes(whole))]
                self.assertEqual(self.report(seconds=10), (0, said, ""))
                self.assertEqual(self.machine_reads, 1)
        self.other_machines = {STRAY: STRAY_REFERENCE}
        self.registry = {STRAY_REFERENCE: Slow(UNLISTED.encode() + b"\n")}
        self.read_seconds = {"listing": 1, "registry": 19.99}
        self.assert_would_refuse("outside_inventory", reads_take=21)
        self.assertEqual(self.digest_reads, [STRAY_REFERENCE])
        for early, said in ((0.06, self.NOTHING), (0.01, self.NOTE.format("outside_inventory"))):
            with self.subTest(registry_early=early):
                self.read_seconds = {"listing": 0, "registry": 10 - early}
                self.assertEqual(self.report(seconds=10), (0, said, ""))
                self.assertEqual(self.digest_reads, [STRAY_REFERENCE])
        # In the round, the judgement's own thirty seconds end before entry's
        # time does, and the same holds for them, in both forms.
        for early, blocks in ((0.06, False), (0.06, True)):
            with self.subTest(early=early, blocks=blocks):
                self.read_seconds = {"listing": 15.99, "registry": 14.01 - early}
                self.assert_passes(blocks)
        self.read_seconds = {"listing": 15.99, "registry": 14.01 - 0.01}
        self.assert_would_refuse("outside_inventory", reads_take=continuity.OUTSIDE_SECONDS)
        self.assertEqual(self.digest_reads, [STRAY_REFERENCE])

    def test_the_final_digest_check_and_judgement_count_against_the_deadline(self):
        self.other_machines = {STRAY: STRAY_REFERENCE}
        self.registry = {STRAY_REFERENCE: UNLISTED}
        self.read_seconds = {"listing": 15, "registry": 14.99}
        match = release.DIGEST.fullmatch

        def delayed_match(value):
            if value == UNLISTED:
                self.advance(0.05)
            return match(value)

        with patch.object(release, "DIGEST", wraps=release.DIGEST) as pattern:
            pattern.fullmatch.side_effect = delayed_match
            self.assert_would_refuse("outside_inventory", reads_take=continuity.OUTSIDE_SECONDS)
        self.assertEqual(self.digest_reads, [STRAY_REFERENCE])

        # The read itself returned on time. The caller still has to compare
        # its answer before the entire judgement expires.
        read = gate.image_digest

        def delayed_return(*args):
            answer = read(*args)
            self.advance(0.05)
            return answer

        with patch.object(gate, "image_digest", side_effect=delayed_return):
            self.assert_would_refuse("outside_inventory", reads_take=continuity.OUTSIDE_SECONDS)
        self.assertEqual(self.digest_reads, [STRAY_REFERENCE])

    def test_the_rule_holds_when_no_epoch_is_live(self):
        self.record_all(self.before_vms, self.before_images, epochs=[], number=1)
        self.assert_passes(False)
        self.record_all(self.before_vms, self.before_images, epochs=[], number=1)
        self.other_machines = {STRAY: STRAY_REFERENCE}
        self.registry = {STRAY_REFERENCE: INCOMING}
        self.assert_entry_does_not_judge_the_rule()
        self.assertEqual(self.report(), (0, self.NOTE.format("outside_inventory"), ""))
        self.record_all(self.before_vms, self.before_images, epochs=[], number=1)
        code, out, err = self.entry(True, seconds=continuity.POLL_SECONDS)
        self.assertEqual((code, out, err), (1, "", "release continuity refused (outside_inventory)\n"))

    def test_no_phase_after_entry_reads_the_machines(self):
        code, envelope, err = self.entry(True)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual((self.machine_reads, self.digest_reads), (1, []))
        self.set_list(self.list_bytes(issued=-10))
        # Whether the rule reports or blocks: it is entry's rule, which its
        # report judges while it does not block.
        for number, blocks in ((2, False), (3, True)):
            with self.subTest(blocks=blocks), patch.object(continuity, "OUTSIDE_INVENTORY_BLOCKS", blocks):
                self.switch_to_after(number=number)
                code, out, err = self.invoke(self.cli_args("after"), stdin_text=envelope)
                self.assertEqual((code, out, err), (0, continuity.SUCCESS_OUTPUT + "\n", ""))
                self.assertEqual((self.machine_reads, self.digest_reads), (1, []))


class OutsideReadsEndTests(unittest.TestCase):
    """The reads of the rule about machines outside the inventory, made by
    real processes: a read that its time does not cover ends, with every
    process it started, when that time is over."""

    def judge(self, hangs, seconds):
        own = member(1, WEST)
        listing = ContinuityOfflineBase.listing_bytes({own.key: GATEWAY_REFERENCE, STRAY: STRAY_REFERENCE})
        with hanging_gcloud(hangs, seconds, listing) as (marker, started):
            began = real_time.monotonic()
            reason = continuity._outside_reason(fleet(own).members, (INCOMING,), began + seconds)
            assert_the_read_ended_with_all_it_started(self, marker, started, began, seconds)
        return reason, [child.args[1:3] for child in started]

    def test_a_listing_that_does_not_end_in_its_time_is_ended(self):
        reason, started = self.judge("compute", 0.5)
        self.assertEqual((reason, started), ("invalid_fleet", [["compute", "instances"]]))

    def test_a_registry_read_that_does_not_end_in_its_time_is_ended(self):
        # The listing answers at once, but its start counts against the
        # judgement's time too: it is given room for a slow start.
        reason, started = self.judge("artifacts", 3.0)
        self.assertEqual((reason, started), ("outside_inventory", [["compute", "instances"], ["artifacts", "docker"]]))

    def assert_report(self, reason):
        out, err = io.StringIO(), io.StringIO()
        args = ["outside", "--run", "42", "--attempt", "1", "--source", SOURCE, "--incoming", INCOMING]
        status = continuity.main(args, stdin=io.StringIO(""), stdout=out, stderr=err)
        self.assertEqual((status, out.getvalue(), err.getvalue()), (0, OutsideInventoryTests.NOTE.format(reason), ""))

    def test_a_failed_inventory_leaves_no_delayed_helper(self):
        with hanging_gcloud("compute", 0, fail=True) as (marker, started):
            began = real_time.monotonic()
            self.assert_report("invalid_fleet")
            self.assertTrue(marker.with_name("started").exists())
            self.assertEqual(len(started), 1)
            self.assertIsNotNone(started[0].returncode)
            assert_the_group_is_gone(self, started[0])
            real_time.sleep(max(0, began + 3.5 - real_time.monotonic()))
            self.assertFalse(marker.exists())

    def test_the_report_ends_timed_out_inventory_and_list_workers(self):
        read = gate.read_observer_group

        def worker(command, deadline):
            # For the list test, supply the settled inventory and let each
            # real list worker start the hanging stand-in at its first fetch.
            if command[-1] == "inventory" and kind == "lists":
                return b'["us-central1-a/1"]'
            if command[-1] == "lists":
                command[3] = (
                    "import subprocess\n"
                    "from tools import release_custody as release\n"
                    "release.fetch = lambda *args: subprocess.check_output(['gcloud', 'fetch'])\n"
                ) + command[3]
            return read(command, deadline)

        for kind, operation, reason in (("inventory", "compute", "invalid_fleet"),
                                        ("lists", "fetch", "list_unavailable")):
            seconds = 1
            with self.subTest(kind=kind), hanging_gcloud(operation, seconds) as (marker, started), \
                    patch.object(continuity, "INVENTORY_SECONDS", seconds), \
                    patch.object(gate, "READ_SECONDS", seconds), \
                    patch.object(gate, "read_observer_group", side_effect=worker):
                began = real_time.monotonic()
                self.assert_report(reason)
                self.assertTrue(marker.with_name("started").exists())
                self.assertEqual(len(started), 1)
                assert_the_read_ended_with_all_it_started(self, marker, started, began, seconds)


class LastWaveTests(ContinuityOfflineBase):
    """The check before the last wave of a release (``last-wave``)."""

    PASSED = (0, continuity.SUCCESS_OUTPUT + "\n", "")

    @staticmethod
    def refused(reason):
        return (1, "", f"release continuity refused ({reason})\n")

    def at_last_wave(self, *, baseline_epochs=None, epoch_expiries=None):
        """Capture a baseline, then stand the fleet where the check before the
        last wave finds it: every other region replaced, the last one not yet."""
        if baseline_epochs is not None or epoch_expiries is not None:
            self.record_all(
                self.before_vms,
                self.before_images,
                epochs=baseline_epochs,
                number=1,
                epoch_expiries=epoch_expiries,
            )
        self.baseline = self.capture_baseline()
        self.west = [vm for vm in self.before_vms if vm.region == WEST]
        self.outside = [vm for vm in self.after_vms if vm.region != WEST]
        self.assertEqual((len(self.west), len(self.outside)), (2, 3))
        self.targets = {
            r: self.prior_templates[r] if r == WEST else self.next_templates[r]
            for r in gate.REGIONS
        }
        self.images = {vm.key: self.before_images[vm.key] for vm in self.west}
        self.images.update({vm.key: INCOMING for vm in self.outside})
        self.stand()

    def stand(self, west=None, outside=None, **changes):
        members = [
            *(self.west if west is None else west),
            *(self.outside if outside is None else outside),
        ]
        self.inventory.side_effect = None
        self.inventory.return_value = replace(
            fleet(*members, targets=dict(self.targets)), **changes
        )
        return self.inventory.return_value

    def answers(self, holdings=None, *, draining=None, number=None, epoch_expiries=None):
        """Record one round's signed answers. ``holdings`` names the epochs an
        instance proves; an instance it leaves out proves every epoch."""
        number = len(self.challenges) + 1 if number is None else number
        for vm in (*self.west, *self.outside):
            self.record(
                vm,
                image=self.images[vm.key],
                epochs=(holdings or {}).get(vm.key),
                draining=(draining or {}).get(vm.key, 0),
                number=number,
                epoch_expiries=epoch_expiries,
            )
        return number

    def silence(self, vm, number):
        del self.proofs[vm.vm.ip, f"{number:064x}"]

    def check(self, *, budget=5):
        with patch.object(continuity, "LAST_WAVE_SECONDS", budget):
            return self.invoke(self.cli_args("last-wave"), stdin_text=self.baseline)

    def test_passes_with_two_holders_outside_while_the_wave_drains(self):
        self.at_last_wave()
        # Only the entry that captured our baseline inventories the project.
        self.assertEqual((self.machine_reads, self.digest_reads), (1, []))
        self.machine_reads = 0
        # Exactly two: the third instance outside the wave holds nothing.
        two = {self.outside[2].key: []}
        self.answers(two)
        self.assertEqual(self.check(), self.PASSED)
        # The baseline's challenge, and one round.
        self.assertEqual(len(self.challenges), 2)
        # Which machines the project shows is not this check's question,
        # whether the rule reports or blocks.
        self.assertEqual((self.machine_reads, self.digest_reads), (0, []))
        self.answers(two)
        with patch.object(continuity, "OUTSIDE_INVENTORY_BLOCKS", False):
            self.assertEqual(self.check(), self.PASSED)
        self.assertEqual((self.machine_reads, self.digest_reads), (0, []))

        # The wave's instances may carry a drain value already. One carries
        # it and says so in its answer, the other only carries it.
        drained = [replace(vm, drain="release:42") for vm in self.west]
        self.stand(west=drained)
        self.answers(two, draining={self.west[0].key: 1})
        self.assertEqual(self.check(), self.PASSED)

    def test_an_epoch_with_one_holder_outside_the_wave_is_refused(self):
        self.at_last_wave()
        rest = self.all_epochs[:-1]
        _, second, third = self.outside
        # Both instances of the wave hold the last epoch, and one outside it:
        # three holders, of which the wave removes two.
        self.answers({second.key: rest, third.key: rest})
        self.assertEqual(self.check(), self.refused("insufficient_outside_holders"))

        # Two outside are enough. The third may hold nothing.
        self.answers({third.key: []})
        self.assertEqual(self.check(), self.PASSED)

    def test_waits_for_a_second_holder_and_asks_again(self):
        self.at_last_wave()
        first = self.answers(number=2)
        self.answers(number=3)
        self.silence(self.outside[1], first)
        self.silence(self.outside[2], first)
        started = self.tick
        self.assertEqual(self.check(budget=60), self.PASSED)
        self.assertEqual(len(self.challenges), 3)
        self.assertEqual(len(set(self.challenges)), 3)
        self.assertEqual(self.tick - started, continuity.POLL_SECONDS)

    def test_every_instance_of_the_wave_must_answer(self):
        self.at_last_wave()
        self.silence(self.west[1], self.answers())
        self.assertEqual(self.check(), self.refused("proof_incomplete"))

        # Outside the wave an instance that does not answer is no holder, and
        # nothing more.
        self.silence(self.outside[0], self.answers())
        self.assertEqual(self.check(), self.PASSED)

    def test_an_epoch_that_only_the_wave_holds_is_required(self):
        rest = self.all_epochs[:-1]
        self.at_last_wave(baseline_epochs=rest)
        # The last epoch was not there at the release's entry. One instance of
        # the wave holds it now, and nobody outside.
        outside_rest = {vm.key: rest for vm in self.outside}
        self.answers({**outside_rest, self.west[1].key: rest})
        self.assertEqual(self.check(), self.refused("insufficient_outside_holders"))

        self.answers({self.outside[2].key: rest, self.west[1].key: rest})
        self.assertEqual(self.check(), self.PASSED)

    def test_an_epoch_the_wave_held_in_an_earlier_round_stays_required(self):
        rest = self.all_epochs[:-1]
        self.at_last_wave(baseline_epochs=rest)
        # The last epoch was not there at the release's entry. In the first
        # round one instance of the wave proves it, and nobody outside. In
        # the round after it no answer has the epoch any more. Its open
        # window has not ended, and nothing shows that two instances outside
        # hold what the wave held: the epoch is still asked for.
        without = {vm.key: rest for vm in (*self.west, *self.outside)}
        once = {key: held for key, held in without.items() if key != self.west[1].key}
        self.answers(once, number=2)
        self.answers(without, number=3)
        started = self.tick
        self.assertEqual(self.check(budget=8), self.refused("insufficient_outside_holders"))
        self.assertEqual((len(self.challenges), self.tick - started), (3, 8))

        # The second round is judged like any other: with two holders outside
        # the wave by then, it passes.
        first, second, third = self.outside
        self.answers(once, number=4)
        self.answers({**without, first.key: self.all_epochs, second.key: self.all_epochs}, number=5)
        self.assertEqual(self.check(budget=8), self.PASSED)
        self.assertEqual(len(self.challenges), 5)

        # And a check that never saw the wave hold the epoch does not ask for
        # it: its one round is the second round above.
        self.answers(without)
        self.assertEqual(self.check(budget=8), self.PASSED)
        self.assertEqual(len(self.challenges), 6)

    def test_an_epoch_held_only_outside_the_wave_is_not_required(self):
        rest = self.all_epochs[:-1]
        self.at_last_wave(baseline_epochs=rest)
        # One instance outside the wave alone holds the last epoch. The wave
        # takes no holder of it away.
        self.answers({vm.key: rest for vm in (*self.west, *self.outside[1:])})
        self.assertEqual(self.check(), self.PASSED)

    def test_an_instance_outside_is_a_holder_only_while_nothing_touches_it(self):
        self.at_last_wave()
        kinds = {
            "says it is draining": (lambda vm: vm, 1),
            "carries a drain value": (lambda vm: replace(vm, drain="release:42"), 0),
            "carries an empty drain value": (lambda vm: replace(vm, drain=""), 0),
            "is being recreated": (lambda vm: replace(vm, action="RECREATING"), 0),
            "is being deleted": (lambda vm: replace(vm, action="DELETING"), 0),
            "is on another template": (lambda vm: replace(vm, template=PREFIX + "other"), 0),
        }
        for label, (change, draining) in kinds.items():
            first, second, third = self.outside
            with self.subTest(case=label, touched=2):
                self.stand(outside=[first, change(second), change(third)])
                self.answers(draining={second.key: draining, third.key: draining})
                self.assertEqual(self.check(), self.refused("insufficient_outside_holders"))
            with self.subTest(case=label, touched=1):
                self.stand(outside=[first, second, change(third)])
                self.answers(draining={third.key: draining})
                self.assertEqual(self.check(), self.PASSED)

    def test_only_the_waves_region_must_be_settled(self):
        self.at_last_wave()
        settled = self.stand()
        other = self.outside[0].region
        created = member(40, other, self.next_templates[other], action="CREATING")
        created = replace(created, vm=replace(created.vm, ip=None))
        loose = {
            "an unstable group": replace(settled, stable={**settled.stable, other: False}),
            "an instance without a machine": replace(
                settled, without_vm={other: ["quill-enclave-mig-unit-40"]}
            ),
            "an instance being created": fleet(
                *self.west, *self.outside, created, targets=dict(self.targets)
            ),
            "no instance at all": fleet(
                *self.west, *self.outside[1:], targets=dict(self.targets)
            ),
        }
        for label, standing in loose.items():
            with self.subTest(outside=label):
                self.inventory.return_value = standing
                self.answers()
                self.assertEqual(self.check(), self.PASSED)

        first, second = self.west
        strict = {
            "an unstable group": replace(settled, stable={**settled.stable, WEST: False}),
            "an instance without a machine": replace(
                settled, without_vm={WEST: ["quill-enclave-mig-unit-41"]}
            ),
            "an instance being recreated": self.stand(
                west=[first, replace(second, action="RECREATING")]
            ),
            "an instance on another template": self.stand(
                west=[first, replace(second, template=PREFIX + "other")]
            ),
            "an instance without an address": self.stand(
                west=[first, replace(second, vm=replace(second.vm, ip=None))]
            ),
            "no instance at all": self.stand(west=[]),
            "no target": replace(settled, targets={**settled.targets, WEST: ""}),
        }
        for label, standing in strict.items():
            with self.subTest(wave=label):
                self.inventory.return_value = standing
                self.answers()
                self.assertEqual(self.check(), self.refused("invalid_fleet"))

        # What no inventory may say is refused at once, wherever it is.
        twin = replace(self.outside[1], vm=replace(self.outside[1].vm, instance_id=self.outside[0].vm.instance_id))
        self.stand(outside=[self.outside[0], twin, self.outside[2]])
        asked = len(self.challenges)
        started = self.tick
        self.assertEqual(self.check(budget=60), self.refused("invalid_fleet"))
        self.assertEqual((len(self.challenges), self.tick), (asked, started))

    def test_the_inventory_has_to_be_read_whole(self):
        self.at_last_wave()
        whole = self.stand()
        self.answers(number=2)
        # The strict reading gives no inventory at all while a gateway machine
        # belongs to no group, or a group has two versions. That is no
        # answer, so the check asks again, and nothing is asked of an
        # instance in between.
        self.inventory.reset_mock()
        self.inventory.side_effect = [
            ValueError("unmapped gateway"),
            ValueError("ambiguous target"),
            whole,
            whole,
        ]
        started = self.tick
        self.assertEqual(self.check(budget=60), self.PASSED)
        self.assertEqual(self.tick - started, 2 * continuity.POLL_SECONDS)
        self.assertEqual(len(self.challenges), 2)
        self.assertEqual(
            [call.kwargs for call in self.inventory.call_args_list],
            [{"strict": True}] * 4,
        )

        # While it cannot be read whole, the check ends as refused.
        self.inventory.side_effect = ValueError("unmapped gateway")
        self.assertEqual(self.check(), self.refused("invalid_fleet"))
        self.assertEqual(len(self.challenges), 2)

    def test_an_epoch_is_required_until_the_second_of_its_expiry(self):
        expiring = json.loads(self.fixture.document)["open_only"][0]["epoch_id"]
        remaining = [e for e in self.all_epochs if e != expiring]
        expiry_at = self.wall + 100
        self.at_last_wave(epoch_expiries={expiring: expiry_at})

        # One second before: the wave holds it and nobody outside does.
        self.wall = expiry_at - 1
        self.answers(
            {vm.key: remaining for vm in self.outside},
            epoch_expiries={expiring: expiry_at},
        )
        self.assertEqual(self.check(), self.refused("insufficient_outside_holders"))

        # From that second on its holders destroy it, and no check asks for it.
        self.wall = expiry_at
        self.answers({vm.key: remaining for vm in (*self.west, *self.outside)})
        self.assertEqual(self.check(), self.PASSED)

    def test_an_expiry_that_differs_from_the_baselines_is_refused_at_once(self):
        expiring = json.loads(self.fixture.document)["open_only"][0]["epoch_id"]
        self.at_last_wave(epoch_expiries={expiring: self.wall + 5000})
        self.answers(epoch_expiries={expiring: self.wall + 5001})
        started = self.tick
        code, out, err = self.invoke(self.cli_args("last-wave"), stdin_text=self.baseline)
        self.assertEqual((code, out, err), self.refused("proof_incomplete"))
        self.assertEqual((len(self.challenges), self.tick), (2, started))

    def test_an_expiry_that_changes_between_rounds_is_refused_whoever_holds_the_epoch(self):
        last = json.loads(self.fixture.document)["open_only"][0]["epoch_id"]
        rest = [e for e in self.all_epochs if e != last]
        self.at_last_wave(baseline_epochs=rest)
        # One instance outside the wave alone holds the last epoch, so no
        # round asks for it. What it says of the epoch's expiry may still not
        # change from one round to the next.
        holdings = {vm.key: rest for vm in (*self.west, *self.outside[1:])}
        first = self.answers(holdings, number=2, epoch_expiries={last: self.wall + 5000})
        earlier = dict(self.documents)
        self.silence(self.west[0], first)
        self.answers(holdings, number=3, epoch_expiries={last: self.wall + 5001})
        later = dict(self.documents)

        def by_round(ip, host):
            self.assertEqual(host, release.HOST)
            documents = earlier if len(self.challenges) <= 2 else later
            return gate.check.FetchResponse(200, documents[ip])

        started = self.tick
        with patch.object(gate.check, "fetch_sealing_key", side_effect=by_round):
            result = self.check(budget=60)
        self.assertEqual(result, self.refused("proof_incomplete"))
        # The second round ends the check: nothing is waited for after it.
        self.assertEqual(len(self.challenges), 3)
        self.assertEqual(self.tick - started, continuity.POLL_SECONDS)

        # The same two rounds with one expiry throughout pass.
        self.answers(holdings, number=4, epoch_expiries={last: self.wall + 5000})
        self.silence(self.west[0], 4)
        self.answers(holdings, number=5, epoch_expiries={last: self.wall + 5000})
        self.assertEqual(self.check(budget=60), self.PASSED)
        self.assertEqual(len(self.challenges), 5)

    def test_two_expiries_for_one_epoch_in_one_round_are_refused_at_once(self):
        # As at entry and at exit. Here the document that differs is one of an
        # instance outside the wave, whose answer the round does not need.
        epoch = self.all_epochs[0]
        self.at_last_wave(epoch_expiries={epoch: self.wall + 1000})
        members = [*self.west, *self.outside]
        by_round = self.one_round_of_two_expiries(
            members, self.images, self.outside[-1], epoch, number=2
        )
        started = self.tick
        with patch.object(gate.check, "fetch_sealing_key", side_effect=by_round), \
                patch.object(gate.check, "fetch_possession", side_effect=self.answer) as asked:
            result = self.check(budget=60)
        self.assertEqual(result, self.refused("proof_incomplete"))
        self.assertEqual((len(self.challenges), self.tick), (2, started))
        asked.assert_not_called()

        # The same fleet with documents that agree passes.
        self.answers(epoch_expiries={epoch: self.wall + 1000})
        self.assertEqual(self.check(budget=60), self.PASSED)
        self.assertEqual(len(self.challenges), 3)

    def test_a_baseline_epoch_that_nobody_holds_any_more_is_required(self):
        # The release's entry saw every epoch. Before the last wave no
        # instance proves the last one, inside the wave or outside it, and its
        # open window has not ended: the baseline alone asks for it.
        self.at_last_wave()
        rest = self.all_epochs[:-1]
        everyone = {vm.key: rest for vm in (*self.west, *self.outside)}
        self.answers(everyone)
        self.assertEqual(self.check(), self.refused("insufficient_outside_holders"))

        # Two holders outside the wave are enough again.
        self.answers({vm.key: rest for vm in (*self.west, self.outside[0])})
        self.assertEqual(self.check(), self.PASSED)

    def test_a_release_without_an_epoch_needs_only_the_waves_answers(self):
        self.at_last_wave(baseline_epochs=[])
        nothing = {vm.key: [] for vm in (*self.west, *self.outside)}
        self.answers(nothing)
        self.assertEqual(self.check(), self.PASSED)

        self.silence(self.west[0], self.answers(nothing))
        self.assertEqual(self.check(), self.refused("proof_incomplete"))

    def test_the_envelope_binds_the_release_and_no_policy_is_taken(self):
        self.at_last_wave()
        self.answers()
        cases = {
            "another run": (self.cli_args("last-wave", run="43"), self.baseline, "binding_mismatch"),
            "another attempt": (self.cli_args("last-wave", attempt="2"), self.baseline, "binding_mismatch"),
            "another source": (self.cli_args("last-wave", source=OTHER_SOURCE), self.baseline, "binding_mismatch"),
            "another image": (self.cli_args("last-wave", incoming=OTHER_INCOMING), self.baseline, "binding_mismatch"),
            "a policy hash": (
                self.cli_args("last-wave", policy_sha256=self.own_policy_sha256),
                self.baseline,
                "invalid_arguments",
            ),
            "no envelope": (self.cli_args("last-wave"), "", "invalid_binding"),
            "an envelope that is not one": (self.cli_args("last-wave"), "00\n", "invalid_binding"),
        }
        self.inventory.reset_mock()
        for label, (argv, stdin_text, reason) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(self.invoke(argv, stdin_text=stdin_text), self.refused(reason))
        self.inventory.assert_not_called()
        self.assertEqual(len(self.challenges), 1)
        # The same answers pass with the release's own envelope and arguments.
        self.assertEqual(self.check(), self.PASSED)

    def test_the_phase_holds_for_itself_what_its_entry_point_checks(self):
        self.at_last_wave()
        self.answers()
        identity = continuity.ReleaseIdentity(42, 1, SOURCE, INCOMING)
        other = replace(identity, run=43)
        baseline = continuity.decode_binding(self.baseline, identity)
        self.assertEqual(baseline.identity, identity)
        # The envelope is compared with the release where it is read, and the
        # baseline again where it is used. Neither leans on the other.
        cases = {
            "the envelope of another release, read": (
                lambda: continuity.decode_binding(self.baseline, other),
                "binding_mismatch",
            ),
            "the baseline of another release, used": (
                lambda: continuity._run_phase("last-wave", other, baseline=baseline),
                "binding_mismatch",
            ),
            "a policy hash": (
                lambda: continuity._run_phase(
                    "last-wave", identity, baseline=baseline, policy_sha256=self.own_policy_sha256
                ),
                "invalid_arguments",
            ),
        }
        self.inventory.reset_mock()
        for label, (call, reason) in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(continuity.Refused) as caught:
                    call()
                self.assertEqual(caught.exception.reason, reason)
        self.inventory.assert_not_called()
        self.assertEqual(len(self.challenges), 1)
        self.assertEqual(
            continuity._run_phase("last-wave", identity, baseline=baseline),
            continuity.SUCCESS_OUTPUT,
        )

    def test_the_list_must_still_name_the_incoming_image_and_every_donor(self):
        self.at_last_wave()
        # A list that has lost the donor no instance runs any more: every
        # answer still verifies under it, and it is not the release's list.
        self.set_list(self.list_bytes(images=[INCOMING, THIRD], issued=-10))
        self.answers()
        self.assertEqual(self.check(), self.refused("list_mismatch"))

        self.set_list(self.list_bytes(issued=-5))
        self.answers()
        self.assertEqual(self.check(), self.PASSED)

    def test_a_drain_value_written_during_a_round_costs_one_more_round(self):
        self.at_last_wave()
        plain = self.stand()
        drained = fleet(
            *(replace(vm, drain="release:42") for vm in self.west),
            *self.outside,
            targets=dict(self.targets),
        )
        self.inventory.side_effect = [plain, drained, drained, drained]
        self.inventory.reset_mock(return_value=True)
        self.answers(number=2)
        self.answers(number=3)
        with patch.object(continuity, "LAST_WAVE_SECONDS", 60):
            result = self.invoke(self.cli_args("last-wave"), stdin_text=self.baseline)
        self.assertEqual(result, self.PASSED)
        self.assertEqual(len(self.challenges), 3)
        self.assertEqual(self.inventory.call_count, 4)

    def test_the_wait_ends_with_its_own_budget(self):
        self.assertEqual(continuity.LAST_WAVE_SECONDS, 5 * 60)
        self.at_last_wave()
        started = self.tick
        with patch.object(continuity, "POLL_SECONDS", 100):
            result = self.invoke(self.cli_args("last-wave"), stdin_text=self.baseline)
        self.assertEqual(result, self.refused("proof_incomplete"))
        self.assertEqual(self.tick - started, continuity.LAST_WAVE_SECONDS)
        self.assertEqual(len(self.challenges), 1 + 3)


if __name__ == "__main__":
    unittest.main()
