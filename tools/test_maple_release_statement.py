#!/usr/bin/env python3
"""Hermetic tests for the Maple release statement check. No network.

Fixtures are a live production Nitro attestation from enclave.trymaple.ai and
the Sigstore bundle Maple published for its PCR0 (both public).
"""

import base64
import copy
import datetime as dt
import hashlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import maple_release_statement as m
import yaml

FIXTURES = Path(__file__).resolve().parent / "testdata/maple-release-statement"
WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/verify-maple-release.yml"


def load_bundle() -> dict:
    return json.loads((FIXTURES / "bundle.json").read_bytes())


def encode(bundle: dict) -> bytes:
    return json.dumps(bundle).encode()


def attestation() -> tuple[bytes, str, dt.datetime]:
    fixture = json.loads((FIXTURES / "attestation.json").read_bytes())
    document = base64.b64decode(fixture["attestation_document"])
    return document, fixture["nonce"], dt.datetime.fromisoformat(fixture["attested_at"])


def statement_of(bundle: dict) -> dict:
    return json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))


class Attestation(unittest.TestCase):
    def test_live_document_verifies_to_the_nitro_root(self):
        document, nonce, at = attestation()
        pcrs = m.verify_attestation(document, nonce, at)
        self.assertEqual(statement_of(load_bundle())["predicate"]["measurements"], pcrs)

    def test_wrong_nonce_is_refused(self):
        document, nonce, at = attestation()
        with self.assertRaisesRegex(m.Refused, "nonce"):
            m.verify_attestation(document, nonce[:-1] + ("0" if nonce[-1] != "0" else "1"), at)

    def test_expired_leaf_is_refused(self):
        document, nonce, at = attestation()
        with self.assertRaisesRegex(m.Refused, "validity"):
            m.verify_attestation(document, nonce, at + dt.timedelta(days=30))

    def test_altered_payload_fails_the_signature(self):
        import cbor2

        document, nonce, at = attestation()
        protected, unprotected, payload, signature = cbor2.loads(document)
        fields = cbor2.loads(payload)
        fields["pcrs"][0] = bytes(48 * [1])
        altered = cbor2.dumps([protected, unprotected, cbor2.dumps(fields), signature])
        with self.assertRaisesRegex(m.Refused, "signature does not verify"):
            m.verify_attestation(altered, nonce, at)

    def rebuilt(self, mutate):
        import cbor2

        document, nonce, at = attestation()
        protected, unprotected, payload, signature = cbor2.loads(document)
        fields = cbor2.loads(payload)
        mutate(fields)
        return cbor2.dumps([protected, unprotected, cbor2.dumps(fields), signature]), nonce, at

    def test_a_ca_bundle_not_starting_at_the_root_is_an_alarm(self):
        document, nonce, at = self.rebuilt(lambda f: f.update(cabundle=f["cabundle"][1:]))
        with self.assertRaisesRegex(m.Alarm, "does not start at the AWS Nitro root"):
            m.verify_attestation(document, nonce, at)

    def test_an_out_of_order_chain_is_an_alarm(self):
        def swap(fields):
            bundle = fields["cabundle"]
            bundle[1], bundle[2] = bundle[2], bundle[1]
        document, nonce, at = self.rebuilt(swap)
        with self.assertRaisesRegex(m.Alarm, "out of order"):
            m.verify_attestation(document, nonce, at)

    def test_garbage_is_refused(self):
        _, nonce, at = attestation()
        with self.assertRaises(m.Refused):
            m.verify_attestation(b"\xff\x00", nonce, at)


def synthetic_attestation(nonce, intermediate_ca=True, intermediate_constraints=True):
    """A Nitro-shaped document under a test root, for chain rules a real AWS
    chain cannot be re-signed to exercise. Returns (document, root_pem)."""
    import cbor2
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.x509.oid import NameOID

    now = dt.datetime.now(dt.UTC)

    def cert(name, key, issuer_name, issuer_key, ca, constraints=True):
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                   .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(hours=1)))
        if constraints:
            builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            builder = builder.add_extension(x509.KeyUsage(
                digital_signature=not ca, content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False),
                critical=True)
        return builder.sign(issuer_key, hashes.SHA384())

    keys = [ec.generate_private_key(ec.SECP384R1()) for _ in range(3)]
    root = cert("root", keys[0], "root", keys[0], True)
    intermediate = cert("intermediate", keys[1], "root", keys[0], intermediate_ca, intermediate_constraints)
    leaf = cert("leaf", keys[2], "intermediate", keys[1], False)
    der = serialization.Encoding.DER
    payload = cbor2.dumps({
        "module_id": "test", "digest": "SHA384", "timestamp": 1, "nonce": nonce.encode(),
        "pcrs": {0: bytes(range(48)), 1: bytes(range(1, 49)), 2: bytes(range(2, 50))},
        "certificate": leaf.public_bytes(der),
        "cabundle": [root.public_bytes(der), intermediate.public_bytes(der)],
        "public_key": None, "user_data": None,
    })
    protected = cbor2.dumps({1: -35})
    r, s = decode_dss_signature(keys[2].sign(cbor2.dumps(["Signature1", protected, b"", payload]),
                                             ec.ECDSA(hashes.SHA384())))
    document = cbor2.dumps([protected, {}, payload, r.to_bytes(48, "big") + s.to_bytes(48, "big")])
    return document, root.public_bytes(serialization.Encoding.PEM)


class SyntheticChain(unittest.TestCase):
    def verify(self, **kwargs):
        document, root_pem = synthetic_attestation("n-1", **kwargs)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "root.pem"
            root.write_bytes(root_pem)
            with patch.object(m, "NITRO_ROOT", root), \
                    patch.object(m, "NITRO_ROOT_SHA256", hashlib.sha256(root_pem).hexdigest()):
                return m.verify_attestation(document, "n-1", dt.datetime.now(dt.UTC))

    def test_a_well_formed_chain_verifies(self):
        self.assertEqual(self.verify()["PCR0"], bytes(range(48)).hex())

    def test_an_issuer_that_is_not_a_ca_is_an_alarm(self):
        with self.assertRaisesRegex(m.Alarm, "not a CA"):
            self.verify(intermediate_ca=False)

    def test_an_issuer_without_constraints_is_an_alarm(self):
        with self.assertRaisesRegex(m.Alarm, "lacks CA constraints"):
            self.verify(intermediate_constraints=False)


class Bundle(unittest.TestCase):
    def test_published_bundle_meets_the_profile(self):
        facts = m.check_bundle(encode(load_bundle()))
        self.assertEqual(facts["log"], "log2025-1.rekor.sigstore.dev")
        self.assertEqual(facts["statement"]["predicateType"], m.PREDICATE_TYPE)

    def refuses(self, mutate, reason):
        bundle = load_bundle()
        mutate(bundle)
        with self.assertRaisesRegex(m.Refused, reason):
            m.check_bundle(encode(bundle))

    def test_tampered_payload_is_refused(self):
        with self.assertRaisesRegex(m.Refused, "DSSE signature does not verify"):
            m.check_bundle(m.tampered(encode(load_bundle())))

    def test_another_key_hint_is_refused(self):
        self.refuses(lambda b: b["verificationMaterial"].update(publicKey={"hint": "AAAA"}), "pinned production key")

    def test_a_certificate_instead_of_the_key_is_refused(self):
        self.refuses(lambda b: b["verificationMaterial"].update(certificate={"rawBytes": "AAAA"}),
                     "public-key hint")

    def test_two_log_entries_are_refused(self):
        def mutate(b):
            entries = b["verificationMaterial"]["tlogEntries"]
            entries.append(copy.deepcopy(entries[0]))
        self.refuses(mutate, "exactly one log entry")

    def test_rekor_v1_fields_are_refused_in_either_spelling(self):
        for field in ("integratedTime", "inclusionPromise", "integrated_time", "inclusion_promise"):
            with self.subTest(field):
                self.refuses(lambda b, f=field: b["verificationMaterial"]["tlogEntries"][0].update({f: "1"}),
                             "other than Rekor v2")

    def test_a_bundle_signed_by_another_key_is_refused(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        other = ec.generate_private_key(ec.SECP384R1())
        bundle = load_bundle()
        payload = base64.b64decode(bundle["dsseEnvelope"]["payload"])
        signature = other.sign(m.pae(m.PAYLOAD_TYPE, payload), ec.ECDSA(hashes.SHA384()))
        bundle["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(signature).decode()
        # Claiming the pinned key's hint: the signature itself must fail, as
        # an alarm.
        with self.assertRaisesRegex(m.Alarm, "DSSE signature does not verify"):
            m.check_bundle(encode(bundle))
        # Naming its own key: refused as a rotation (no alarm).
        der = other.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
        bundle["verificationMaterial"]["publicKey"]["hint"] = base64.b64encode(hashlib.sha256(der).digest()).decode()
        with self.assertRaises(m.Refused) as caught:
            m.check_bundle(encode(bundle))
        self.assertNotIsInstance(caught.exception, m.Alarm)
        self.assertIn("pinned production key", str(caught.exception))

    def test_missing_timestamp_is_refused(self):
        self.refuses(lambda b: b["verificationMaterial"]["timestampVerificationData"].update(rfc3161Timestamps=[]),
                     "RFC 3161")

    def test_broken_inclusion_proof_is_refused(self):
        def mutate(b):
            hashes = b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"]
            hashes[3] = base64.b64encode(bytes(32)).decode()
        self.refuses(mutate, "inclusion proof does not reach")

    def test_checkpoint_for_another_root_is_refused(self):
        def mutate(b):
            proof = b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
            lines = proof["checkpoint"]["envelope"].split("\n")
            lines[2] = base64.b64encode(bytes(32)).decode()
            proof["checkpoint"]["envelope"] = "\n".join(lines)
        self.refuses(mutate, "checkpoint")

    def test_log_entry_for_another_payload_is_refused(self):
        def mutate(b):
            entry = b["verificationMaterial"]["tlogEntries"][0]
            body = json.loads(base64.b64decode(entry["canonicalizedBody"]))
            body["spec"]["hashedRekordV002"]["data"]["digest"] = base64.b64encode(bytes(48)).decode()
            entry["canonicalizedBody"] = base64.b64encode(json.dumps(body).encode()).decode()
        # The body no longer matches its inclusion proof either; the binding is
        # checked first.
        self.refuses(mutate, "does not bind this DSSE payload")

    def test_duplicate_json_keys_are_refused(self):
        raw = encode(load_bundle()).replace(b'"mediaType"', b'"mediaType": "x", "mediaType"', 1)
        with self.assertRaisesRegex(m.Refused, "duplicate"):
            m.check_bundle(raw)


def reference_root(leaves: list[bytes]) -> bytes:
    """RFC 6962 Merkle tree hash, straight from the definition."""
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + reference_root(leaves[:k]) + reference_root(leaves[k:])).digest()


def reference_path(index: int, leaves: list[bytes]) -> list[bytes]:
    if len(leaves) == 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    if index < k:
        return reference_path(index, leaves[:k]) + [reference_root(leaves[k:])]
    return reference_path(index - k, leaves[k:]) + [reference_root(leaves[:k])]


class TimestampSignature(unittest.TestCase):
    def test_a_token_with_anything_after_the_signature_is_refused_not_alarmed(self):
        token = base64.b64decode(load_bundle()["verificationMaterial"]["timestampVerificationData"]
                                 ["rfc3161Timestamps"][0]["signedTimestamp"])
        with self.assertRaises(m.Refused) as caught:
            m.timestamp_signature_span(token + b"\xa1\x00")  # e.g. unsigned attributes
        self.assertNotIsInstance(caught.exception, m.Alarm)


class Merkle(unittest.TestCase):
    def test_every_position_in_small_trees(self):
        for size in range(1, 18):
            leaves = [bytes([i]) * 3 for i in range(size)]
            root = reference_root(leaves)
            for index in range(size):
                proof = reference_path(index, leaves)
                self.assertEqual(m.merkle_root(index, size, leaves[index], proof), root, (size, index))

    def test_wrong_length_proofs_are_refused(self):
        leaves = [bytes([i]) for i in range(5)]
        proof = reference_path(2, leaves)
        with self.assertRaises(m.Refused):
            m.merkle_root(2, 5, leaves[2], proof[:-1])
        with self.assertRaises(m.Refused):
            m.merkle_root(2, 5, leaves[2], proof + [bytes(32)])
        with self.assertRaises(m.Refused):
            m.merkle_root(5, 5, leaves[2], proof)


class Statement(unittest.TestCase):
    def setUp(self):
        self.statement = statement_of(load_bundle())
        self.live = dict(self.statement["predicate"]["measurements"])

    def test_live_measurements_are_approved(self):
        facts = m.check_statement(self.statement, self.live)
        self.assertEqual(facts["pcr0"], self.live["PCR0"])
        self.assertEqual(facts["source_commit"], self.statement["predicate"]["source"]["commit"])

    def refuses(self, mutate, reason, live=None):
        statement = copy.deepcopy(self.statement)
        mutate(statement)
        with self.assertRaisesRegex(m.Refused, reason):
            m.check_statement(statement, live or self.live)

    def test_development_statement_is_refused(self):
        self.refuses(lambda s: s["predicate"].update(environment="development"), "production")

    def test_other_repository_is_refused_for_review_not_as_an_alarm(self):
        self.refuses(lambda s: s["predicate"]["source"].update(repository="https://github.com/x/Maple"),
                     "repository")
        statement = copy.deepcopy(self.statement)
        statement["predicate"]["source"]["repository"] = "https://github.com/x/Maple"
        with self.assertRaises(m.Refused) as caught:
            m.check_statement(statement, self.live)
        self.assertNotIsInstance(caught.exception, m.Alarm)

    def test_environment_and_measurement_mismatches_are_alarms(self):
        statement = copy.deepcopy(self.statement)
        statement["predicate"]["environment"] = "development"
        with self.assertRaises(m.Alarm):
            m.check_statement(statement, self.live)

    def test_extra_measurement_is_refused(self):
        self.refuses(lambda s: s["predicate"]["measurements"].update(PCR8="0" * 96), "exactly PCR0")

    def test_two_subjects_are_refused(self):
        self.refuses(lambda s: s["subject"].append(copy.deepcopy(s["subject"][0])), "one subject")

    def test_other_predicate_is_refused(self):
        self.refuses(lambda s: s.update(predicateType="https://slsa.dev/provenance/v1"), "predicate type")

    def test_each_live_pcr_must_match(self):
        for name in ("PCR0", "PCR1", "PCR2"):
            live = dict(self.live)
            live[name] = ("0" if live[name][0] != "0" else "1") + live[name][1:]
            self.refuses(lambda s: None, f"{name} does not match", live)


FAKE_COSIGN = """#!/usr/bin/env python3
import base64, json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_COSIGN_LOG"], "a") as log:
    log.write(json.dumps(args) + "\\n")
bundle = json.load(open(args[args.index("--bundle") + 1]))
good = json.load(open(os.environ["FAKE_COSIGN_GOOD"]))
accepted = set(filter(None, os.environ.get("FAKE_COSIGN_ACCEPTS", "").split(",")))
ok = bundle == good
if not ok and "payload" in accepted:
    ok = bundle["verificationMaterial"] == good["verificationMaterial"]
if not ok and "timestamp" in accepted:
    ok = not bundle["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"]
tokens, good_tokens = (b["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"]
                       for b in (bundle, good))
if not ok and "timestamp signature" in accepted:
    ok = bool(tokens) and tokens != good_tokens
proof, good_proof = (b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"] for b in (bundle, good))
if not ok and "inclusion proof" in accepted:
    ok = proof["hashes"] != good_proof["hashes"]
if not ok and "checkpoint signature" in accepted:
    ok = proof["checkpoint"] != good_proof["checkpoint"]
with open(os.environ["FAKE_COSIGN_LOG"] + ".env", "a") as log:
    log.write(json.dumps(sorted(os.environ)) + "\\n")
sys.exit(0 if ok else 1)
"""


class Check(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.cosign = root / "cosign"
        self.cosign.write_text(FAKE_COSIGN)
        self.cosign.chmod(self.cosign.stat().st_mode | stat.S_IEXEC)
        self.log = root / "cosign.jsonl"
        self.raw = (FIXTURES / "bundle.json").read_bytes()
        self.live = dict(statement_of(load_bundle())["predicate"]["measurements"])
        env = {"FAKE_COSIGN_LOG": str(self.log), "FAKE_COSIGN_GOOD": str(FIXTURES / "bundle.json"),
               "COSIGN_TRUSTED_ROOT": "/tmp/attacker-root.json", "COSIGN_INSECURE_IGNORE_TLOG": "true",
               "SIGSTORE_REKOR_PUBLIC_KEY": "/tmp/attacker.pem"}
        # The fake reads its settings from the environment, which the check
        # deliberately does not pass on; let these through for the fake only.
        fake_settings = ("FAKE_COSIGN_LOG", "FAKE_COSIGN_GOOD", "FAKE_COSIGN_ACCEPTS")
        patcher = patch.object(m, "COSIGN_ENV_PASSTHROUGH", (*m.COSIGN_ENV_PASSTHROUGH, *fake_settings))
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.fetched = []

        def fetch(url, limit):
            self.fetched.append(url)
            return self.raw

        for name, value in (("live_measurements", lambda samples: [self.live]), ("fetch", fetch)):
            patcher = patch.object(m, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_verified_with_the_pinned_key_timestamps_and_a_negative_control(self):
        result = m.check(str(self.cosign))
        self.assertEqual(result["status"], "verified")
        self.assertEqual(self.fetched, [f"https://attestations.maple.ai/{self.live['PCR0']}.json"])
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(len(calls), 7)  # the bundle, five negative controls, the re-serialized bundle
        for call in calls:
            self.assertEqual(call[0], "verify-blob-attestation")
            self.assertEqual(call[call.index("--key") + 1], str(m.PRODUCTION_KEY))
            self.assertEqual(call[call.index("--type") + 1], m.PREDICATE_TYPE)
            self.assertIn("--use-signed-timestamps", call)
            self.assertNotIn("--insecure-ignore-tlog", call)
            self.assertEqual(call[call.index("--digest") + 1], result["fronts"][0]["eif_sha256"])
        for names in (json.loads(line) for line in Path(f"{self.log}.env").read_text().splitlines()):
            self.assertFalse([n for n in names if n.startswith(("COSIGN_", "SIGSTORE_", "TUF_"))], names)
            self.assertIn("HOME", names)

    def test_cosign_gets_a_fresh_home_not_the_runner_home(self):
        env = m.cosign_env(Path("/check/home"))
        self.assertEqual(env["HOME"], "/check/home")
        self.assertNotIn("COSIGN_TRUSTED_ROOT", env)

    def test_zero_samples_cannot_pass(self):
        with patch.object(m, "live_measurements", lambda samples: []):
            with self.assertRaisesRegex(m.Refused, "no live front"):
                m.check(str(self.cosign), samples=0)

    def test_a_cosign_that_skips_any_property_proves_nothing(self):
        for name in ("payload", "timestamp", "timestamp signature", "inclusion proof", "checkpoint signature"):
            with self.subTest(name), patch.dict(os.environ, {"FAKE_COSIGN_ACCEPTS": name}):
                with self.assertRaisesRegex(m.Alarm, f"broken {name}"):
                    m.check(str(self.cosign))

    def test_a_cosign_that_rejects_the_reserialized_bundle_fails(self):
        # Rejections only count if Cosign still accepts the original, encoded
        # the way the controls are, after them.
        real = m.cosign_verify
        calls = []

        def flaky(cosign, bundle, digest, home):
            calls.append(bundle)
            result = real(cosign, bundle, digest, home)
            if len(calls) == 7:
                result.returncode = 1
            return result

        with patch.object(m, "cosign_verify", flaky):
            with self.assertRaisesRegex(m.Refused, "re-serialized"):
                m.check(str(self.cosign))

    def test_each_control_breaks_only_its_property(self):
        good = load_bundle()
        copies = {name: json.loads(raw) for name, raw in m.controls(encode(good)).items()}
        self.assertNotEqual(copies["payload"]["dsseEnvelope"], good["dsseEnvelope"])
        self.assertEqual(copies["payload"]["verificationMaterial"], good["verificationMaterial"])
        for name in ("timestamp", "timestamp signature", "inclusion proof", "checkpoint signature"):
            self.assertEqual(copies[name]["dsseEnvelope"], good["dsseEnvelope"], name)
            self.assertNotEqual(copies[name]["verificationMaterial"], good["verificationMaterial"], name)
        token = copies["timestamp signature"]["verificationMaterial"]["timestampVerificationData"]
        good_token = good["verificationMaterial"]["timestampVerificationData"]
        self.assertEqual(len(token["rfc3161Timestamps"]), 1)
        broken = base64.b64decode(token["rfc3161Timestamps"][0]["signedTimestamp"])
        original = base64.b64decode(good_token["rfc3161Timestamps"][0]["signedTimestamp"])
        changed = [i for i, (a, b) in enumerate(zip(broken, original, strict=True)) if a != b]
        start, end = m.timestamp_signature_span(original)
        self.assertEqual(len(changed), 1)
        self.assertTrue(start <= changed[0] < end, (start, changed, end))  # only the TSA's signature
        self.assertEqual(json.loads(m.round_trip(encode(good))), good)
        checkpoint = copies["checkpoint signature"]["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
        good_checkpoint = good["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
        self.assertEqual(checkpoint["hashes"], good_checkpoint["hashes"])
        changed = [
            (a, b) for a, b in zip(checkpoint["checkpoint"]["envelope"].split("\n"),
                                   good_checkpoint["checkpoint"]["envelope"].split("\n"), strict=True)
            if a != b
        ]
        self.assertEqual(len(changed), 1)
        self.assertTrue(changed[0][0].startswith("\u2014 log2025-1.rekor.sigstore.dev "))
        for raw in m.controls(encode(good)).values():
            json.loads(raw)  # each is still a well-formed bundle

    def test_cosign_rejection_fails_the_check(self):
        other = Path(self.temp.name) / "other.json"
        bundle = load_bundle()
        bundle["dsseEnvelope"]["signatures"][0]["sig"] = "AAAA"
        other.write_text(json.dumps(bundle))
        with patch.dict(os.environ, {"FAKE_COSIGN_GOOD": str(other)}):
            with self.assertRaisesRegex(m.Refused, "cosign rejected"):
                m.check(str(self.cosign))

    def test_a_missing_bundle_fails_the_check(self):
        def missing(url, limit):
            raise m.Refused(f"{url} returned 404")

        with patch.object(m, "fetch", missing):
            with self.assertRaisesRegex(m.Refused, "404"):
                m.check(str(self.cosign))

    def test_a_rotated_production_key_fails_closed(self):
        with patch.object(m, "PRODUCTION_PEM_SHA256", "0" * 64):
            with self.assertRaisesRegex(m.Refused, "pinned digest"):
                m.check(str(self.cosign))


class Report(unittest.TestCase):
    def run_report(self, result, issue, last=""):
        calls = []

        def gh(*args):
            calls.append(args)
            if args[:2] == ("issue", "list"):
                title = args[args.index("--search") + 1].removesuffix(" in:title")
                return json.dumps([issue] if issue and title.startswith(issue["title"][:20]) else []).encode()
            if args[:2] == ("issue", "view"):
                return json.dumps({"body": "body", "comments": [{"body": last}] if last else []}).encode()
            return b"https://github.com/Lore-Hex/quill-cloud-proxy/issues/1\n"

        with patch.object(m, "gh", gh):
            m.report(result, "https://run")
        actions = [call[:2] for call in calls if call[:2] not in {("issue", "list"), ("issue", "view")}]
        return actions, calls

    passing = {"status": "verified", "fronts": [{"pcr0": "ab" * 48, "log_index": 7}]}
    failing = {"status": "failed", "alarm": False, "reason": "https://attestations.maple.ai/x.json returned 404"}
    alarming = {"status": "failed", "alarm": True, "reason": "statement PCR1 does not match the live front"}
    issue = {"number": 5, "title": m.ISSUE_TITLE}
    alarm_issue = {"number": 6, "title": m.ALARM_TITLE}

    def test_passing_with_no_issue_does_nothing(self):
        self.assertEqual(self.run_report(self.passing, None)[0], [])

    def test_passing_closes_the_open_issue(self):
        self.assertEqual(self.run_report(self.passing, self.issue)[0], [("issue", "close")])

    def test_passing_never_closes_a_security_alarm(self):
        self.assertEqual(self.run_report(self.passing, self.alarm_issue)[0], [])

    def test_failing_opens_one_issue(self):
        actions, calls = self.run_report(self.failing, None)
        self.assertEqual(actions, [("issue", "create")])
        created = next(call for call in calls if call[:2] == ("issue", "create"))
        self.assertIn(m.ISSUE_TITLE, created)
        self.assertIn(m.fenced(self.failing["reason"]), created[created.index("--body") + 1])

    def test_an_alarm_opens_the_security_issue(self):
        actions, calls = self.run_report(self.alarming, self.issue)
        self.assertEqual(actions, [("issue", "create")])
        created = next(call for call in calls if call[:2] == ("issue", "create"))
        self.assertIn(m.ALARM_TITLE, created)
        self.assertIn("does not close itself", created[created.index("--body") + 1])

    def test_a_new_reason_comments_on_the_open_issue(self):
        self.assertEqual(self.run_report(self.failing, self.issue, last="old")[0], [("issue", "comment")])

    def test_the_same_reason_does_not_comment_every_run(self):
        last = f"Now failing with:\n\n{m.fenced(self.failing['reason'])}\n\nhttps://run"
        self.assertEqual(self.run_report(self.failing, self.issue, last=last)[0], [])

    def test_a_similarly_titled_issue_is_not_ours(self):
        other = {"number": 9, "title": m.ISSUE_TITLE + " (old)"}
        self.assertEqual(self.run_report(self.failing, other)[0], [("issue", "create")])

    def test_reasons_cannot_break_out_of_their_fence(self):
        self.assertNotIn("```", m.fenced("a ``` b")[7:-4])


class Main(unittest.TestCase):
    def run_main(self, outcome):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        output = Path(temp.name) / "result.json"

        def check(cosign, samples):
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        argv = ["maple_release_statement.py", "check", "--cosign", "cosign", "--output", str(output)]
        code = 0
        with patch.object(m, "check", check), patch.object(m.sys, "argv", argv), \
                patch("builtins.print") as printed:
            try:
                m.main()
            except SystemExit as exit_:
                code = exit_.code
        return code, json.loads(output.read_text()), printed

    def test_a_refusal_writes_its_reason_and_fails(self):
        code, result, _ = self.run_main(m.Refused("x returned 404"))
        self.assertEqual((code, result["status"], result["alarm"]), (1, "failed", False))
        self.assertEqual(result["reason"], "x returned 404")

    def test_an_alarm_is_marked(self):
        code, result, _ = self.run_main(m.Alarm("statement PCR2 does not match the live front"))
        self.assertEqual((code, result["alarm"]), (1, True))

    def test_an_unexpected_error_still_writes_a_result(self):
        code, result, _ = self.run_main(RecursionError("deep"))
        self.assertEqual((code, result["status"], result["reason"]), (1, "failed", "RecursionError: deep"))

    def test_the_workflow_error_line_is_escaped(self):
        _, _, printed = self.run_main(m.Refused("cosign rejected the bundle: line one\nline two 100%"))
        line = next(c.args[0] for c in printed.call_args_list if str(c.args[0]).startswith("::error"))
        self.assertNotIn("\n", line)
        self.assertIn("line one%0Aline two 100%25", line)

    def test_a_pass_exits_zero(self):
        code, result, _ = self.run_main({"status": "verified", "fronts": [{"pcr0": "ab"}]})
        self.assertEqual((code, result["status"]), (0, "verified"))


class Fetch(unittest.TestCase):
    class Opener:
        def __init__(self, outcomes):
            self.outcomes = list(outcomes)
            self.calls = 0

        def open(self, request, timeout):
            self.calls += 1
            outcome = self.outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            body = outcome

            class Response:
                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    return False

                def read(self, limit):
                    return body[:limit]

            return Response()

    def fetch(self, outcomes, limit=10):
        opener = self.Opener(outcomes)
        handlers = []

        def build(*args):
            handlers.extend(args)
            return opener

        with patch.object(m.urllib.request, "build_opener", build), patch.object(m.time, "sleep"):
            try:
                return m.fetch("https://attestations.maple.ai/x.json", limit), opener, handlers
            except m.Refused as error:
                return error, opener, handlers

    def http_error(self, code):
        import io

        return m.urllib.error.HTTPError("https://attestations.maple.ai/x.json", code, "x", {}, io.BytesIO())

    def test_redirects_are_refused(self):
        _, _, handlers = self.fetch([b"ok"])
        self.assertIn(m.NoRedirect, handlers)
        with self.assertRaisesRegex(m.Refused, "redirect"):
            m.NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://elsewhere")

    def test_an_oversize_body_is_refused(self):
        error, _, _ = self.fetch([b"x" * 11])
        self.assertIn("larger than 10 bytes", str(error))

    def test_404_is_not_retried(self):
        error, opener, _ = self.fetch([self.http_error(404)])
        self.assertEqual((opener.calls, "404" in str(error)), (1, True))

    def test_server_errors_are_retried_then_fail(self):
        error, opener, _ = self.fetch([self.http_error(503)] * m.ATTEMPTS)
        self.assertEqual(opener.calls, m.ATTEMPTS)
        self.assertIn("cannot fetch", str(error))

    def test_a_transient_error_then_success(self):
        body, opener, _ = self.fetch([self.http_error(502), b"ok"])
        self.assertEqual((body, opener.calls), (b"ok", 2))

    def test_attestation_failures_do_not_carry_the_nonce(self):
        def down(url, limit):
            raise m.Refused(f"cannot fetch {url}: 503")

        with patch.object(m, "fetch", down):
            with self.assertRaises(m.Refused) as caught:
                m.live_measurements(1)
        self.assertEqual(str(caught.exception),
                         "cannot fetch https://enclave.trymaple.ai/attestation/<nonce>: 503")

    def test_plain_http_is_refused(self):
        with self.assertRaisesRegex(m.Refused, "non-HTTPS"):
            m.fetch("http://attestations.maple.ai/x.json", 10)


class Wiring(unittest.TestCase):
    def test_pinned_key_matches_the_bundle_hint(self):
        _, der = m.production_key()
        self.assertEqual(base64.b64encode(hashlib.sha256(der).digest()).decode(),
                         load_bundle()["verificationMaterial"]["publicKey"]["hint"])

    def test_scheduled_job_checks_and_reports(self):
        workflow = yaml.safe_load(WORKFLOW.read_text())
        self.assertIn("schedule", workflow[True])
        job = workflow["jobs"]["release-statement"]
        self.assertEqual(job["permissions"], {"contents": "read", "issues": "write"})
        self.assertNotIn("needs", job)  # it runs every time, independent of a candidate
        steps = job["steps"]
        install = next(
            i for i, s in enumerate(steps) if "maple_release_statement.py install-cosign" in s.get("run", "")
        )
        check = next(s for s in steps if "maple_release_statement.py check" in s.get("run", ""))
        self.assertLess(install, steps.index(check))
        self.assertIn('--cosign "$RUNNER_TEMP/cosign/cosign"', check["run"])
        report = next(s for s in steps if "maple_release_statement.py report" in s.get("run", ""))
        self.assertIn("always()", report["if"])
        self.assertIn("github.event_name != 'pull_request'", report["if"])
        self.assertIn("github.ref == 'refs/heads/main'", report["if"])
        self.assertEqual(check.get("id"), "check")

    def test_cosign_is_a_patched_3x_pinned_to_the_release_checksums(self):
        major, minor, patch_ = (int(part) for part in m.COSIGN_RELEASE.removeprefix("v").split("."))
        self.assertTrue((major, minor, patch_) >= (3, 1, 3))
        self.assertEqual(m.COSIGN_SHA256, {
            "amd64": "424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa",
            "arm64": "ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2",
        })


class InstallCosign(unittest.TestCase):
    class Response:
        def __init__(self, data):
            self.data = data

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def geturl(self):
            return "https://objects.githubusercontent.com/cosign"

        def read(self, limit):
            return self.data[:limit]

    def install(self, data, version_output):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        with patch.object(m.platform, "machine", return_value="x86_64"), \
                patch.object(m.sys, "platform", "linux"), \
                patch.object(m.urllib.request, "urlopen", return_value=self.Response(data)), \
                patch.object(m.subprocess, "run") as run, \
                patch.dict(m.COSIGN_SHA256, {"amd64": hashlib.sha256(b"pinned").hexdigest()}):
            run.return_value.stdout = version_output
            run.return_value.stderr = ""
            return m.install_cosign(Path(temp.name))

    def test_pinned_bytes_install(self):
        binary = self.install(b"pinned", "GitVersion:    v3.1.4\n")
        self.assertEqual(binary.read_bytes(), b"pinned")

    def test_other_bytes_are_refused_after_retries(self):
        with patch.object(m.time, "sleep"):
            with self.assertRaisesRegex(m.Refused, "does not match its pin"):
                self.install(b"other", "GitVersion:    v3.1.4\n")

    def test_other_reported_release_is_refused(self):
        with self.assertRaisesRegex(m.Refused, "pinned release"):
            self.install(b"pinned", "GitVersion:    v3.1.40\n")


if __name__ == "__main__":
    unittest.main()
