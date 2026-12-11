"""Possession answer checks, sharing literal bytes with Go."""
from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout, redirect_stderr

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from tools import sealing_key_check as skc
from tools import test_sealing_key_check as fixtures

DATA = Path(__file__).resolve().parents[1] / "enclave-go/internal/custody/testdata"


class PossessionTests(unittest.TestCase):
    def setUp(self):
        self.answer = (DATA / "possession_answer.json").read_bytes()
        self.obj = json.loads(self.answer)
        self.vectors = json.loads((DATA / "vectors.json").read_text())
        self.now = self.obj["time"]
        self.nonce = self.obj["nonce"]
        self.digest = self.vectors["epoch"]["record"]["genesis_digest"]
        self.list_bytes = fixtures._make_custody_list_bytes(
            issued_at=self.now - 60, expires_at=self.now + 86400, digests=[self.digest])
        self.keys = skc.StaticKeySource({fixtures._KEY_PRIMARY.kid: fixtures._KEY_PRIMARY.public})
        self.document = base64.b64decode(self.vectors["document"]["document_b64"])
        self.envelope = self.envelope_for(self.document)
        self.verified = self.verify_doc(self.envelope)

    def token(self, **kwargs):
        values = dict(nonce_hex=self.vectors["card"]["binding_hex"], audience=skc.PEER_AUDIENCE,
                      iat=self.now - 100, exp=self.now + 3600, image_digest=self.digest)
        values.update(kwargs)
        return fixtures._sign_jwt(fixtures._make_claims_payload(**values))

    def envelope_for(self, document, **kwargs):
        token = self.token(audience=skc.SEALING_KEY_AUDIENCE,
                           nonce_hex=skc.document_binding(document).hex(), **kwargs)
        return json.dumps({"document": base64.b64encode(document).decode(), "att": token,
                           "att_kind": skc.EXPECTED_ATT_KIND}).encode()

    def verify_doc(self, envelope):
        return skc.check_envelope(envelope, custody_list=self.list_bytes,
                                 custody_list_integrated_time=self.now, keys=self.keys,
                                 clock=lambda: self.now)

    def check(self, answer=None, **kwargs):
        values = dict(nonce=self.nonce, documents=[self.verified], custody_list=self.list_bytes,
                      custody_list_integrated_time=self.now, keys=self.keys, clock=lambda: self.now)
        values.update(kwargs)
        return skc.check_possession(self.answer if answer is None else answer, **values)

    def encoded(self, obj):
        return json.dumps(obj, separators=(",", ":")).encode()

    def signed_answer(self, at, *, empty=False, **token_times):
        """Re-sign all time-bearing messages and attest the matching keys."""
        obj = copy.deepcopy(self.obj)
        obj["time"] = at
        identity = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        epoch_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
        public = identity.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        epoch_public = epoch_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        obj["card"]["sign_pub"] = base64.b64encode(public).decode()
        boot = bytes.fromhex(obj["card"]["boot_id"])
        nonce = bytes.fromhex(self.nonce)
        at_bytes = struct.pack(">Q", at)
        binding = hashlib.sha256(skc._canonical_fields(
            "trustedrouter-sealed-v1/peer-card", boot, public,
            base64.b64decode(obj["card"]["kem_pub"]))).hexdigest()
        obj["card"]["token"] = self.token(nonce_hex=binding, **token_times)
        if empty:
            obj["proofs"] = []
        for proof in obj["proofs"]:
            message = skc._canonical_fields("trustedrouter-sealed-v1/possession", nonce, boot,
                                            bytes.fromhex(proof["epoch_id"]), at_bytes)
            proof["sig"] = base64.b64encode(epoch_key.sign(message)).decode()
        message = skc._canonical_fields("trustedrouter-sealed-v1/possession-answer", nonce, boot,
                                        at_bytes, struct.pack(">Q", obj["draining"]))
        message += struct.pack(">I", len(obj["proofs"]))
        message += b"".join(struct.pack(">I", 80) + bytes.fromhex(p["epoch_id"]) +
                            base64.b64decode(p["sig"]) for p in obj["proofs"])
        obj["sig"] = base64.b64encode(identity.sign(message)).decode()
        doc = json.loads(self.document)
        for group in ("epochs", "pending", "open_only"):
            for epoch in doc[group]:
                epoch["possession_key"]["public_key"] = base64.b64encode(epoch_public).decode()
        documents = [] if empty else [self.verify_doc(self.envelope_for(self.encoded(doc)))]
        return self.encoded(obj), documents

    def test_signed_answer_time_boundaries(self):
        for empty in (False, True):
            for offset, reason in [(-61, "proof_time_stale"), (-60, None), (60, None),
                                   (61, "proof_time_future"), (-self.now, "proof_time_stale"),
                                   (86400, "proof_time_future"), ((1 << 53) - self.now, "proof_time_future")]:
                with self.subTest(empty=empty, offset=offset):
                    answer, documents = self.signed_answer(self.now + offset, empty=empty)
                    if reason:
                        with self.assertRaisesRegex(skc.CheckError, "^" + reason + "$"):
                            self.check(answer, documents=documents)
                    else:
                        self.check(answer, documents=documents)

    def test_signed_time_inside_token_window(self):
        cases = [(dict(iat=self.now - 30), -31, False), (dict(iat=self.now - 30), -30, True),
                 (dict(nbf=self.now - 30), -31, False), (dict(nbf=self.now - 30), -30, True),
                 (dict(exp=self.now + 30), 29, True), (dict(exp=self.now + 30), 30, False)]
        for empty in (False, True):
            for times, offset, accepted in cases:
                with self.subTest(empty=empty, times=times, offset=offset):
                    answer, documents = self.signed_answer(self.now + offset, empty=empty, **times)
                    if accepted:
                        self.check(answer, documents=documents)
                    else:
                        with self.assertRaisesRegex(skc.CheckError, "^proof_token_time$"):
                            self.check(answer, documents=documents)

    def test_signed_time_uses_request_interval(self):
        for offset, reason in [(-61, "proof_time_stale"), (-60, None), (180, None), (181, "proof_time_future")]:
            with self.subTest(offset=offset):
                answer, documents = self.signed_answer(self.now + offset, empty=True)
                args = dict(documents=documents, clock=lambda: self.now + 120,
                            request_interval=(self.now, self.now + 120))
                if reason:
                    with self.assertRaisesRegex(skc.CheckError, "^" + reason + "$"):
                        self.check(answer, **args)
                else:
                    self.check(answer, **args)

    def test_signature_work_does_not_extend_time_bound(self):
        answer, documents = self.signed_answer(self.now + 61, empty=True)
        ticks = [self.now]
        original = skc._verify_ed25519
        def slow(*args):
            original(*args)
            ticks[0] += 120
        with patch.object(skc, "_verify_ed25519", side_effect=slow):
            with self.assertRaisesRegex(skc.CheckError, "^proof_time_future$"):
                self.check(answer, documents=documents, clock=lambda: ticks[0])

    def test_cli_records_time_around_request(self):
        for offset, reason in [(-61, "proof_time_stale"), (-60, "ok"), (180, "ok"), (181, "proof_time_future")]:
            with self.subTest(offset=offset):
                answer, _ = self.signed_answer(self.now + offset, empty=True)
                ticks = [self.now]
                def fetch(*_):
                    ticks[0] += 120
                    return skc.FetchResponse(200, answer)
                code, out, _ = self.cli(["--nonce", self.nonce, "--strict", "--json"],
                                        proof=fetch, clock=lambda: ticks[0])
                self.assertEqual(code, int(reason != "ok"))
                self.assertEqual(json.loads(out)["instances"][0]["outcome"], reason)

    def test_literal_go_bytes(self):
        self.assertEqual(self.obj["card"]["token"], (DATA / "possession_peer_token.txt").read_text())
        result = self.check()
        self.assertEqual(result["draining"], 1)
        self.assertEqual(len(result["epochs"]), 3)
        self.assertEqual(result["epochs"], sorted(result["epochs"]))
        self.assertEqual(result["instance_id"], "1234567890123456789")
        self.assertEqual(result["zone"], "us-central1-a")

    def test_each_one_field_change(self):
        changes = [
            (("v",), 2), (("nonce",), "00" * 32), (("time",), self.now + 1),
            (("draining",), 0), (("sig",), base64.b64encode(bytes(64)).decode()),
            (("card", "boot_id"), "00" * 16),
            (("card", "sign_pub"), base64.b64encode(bytes(32)).decode()),
            (("card", "kem_pub"), base64.b64encode(bytes(1216)).decode()),
            (("card", "token"), "a.b.c"),
            (("proofs",), self.obj["proofs"][:-1]),
        ]
        for index in range(3):
            changes.extend([
                (("proofs", index, "epoch_id"), "00" * 16),
                (("proofs", index, "sig"), base64.b64encode(bytes(64)).decode()),
            ])
        for path, value in changes:
            with self.subTest(path=path):
                obj = copy.deepcopy(self.obj)
                parent = obj
                for key in path[:-1]:
                    parent = parent[key]
                parent[path[-1]] = value
                with self.assertRaises(skc.CheckError):
                    self.check(self.encoded(obj))

    def test_exact_shapes_and_limits(self):
        containers = [(), ("card",), ("proofs", 0)]
        for path in containers:
            target = self.obj
            for key in path:
                target = target[key]
            for field in [*target, "extra"]:
                with self.subTest(path=path, field=field):
                    obj = copy.deepcopy(self.obj)
                    parent = obj
                    for key in path:
                        parent = parent[key]
                    if field == "extra":
                        parent[field] = 1
                    else:
                        del parent[field]
                    with self.assertRaises(skc.CheckError):
                        self.check(self.encoded(obj))
        for field, values in {
            "v": [True, 1.0, "1", None],
            "time": [True, 1.0, -1, (1 << 53) + 1, None],
            "draining": [True, 1.0, -1, 2, "1"],
            "nonce": [self.nonce.upper(), "a" * 63, None],
            "proofs": [None, {}, [self.obj["proofs"][0]] * 257, self.obj["proofs"][::-1],
                       [self.obj["proofs"][0]] * 2],
            "sig": [None, "AA", "_" * 88, base64.b64encode(bytes(63)).decode()],
            "card": [None, []],
        }.items():
            for value in values:
                with self.subTest(field=field, value=str(value)[:60]):
                    obj = copy.deepcopy(self.obj)
                    obj[field] = value
                    with self.assertRaises(skc.CheckError):
                        self.check(self.encoded(obj))
        for raw in [self.answer + b"{}", b"[]", b"{", b"\xff", b" " * (skc.MAX_PROOF_BYTES + 1),
                    self.answer.replace(b'"v":1', b'"v":1,"v":1'),
                    self.answer.replace(b'"draining":1', b'"draining":NaN')]:
            with self.assertRaises(skc.CheckError):
                self.check(raw)
        for field, value in [("sign_pub", base64.b64encode(bytes(31)).decode()),
                             ("kem_pub", base64.b64encode(bytes(1215)).decode()),
                             ("kem_pub", base64.b64encode(b"\xff" * 1216).decode()),
                             ("token", "x" * (skc.MAX_TOKEN_BYTES + 1))]:
            obj = copy.deepcopy(self.obj)
            obj["card"][field] = value
            with self.assertRaises(skc.CheckError):
                self.check(self.encoded(obj))

    def test_token_policy_and_list_refusals(self):
        for kwargs in [dict(issuer="https://other.invalid"), dict(audience=skc.SEALING_KEY_AUDIENCE),
                       dict(exp=self.now), dict(iat=self.now + 61), dict(iat=self.now - 7201),
                       dict(nbf=self.now + 61), dict(instance_id=""), dict(zone=""),
                       dict(project_number="0"), dict(service_accounts=[]),
                       dict(image_digest=fixtures.DIGEST_UNLISTED), dict(nonce_hex="00" * 32)]:
            with self.subTest(kwargs=kwargs):
                obj = copy.deepcopy(self.obj)
                obj["card"]["token"] = self.token(**kwargs)
                with self.assertRaises(skc.CheckError):
                    self.check(self.encoded(obj))
        obj = copy.deepcopy(self.obj)
        token = obj["card"]["token"]
        obj["card"]["token"] = token[:-3] + "AAA"
        with self.assertRaises(skc.CheckError):
            self.check(self.encoded(obj))
        for values in [dict(expires_at=self.now), dict(issued_at=self.now + 301),
                       dict(digests=[fixtures.DIGEST_UNLISTED])]:
            defaults = dict(issued_at=self.now - 60, expires_at=self.now + 86400, digests=[self.digest])
            defaults.update(values)
            with self.assertRaises(skc.CheckError):
                self.check(custody_list=fixtures._make_custody_list_bytes(**defaults))
        with self.assertRaises(skc.CheckError):
            self.check(custody_list_integrated_time=self.now - 1000)
        with self.assertRaises(skc.CheckError):
            self.check(nonce="00" * 32)
        with self.assertRaises(skc.CheckError):
            self.check(documents=[])

    def test_epoch_signature_under_verified_document(self):
        # The identity signature remains valid. Only the separately attested
        # possession public key changes, so the epoch signature must fail.
        doc = json.loads(self.document)
        doc["epochs"][0]["possession_key"]["public_key"] = base64.b64encode(bytes(32)).decode()
        changed = self.verify_doc(self.envelope_for(self.encoded(doc)))
        with self.assertRaisesRegex(skc.CheckError, "proof_epoch_signature"):
            self.check(documents=[changed])
        with self.assertRaisesRegex(skc.CheckError, "proof_epoch_conflict"):
            self.check(documents=[self.verified, changed])
        doc = json.loads(self.document)
        doc["pending"][0]["open_not_after"] = self.now
        changed = self.verify_doc(self.envelope_for(self.encoded(doc)))
        with self.assertRaisesRegex(skc.CheckError, "proof_epoch_expired"):
            self.check(documents=[changed])

    def test_empty_answer(self):
        obj = copy.deepcopy(self.obj)
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        from cryptography.hazmat.primitives import serialization
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        obj["card"]["sign_pub"] = base64.b64encode(public).decode()
        obj["proofs"] = []
        boot = bytes.fromhex(obj["card"]["boot_id"])
        binding = hashlib.sha256(skc._canonical_fields("trustedrouter-sealed-v1/peer-card", boot, public,
                                  base64.b64decode(obj["card"]["kem_pub"]))).hexdigest()
        obj["card"]["token"] = self.token(nonce_hex=binding)
        message = skc._canonical_fields("trustedrouter-sealed-v1/possession-answer", bytes.fromhex(self.nonce),
                                       boot, struct.pack(">Q", self.now), struct.pack(">Q", 1)) + bytes(4)
        obj["sig"] = base64.b64encode(key.sign(message)).decode()
        self.assertEqual(self.check(self.encoded(obj), documents=[])["epochs"], [])
        code, out, _ = self.cli(["--nonce", self.nonce, "--strict", "--json"],
                                document=lambda *_: skc.FetchResponse(503),
                                proof=lambda *_: skc.FetchResponse(200, self.encoded(obj)))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["instances"][0]["epochs"], [])

    def test_final_clock_after_verification(self):
        ticks = [self.now]
        original = skc._verify_ed25519
        def slow(*args):
            original(*args)
            ticks[0] += 3600
        with patch.object(skc, "_verify_ed25519", side_effect=slow):
            with self.assertRaisesRegex(skc.CheckError, "token_expired"):
                self.check(clock=lambda: ticks[0])

    def cli(self, extra=(), proof=None, document=None, clock=None):
        argv = ["proof", "--host", "api.trustedrouter.com", "--ip", "203.0.113.1",
                "--custody-list", "list", "--custody-bundle", "bundle", *extra]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = skc.main(argv, verify_list_fn=lambda *_: (self.list_bytes, self.now), keys=self.keys,
                            clock=clock or (lambda: self.now),
                            fetcher=document or (lambda *_: skc.FetchResponse(200, self.envelope)),
                            proof_fetcher=proof or (lambda *_: skc.FetchResponse(200, self.answer)))
        return code, out.getvalue(), err.getvalue()

    def test_cli_json_strict_text_and_random_nonce(self):
        code, out, err = self.cli(["--nonce", self.nonce, "--strict", "--json"])
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertTrue(report["summary"]["all_ok"])
        self.assertEqual(report["instances"][0]["draining"], 1)
        self.assertEqual(len(report["instances"][0]["epochs"]), 3)
        code, out, _ = self.cli(["--nonce", self.nonce])
        self.assertEqual(code, 0)
        self.assertIn("instance=1234567890123456789", out)
        self.assertIn("draining=1", out)
        with patch.object(skc.secrets, "token_bytes", return_value=bytes.fromhex(self.nonce)) as random:
            self.assertEqual(self.cli(["--strict"])[0], 0)
            random.assert_called_once_with(32)
        self.assertEqual(self.cli(["--nonce", "A" * 64])[0], 1)

    def test_cli_each_refusal_and_status(self):
        cases = [(skc.FetchResponse(s), reason) for s, reason in
                 [(503, "unavailable"), (404, "absent"), (302, "redirect_refused"), (500, "http_500")]]
        cases += [(skc.FetchResponse(200, b"{}"), "invalid_proof_shape")]
        for response, reason in cases:
            for strict in (False, True):
                with self.subTest(reason=reason, strict=strict):
                    code, out, _ = self.cli(["--nonce", self.nonce, "--json"] + (["--strict"] if strict else []),
                                            proof=lambda *_: response)
                    self.assertEqual(code, int(strict))
                    self.assertEqual(json.loads(out)["instances"][0]["outcome"], reason)
        for exception, reason in [(OSError(), "unavailable"),
                                  (skc.ssl.SSLCertVerificationError(), "tls_verification_failed"),
                                  (skc.CheckError("proof_too_large"), "proof_too_large")]:
            def fail(*_):
                raise exception
            code, out, _ = self.cli(["--nonce", self.nonce, "--strict"], proof=fail)
            self.assertEqual(code, 1)
            self.assertIn(reason, out)
        response = skc.FetchResponse(503, headers={"X-TR-Sealing-Key-State": "proof_busy"})
        self.assertIn("custody_state=proof_busy", self.cli(["--nonce", self.nonce], proof=lambda *_: response)[1])
        different = self.envelope_for(self.document, instance_id="different-vm")
        code, out, _ = self.cli(["--nonce", self.nonce, "--strict"],
                                document=lambda *_: skc.FetchResponse(200, different))
        self.assertEqual(code, 1)
        self.assertIn("proof_vm_mismatch", out)

    def test_saved_envelope_verified_and_bad_list(self):
        with patch.object(skc, "_read_bounded_file", return_value=self.envelope):
            code, _, _ = self.cli(["--nonce", self.nonce, "--sealing-key", "saved", "--strict"],
                                  document=lambda *_: self.fail("saved mode fetched document"))
            self.assertEqual(code, 0)
        with patch.object(skc, "_read_bounded_file", return_value=b"{}"):
            self.assertEqual(self.cli(["--nonce", self.nonce, "--sealing-key", "saved"])[0], 1)

    def test_cli_uses_verified_keys_from_the_queried_instances(self):
        def documents(ip, _host):
            return skc.FetchResponse(503) if ip == "203.0.113.1" else skc.FetchResponse(200, self.envelope)
        code, out, _ = self.cli(["--nonce", self.nonce, "--strict", "--json", "--ip", "203.0.113.2"],
                                document=documents)
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["instances"]), 2)
        # Unverified documents never contribute keys, even when an answer has
        # valid identity and epoch signatures under a separately known fixture.
        code, out, _ = self.cli(["--nonce", self.nonce, "--strict"],
                                document=lambda *_: skc.FetchResponse(200, b"{}"))
        self.assertEqual(code, 1)
        self.assertIn("proof_epoch_unknown", out)

    def test_fetch_uses_pinned_path_and_validates_nonce(self):
        with patch.object(skc, "_fetch_instance_path", return_value=skc.FetchResponse(503)) as fetch:
            skc.fetch_possession("203.0.113.1", "example.test", self.nonce)
            fetch.assert_called_once_with("203.0.113.1", "example.test", "/sealing-key/proof?nonce=" + self.nonce)
            with self.assertRaises(skc.CheckError):
                skc.fetch_possession("203.0.113.1", "example.test", "bad")


if __name__ == "__main__":
    unittest.main()
