"""Offline collector signature and identity contract."""
from base64 import b64encode
from dataclasses import replace
from hashlib import sha256
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography import x509

from tools import shadow_signature as s


def _certificate(e, change=None):
    repo = "https://github.com/Lore-Hex/quill-cloud-proxy"
    main = "refs/heads/main"
    signer = repo + "/.github/workflows/collect-shadow-facts-gcp.yml@" + main
    issuer = "https://token.actions.githubusercontent.com"
    values = {1: issuer, 8: issuer, 9: signer, 10: e.source, 12: repo, 13: e.source,
              14: main, 15: str(e.repository_id), 17: str(e.owner_id), 18: signer,
              19: e.source, 20: e.event, 21: f"{repo}/actions/runs/{e.run}/attempts/{e.attempt}"}
    san = x509.SubjectAlternativeName([x509.UniformResourceIdentifier(
        signer if change != "san" else repo + "/other")])
    extensions = [x509.Extension(san.oid, False, san)]
    for suffix, value in values.items():
        oid = x509.ObjectIdentifier(f"1.3.6.1.4.1.57264.1.{suffix}")
        payload = (value if change != suffix else value + "x").encode()
        if suffix != 1:
            payload = bytes((12, len(payload))) + payload
        extensions.append(x509.Extension(oid, False, x509.UnrecognizedExtension(oid, payload)))
    return SimpleNamespace(extensions=x509.Extensions(extensions))


class Signatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = s.Expected("a" * 40, 5, 2, "schedule", 11, 19, sha256(s._root()).digest())
        cls.payload = b"TrustedRouter shadow index v1\x00" + b"i" * 32
        cls.message = {
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": {},
                "tlogEntries": [{"inclusionProof": {"example": True}}],
            },
            "messageSignature": {
                "messageDigest": {"algorithm": "SHA2_256",
                                  "digest": b64encode(sha256(cls.payload).digest()).decode()},
                "signature": "AA==",
            },
        }
        cls.bundle = json.dumps(cls.message).encode()

    def refused(self, *args):
        with self.assertRaisesRegex(s.Refused, "^archive_signature$") as caught:
            s.verify(*args)
        self.assertIsNone(caught.exception.__context__)

    def test_signed_identity(self):
        policy = s._policy(self.expected)
        policy.verify(_certificate(self.expected))
        manual = replace(self.expected, event="workflow_dispatch")
        s.validate(manual)
        s._policy(manual).verify(_certificate(manual))
        for field in ["san", 1, 8, 9, 10, 12, 13, 14, 15, 17, 18, 19, 20, 21]:
            with self.subTest(field=field), self.assertRaises(s.p.VerificationError):
                policy.verify(_certificate(self.expected, field))

    def test_expected(self):
        for field, bad in [
            ("source", "a" * 39), ("source", "A" * 40), ("event", "push"),
            ("run", True), ("attempt", 0), ("owner_id", -1), ("repository_id", 1 << 64),
            ("root_hash", b"x" * 31), ("root_hash", bytearray(32)),
        ]:
            with self.subTest(field=field, bad=bad), self.assertRaises(s.Refused):
                s.validate(replace(self.expected, **{field: bad}))
        with self.assertRaises(s.Refused):
            s.validate(SimpleNamespace(**vars(self.expected)))

    def test_boundary(self):
        with patch.object(s.Bundle, "from_json") as parse:
            for payload in (bytearray(self.payload), b"x" + self.payload[1:],
                            self.payload[:-1], self.payload + b"x"):
                with self.subTest(kind=type(payload), length=len(payload)):
                    # Keep the outer digest consistent to isolate frame validation.
                    obj = json.loads(self.bundle)
                    obj["messageSignature"]["messageDigest"]["digest"] = b64encode(sha256(payload).digest()).decode()
                    self.refused(payload, json.dumps(obj).encode(), self.expected)
                    parse.assert_not_called()
            for bundle in (bytearray(self.bundle), b"", self.bundle.ljust(131073)):
                with self.subTest(kind=type(bundle), length=len(bundle)):
                    self.refused(self.payload, bundle, self.expected)
            parse.assert_not_called()

    def test_profile(self):
        for mode in ("duplicate", "constant", "field", "media", "certificate", "extra", "two",
                     "proof", "signature", "algorithm", "hash"):
            with self.subTest(mode=mode), patch.object(s.Bundle, "from_json") as parse:
                obj = json.loads(self.bundle)
                m = obj["verificationMaterial"]
                msg = obj["messageSignature"]
                if mode == "field":
                    obj["dsseEnvelope"] = {}
                if mode == "media":
                    obj["mediaType"] += "x"
                if mode == "certificate":
                    del m["certificate"]
                if mode == "extra":
                    m["other"] = {}
                if mode == "two":
                    m["tlogEntries"] *= 2
                if mode == "proof":
                    m["tlogEntries"][0]["inclusionProof"] = {}
                if mode == "signature":
                    del msg["signature"]
                if mode == "algorithm":
                    msg["messageDigest"]["algorithm"] = "other"
                if mode == "hash":
                    msg["messageDigest"]["digest"] = "different"
                raw = json.dumps(obj).encode()
                if mode == "duplicate":
                    raw = raw.replace(b'"signature":', b'"signature":"AA==","signature":')
                if mode == "constant":
                    raw = raw.replace(b"true", b"NaN")
                self.refused(self.payload, raw, self.expected)
                parse.assert_not_called()

    def test_crypto_boundary(self):
        # Keep the actual root parser and policy in this check.
        with (patch.object(s.Bundle, "from_json") as parse,
              patch.object(s.Verifier, "verify_artifact", autospec=True) as check):
            parse.return_value.to_json.return_value = self.bundle.decode()
            s.verify(self.payload, self.bundle, self.expected)
            parse.assert_called_once_with(self.bundle)
            check.assert_called_once()
            args = check.call_args.kwargs
            self.assertIs(args["bundle"], parse.return_value)
            self.assertEqual(args["input_"], self.payload)
            args["policy"].verify(_certificate(self.expected))
            with self.assertRaises(s.p.VerificationError):
                args["policy"].verify(_certificate(self.expected, 21))
            check.reset_mock()
            self.refused(self.payload, self.bundle, replace(self.expected, root_hash=bytes(32)))
            parse.return_value.to_json.return_value = "{}"
            self.refused(self.payload, self.bundle, self.expected)
            check.assert_not_called()
            parse.return_value.to_json.return_value = self.bundle.decode()
            check.side_effect = RuntimeError("private")
            self.refused(self.payload, self.bundle, self.expected)
            check.assert_called_once()

    def test_invalid_signature(self):
        self.refused(self.payload, self.bundle, self.expected)
