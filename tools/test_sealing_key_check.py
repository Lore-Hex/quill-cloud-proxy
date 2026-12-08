#!/usr/bin/env python3
"""Unit tests for tools/sealing_key_check.py (standard library only, no network)."""

from __future__ import annotations

import base64
import contextlib
from dataclasses import dataclass
import hashlib
import io
import json
import math
import os
from pathlib import Path
import random
import ssl
import stat
import tempfile
import unittest
from typing import Any

from tools import sealing_key_check as skc


# ---------------------------------------------------------------------------
# Pure-Python deterministic RSA key generation and RS256 signing (test-only)
# ---------------------------------------------------------------------------

_SMALL_PRIMES = (
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139,
    149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223,
    227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293,
)

_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)


def _is_probable_prime(n: int, rng: random.Random, rounds: int = 20) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int, rng: random.Random) -> int:
    while True:
        cand = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_probable_prime(cand, rng):
            return cand


@dataclass(frozen=True)
class _TestRSAKeyPair:
    kid: str
    n: int
    e: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int

    @property
    def public(self) -> skc.RSAPublicKey:
        return skc.RSAPublicKey(n=self.n, e=self.e, kid=self.kid)

    def to_jwk(self) -> dict[str, Any]:
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": self.kid,
            "n": _b64url_encode(self.n.to_bytes((self.n.bit_length() + 7) // 8, "big")),
            "e": _b64url_encode(self.e.to_bytes((self.e.bit_length() + 7) // 8, "big")),
        }

    def sign_raw_em(self, em: bytes) -> bytes:
        k = (self.n.bit_length() + 7) // 8
        assert len(em) == k
        m = int.from_bytes(em, "big")
        m1 = pow(m, self.dp, self.p)
        m2 = pow(m, self.dq, self.q)
        h = (self.qinv * (m1 - m2)) % self.p
        s = m2 + h * self.q
        return s.to_bytes(k, "big")

    def sign_rs256(self, message: bytes) -> bytes:
        k = (self.n.bit_length() + 7) // 8
        digest_info = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(message).digest()
        ps = b"\xff" * (k - len(digest_info) - 3)
        em = b"\x00\x01" + ps + b"\x00" + digest_info
        m = int.from_bytes(em, "big")
        m1 = pow(m, self.dp, self.p)
        m2 = pow(m, self.dq, self.q)
        h = (self.qinv * (m1 - m2)) % self.p
        s = m2 + h * self.q
        return s.to_bytes(k, "big")


def _generate_rsa_pair(bits: int, seed: int, kid: str) -> _TestRSAKeyPair:
    rng = random.Random(seed)
    e = 65537
    half = bits // 2
    while True:
        p = _gen_prime(half, rng)
        q = _gen_prime(bits - half, rng)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        d = pow(e, -1, phi)
        return _TestRSAKeyPair(
            kid=kid,
            n=n,
            e=e,
            p=p,
            q=q,
            dp=d % (p - 1),
            dq=d % (q - 1),
            qinv=pow(q, -1, p),
        )


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


# Cached module-level key pairs so the test suite stays fast.
_KEY_PRIMARY = _generate_rsa_pair(2048, seed=101, kid="kid-primary")
_KEY_OTHER = _generate_rsa_pair(2048, seed=202, kid="kid-other")
_KEY_WEAK = _generate_rsa_pair(1024, seed=303, kid="kid-weak")


# ---------------------------------------------------------------------------
# Shared test builders
# ---------------------------------------------------------------------------

NOW = 1_750_000_000
DIGEST_A = "sha256:" + ("a" * 64)
DIGEST_B = "sha256:" + ("b" * 64)
DIGEST_UNLISTED = "sha256:" + ("f" * 64)

EPOCH_1 = "11" * 16
EPOCH_2 = "22" * 16
EPOCH_PENDING = "33" * 16
EPOCH_OPEN_ONLY = "44" * 16

_OMIT = object()


def _make_custody_list_bytes(
    *,
    issued_at: int = NOW - 600,
    expires_at: int = NOW - 600 + 14 * 86400,
    digests: list[str] | None = None,
    schema: str = skc.CUSTODY_LIST_SCHEMA,
    plane: str = skc.CUSTODY_LIST_PLANE,
    extra: dict[str, Any] | None = None,
) -> bytes:
    obj: dict[str, Any] = {
        "schema": schema,
        "plane": plane,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "image_digests": [DIGEST_A, DIGEST_B] if digests is None else digests,
    }
    if extra:
        obj.update(extra)
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")


def _make_epoch_dict(
    *,
    epoch_id: str = EPOCH_1,
    created_at: int = NOW - 3600,
    seal_not_after: int = NOW - 3600 + 7 * 86400,
    open_not_after: int = NOW - 3600 + 42 * 86400,
    preferred: bool = True,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "epoch_id": epoch_id,
        "created_at": created_at,
        "seal_not_after": seal_not_after,
        "open_not_after": open_not_after,
        "rule": "release-list-v1",
        "genesis_digest": DIGEST_A,
        "genesis_list_issued_at": NOW - 7200,
        "keys": [
            {
                "key_id": "aa" * 16,
                "suite": "x25519-hkdf-sha256-aes-256-gcm",
                "public_key": _b64_encode(b"\x01" * 32),
            },
            {
                "key_id": "bb" * 16,
                "suite": "xwing-hkdf-sha256-aes-256-gcm",
                "public_key": _b64_encode(b"\x02" * 64),
            },
        ],
        "result_signing_key": {
            "alg": "Ed25519",
            "public_key": _b64_encode(b"\x03" * 32),
        },
        "possession_key": {
            "alg": "Ed25519",
            "public_key": _b64_encode(b"\x04" * 32),
        },
        "preferred": preferred,
    }
    if extra:
        entry.update(extra)
    return entry


def _make_held_summary_dict(epoch_id: str, open_not_after: int) -> dict[str, Any]:
    return {
        "epoch_id": epoch_id,
        "open_not_after": open_not_after,
        "possession_key": {
            "alg": "Ed25519",
            "public_key": _b64_encode(b"\x05" * 32),
        },
    }


def _make_document_bytes(
    *,
    custody_list_bytes: bytes,
    custody_list_issued_at: int | None = None,
    custody_list_sha256_hex: str | None = None,
    epochs: list[dict[str, Any]] | None = None,
    pending: list[dict[str, Any]] | None = None,
    open_only: list[dict[str, Any]] | None = None,
    extra: dict[str, Any] | None = None,
) -> bytes:
    parsed_list = json.loads(custody_list_bytes.decode("utf-8"))
    obj: dict[str, Any] = {
        "v": 1,
        "as_of": NOW - 60,
        "custody_list": {
            "issued_at": (
                parsed_list["issued_at"]
                if custody_list_issued_at is None
                else custody_list_issued_at
            ),
            "sha256": (
                hashlib.sha256(custody_list_bytes).hexdigest()
                if custody_list_sha256_hex is None
                else custody_list_sha256_hex
            ),
        },
        "epochs": [_make_epoch_dict()] if epochs is None else epochs,
        "pending": [] if pending is None else pending,
        "open_only": [] if open_only is None else open_only,
    }
    if extra:
        obj.update(extra)
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def _make_claims_payload(
    *,
    nonce_hex: str | list[str] | None = None,
    audience: str | list[str] = skc.SEALING_KEY_AUDIENCE,
    issuer: str = skc.PRODUCTION_POLICY.issuer,
    iat: int = NOW - 120,
    exp: int = NOW + 3480,
    nbf: int | None = None,
    swname: str = "CONFIDENTIAL_SPACE",
    dbgstat: str = "disabled-since-boot",
    hwmodel: Any = "GCP_INTEL_TDX",
    support_attributes: list[str] | None = None,
    project_number: Any = skc.PRODUCTION_POLICY.project_number,
    service_accounts: list[str] | None = None,
    image_digest: str = DIGEST_A,
    instance_id: str = "1234567890123456789",
    zone: Any = "us-central1-a",
) -> dict[str, Any]:
    gce_submod: dict[str, Any] = {
        "project_number": project_number,
        "instance_id": instance_id,
    }
    if zone is not _OMIT:
        gce_submod["zone"] = zone
    payload: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "iat": iat,
        "exp": exp,
        "eat_nonce": ("0123456789abcdef" * 4) if nonce_hex is None else nonce_hex,
        "swname": swname,
        "dbgstat": dbgstat,
        "google_service_accounts": (
            [skc.PRODUCTION_POLICY.service_account]
            if service_accounts is None
            else service_accounts
        ),
        "submods": {
            "confidential_space": {
                "support_attributes": (
                    ["LATEST", "STABLE", "USABLE"]
                    if support_attributes is None
                    else support_attributes
                ),
            },
            "gce": gce_submod,
            "container": {
                "image_digest": image_digest,
            },
        },
    }
    if hwmodel is not _OMIT:
        payload["hwmodel"] = hwmodel
    if nbf is not None:
        payload["nbf"] = nbf
    return payload


def _sign_jwt(
    payload: dict[str, Any] | bytes,
    *,
    key: _TestRSAKeyPair = _KEY_PRIMARY,
    header: dict[str, Any] | bytes | None = None,
    sig_override: bytes | None = None,
) -> str:
    if header is None:
        header_bytes = json.dumps(
            {"alg": "RS256", "kid": key.kid, "typ": "JWT"}, separators=(",", ":")
        ).encode("utf-8")
    elif isinstance(header, bytes):
        header_bytes = header
    else:
        header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")

    if isinstance(payload, bytes):
        payload_bytes = payload
    else:
        payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    h_b64 = _b64url_encode(header_bytes)
    p_b64 = _b64url_encode(payload_bytes)
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = key.sign_rs256(signing_input) if sig_override is None else sig_override
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def _make_envelope_bytes(
    *,
    document_bytes: bytes,
    token: str | None = None,
    att_kind: str = "gcp-cs-jwt",
    key: _TestRSAKeyPair = _KEY_PRIMARY,
    image_digest: str = DIGEST_A,
    instance_id: str = "1234567890123456789",
    zone: Any = "us-central1-a",
    extra: dict[str, Any] | None = None,
) -> bytes:
    if token is None:
        binding_hex = skc.document_binding(document_bytes).hex()
        payload = _make_claims_payload(
            nonce_hex=binding_hex,
            image_digest=image_digest,
            instance_id=instance_id,
            zone=zone,
        )
        token = _sign_jwt(payload, key=key)
    env: dict[str, Any] = {
        "document": _b64_encode(document_bytes),
        "att": token,
        "att_kind": att_kind,
    }
    if extra:
        env.update(extra)
    return json.dumps(env, separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------------------
# Tests: Document binding
# ---------------------------------------------------------------------------


class DocumentBindingTests(unittest.TestCase):
    def test_fixed_vector_spelled_out(self) -> None:
        doc = b'{"v":1}'
        # Exact canonical bytes per Appendix A:
        # ASCII label || 0x00 || u32be(7) || '{"v":1}'
        spelled_out = (
            b"trustedrouter-sealed-v1/sealing-key-document"
            + b"\x00"
            + b"\x00\x00\x00\x07"
            + b'{"v":1}'
        )
        self.assertEqual(len(spelled_out), 56)
        expected_hex = (
            "62579d15b9f299df28b15605a6acc30bf2a309f62ca0f4117abb5ecc42c14bc0"
        )
        self.assertEqual(hashlib.sha256(spelled_out).hexdigest(), expected_hex)
        self.assertEqual(skc.document_binding(doc).hex(), expected_hex)

    def test_fixed_vector_empty_document(self) -> None:
        spelled_out = (
            b"trustedrouter-sealed-v1/sealing-key-document"
            + b"\x00"
            + b"\x00\x00\x00\x00"
        )
        expected_hex = (
            "559010d16ea3b89a71e2972a6eaa58b22f28605d4d751521ada13971b96626c7"
        )
        self.assertEqual(hashlib.sha256(spelled_out).hexdigest(), expected_hex)
        self.assertEqual(skc.document_binding(b"").hex(), expected_hex)

    def test_whitespace_change_changes_binding(self) -> None:
        self.assertNotEqual(
            skc.document_binding(b'{"v":1}'),
            skc.document_binding(b'{"v": 1}'),
        )


# ---------------------------------------------------------------------------
# Tests: Custody list parser
# ---------------------------------------------------------------------------


class CustodyListParserTests(unittest.TestCase):
    def test_valid_custody_list(self) -> None:
        raw = _make_custody_list_bytes()
        parsed = skc.parse_custody_list(raw)
        self.assertEqual(parsed.schema, "tr.custody-accepted/1")
        self.assertEqual(parsed.plane, "gcp")
        self.assertEqual(parsed.image_digests, (DIGEST_A, DIGEST_B))
        self.assertEqual(parsed.sha256, hashlib.sha256(raw).digest())
        self.assertTrue(parsed.contains(DIGEST_A))
        self.assertFalse(parsed.contains(DIGEST_UNLISTED))

    def test_accepts_15_day_exact_lifetime(self) -> None:
        raw = _make_custody_list_bytes(
            issued_at=NOW, expires_at=NOW + 15 * 86400
        )
        parsed = skc.parse_custody_list(raw)
        self.assertEqual(parsed.expires_at - parsed.issued_at, 15 * 86400)

    def test_refuses_custody_list_over_16kib(self) -> None:
        raw = _make_custody_list_bytes()
        padded = raw + (b" " * (skc.MAX_CUSTODY_LIST_BYTES + 1 - len(raw)))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(padded)
        self.assertEqual(ctx.exception.reason, "custody_list_too_large")

    def test_refuses_custody_list_unknown_field(self) -> None:
        raw = _make_custody_list_bytes(extra={"note": "extra"})
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "custody_list_unknown_field")

    def test_refuses_custody_list_missing_field(self) -> None:
        obj = json.loads(_make_custody_list_bytes().decode("utf-8"))
        del obj["plane"]
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(json.dumps(obj).encode("utf-8"))
        self.assertEqual(ctx.exception.reason, "custody_list_missing_field")

    def test_refuses_custody_list_duplicate_json_key(self) -> None:
        raw = (
            '{"schema":"tr.custody-accepted/1","schema":"tr.custody-accepted/1",'
            '"plane":"gcp","issued_at":100,"expires_at":200,'
            f'"image_digests":["{DIGEST_A}"]}}'
        ).encode("utf-8")
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "duplicate_json_key")

    def test_refuses_custody_list_trailing_data(self) -> None:
        raw = _make_custody_list_bytes() + b"{}"
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "invalid_custody_list")

    def test_refuses_custody_list_wrong_schema(self) -> None:
        raw = _make_custody_list_bytes(schema="tr.custody-accepted/2")
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "custody_list_invalid_schema")

    def test_refuses_custody_list_wrong_plane(self) -> None:
        raw = _make_custody_list_bytes(plane="aws")
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "custody_list_invalid_plane")

    def test_refuses_custody_list_lifetime_over_15_days(self) -> None:
        raw = _make_custody_list_bytes(
            issued_at=NOW, expires_at=NOW + 15 * 86400 + 1
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "custody_list_lifetime_too_long")

    def test_refuses_custody_list_expires_at_not_after_issued_at(self) -> None:
        raw = _make_custody_list_bytes(issued_at=NOW, expires_at=NOW)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "custody_list_invalid_lifetime")

    def test_refuses_custody_list_empty_digests(self) -> None:
        raw = _make_custody_list_bytes(digests=[])
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "custody_list_digest_count")

    def test_refuses_custody_list_over_64_digests(self) -> None:
        digests = [f"sha256:{i:064x}" for i in range(65)]
        raw = _make_custody_list_bytes(digests=digests)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "custody_list_digest_count")

    def test_refuses_custody_list_duplicate_digest(self) -> None:
        raw = _make_custody_list_bytes(digests=[DIGEST_A, DIGEST_A])
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "custody_list_duplicate_digest")

    def test_refuses_custody_list_unsorted_digests(self) -> None:
        raw = _make_custody_list_bytes(digests=[DIGEST_B, DIGEST_A])
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "custody_list_unsorted_digests")

    def test_refuses_custody_list_malformed_digest(self) -> None:
        raw = _make_custody_list_bytes(digests=["sha256:" + ("A" * 64)])
        with self.assertRaises(skc.CheckError) as ctx:
            skc.parse_custody_list(raw)
        self.assertEqual(ctx.exception.reason, "custody_list_invalid_digest")


# ---------------------------------------------------------------------------
# Tests: Attestation token verification
# ---------------------------------------------------------------------------


class TokenVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.keys = skc.StaticKeySource(
            {
                _KEY_PRIMARY.kid: _KEY_PRIMARY.public,
                _KEY_OTHER.kid: _KEY_OTHER.public,
                _KEY_WEAK.kid: _KEY_WEAK.public,
            }
        )

    def test_production_policy_matches_provisioning_script(self) -> None:
        self.assertEqual(
            skc.PRODUCTION_POLICY.issuer,
            "https://confidentialcomputing.googleapis.com",
        )
        self.assertEqual(skc.PRODUCTION_POLICY.project_number, "44325983244")
        self.assertEqual(
            skc.PRODUCTION_POLICY.service_account,
            "quill-workload@quill-cloud-proxy.iam.gserviceaccount.com",
        )

    def test_valid_token_accepted(self) -> None:
        nonce_hex = "ab" * 32
        token = _sign_jwt(
            _make_claims_payload(
                nonce_hex=nonce_hex,
                audience=skc.SEALING_KEY_AUDIENCE,
                nbf=NOW + 60,
                iat=NOW + 60,
            )
        )
        claims = skc.verify_token(
            token,
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            now=NOW,
            policy=skc.PRODUCTION_POLICY,
        )
        self.assertEqual(claims.image_digest, DIGEST_A)
        self.assertEqual(claims.nonce, bytes.fromhex(nonce_hex))
        self.assertEqual(claims.iat, NOW + 60)
        self.assertEqual(claims.exp, NOW + 3480)
        self.assertEqual(claims.instance_id, "1234567890123456789")
        self.assertEqual(claims.zone, "us-central1-a")

    def test_valid_token_accepts_single_element_aud_and_nonce_lists(self) -> None:
        nonce_hex = "cd" * 32
        token = _sign_jwt(
            _make_claims_payload(
                nonce_hex=[nonce_hex],
                audience=[skc.SEALING_KEY_AUDIENCE],
                iat=NOW - 7200,
            )
        )
        claims = skc.verify_token(
            token,
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            now=NOW,
            policy=skc.PRODUCTION_POLICY,
        )
        self.assertEqual(claims.nonce, bytes.fromhex(nonce_hex))

    def test_refuses_token_over_16kib(self) -> None:
        payload = _make_claims_payload()
        # Decoded payload stays under 16 KiB while the compact JWT exceeds 16 KiB.
        payload["padding"] = "x" * 12500
        token = _sign_jwt(payload)
        self.assertGreater(len(token), skc.MAX_TOKEN_BYTES)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "token_too_large")

    def test_refuses_alg_none(self) -> None:
        token = _sign_jwt(
            _make_claims_payload(),
            header={"alg": "none", "kid": _KEY_PRIMARY.kid},
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_token_alg")

    def test_refuses_missing_kid(self) -> None:
        token = _sign_jwt(_make_claims_payload(), header={"alg": "RS256"})
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "missing_kid")

    def test_refuses_unknown_kid(self) -> None:
        token = _sign_jwt(
            _make_claims_payload(),
            header={"alg": "RS256", "kid": "kid-does-not-exist"},
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "unknown_kid")

    def test_refuses_crit_header(self) -> None:
        token = _sign_jwt(
            _make_claims_payload(),
            header={"alg": "RS256", "kid": _KEY_PRIMARY.kid, "crit": ["exp"]},
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "unsupported_critical_header")

    def test_refuses_wrong_signing_key(self) -> None:
        # Signed by _KEY_OTHER but header claims _KEY_PRIMARY's kid.
        token = _sign_jwt(
            _make_claims_payload(),
            key=_KEY_OTHER,
            header={"alg": "RS256", "kid": _KEY_PRIMARY.kid},
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_signature")

    def test_signature_checked_before_payload_claims(self) -> None:
        # Both signature AND payload JSON are broken; signature must fail first.
        token = _sign_jwt(
            b"not-valid-json",
            key=_KEY_OTHER,
            header={"alg": "RS256", "kid": _KEY_PRIMARY.kid},
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_signature")

    def test_refuses_rsa_key_under_2048_bits(self) -> None:
        token = _sign_jwt(_make_claims_payload(), key=_KEY_WEAK)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "rsa_key_too_small")

    def test_refuses_duplicate_key_in_payload(self) -> None:
        base = json.dumps(_make_claims_payload(), separators=(",", ":"))
        dup_bytes = (base[:-1] + ',"dbgstat":"disabled-since-boot"}').encode("utf-8")
        token = _sign_jwt(dup_bytes)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "duplicate_json_key")

    def test_refuses_wrong_issuer(self) -> None:
        token = _sign_jwt(
            _make_claims_payload(issuer="https://confidentialcomputing.googleapis.com/")
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_issuer")

    def test_refuses_wrong_audience(self) -> None:
        token = _sign_jwt(_make_claims_payload(audience=skc.PEER_AUDIENCE))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_audience")

    def test_refuses_list_audience_with_two_entries(self) -> None:
        token = _sign_jwt(
            _make_claims_payload(
                audience=[skc.SEALING_KEY_AUDIENCE, "https://other.example"]
            )
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_audience")

    def test_refuses_expired_token(self) -> None:
        token = _sign_jwt(_make_claims_payload(exp=NOW))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "token_expired")

    def test_refuses_token_iat_from_future(self) -> None:
        token = _sign_jwt(_make_claims_payload(iat=NOW + 61))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "token_from_future")

    def test_refuses_token_iat_older_than_2_hours(self) -> None:
        token = _sign_jwt(_make_claims_payload(iat=NOW - 7201))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "token_too_old")

    def test_refuses_token_nbf_from_future(self) -> None:
        token = _sign_jwt(_make_claims_payload(nbf=NOW + 61))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "token_not_yet_valid")

    def test_refuses_two_nonces(self) -> None:
        token = _sign_jwt(_make_claims_payload(nonce_hex=["aa" * 32, "bb" * 32]))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_nonce")

    def test_refuses_malformed_nonce_uppercase(self) -> None:
        token = _sign_jwt(_make_claims_payload(nonce_hex="AA" * 32))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_nonce")

    def test_refuses_wrong_swname(self) -> None:
        token = _sign_jwt(_make_claims_payload(swname="OTHER_ENV"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_swname")

    def test_refuses_debug_enabled(self) -> None:
        token = _sign_jwt(_make_claims_payload(dbgstat="enabled"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "debug_enabled")

    def test_refuses_missing_stable_attribute(self) -> None:
        token = _sign_jwt(_make_claims_payload(support_attributes=["LATEST"]))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "missing_stable_attribute")

    def test_accepts_all_allowed_hwmodels(self) -> None:
        self.assertEqual(
            skc.ALLOWED_HWMODELS,
            ("GCP_AMD_SEV", "GCP_AMD_SEV_ES", "GCP_INTEL_TDX"),
        )
        for model in skc.ALLOWED_HWMODELS:
            token = _sign_jwt(_make_claims_payload(hwmodel=model))
            claims = skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
            self.assertEqual(claims.image_digest, DIGEST_A)

    def test_refuses_hwmodel_shielded_vm(self) -> None:
        token = _sign_jwt(_make_claims_payload(hwmodel="GCP_SHIELDED_VM"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_missing_hwmodel(self) -> None:
        token = _sign_jwt(_make_claims_payload(hwmodel=_OMIT))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_numeric_hwmodel(self) -> None:
        token = _sign_jwt(_make_claims_payload(hwmodel=123))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_list_hwmodel(self) -> None:
        token = _sign_jwt(_make_claims_payload(hwmodel=["GCP_INTEL_TDX"]))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_lowercase_hwmodel(self) -> None:
        token = _sign_jwt(_make_claims_payload(hwmodel="gcp_intel_tdx"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_hwmodel_only_in_submods(self) -> None:
        payload = _make_claims_payload(hwmodel=_OMIT)
        payload["submods"]["gce"]["hwmodel"] = "GCP_INTEL_TDX"
        payload["submods"]["confidential_space"]["hwmodel"] = "GCP_INTEL_TDX"
        token = _sign_jwt(payload)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_hwmodel_checked_after_stable_and_before_project_number(self) -> None:
        token_stable_first = _sign_jwt(
            _make_claims_payload(
                support_attributes=["LATEST"], hwmodel="GCP_SHIELDED_VM"
            )
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token_stable_first,
                audience=skc.SEALING_KEY_AUDIENCE,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "missing_stable_attribute")

        token_hw_before_project = _sign_jwt(
            _make_claims_payload(
                hwmodel="GCP_SHIELDED_VM", project_number="99999999999"
            )
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token_hw_before_project,
                audience=skc.SEALING_KEY_AUDIENCE,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_wrong_project_number(self) -> None:
        token = _sign_jwt(_make_claims_payload(project_number="99999999999"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_project_number")

    def test_refuses_integer_project_number(self) -> None:
        token = _sign_jwt(_make_claims_payload(project_number=44325983244))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_project_number")

    def test_refuses_wrong_service_account(self) -> None:
        token = _sign_jwt(
            _make_claims_payload(
                service_accounts=["other@quill-cloud-proxy.iam.gserviceaccount.com"]
            )
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_service_account")

    def test_refuses_malformed_image_digest(self) -> None:
        token = _sign_jwt(_make_claims_payload(image_digest="sha256:not-64-hex"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_image_digest")

    def test_refuses_image_digest_only_at_top_level(self) -> None:
        payload = _make_claims_payload()
        del payload["submods"]["container"]["image_digest"]
        payload["image_digest"] = DIGEST_A
        token = _sign_jwt(payload)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_image_digest")

    def test_accepts_missing_vm_zone(self) -> None:
        payload = _make_claims_payload(zone=_OMIT)
        token = _sign_jwt(payload)
        claims = skc.verify_token(
            token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
        )
        self.assertEqual(claims.zone, "")
        self.assertEqual(claims.instance_id, "1234567890123456789")

    def test_refuses_empty_vm_zone(self) -> None:
        token = _sign_jwt(_make_claims_payload(zone=""))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "missing_vm_identity")

    def test_refuses_non_string_vm_zone(self) -> None:
        for bad_zone in (123, None, ["us-central1-a"], True):
            token = _sign_jwt(_make_claims_payload(zone=bad_zone))
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_token(
                    token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
                )
            self.assertEqual(ctx.exception.reason, "missing_vm_identity")

    def test_refuses_missing_vm_instance_id(self) -> None:
        payload = _make_claims_payload()
        del payload["submods"]["gce"]["instance_id"]
        token = _sign_jwt(payload)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "missing_vm_identity")

    def test_refuses_eat_nonce_only_in_submods(self) -> None:
        payload = _make_claims_payload()
        del payload["eat_nonce"]
        payload["submods"]["container"]["eat_nonce"] = "ab" * 32
        token = _sign_jwt(payload)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_nonce")

    def test_refuses_changed_pkcs1_padding_with_valid_key(self) -> None:
        header_b64 = _b64url_encode(
            json.dumps(
                {"alg": "RS256", "kid": _KEY_PRIMARY.kid, "typ": "JWT"},
                separators=(",", ":"),
            ).encode("utf-8")
        )
        payload_b64 = _b64url_encode(
            json.dumps(_make_claims_payload(), separators=(",", ":")).encode("utf-8")
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        digest = hashlib.sha256(signing_input).digest()
        # Omit the ASN.1 NULL parameter from DigestInfo while signing with the valid key.
        digest_info_no_null = (
            bytes.fromhex("302f300b06096086480165030402010420") + digest
        )
        k = (_KEY_PRIMARY.n.bit_length() + 7) // 8
        em = (
            b"\x00\x01"
            + (b"\xff" * (k - len(digest_info_no_null) - 3))
            + b"\x00"
            + digest_info_no_null
        )
        bad_sig = _KEY_PRIMARY.sign_raw_em(em)
        token = f"{header_b64}.{payload_b64}.{_b64url_encode(bad_sig)}"
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_signature")

    def test_refuses_duplicate_key_in_header(self) -> None:
        dup_header = (
            f'{{"alg":"RS256","alg":"RS256","kid":"{_KEY_PRIMARY.kid}"}}'
        ).encode("utf-8")
        token = _sign_jwt(_make_claims_payload(), header=dup_header)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "duplicate_json_key")

    def test_refuses_empty_audience_list(self) -> None:
        token = _sign_jwt(_make_claims_payload(audience=[]))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
            )
        self.assertEqual(ctx.exception.reason, "invalid_audience")

    def test_refuses_empty_nonce_list_and_short_nonce(self) -> None:
        for bad_nonce in ([], "ab" * 31):
            token = _sign_jwt(_make_claims_payload(nonce_hex=bad_nonce))
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_token(
                    token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, now=NOW
                )
            self.assertEqual(ctx.exception.reason, "invalid_nonce")


# ---------------------------------------------------------------------------
# Tests: GoogleKeys (OpenID config + JWKS discovery and caching)
# ---------------------------------------------------------------------------


class GoogleKeysTests(unittest.TestCase):
    def _make_discovery_fetcher(
        self,
        *,
        jwks_uri: str = "https://www.googleapis.com/service_accounts/v1/jwk/confidentialcomputing",
        jwks_by_call: list[dict[str, Any]] | None = None,
        config_status: int = 200,
        jwks_status: int = 200,
    ) -> tuple[list[str], Any]:
        calls: list[str] = []
        jwks_seq = jwks_by_call or [{"keys": [_KEY_PRIMARY.to_jwk()]}]
        jwks_idx = 0

        def fetcher(url: str, max_bytes: int) -> skc.FetchResponse:
            nonlocal jwks_idx
            del max_bytes
            calls.append(url)
            if url.endswith("/.well-known/openid-configuration"):
                body = json.dumps(
                    {
                        "issuer": skc.PRODUCTION_POLICY.issuer,
                        "jwks_uri": jwks_uri,
                    }
                ).encode("utf-8")
                return skc.FetchResponse(status=config_status, body=body)
            payload = jwks_seq[min(jwks_idx, len(jwks_seq) - 1)]
            jwks_idx += 1
            return skc.FetchResponse(
                status=jwks_status, body=json.dumps(payload).encode("utf-8")
            )

        return calls, fetcher

    def test_discovers_keys_and_caches_for_one_hour(self) -> None:
        calls, fetcher = self._make_discovery_fetcher()
        gk = skc.GoogleKeys(fetcher=fetcher)
        key1 = gk.get_key(_KEY_PRIMARY.kid, now=NOW)
        self.assertEqual(key1, _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 2)

        # Within 1 hour: cached, no refetch.
        key2 = gk.get_key(_KEY_PRIMARY.kid, now=NOW + 3599)
        self.assertEqual(key2, _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 2)

        # At 1 hour: refetches.
        key3 = gk.get_key(_KEY_PRIMARY.kid, now=NOW + 3600)
        self.assertEqual(key3, _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 4)

    def test_unknown_kid_refetches_at_most_once_per_minute(self) -> None:
        calls, fetcher = self._make_discovery_fetcher(
            jwks_by_call=[
                {"keys": [_KEY_PRIMARY.to_jwk()]},
                {"keys": [_KEY_PRIMARY.to_jwk(), _KEY_OTHER.to_jwk()]},
            ]
        )
        gk = skc.GoogleKeys(fetcher=fetcher)
        self.assertEqual(gk.get_key(_KEY_PRIMARY.kid, now=NOW), _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 2)

        # 30s later: within 60s of initial fetch, unknown kid must NOT refetch yet.
        self.assertIsNone(gk.get_key(_KEY_OTHER.kid, now=NOW + 30))
        self.assertEqual(len(calls), 2)

        # 60s later: allowed to refetch once and finds rotated key.
        self.assertEqual(gk.get_key(_KEY_OTHER.kid, now=NOW + 60), _KEY_OTHER.public)
        self.assertEqual(len(calls), 4)

    def test_refuses_non_https_or_non_googleapis_urls(self) -> None:
        with self.assertRaises(skc.CheckError) as ctx:
            skc.GoogleKeys("http://confidentialcomputing.googleapis.com")
        self.assertEqual(ctx.exception.reason, "invalid_key_url")

        with self.assertRaises(skc.CheckError) as ctx:
            skc.GoogleKeys("https://evilgoogleapis.com")
        self.assertEqual(ctx.exception.reason, "invalid_key_url")

        _, fetcher = self._make_discovery_fetcher(
            jwks_uri="https://keys.example.com/jwks.json"
        )
        gk = skc.GoogleKeys(fetcher=fetcher)
        with self.assertRaises(skc.CheckError) as ctx:
            gk.get_key(_KEY_PRIMARY.kid, now=NOW)
        self.assertEqual(ctx.exception.reason, "invalid_key_url")

    def test_refuses_redirects(self) -> None:
        _, fetcher = self._make_discovery_fetcher(config_status=302)
        gk = skc.GoogleKeys(fetcher=fetcher)
        with self.assertRaises(skc.CheckError) as ctx:
            gk.get_key(_KEY_PRIMARY.kid, now=NOW)
        self.assertEqual(ctx.exception.reason, "redirect_refused")

        _, fetcher2 = self._make_discovery_fetcher(jwks_status=301)
        gk2 = skc.GoogleKeys(fetcher=fetcher2)
        with self.assertRaises(skc.CheckError) as ctx:
            gk2.get_key(_KEY_PRIMARY.kid, now=NOW)
        self.assertEqual(ctx.exception.reason, "redirect_refused")

    def test_refuses_oversized_jwks(self) -> None:
        def fetcher(url: str, max_bytes: int) -> skc.FetchResponse:
            if url.endswith("/.well-known/openid-configuration"):
                return skc.FetchResponse(
                    status=200,
                    body=json.dumps(
                        {
                            "issuer": skc.PRODUCTION_POLICY.issuer,
                            "jwks_uri": "https://www.googleapis.com/jwks",
                        }
                    ).encode("utf-8"),
                )
            return skc.FetchResponse(status=200, body=b"{" + (b" " * max_bytes) + b"}")

        gk = skc.GoogleKeys(fetcher=fetcher)
        with self.assertRaises(skc.CheckError) as ctx:
            gk.get_key(_KEY_PRIMARY.kid, now=NOW)
        self.assertEqual(ctx.exception.reason, "key_response_too_large")

    def test_refuses_weak_rsa_key_in_jwks(self) -> None:
        _, fetcher = self._make_discovery_fetcher(
            jwks_by_call=[{"keys": [_KEY_WEAK.to_jwk()]}]
        )
        gk = skc.GoogleKeys(fetcher=fetcher)
        with self.assertRaises(skc.CheckError) as ctx:
            gk.get_key(_KEY_WEAK.kid, now=NOW)
        self.assertEqual(ctx.exception.reason, "rsa_key_too_small")

    def test_refuses_oversized_oidc_config(self) -> None:
        def fetcher(url: str, max_bytes: int) -> skc.FetchResponse:
            del url
            return skc.FetchResponse(status=200, body=b"{" + (b" " * max_bytes) + b"}")

        gk = skc.GoogleKeys(fetcher=fetcher)
        with self.assertRaises(skc.CheckError) as ctx:
            gk.get_key(_KEY_PRIMARY.kid, now=NOW)
        self.assertEqual(ctx.exception.reason, "key_response_too_large")

    def test_refuses_oidc_issuer_mismatch(self) -> None:
        def fetcher(url: str, max_bytes: int) -> skc.FetchResponse:
            del url, max_bytes
            return skc.FetchResponse(
                status=200,
                body=json.dumps(
                    {
                        "issuer": "https://other.googleapis.com",
                        "jwks_uri": "https://www.googleapis.com/jwks",
                    }
                ).encode("utf-8"),
            )

        gk = skc.GoogleKeys(fetcher=fetcher)
        with self.assertRaises(skc.CheckError) as ctx:
            gk.get_key(_KEY_PRIMARY.kid, now=NOW)
        self.assertEqual(ctx.exception.reason, "invalid_oidc_config")

    def test_refuses_url_with_userinfo_fragment_bad_port_or_control_char(self) -> None:
        bad_urls = [
            "https://user:pass@www.googleapis.com/jwks",
            "https://@www.googleapis.com/jwks",
            "https://www.googleapis.com/jwks#frag",
            "https://www.googleapis.com:8443/jwks",
            "https://www.googleapis.com:99999/jwks",
            "https://www.googleapis.com/jwks\r\n",
        ]
        for bad_url in bad_urls:
            _, fetcher = self._make_discovery_fetcher(jwks_uri=bad_url)
            gk = skc.GoogleKeys(fetcher=fetcher)
            with self.assertRaises(skc.CheckError) as ctx:
                gk.get_key(_KEY_PRIMARY.kid, now=NOW)
            self.assertEqual(ctx.exception.reason, "invalid_key_url", bad_url)

    def test_refuses_duplicate_kid_in_jwks(self) -> None:
        jwk = _KEY_PRIMARY.to_jwk()
        _, fetcher = self._make_discovery_fetcher(
            jwks_by_call=[{"keys": [jwk, dict(jwk)]}]
        )
        gk = skc.GoogleKeys(fetcher=fetcher)
        with self.assertRaises(skc.CheckError) as ctx:
            gk.get_key(_KEY_PRIMARY.kid, now=NOW)
        self.assertEqual(ctx.exception.reason, "invalid_jwks")


# ---------------------------------------------------------------------------
# Tests: check_envelope (checks 1 through 5)
# ---------------------------------------------------------------------------


class EnvelopeCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.keys = skc.StaticKeySource({_KEY_PRIMARY.kid: _KEY_PRIMARY.public})
        self.custody_list = _make_custody_list_bytes(
            issued_at=NOW - 600,
            expires_at=NOW - 600 + 14 * 86400,
        )
        self.integrated_time = NOW - 590

    def test_valid_envelope_and_per_epoch_seal_window(self) -> None:
        doc = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[
                _make_epoch_dict(
                    epoch_id=EPOCH_1,
                    created_at=NOW - 3600,
                    seal_not_after=NOW + 60,
                    open_not_after=NOW + 30 * 86400,
                    preferred=True,
                ),
                _make_epoch_dict(
                    epoch_id=EPOCH_2,
                    created_at=NOW - 8 * 86400,
                    seal_not_after=NOW,  # at deadline: not sealable
                    open_not_after=NOW + 20 * 86400,
                    preferred=False,
                ),
            ],
            pending=[_make_held_summary_dict(EPOCH_PENDING, NOW + 40 * 86400)],
            open_only=[_make_held_summary_dict(EPOCH_OPEN_ONLY, NOW + 10 * 86400)],
        )
        env = _make_envelope_bytes(document_bytes=doc)
        res = skc.check_envelope(
            env,
            custody_list=self.custody_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys,
            now=NOW,
            policy=skc.PRODUCTION_POLICY,
        )
        self.assertEqual(res.claims.image_digest, DIGEST_A)
        self.assertEqual(res.epoch_sealable, {EPOCH_1: True, EPOCH_2: False})
        self.assertEqual([e.epoch_id for e in res.document.pending], [EPOCH_PENDING])
        self.assertEqual([e.epoch_id for e in res.document.open_only], [EPOCH_OPEN_ONLY])

    def test_accepts_document_with_unknown_fields(self) -> None:
        doc = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[_make_epoch_dict(extra={"future_epoch_field": 42})],
            extra={"future_top_level_field": {"nested": [1, 2, 3]}},
        )
        env = _make_envelope_bytes(document_bytes=doc)
        res = skc.check_envelope(
            env,
            custody_list=self.custody_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys,
            now=NOW,
            policy=skc.PRODUCTION_POLICY,
        )
        self.assertEqual(len(res.document.epochs), 1)

    def test_accepts_newer_custody_list_than_document_names(self) -> None:
        older_list = _make_custody_list_bytes(
            issued_at=NOW - 1200,
            expires_at=NOW - 1200 + 14 * 86400,
        )
        newer_list = _make_custody_list_bytes(
            issued_at=NOW - 600,
            expires_at=NOW - 600 + 14 * 86400,
        )
        doc = _make_document_bytes(custody_list_bytes=older_list)
        env = _make_envelope_bytes(document_bytes=doc)
        res = skc.check_envelope(
            env,
            custody_list=newer_list,
            custody_list_integrated_time=NOW - 595,
            keys=self.keys,
            now=NOW,
            policy=skc.PRODUCTION_POLICY,
        )
        self.assertEqual(res.custody_list.issued_at, NOW - 600)

    def test_refuses_envelope_unknown_field(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        env = _make_envelope_bytes(document_bytes=doc, extra={"unexpected": 1})
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "envelope_unknown_field")

    def test_refuses_envelope_duplicate_json_key(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        env = _make_envelope_bytes(document_bytes=doc).decode("utf-8")
        dup = (env[:-1] + ',"att_kind":"gcp-cs-jwt"}').encode("utf-8")
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                dup,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "duplicate_json_key")

    def test_refuses_envelope_token_failure_before_nonce_check(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        # Token is both expired AND carries the wrong nonce; check 1 runs first.
        bad_token = _sign_jwt(
            _make_claims_payload(nonce_hex="00" * 32, exp=NOW - 10)
        )
        env = _make_envelope_bytes(document_bytes=doc, token=bad_token)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "token_expired")

    def test_refuses_document_duplicate_epoch_id(self) -> None:
        doc = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[_make_epoch_dict(epoch_id=EPOCH_1, preferred=True)],
            pending=[_make_held_summary_dict(EPOCH_1, NOW + 40 * 86400)],
        )
        env = _make_envelope_bytes(document_bytes=doc)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "invalid_document")

    def test_refuses_envelope_wrong_att_kind(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        env = _make_envelope_bytes(document_bytes=doc, att_kind="aws-nitro")
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "invalid_att_kind")

    def test_refuses_envelope_over_1mib(self) -> None:
        oversized = b"{" + (b" " * skc.MAX_ENVELOPE_BYTES) + b"}"
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                oversized,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "envelope_too_large")

    def test_refuses_nonce_mismatch_on_changed_document_bytes(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        binding_hex = skc.document_binding(doc).hex()
        token = _sign_jwt(_make_claims_payload(nonce_hex=binding_hex))
        # Append a single trailing space: valid JSON, identical fields, different exact bytes.
        env = _make_envelope_bytes(document_bytes=doc + b" ", token=token)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "document_binding_mismatch")

    def test_refuses_expired_custody_list(self) -> None:
        expired_list = _make_custody_list_bytes(
            issued_at=NOW - 14 * 86400,
            expires_at=NOW,
        )
        doc = _make_document_bytes(custody_list_bytes=expired_list)
        env = _make_envelope_bytes(document_bytes=doc)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=expired_list,
                custody_list_integrated_time=NOW - 14 * 86400,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "custody_list_expired")

    def test_refuses_custody_list_issued_ahead_of_now(self) -> None:
        future_list = _make_custody_list_bytes(
            issued_at=NOW + 301,
            expires_at=NOW + 301 + 14 * 86400,
        )
        doc = _make_document_bytes(custody_list_bytes=future_list)
        env = _make_envelope_bytes(document_bytes=doc)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=future_list,
                custody_list_integrated_time=NOW + 301,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "custody_list_future_clock")

    def test_refuses_custody_list_issued_ahead_of_integrated_time(self) -> None:
        list_bytes = _make_custody_list_bytes(
            issued_at=NOW,
            expires_at=NOW + 14 * 86400,
        )
        doc = _make_document_bytes(custody_list_bytes=list_bytes)
        env = _make_envelope_bytes(document_bytes=doc)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=list_bytes,
                custody_list_integrated_time=NOW - 301,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "custody_list_future_log_time")

    def test_refuses_custody_list_older_than_document(self) -> None:
        older_list = _make_custody_list_bytes(
            issued_at=NOW - 1000,
            expires_at=NOW - 1000 + 14 * 86400,
        )
        newer_list = _make_custody_list_bytes(
            issued_at=NOW - 500,
            expires_at=NOW - 500 + 14 * 86400,
        )
        doc = _make_document_bytes(custody_list_bytes=newer_list)
        env = _make_envelope_bytes(document_bytes=doc)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=older_list,
                custody_list_integrated_time=NOW - 1000,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "custody_list_older_than_document")

    def test_refuses_same_issued_at_different_sha256(self) -> None:
        list_a = _make_custody_list_bytes(
            issued_at=NOW - 600,
            expires_at=NOW - 600 + 14 * 86400,
            digests=[DIGEST_A],
        )
        list_b = _make_custody_list_bytes(
            issued_at=NOW - 600,
            expires_at=NOW - 600 + 14 * 86400,
            digests=[DIGEST_A, DIGEST_B],
        )
        doc = _make_document_bytes(custody_list_bytes=list_a)
        env = _make_envelope_bytes(document_bytes=doc)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=list_b,
                custody_list_integrated_time=NOW - 600,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "custody_list_hash_mismatch")

    def test_refuses_image_digest_not_in_custody_list(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        env = _make_envelope_bytes(
            document_bytes=doc, image_digest=DIGEST_UNLISTED
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "image_digest_not_in_custody_list")

    def test_refuses_envelope_missing_field(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        env = json.loads(_make_envelope_bytes(document_bytes=doc).decode("utf-8"))
        del env["att_kind"]
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                json.dumps(env).encode("utf-8"),
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "envelope_missing_field")

    def test_refuses_envelope_trailing_data(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        env = _make_envelope_bytes(document_bytes=doc) + b"{}"
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "invalid_envelope")

    def test_refuses_non_canonical_document_base64(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        # Ensure length is not a multiple of 3 so stripping '=' produces unpadded base64.
        if len(doc) % 3 == 0:
            doc = doc + b" "
        env_obj = json.loads(_make_envelope_bytes(document_bytes=doc).decode("utf-8"))
        env_obj["document"] = env_obj["document"].rstrip("=")
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                json.dumps(env_obj).encode("utf-8"),
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "invalid_envelope")

    def test_refuses_document_duplicate_json_key(self) -> None:
        base_doc = _make_document_bytes(custody_list_bytes=self.custody_list).decode("utf-8")
        dup_doc = (base_doc[:-1] + ',"v":1}').encode("utf-8")
        env = _make_envelope_bytes(document_bytes=dup_doc)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "duplicate_json_key")

    def test_refuses_document_multiple_preferred_epochs(self) -> None:
        doc = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[
                _make_epoch_dict(epoch_id=EPOCH_1, preferred=True),
                _make_epoch_dict(epoch_id=EPOCH_2, preferred=True),
            ],
        )
        env = _make_envelope_bytes(document_bytes=doc)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "invalid_document")

    def test_check_order_nonce_before_custody_list_before_digest(self) -> None:
        expired_list = _make_custody_list_bytes(
            issued_at=NOW - 14 * 86400, expires_at=NOW
        )
        doc = _make_document_bytes(custody_list_bytes=expired_list)
        # Check 2 (nonce) fails before Check 3 (expired custody list).
        wrong_nonce_token = _sign_jwt(
            _make_claims_payload(nonce_hex="00" * 32, image_digest=DIGEST_UNLISTED)
        )
        env_wrong_nonce = _make_envelope_bytes(
            document_bytes=doc, token=wrong_nonce_token
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env_wrong_nonce,
                custody_list=expired_list,
                custody_list_integrated_time=NOW - 14 * 86400,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "document_binding_mismatch")

        # Check 3 (expired custody list) fails before Check 4 (unlisted digest).
        env_unlisted = _make_envelope_bytes(
            document_bytes=doc, image_digest=DIGEST_UNLISTED
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env_unlisted,
                custody_list=expired_list,
                custody_list_integrated_time=NOW - 14 * 86400,
                keys=self.keys,
                now=NOW,
            )
        self.assertEqual(ctx.exception.reason, "custody_list_expired")


# ---------------------------------------------------------------------------
# Tests: Sigstore bundle verification helper
# ---------------------------------------------------------------------------


class CustodyBundleFilesTests(unittest.TestCase):
    def _write_fake_tool(self, directory: Path, name: str, script: str) -> str:
        path = directory / name
        path.write_text(script, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return str(path)

    def _valid_bundle_dict(
        self,
        *,
        media_type: str = skc.SIGSTORE_BUNDLE_MEDIA_TYPE,
        integrated_time: Any = str(NOW - 590),
        tlog_entries: list[dict[str, Any]] | None = None,
        include_dsse: bool = False,
    ) -> dict[str, Any]:
        entries = (
            [{"integratedTime": integrated_time}]
            if tlog_entries is None
            else tlog_entries
        )
        bundle: dict[str, Any] = {
            "mediaType": media_type,
            "verificationMaterial": {
                "certificate": {"rawBytes": _b64_encode(b"fake-der-cert")},
                "tlogEntries": entries,
            },
        }
        if include_dsse:
            bundle["dsseEnvelope"] = {"payload": ""}
        else:
            bundle["messageSignature"] = {"signature": _b64_encode(b"sig")}
        return bundle

    def test_verifies_valid_v03_bundle_via_check_trust_signatures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "custody-accepted.json"
            bundle_path = root / "custody-accepted.json.bundle"
            list_bytes = _make_custody_list_bytes()
            list_path.write_bytes(list_bytes)
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )
            fake_openssl = self._write_fake_tool(
                root, "fake-openssl", "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n"
            )
            fake_cosign = self._write_fake_tool(
                root,
                "fake-cosign",
                (
                    "#!/usr/bin/env python3\n"
                    "import sys\n"
                    "args = sys.argv[1:]\n"
                    "ok = (\n"
                    "    args[0] == 'verify-blob'\n"
                    "    and '--new-bundle-format' in args\n"
                    "    and args[args.index('--certificate-identity') + 1] == "
                    "'https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-gcp.yml@refs/heads/main'\n"
                    "    and args[args.index('--certificate-oidc-issuer') + 1] == "
                    "'https://token.actions.githubusercontent.com'\n"
                    ")\n"
                    "sys.exit(0 if ok else 1)\n"
                ),
            )
            got_bytes, got_time = skc.verify_custody_list_files(
                list_path, bundle_path, cosign=fake_cosign, openssl=fake_openssl
            )
            self.assertEqual(got_bytes, list_bytes)
            self.assertEqual(got_time, NOW - 590)

    def test_refuses_wrong_bundle_media_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(
                    self._valid_bundle_dict(
                        media_type="application/vnd.dev.sigstore.bundle+json;version=0.2"
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "invalid_custody_bundle_media_type")

    def test_refuses_dsse_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict(include_dsse=True)),
                encoding="utf-8",
            )
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "invalid_custody_bundle")

    def test_refuses_multiple_tlog_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(
                    self._valid_bundle_dict(
                        tlog_entries=[
                            {"integratedTime": str(NOW - 590)},
                            {"integratedTime": str(NOW - 580)},
                        ]
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "invalid_custody_bundle")

    def test_refuses_oversized_custody_bundle_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_bytes(b"{" + (b" " * skc.MAX_CUSTODY_BUNDLE_BYTES) + b"}")
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_bundle_too_large")

    def test_refuses_zero_integrated_time_in_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict(integrated_time="0")),
                encoding="utf-8",
            )
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "invalid_custody_bundle")

    def test_refuses_when_cosign_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )
            fake_openssl = self._write_fake_tool(
                root, "fake-openssl", "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n"
            )
            fake_cosign = self._write_fake_tool(
                root, "fake-cosign", "#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n"
            )
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_custody_list_files(
                    list_path, bundle_path, cosign=fake_cosign, openssl=fake_openssl
                )
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")

    def test_refuses_oversized_custody_list_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(b"{" + (b" " * skc.MAX_CUSTODY_LIST_BYTES) + b"}")
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_too_large")

    def test_refuses_huge_integrated_time_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict(integrated_time="9" * 5000)),
                encoding="utf-8",
            )
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "invalid_custody_bundle")


# ---------------------------------------------------------------------------
# Tests: Monitor summary and CLI exit codes
# ---------------------------------------------------------------------------


class MonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.keys = skc.StaticKeySource({_KEY_PRIMARY.kid: _KEY_PRIMARY.public})
        self.custody_list = _make_custody_list_bytes(
            issued_at=NOW - 600,
            expires_at=NOW - 600 + 14 * 86400,
        )
        self.integrated_time = NOW - 590

    def _run_cli(
        self,
        argv: list[str],
        *,
        fetcher: Any,
    ) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()

        def verify_list_fn(list_path: Path, bundle_path: Path) -> tuple[bytes, int]:
            del list_path, bundle_path
            return self.custody_list, self.integrated_time

        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = skc.main(
                argv,
                verify_list_fn=verify_list_fn,
                keys=self.keys,
                fetcher=fetcher,
                now=NOW,
                policy=skc.PRODUCTION_POLICY,
            )
        return code, out.getvalue(), err.getvalue()

    def test_instances_that_agree_text_json_and_strict(self) -> None:
        doc = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[_make_epoch_dict(epoch_id=EPOCH_1, preferred=True)],
            pending=[_make_held_summary_dict(EPOCH_PENDING, NOW + 40 * 86400)],
            open_only=[_make_held_summary_dict(EPOCH_OPEN_ONLY, NOW + 10 * 86400)],
        )
        env1 = _make_envelope_bytes(
            document_bytes=doc, instance_id="1001", zone="us-central1-a"
        )
        env2 = _make_envelope_bytes(
            document_bytes=doc, instance_id="1002", zone="us-east4-b"
        )
        responses = {
            "203.0.113.1": skc.FetchResponse(200, env1),
            "203.0.113.2": skc.FetchResponse(200, env2),
        }

        def fetcher(ip: str, host: str) -> skc.FetchResponse:
            self.assertEqual(host, "api.trustedrouter.com")
            return responses[ip]

        base_args = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--ip", "203.0.113.2",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
        ]
        code, stdout, stderr = self._run_cli(base_args + ["--strict"], fetcher=fetcher)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        lines = stdout.strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertIn("203.0.113.1 ok", lines[0])
        self.assertIn(f"epochs={EPOCH_1[:8]}*", lines[0])
        self.assertIn(f"pending={EPOCH_PENDING[:8]}", lines[0])
        self.assertIn(f"open_only={EPOCH_OPEN_ONLY[:8]}", lines[0])
        self.assertIn("missing=none", lines[2])

        code_j, stdout_j, _ = self._run_cli(
            base_args + ["--json", "--strict"], fetcher=fetcher
        )
        self.assertEqual(code_j, 0)
        parsed = json.loads(stdout_j)
        self.assertTrue(parsed["summary"]["all_ok"])
        self.assertTrue(parsed["summary"]["epochs_match"])
        self.assertEqual(
            parsed["summary"]["common_epochs"],
            sorted([EPOCH_1, EPOCH_PENDING, EPOCH_OPEN_ONLY]),
        )
        self.assertEqual(parsed["summary"]["missing_epochs"], {})

    def test_instances_that_differ_and_strict_exit_codes(self) -> None:
        doc1 = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[
                _make_epoch_dict(epoch_id=EPOCH_1, preferred=True),
                _make_epoch_dict(epoch_id=EPOCH_2, preferred=False),
            ],
        )
        doc2 = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[_make_epoch_dict(epoch_id=EPOCH_1, preferred=True)],
        )
        responses = {
            "203.0.113.1": skc.FetchResponse(
                200, _make_envelope_bytes(document_bytes=doc1, instance_id="1001")
            ),
            "203.0.113.2": skc.FetchResponse(
                200, _make_envelope_bytes(document_bytes=doc2, instance_id="1002")
            ),
        }

        def fetcher(ip: str, host: str) -> skc.FetchResponse:
            del host
            return responses[ip]

        base_args = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--ip", "203.0.113.2",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
            "--json",
        ]
        # Non-strict always exits 0.
        code_ok, stdout_ok, _ = self._run_cli(base_args, fetcher=fetcher)
        self.assertEqual(code_ok, 0)
        parsed = json.loads(stdout_ok)
        self.assertTrue(parsed["summary"]["all_ok"])
        self.assertFalse(parsed["summary"]["epochs_match"])
        self.assertEqual(parsed["summary"]["common_epochs"], [EPOCH_1])
        self.assertEqual(parsed["summary"]["missing_epochs"], {EPOCH_2: ["203.0.113.2"]})

        # Strict exits 1 when epochs differ.
        code_strict, _, _ = self._run_cli(base_args + ["--strict"], fetcher=fetcher)
        self.assertEqual(code_strict, 1)

    def test_monitor_text_diff_tls_failure_and_no_answering_instances(self) -> None:
        doc1 = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[
                _make_epoch_dict(epoch_id=EPOCH_1, preferred=True),
                _make_epoch_dict(epoch_id=EPOCH_2, preferred=False),
            ],
        )
        doc2 = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[_make_epoch_dict(epoch_id=EPOCH_1, preferred=True)],
        )

        def fetcher_diff(ip: str, host: str) -> skc.FetchResponse:
            del host
            if ip == "203.0.113.1":
                return skc.FetchResponse(200, _make_envelope_bytes(document_bytes=doc1))
            if ip == "203.0.113.2":
                return skc.FetchResponse(200, _make_envelope_bytes(document_bytes=doc2))
            raise ssl.SSLCertVerificationError("hostname mismatch")

        args_diff = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--ip", "203.0.113.2",
            "--ip", "203.0.113.3",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
        ]
        code, stdout, _ = self._run_cli(args_diff, fetcher=fetcher_diff)
        self.assertEqual(code, 0)
        lines = stdout.strip().splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[2], "203.0.113.3 tls_verification_failed")
        self.assertIn(f"common_epochs={EPOCH_1[:8]}", lines[3])
        self.assertIn(f"missing={EPOCH_2[:8]}:203.0.113.2", lines[3])

        def fetcher_all_down(ip: str, host: str) -> skc.FetchResponse:
            del ip, host
            return skc.FetchResponse(503, b"")

        args_down = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--ip", "203.0.113.2",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
        ]
        code0, out0, _ = self._run_cli(args_down, fetcher=fetcher_all_down)
        self.assertEqual(code0, 0)
        self.assertIn("answering=0/2 common_epochs=none missing=none", out0)
        code1, _, _ = self._run_cli(args_down + ["--strict"], fetcher=fetcher_all_down)
        self.assertEqual(code1, 1)

    def test_instances_that_fail_outcomes_and_strict_exit_codes(self) -> None:
        doc = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[_make_epoch_dict(epoch_id=EPOCH_1, preferred=True)],
        )
        bad_env = _make_envelope_bytes(
            document_bytes=doc, image_digest=DIGEST_UNLISTED
        )

        def fetcher(ip: str, host: str) -> skc.FetchResponse:
            del host
            if ip == "203.0.113.1":
                return skc.FetchResponse(
                    200, _make_envelope_bytes(document_bytes=doc)
                )
            if ip == "203.0.113.2":
                return skc.FetchResponse(503, b"")
            if ip == "203.0.113.3":
                return skc.FetchResponse(404, b"")
            if ip == "203.0.113.4":
                raise ConnectionRefusedError("down")
            if ip == "203.0.113.5":
                return skc.FetchResponse(302, b"")
            if ip == "203.0.113.6":
                return skc.FetchResponse(200, bad_env)
            raise AssertionError(f"unexpected ip {ip}")

        base_args = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--ip", "203.0.113.2",
            "--ip", "203.0.113.3",
            "--ip", "203.0.113.4",
            "--ip", "203.0.113.5",
            "--ip", "203.0.113.6",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
            "--json",
        ]
        code, stdout, _ = self._run_cli(base_args, fetcher=fetcher)
        self.assertEqual(code, 0)
        parsed = json.loads(stdout)
        outcomes = {item["ip"]: item["outcome"] for item in parsed["instances"]}
        self.assertEqual(
            outcomes,
            {
                "203.0.113.1": "ok",
                "203.0.113.2": "unavailable",
                "203.0.113.3": "absent",
                "203.0.113.4": "unavailable",
                "203.0.113.5": "redirect_refused",
                "203.0.113.6": "image_digest_not_in_custody_list",
            },
        )
        self.assertFalse(parsed["summary"]["all_ok"])

        code_strict, _, _ = self._run_cli(base_args + ["--strict"], fetcher=fetcher)
        self.assertEqual(code_strict, 1)

    def test_monitor_text_diff_tls_failure_and_no_answering_instances(self) -> None:
        doc1 = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[
                _make_epoch_dict(epoch_id=EPOCH_1, preferred=True),
                _make_epoch_dict(epoch_id=EPOCH_2, preferred=False),
            ],
        )
        doc2 = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[_make_epoch_dict(epoch_id=EPOCH_1, preferred=True)],
        )

        def fetcher_diff(ip: str, host: str) -> skc.FetchResponse:
            del host
            if ip == "203.0.113.1":
                return skc.FetchResponse(200, _make_envelope_bytes(document_bytes=doc1))
            if ip == "203.0.113.2":
                return skc.FetchResponse(200, _make_envelope_bytes(document_bytes=doc2))
            raise ssl.SSLCertVerificationError("hostname mismatch")

        args_diff = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--ip", "203.0.113.2",
            "--ip", "203.0.113.3",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
        ]
        code, stdout, _ = self._run_cli(args_diff, fetcher=fetcher_diff)
        self.assertEqual(code, 0)
        lines = stdout.strip().splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[2], "203.0.113.3 tls_verification_failed")
        self.assertIn(f"common_epochs={EPOCH_1[:8]}", lines[3])
        self.assertIn(f"missing={EPOCH_2[:8]}:203.0.113.2", lines[3])

        def fetcher_all_down(ip: str, host: str) -> skc.FetchResponse:
            del ip, host
            return skc.FetchResponse(503, b"")

        args_down = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--ip", "203.0.113.2",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
        ]
        code0, out0, _ = self._run_cli(args_down, fetcher=fetcher_all_down)
        self.assertEqual(code0, 0)
        self.assertIn("answering=0/2 common_epochs=none missing=none", out0)
        code1, _, _ = self._run_cli(args_down + ["--strict"], fetcher=fetcher_all_down)
        self.assertEqual(code1, 1)

    def test_monitor_prints_placeholder_for_empty_zone(self) -> None:
        doc = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[_make_epoch_dict(epoch_id=EPOCH_1, preferred=True)],
        )
        env = _make_envelope_bytes(
            document_bytes=doc, instance_id="1001", zone=_OMIT
        )

        def fetcher(ip: str, host: str) -> skc.FetchResponse:
            del ip, host
            return skc.FetchResponse(200, env)

        base_args = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
        ]
        code, stdout, stderr = self._run_cli(base_args, fetcher=fetcher)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        lines = stdout.strip().splitlines()
        self.assertIn("203.0.113.1 ok", lines[0])
        self.assertIn(" zone=- ", lines[0])
        self.assertIn(" instance=1001 ", lines[0])

        code_j, stdout_j, _ = self._run_cli(base_args + ["--json"], fetcher=fetcher)
        self.assertEqual(code_j, 0)
        parsed = json.loads(stdout_j)
        self.assertEqual(parsed["instances"][0]["zone"], "")


# ---------------------------------------------------------------------------
# Tests: Shared fixed vectors with Go enclave-go/internal/custody
# ---------------------------------------------------------------------------
# Copied verbatim from enclave-go/internal/custody/testdata/vectors.json
# (document.document_b64, document.binding_hex, request.list_document_b64).
# Both sides must change together so the Go gateway and this Python verifier
# cannot drift apart silently.

_GO_VECTOR_DOCUMENT_B64 = (
    "eyJ2IjoxLCJhc19vZiI6MTgwMDYwNjYwMCwiY3VzdG9keV9saXN0Ijp7Imlzc3VlZF9hdCI6"
    "MTgwMDAwMDAwMCwic2hhMjU2IjoiNTU4ZTZkYzQ5MmI5ZDA5OTVmOTY4ZWJmMTgxZGU2NWI2"
    "YzllNjhlYjJiODZlMjcxOTIzZjU0OTYxYTEyZWE0NiJ9LCJlcG9jaHMiOlt7ImVwb2NoX2lk"
    "IjoiZDVmZWEwMTc0YWEwMjNmNDJlMzVhYWI0NDY2YzBmZGEiLCJjcmVhdGVkX2F0IjoxODAw"
    "NjA0ODAwLCJzZWFsX25vdF9hZnRlciI6MTgwMTIwOTYwMCwib3Blbl9ub3RfYWZ0ZXIiOjE4"
    "MDQyMzM2MDAsInJ1bGUiOiJyZWxlYXNlLWxpc3QtdjEiLCJnZW5lc2lzX2RpZ2VzdCI6InNo"
    "YTI1NjoxNmE2MTY0MTU2NTQzY2MzOGRkNGI1ZGMwYzFmMTFiNjcyZjIwMDAwMWRiYWI3YjI5"
    "YjIzY2FjOWE0MDdhNGQ0IiwiZ2VuZXNpc19saXN0X2lzc3VlZF9hdCI6MTgwMDAwMDAwMCwi"
    "a2V5cyI6W3sia2V5X2lkIjoiNmE5NzNmNjBjMzU1MjZiNTAyZTlhNTcyOWVkMDc1MmQiLCJz"
    "dWl0ZSI6IngyNTUxOS1oa2RmLXNoYTI1Ni1hZXMtMjU2LWdjbSIsInB1YmxpY19rZXkiOiJE"
    "cStSQ1R3dmIwRVFZbjFRbS8xalpiVjRacnZRNDZQbEl1WXhua045SG1rPSJ9LHsia2V5X2lk"
    "IjoiNWM0MzBmMDg5ZjBlZmMwMzY2MjNkOGVhNzE1ZjVkOTciLCJzdWl0ZSI6Inh3aW5nLWhr"
    "ZGYtc2hhMjU2LWFlcy0yNTYtZ2NtIiwicHVibGljX2tleSI6ImNDaHRmQWVuZXd5M2RwTU5S"
    "RUZpakxKTUQxTnBCWHFaMCtsUkpzb2FnY3V4T3hwdkhpeFR0amxMdStVRTdyVmQzUFZiUWFJ"
    "MXQwRVJ5UGxxZGp0blpaUkJsMkJwc1BNYUNrWXhISklFaXFROEl1REpoMVp2N1pwOVZZTWk0"
    "TkplOUplZ0FtbkR5Y0NrRXRjTkFyaW9uS1p2Yyt4cDlBU3B0Ym1ZaVdCQ0crYXVhR3FDWkFi"
    "S3NRTVNBR00waHVFb2VTVXU1MnlYWmRLK0dQRW9ycnFnbnR0MzY3cEQ3OE9FenZzcUdIaFls"
    "TmNrN2pCaENxS29zWUl5SUJLQk1HQTFtZHl0Y0FrL0ZpaDhZRkVFbkZzM1NJeXNaNkNrQjhs"
    "WEFmWTZKOEVuWFpaMXZVR2NlV0liczdyTkVqaUxNM3BWS3lrMkNTQWZTZ1l1cUVsUTEwUStF"
    "WEZVd3ZQR2VXUlpqU29TY0RPdGlVbUs0aVM2SDlrbWRoWllSN2lvSFRKNGViVVlVcHc4Y2RW"
    "bzkveEIyclZzbEhlL1hKU0JYWUE4Z3RoRTRPRXZkeUxMTDJndlE4Tzg3akNqb0NGTkxQbXZE"
    "dXkwVkxsZTZVdVp2Y0J2Y1J5UkZuYVVIT0doRFpsUTRDQjBYNGdkemVLaG9pb2lxRkVDV0ZK"
    "K0pZSlIzUXJKbW5WRjNGdHZ4dWZQRmZSZFZubFNDYkZoalRpZ0NFaVlET1N6QllDV2ZLc0RE"
    "Um1ydTJ4WHBoQko4RUJLUVBkbitQRTVZNWU5b1hoOXNJS21RTlZsUk5lQit4aGlkQ2pLbjhS"
    "YmUvRVZkT1U3bDJSMTJaSVJiZ2dCOFFGMS9rcVZEc1BJQUZFMWhJckxJa0szNGRVR25DR2pF"
    "dlY0RmNpeVlPZS9EelhCT1Z4eTZlaTNyZEFhT3l5ZEtrTzNxMXdYM1VWRkJ2QmM2d1k1V1RL"
    "bHR1WUN1V3JMYVF5YzFWVTUrU0FCQm5rS2VQUm5Ca0N5aUhlSWhybE5wcmlJT2l6QWVlRmhG"
    "bkNmUTNoL0xVckxBSHBobHVNT1JWVWd2YlFSWm5lOGNLWTBjYnh3NlRHVlg4cDNEblU4N0dH"
    "eDBtd1hQTU5hbTVWSWxnRmRXL3BJVWhiTGc2Yk9BVm5DbVVlZlJBTmJWU1lUaVRveFJodTlX"
    "eFFCSHJvam1raGl3ZXc1cERLUzQ0Rzh1RWlMVGZKTEsrcXRpM0dzamZaOXpjc1dBeXVMT1Vj"
    "UzZJTExjY3dKZ0JPZkUvdDBaYWlId09sM0xwaFgzeE1kVVdVSmtTTkFtM1ZndlZhNHQ0U1F5"
    "aEloYVNLVFVSV0dzemxjZlhpNXQ5c2xLUW9PeDJDTHpFeTJVWE1CTlNzNWN3VWRoU1NsRmV6"
    "Q3R4aXlNWHBBUC9UQnlPeEJaNHRlVWxGalh5SnBtTnRMSjFaTTVQby9mWlJpdWZXeGdFZHVy"
    "Q1NDWFl0RnJVcFd0Q2hjQ2xMQXFEa0RNU2pPazBlZzBicWFiWU1zR0RFdHNSbW1DUHNKNEt1"
    "elFzczN0SklDd1hRM0JFVWZ0TkNDOGV4UDh6aWZBTWhJRkZ1ZVhsR2JpYkFHeW1Na3dna2xy"
    "WUUwd3dLKzlMRnhjSm1Xa1NFNEFlRi96VUVSZTBBMWJRSzk3dXBxRkRSVTJ2b1BLVGZFTTho"
    "cWpkWmZXZ1VQL211aFM1a3JiRmhRY3NSQnU0WktKVmlDQTVsbkM1VWRYUGRGdkZ0TkIvazY3"
    "MGUxNkJQTnFZZTFYTkd4MHVlUkFVVllCRlFGQXZRZHRpTy9ISnlmWTRxZFU2dzAxM1diRk5p"
    "dHlVRngrQW1GYy9sSXB2U2QvcXVxUnJzUVd3V1RPbkY2WlhOcjBQQ0RxUXBidkZBUE9BUW9C"
    "d1NaZUFNQjAwc1dxaUtJdFB4Y3lYZVc0L0ExZU9jSS9sZ1FsZVVpSXFRQUVVTitlalJmYWpx"
    "ZzgvZG9udXFtbU9OMVU0eVpLQmkvOXJjWjZsbzNTRndnVVdjNXpjYUtKSFF1Y0trdE8ySTdx"
    "N2NRUVJwYzQrU3c5K2VGcld4NE4ycmhKc3Bic1ZoTG9jaEJ4eHF1N1pxS3MrUWRsUWc5eGVh"
    "TUZjWStSMTRMUFFLdFpocVMreW43Rms2WVlvcXY0bXRSMmVMc1pRPT0ifV0sInJlc3VsdF9z"
    "aWduaW5nX2tleSI6eyJhbGciOiJFZDI1NTE5IiwicHVibGljX2tleSI6InZ2VUIvdE1hZGlT"
    "WUxQZ3ZuOGdmS3h3amJIekRsUXNWS05zS25MdHdOSkk9In0sInBvc3Nlc3Npb25fa2V5Ijp7"
    "ImFsZyI6IkVkMjU1MTkiLCJwdWJsaWNfa2V5IjoiNGZtRm1TMmNydWpRdFdKUi84Z1AxQTRv"
    "cFBxY25sd1lTRjlIV2pWSllNTT0ifSwicHJlZmVycmVkIjp0cnVlfV0sInBlbmRpbmciOlt7"
    "ImVwb2NoX2lkIjoiOGFmZTg3MWE4ZTk5MWE1NTlhNzEyMmY5ODhjMmVmMmYiLCJvcGVuX25v"
    "dF9hZnRlciI6MTgwNDIzNTQwMCwicG9zc2Vzc2lvbl9rZXkiOnsiYWxnIjoiRWQyNTUxOSIs"
    "InB1YmxpY19rZXkiOiJkdkZvZjZ3RndGSVIyd3Uxc3hxSkJ5RkZuMXc1cHNGbnJXaDlMeFlP"
    "MVA4PSJ9fV0sIm9wZW5fb25seSI6W3siZXBvY2hfaWQiOiI1YTM4MmQwZGUzZDg4OWVlYjVh"
    "NjdjMDAwY2Y0NWZlZiIsIm9wZW5fbm90X2FmdGVyIjoxODAzNjI4ODAwLCJwb3NzZXNzaW9u"
    "X2tleSI6eyJhbGciOiJFZDI1NTE5IiwicHVibGljX2tleSI6ImMvOXJGR2dHTGZ6alh1VjdU"
    "eHBQSlNlY3o4VmV4VDZSSVlVano5dHc4cmM9In19XX0="
)

_GO_VECTOR_DOCUMENT_BINDING_HEX = (
    "c8c91d33b10124f9aefe45f68dba1da25ed717d7fb965584b0613723d352acb7"
)

_GO_VECTOR_LIST_DOCUMENT_B64 = (
    "ewogICJzY2hlbWEiOiAidHIuY3VzdG9keS1hY2NlcHRlZC8xIiwKICAicGxhbmUiOiAiZ2Nw"
    "IiwKICAiaXNzdWVkX2F0IjogMTc5OTk5NjQwMCwKICAiZXhwaXJlc19hdCI6IDE4MDEyMDYw"
    "MDAsCiAgImltYWdlX2RpZ2VzdHMiOiBbCiAgICAic2hhMjU2OjE2YTYxNjQxNTY1NDNjYzM4"
    "ZGQ0YjVkYzBjMWYxMWI2NzJmMjAwMDAxZGJhYjdiMjliMjNjYWM5YTQwN2E0ZDQiLAogICAg"
    "InNoYTI1NjoyOWU0OGViNjZmZjNlM2Q2OWJkNjc2YzgzMjg3ZjcxM2Q0YjE0YzRhZWY3MDhh"
    "NDJmYzQwZGNhZjUzZTczNmUxIgogIF0KfQo="
)


class SharedGoVectorsTests(unittest.TestCase):
    def test_document_binding_matches_go_vector(self) -> None:
        doc_bytes = base64.b64decode(_GO_VECTOR_DOCUMENT_B64, validate=True)
        self.assertEqual(
            skc.document_binding(doc_bytes).hex(),
            _GO_VECTOR_DOCUMENT_BINDING_HEX,
        )

    def test_parse_sealing_key_document_matches_go_vector(self) -> None:
        doc_bytes = base64.b64decode(_GO_VECTOR_DOCUMENT_B64, validate=True)
        doc = skc.parse_sealing_key_document(doc_bytes)
        self.assertEqual(doc.v, 1)
        self.assertEqual(doc.as_of, 1800606600)
        self.assertEqual(doc.custody_list.issued_at, 1800000000)
        self.assertEqual(
            doc.custody_list.sha256.hex(),
            "558e6dc492b9d0995f968ebf181de65b6c9e68eb2b86e271923f54961a12ea46",
        )

        self.assertEqual(len(doc.epochs), 1)
        ep = doc.epochs[0]
        self.assertEqual(ep.epoch_id, "d5fea0174aa023f42e35aab4466c0fda")
        self.assertEqual(ep.created_at, 1800604800)
        self.assertEqual(ep.seal_not_after, 1801209600)
        self.assertEqual(ep.open_not_after, 1804233600)
        self.assertTrue(ep.preferred)

        self.assertEqual(len(doc.pending), 1)
        self.assertEqual(doc.pending[0].epoch_id, "8afe871a8e991a559a7122f988c2ef2f")
        self.assertEqual(doc.pending[0].open_not_after, 1804235400)

        self.assertEqual(len(doc.open_only), 1)
        self.assertEqual(doc.open_only[0].epoch_id, "5a382d0de3d889eeb5a67c000cf45fef")
        self.assertEqual(doc.open_only[0].open_not_after, 1803628800)

    def test_parse_custody_list_matches_go_vector(self) -> None:
        list_bytes = base64.b64decode(_GO_VECTOR_LIST_DOCUMENT_B64, validate=True)
        parsed = skc.parse_custody_list(list_bytes)
        self.assertEqual(parsed.schema, "tr.custody-accepted/1")
        self.assertEqual(parsed.plane, "gcp")
        self.assertEqual(parsed.issued_at, 1799996400)
        self.assertEqual(parsed.expires_at, 1801206000)
        self.assertEqual(
            parsed.image_digests,
            (
                "sha256:16a6164156543cc38dd4b5dc0c1f11b672f200001dbab7b29b23cac9a407a4d4",
                "sha256:29e48eb66ff3e3d69bd676c83287f713d4b14c4aef708a42fc40dcaf53e736e1",
            ),
        )


if __name__ == "__main__":
    unittest.main()
