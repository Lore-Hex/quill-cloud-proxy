#!/usr/bin/env python3
"""Unit tests for tools/sealing_key_check.py (standard library only, no network)."""

from __future__ import annotations

import ast
import base64
import contextlib
from dataclasses import dataclass
import dis
import hashlib
import http.client
import inspect
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import random
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from typing import Any, Callable
from unittest.mock import patch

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


def _fixed_clock(value: int = NOW) -> Callable[[], int]:
    return lambda: value


FIXED_CLOCK: Callable[[], int] = _fixed_clock(NOW)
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

    def test_refuses_boolean_where_integer_expected_in_custody_list(self) -> None:
        # Valid control with integer timestamps.
        valid = skc.parse_custody_list(
            _make_custody_list_bytes(issued_at=NOW - 10, expires_at=NOW + 60)
        )
        self.assertEqual(valid.issued_at, NOW - 10)

        for field, bad_val in (("issued_at", True), ("expires_at", False)):
            obj = json.loads(_make_custody_list_bytes().decode("utf-8"))
            obj[field] = bad_val
            with self.subTest(field=field, bad_val=bad_val):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.parse_custody_list(json.dumps(obj).encode("utf-8"))
                self.assertEqual(ctx.exception.reason, "invalid_custody_list")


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
            clock=FIXED_CLOCK,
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
            clock=FIXED_CLOCK,
            policy=skc.PRODUCTION_POLICY,
        )
        self.assertEqual(claims.nonce, bytes.fromhex(nonce_hex))

    def test_refuses_token_over_its_limit(self) -> None:
        payload = _make_claims_payload()
        # The decoded payload stays under the limit while the compact JWT is over it.
        payload["padding"] = "x" * 49500
        token = _sign_jwt(payload)
        self.assertGreater(len(token), skc.MAX_TOKEN_BYTES)
        self.assertLess(len(json.dumps(payload)), skc.MAX_TOKEN_BYTES)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "token_too_large")

    def test_takes_a_token_the_size_of_a_production_image_and_larger(self) -> None:
        # A token holds the image's whole environment: about 14 KiB for the
        # production image, and more with every variable the image gains.
        for padding in (10500, 24000, 47000):
            payload = _make_claims_payload()
            payload["padding"] = "x" * padding
            token = _sign_jwt(payload)
            self.assertLess(len(token), skc.MAX_TOKEN_BYTES)
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertGreater(len(token), 60 * 1024)

    def test_token_limit_is_the_gateways(self) -> None:
        # The gateway bounds a token in three places: where it asks the
        # launcher for one, where it verifies one, and in the custody
        # messages. This check has to take exactly what they take.
        root = Path(__file__).resolve().parent.parent / "enclave-go" / "internal"
        for rel in (
            "custody/limits.go",
            "custody/cstoken/cstoken.go",
            "attestation/attestation_gcp.go",
        ):
            source = (root / rel).read_text(encoding="utf-8")
            found = re.findall(r"^\s*(?:const\s+)?maxTokenBytes\s*=\s*(\d+)\s*<<\s*10\s*$", source, re.M)
            self.assertEqual(found, [str(skc.MAX_TOKEN_BYTES // 1024)], rel)
        self.assertEqual(skc.MAX_TOKEN_BYTES % 1024, 0)

    def test_refuses_alg_none(self) -> None:
        token = _sign_jwt(
            _make_claims_payload(),
            header={"alg": "none", "kid": _KEY_PRIMARY.kid},
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_token_alg")

    def test_refuses_missing_kid(self) -> None:
        token = _sign_jwt(_make_claims_payload(), header={"alg": "RS256"})
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "missing_kid")

    def test_refuses_unknown_kid(self) -> None:
        token = _sign_jwt(
            _make_claims_payload(),
            header={"alg": "RS256", "kid": "kid-does-not-exist"},
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "unknown_kid")

    def test_refuses_crit_header(self) -> None:
        token = _sign_jwt(
            _make_claims_payload(),
            header={"alg": "RS256", "kid": _KEY_PRIMARY.kid, "crit": ["exp"]},
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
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
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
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
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_signature")

    def test_refuses_rsa_key_under_2048_bits(self) -> None:
        token = _sign_jwt(_make_claims_payload(), key=_KEY_WEAK)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "rsa_key_too_small")

    def test_refuses_duplicate_key_in_payload(self) -> None:
        base = json.dumps(_make_claims_payload(), separators=(",", ":"))
        dup_bytes = (base[:-1] + ',"dbgstat":"disabled-since-boot"}').encode("utf-8")
        token = _sign_jwt(dup_bytes)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "duplicate_json_key")

    def test_refuses_wrong_issuer(self) -> None:
        token = _sign_jwt(
            _make_claims_payload(issuer="https://confidentialcomputing.googleapis.com/")
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_issuer")

    def test_refuses_wrong_audience(self) -> None:
        token = _sign_jwt(_make_claims_payload(audience=skc.PEER_AUDIENCE))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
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
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_audience")

    def test_refuses_expired_token(self) -> None:
        token = _sign_jwt(_make_claims_payload(exp=NOW))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "token_expired")

    def test_refuses_token_iat_from_future(self) -> None:
        token = _sign_jwt(_make_claims_payload(iat=NOW + 61))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "token_from_future")

    def test_refuses_token_iat_older_than_2_hours(self) -> None:
        token = _sign_jwt(_make_claims_payload(iat=NOW - 7201))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "token_too_old")

    def test_refuses_token_nbf_from_future(self) -> None:
        token = _sign_jwt(_make_claims_payload(nbf=NOW + 61))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "token_not_yet_valid")

    def test_refuses_two_nonces(self) -> None:
        token = _sign_jwt(_make_claims_payload(nonce_hex=["aa" * 32, "bb" * 32]))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_nonce")

    def test_refuses_malformed_nonce_uppercase(self) -> None:
        token = _sign_jwt(_make_claims_payload(nonce_hex="AA" * 32))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_nonce")

    def test_refuses_wrong_swname(self) -> None:
        token = _sign_jwt(_make_claims_payload(swname="OTHER_ENV"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_swname")

    def test_refuses_debug_enabled(self) -> None:
        token = _sign_jwt(_make_claims_payload(dbgstat="enabled"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "debug_enabled")

    def test_refuses_missing_stable_attribute(self) -> None:
        token = _sign_jwt(_make_claims_payload(support_attributes=["LATEST"]))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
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
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
            self.assertEqual(claims.image_digest, DIGEST_A)

    def test_refuses_hwmodel_shielded_vm(self) -> None:
        token = _sign_jwt(_make_claims_payload(hwmodel="GCP_SHIELDED_VM"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_missing_hwmodel(self) -> None:
        token = _sign_jwt(_make_claims_payload(hwmodel=_OMIT))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_numeric_hwmodel(self) -> None:
        token = _sign_jwt(_make_claims_payload(hwmodel=123))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_list_hwmodel(self) -> None:
        token = _sign_jwt(_make_claims_payload(hwmodel=["GCP_INTEL_TDX"]))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_lowercase_hwmodel(self) -> None:
        token = _sign_jwt(_make_claims_payload(hwmodel="gcp_intel_tdx"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_hwmodel_only_in_submods(self) -> None:
        payload = _make_claims_payload(hwmodel=_OMIT)
        payload["submods"]["gce"]["hwmodel"] = "GCP_INTEL_TDX"
        payload["submods"]["confidential_space"]["hwmodel"] = "GCP_INTEL_TDX"
        token = _sign_jwt(payload)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "invalid_hardware")

    def test_refuses_wrong_project_number(self) -> None:
        token = _sign_jwt(_make_claims_payload(project_number="99999999999"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_project_number")

    def test_refuses_integer_project_number(self) -> None:
        token = _sign_jwt(_make_claims_payload(project_number=44325983244))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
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
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_service_account")

    def test_refuses_malformed_image_digest(self) -> None:
        token = _sign_jwt(_make_claims_payload(image_digest="sha256:not-64-hex"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_image_digest")

    def test_refuses_image_digest_only_at_top_level(self) -> None:
        payload = _make_claims_payload()
        del payload["submods"]["container"]["image_digest"]
        payload["image_digest"] = DIGEST_A
        token = _sign_jwt(payload)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_image_digest")

    def test_accepts_missing_vm_zone(self) -> None:
        payload = _make_claims_payload(zone=_OMIT)
        token = _sign_jwt(payload)
        claims = skc.verify_token(
            token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
        )
        self.assertEqual(claims.zone, "")
        self.assertEqual(claims.instance_id, "1234567890123456789")

    def test_refuses_empty_vm_zone(self) -> None:
        token = _sign_jwt(_make_claims_payload(zone=""))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "missing_vm_identity")

    def test_refuses_non_string_vm_zone(self) -> None:
        for bad_zone in (123, None, ["us-central1-a"], True):
            token = _sign_jwt(_make_claims_payload(zone=bad_zone))
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_token(
                    token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
                )
            self.assertEqual(ctx.exception.reason, "missing_vm_identity")

    def test_refuses_missing_vm_instance_id(self) -> None:
        payload = _make_claims_payload()
        del payload["submods"]["gce"]["instance_id"]
        token = _sign_jwt(payload)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "missing_vm_identity")

    def test_refuses_eat_nonce_only_in_submods(self) -> None:
        payload = _make_claims_payload()
        del payload["eat_nonce"]
        payload["submods"]["container"]["eat_nonce"] = "ab" * 32
        token = _sign_jwt(payload)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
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
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_signature")

    def test_refuses_duplicate_key_in_header(self) -> None:
        dup_header = (
            f'{{"alg":"RS256","alg":"RS256","kid":"{_KEY_PRIMARY.kid}"}}'
        ).encode("utf-8")
        token = _sign_jwt(_make_claims_payload(), header=dup_header)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "duplicate_json_key")

    def test_refuses_empty_audience_list(self) -> None:
        token = _sign_jwt(_make_claims_payload(audience=[]))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
            )
        self.assertEqual(ctx.exception.reason, "invalid_audience")

    def test_refuses_empty_nonce_list_and_short_nonce(self) -> None:
        for bad_nonce in ([], "ab" * 31):
            token = _sign_jwt(_make_claims_payload(nonce_hex=bad_nonce))
            with self.assertRaises(skc.CheckError) as ctx:
                skc.verify_token(
                    token, audience=skc.SEALING_KEY_AUDIENCE, keys=self.keys, clock=FIXED_CLOCK
                )
            self.assertEqual(ctx.exception.reason, "invalid_nonce")

    def test_refuses_changed_pkcs1_padding_byte_with_intact_digestinfo(self) -> None:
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
        digest_info = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(signing_input).digest()
        k = (_KEY_PRIMARY.n.bit_length() + 7) // 8
        valid_em = (
            b"\x00\x01"
            + (b"\xff" * (k - len(digest_info) - 3))
            + b"\x00"
            + digest_info
        )
        valid_sig = _KEY_PRIMARY.sign_raw_em(valid_em)
        self.assertTrue(skc.verify_rs256(_KEY_PRIMARY.public, signing_input, valid_sig))
        valid_token = f"{header_b64}.{payload_b64}.{_b64url_encode(valid_sig)}"
        skc.verify_token(
            valid_token,
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            clock=FIXED_CLOCK,
        )

        # Flip one byte inside the 0xff padding string while leaving DigestInfo intact.
        mutated_em = bytearray(valid_em)
        mutated_em[10] = 0x7F
        bad_sig = _KEY_PRIMARY.sign_raw_em(bytes(mutated_em))
        self.assertFalse(skc.verify_rs256(_KEY_PRIMARY.public, signing_input, bad_sig))
        bad_token = f"{header_b64}.{payload_b64}.{_b64url_encode(bad_sig)}"
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                bad_token,
                audience=skc.SEALING_KEY_AUDIENCE,
                keys=self.keys,
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "invalid_signature")

    def test_refuses_signature_with_extra_leading_zero_byte(self) -> None:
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
        valid_sig = _KEY_PRIMARY.sign_rs256(signing_input)
        self.assertTrue(skc.verify_rs256(_KEY_PRIMARY.public, signing_input, valid_sig))
        skc.verify_token(
            f"{header_b64}.{payload_b64}.{_b64url_encode(valid_sig)}",
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            clock=FIXED_CLOCK,
        )

        padded_sig = b"\x00" + valid_sig
        self.assertFalse(skc.verify_rs256(_KEY_PRIMARY.public, signing_input, padded_sig))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                f"{header_b64}.{payload_b64}.{_b64url_encode(padded_sig)}",
                audience=skc.SEALING_KEY_AUDIENCE,
                keys=self.keys,
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "invalid_signature")

    def test_refuses_signature_representative_at_or_above_modulus(self) -> None:
        k = (_KEY_PRIMARY.n.bit_length() + 7) // 8
        limit = 1 << (k * 8)
        header_b64 = _b64url_encode(
            json.dumps(
                {"alg": "RS256", "kid": _KEY_PRIMARY.kid, "typ": "JWT"},
                separators=(",", ":"),
            ).encode("utf-8")
        )
        for idx in range(200):
            payload = _make_claims_payload(instance_id=f"range-check-{idx}")
            payload_b64 = _b64url_encode(
                json.dumps(payload, separators=(",", ":")).encode("utf-8")
            )
            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            valid_sig = _KEY_PRIMARY.sign_rs256(signing_input)
            shifted = int.from_bytes(valid_sig, "big") + _KEY_PRIMARY.n
            if shifted < limit:
                # Valid control passes.
                self.assertTrue(
                    skc.verify_rs256(_KEY_PRIMARY.public, signing_input, valid_sig)
                )
                skc.verify_token(
                    f"{header_b64}.{payload_b64}.{_b64url_encode(valid_sig)}",
                    audience=skc.SEALING_KEY_AUDIENCE,
                    keys=self.keys,
                    clock=FIXED_CLOCK,
                )
                # Representative >= n that still fits in k bytes is refused.
                shifted_sig = shifted.to_bytes(k, "big")
                self.assertFalse(
                    skc.verify_rs256(_KEY_PRIMARY.public, signing_input, shifted_sig)
                )
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_token(
                        f"{header_b64}.{payload_b64}.{_b64url_encode(shifted_sig)}",
                        audience=skc.SEALING_KEY_AUDIENCE,
                        keys=self.keys,
                        clock=FIXED_CLOCK,
                    )
                self.assertEqual(ctx.exception.reason, "invalid_signature")
                return
        self.fail("could not find a signature representative with s + n < 2^(8k)")

    def test_refuses_non_zero_unused_bits_in_base64url(self) -> None:
        # Direct control vs non-zero unused trailing bits ('Zg' vs 'Zh' both decode to b'f').
        self.assertEqual(skc._decode_b64url("Zg", reason="bad"), b"f")
        with self.assertRaises(skc.CheckError) as ctx:
            skc._decode_b64url("Zh", reason="bad")
        self.assertEqual(ctx.exception.reason, "bad")

        # Full JWT control vs non-zero unused trailing bits in header base64url.
        header_raw = json.dumps(
            {"alg": "RS256", "kid": _KEY_PRIMARY.kid, "typ": "JWT"},
            separators=(",", ":"),
        ).encode("utf-8")
        if len(header_raw) % 3 == 0:
            header_raw = header_raw + b" "
        h_b64 = _b64url_encode(header_raw)
        p_b64 = _b64url_encode(
            json.dumps(_make_claims_payload(), separators=(",", ":")).encode("utf-8")
        )
        valid_sig = _KEY_PRIMARY.sign_rs256(f"{h_b64}.{p_b64}".encode("ascii"))
        skc.verify_token(
            f"{h_b64}.{p_b64}.{_b64url_encode(valid_sig)}",
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            clock=FIXED_CLOCK,
        )

        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        last_idx = alphabet.index(h_b64[-1])
        bad_h_b64 = h_b64[:-1] + alphabet[last_idx ^ 1]
        self.assertEqual(
            base64.urlsafe_b64decode(bad_h_b64 + "=" * ((4 - len(bad_h_b64) % 4) % 4)),
            header_raw,
        )
        bad_sig = _KEY_PRIMARY.sign_rs256(f"{bad_h_b64}.{p_b64}".encode("ascii"))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                f"{bad_h_b64}.{p_b64}.{_b64url_encode(bad_sig)}",
                audience=skc.SEALING_KEY_AUDIENCE,
                keys=self.keys,
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "invalid_token_header")

    def test_refuses_crit_header_for_all_json_types(self) -> None:
        # Valid control without crit (also checks ignored header members).
        control = _sign_jwt(
            _make_claims_payload(),
            header={
                "alg": "RS256",
                "kid": _KEY_PRIMARY.kid,
                "jwk": _KEY_OTHER.to_jwk(),
                "jku": "https://other.invalid/keys",
                "x5u": "https://other.invalid/cert",
                "b64": False,
            },
        )
        skc.verify_token(
            control,
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            clock=FIXED_CLOCK,
        )

        for crit_value in (None, False, 0, "", [], {}, ["exp"]):
            token = _sign_jwt(
                _make_claims_payload(),
                header={"alg": "RS256", "kid": _KEY_PRIMARY.kid, "crit": crit_value},
            )
            with self.subTest(crit=crit_value):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_token(
                        token,
                        audience=skc.SEALING_KEY_AUDIENCE,
                        keys=self.keys,
                        clock=FIXED_CLOCK,
                    )
                self.assertEqual(ctx.exception.reason, "unsupported_critical_header")

    def test_refuses_boolean_where_integer_expected_in_token(self) -> None:
        # Valid control with integer timestamps.
        control = _sign_jwt(_make_claims_payload(iat=NOW - 10, exp=NOW + 60, nbf=NOW))
        skc.verify_token(
            control,
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(skc._require_safe_int(1, field="time", reason="bad"), 1)
        for bad_bool in (True, False):
            with self.assertRaises(skc.CheckError):
                skc._require_safe_int(bad_bool, field="time", reason="bad")

        for field, bad_value in (
            ("exp", True),
            ("iat", False),
            ("nbf", True),
        ):
            payload = _make_claims_payload()
            payload[field] = bad_value
            token = _sign_jwt(payload)
            with self.subTest(field=field, bad_value=bad_value):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_token(
                        token,
                        audience=skc.SEALING_KEY_AUDIENCE,
                        keys=self.keys,
                        clock=FIXED_CLOCK,
                    )
                self.assertEqual(ctx.exception.reason, "invalid_token_time")

    def test_clock_advances_during_key_discovery_refuses_expired_token(self) -> None:
        current = [NOW]

        class SlowDiscoveryKeySource:
            def __init__(self, advance: int) -> None:
                self.advance = advance
                self.seen_now: list[int] = []

            def get_key(self, kid: str, *, now: int) -> skc.RSAPublicKey | None:
                self.seen_now.append(now)
                current[0] += self.advance
                return _KEY_PRIMARY.public if kid == _KEY_PRIMARY.kid else None

        token = _sign_jwt(_make_claims_payload(exp=NOW + 1))

        # Control: no time passes during key lookup; token is accepted.
        control_keys = SlowDiscoveryKeySource(advance=0)
        claims = skc.verify_token(
            token,
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=control_keys,
            clock=lambda: current[0],
        )
        self.assertEqual(claims.exp, NOW + 1)
        self.assertEqual(control_keys.seen_now, [NOW])

        # Slow key discovery advances clock past exp; token must be refused.
        slow_keys = SlowDiscoveryKeySource(advance=2)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token,
                audience=skc.SEALING_KEY_AUDIENCE,
                keys=slow_keys,
                clock=lambda: current[0],
            )
        self.assertEqual(ctx.exception.reason, "token_expired")
        self.assertEqual(slow_keys.seen_now, [NOW])

    def test_clock_step_back_inside_verify_token_cannot_revive_expired_token(
        self,
    ) -> None:
        token = _sign_jwt(_make_claims_payload(exp=NOW + 1))

        # Control: unchanged clock at NOW accepts the token.
        control_readings = iter([NOW, NOW])
        claims = skc.verify_token(
            token,
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            clock=lambda: next(control_readings),
        )
        self.assertEqual(claims.exp, NOW + 1)
        self.assertIsNone(claims.nbf)

        # Clock steps back from NOW + 2 to NOW: highest reading stays NOW + 2.
        back_readings = iter([NOW + 2, NOW])
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token,
                audience=skc.SEALING_KEY_AUDIENCE,
                keys=self.keys,
                clock=lambda: next(back_readings),
            )
        self.assertEqual(ctx.exception.reason, "token_expired")

        # Clock step-back also cannot revive a token that crossed the 2-hour age limit.
        old_token = _sign_jwt(_make_claims_payload(iat=NOW - 7200))
        back_age_readings = iter([NOW + 1, NOW])
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                old_token,
                audience=skc.SEALING_KEY_AUDIENCE,
                keys=self.keys,
                clock=lambda: next(back_age_readings),
            )
        self.assertEqual(ctx.exception.reason, "token_too_old")

    def test_token_nbf_claim_recorded_and_enforced(self) -> None:
        token_no_nbf = _sign_jwt(_make_claims_payload())
        claims_no_nbf = skc.verify_token(
            token_no_nbf,
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            clock=FIXED_CLOCK,
        )
        self.assertIsNone(claims_no_nbf.nbf)

        token_ok_nbf = _sign_jwt(_make_claims_payload(nbf=NOW + 60))
        claims_ok_nbf = skc.verify_token(
            token_ok_nbf,
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(claims_ok_nbf.nbf, NOW + 60)

        token_future_nbf = _sign_jwt(_make_claims_payload(nbf=NOW + 61))
        with self.assertRaises(skc.CheckError) as ctx:
            skc.verify_token(
                token_future_nbf,
                audience=skc.SEALING_KEY_AUDIENCE,
                keys=self.keys,
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "token_not_yet_valid")

        # Advancing into the 60s nbf window during key lookup succeeds.
        advancing = iter([NOW, NOW + 1])
        claims_later = skc.verify_token(
            token_future_nbf,
            audience=skc.SEALING_KEY_AUDIENCE,
            keys=self.keys,
            clock=lambda: next(advancing),
        )
        self.assertEqual(claims_later.nbf, NOW + 61)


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
        mono = [1000.0]
        calls, fetcher = self._make_discovery_fetcher()
        gk = skc.GoogleKeys(fetcher=fetcher, monotonic=lambda: mono[0])
        key1 = gk.get_key(_KEY_PRIMARY.kid, now=NOW)
        self.assertEqual(key1, _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 2)

        # Within 1 hour: cached, no refetch.
        mono[0] = 1000.0 + 3599.0
        key2 = gk.get_key(_KEY_PRIMARY.kid, now=NOW + 3599)
        self.assertEqual(key2, _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 2)

        # At 1 hour: refetches.
        mono[0] = 1000.0 + 3600.0
        key3 = gk.get_key(_KEY_PRIMARY.kid, now=NOW + 3600)
        self.assertEqual(key3, _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 4)

    def test_unknown_kid_refetches_at_most_once_per_minute(self) -> None:
        mono = [1000.0]
        calls, fetcher = self._make_discovery_fetcher(
            jwks_by_call=[
                {"keys": [_KEY_PRIMARY.to_jwk()]},
                {"keys": [_KEY_PRIMARY.to_jwk(), _KEY_OTHER.to_jwk()]},
            ]
        )
        gk = skc.GoogleKeys(fetcher=fetcher, monotonic=lambda: mono[0])
        self.assertEqual(gk.get_key(_KEY_PRIMARY.kid, now=NOW), _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 2)

        # 30s later: within 60s of initial fetch, unknown kid must NOT refetch yet.
        mono[0] = 1030.0
        self.assertIsNone(gk.get_key(_KEY_OTHER.kid, now=NOW + 30))
        self.assertEqual(len(calls), 2)

        # 60s later: allowed to refetch once and finds rotated key.
        mono[0] = 1060.0
        self.assertEqual(gk.get_key(_KEY_OTHER.kid, now=NOW + 60), _KEY_OTHER.public)
        self.assertEqual(len(calls), 4)

    def test_failed_initial_refresh_respects_one_minute_cooldown(self) -> None:
        mono = [1000.0]
        status = [503]
        calls: list[str] = []

        def fetcher(url: str, max_bytes: int) -> skc.FetchResponse:
            del max_bytes
            calls.append(url)
            if status[0] != 200:
                return skc.FetchResponse(status=status[0], body=b"")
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
            return skc.FetchResponse(
                status=200,
                body=json.dumps({"keys": [_KEY_PRIMARY.to_jwk()]}).encode("utf-8"),
            )

        gk = skc.GoogleKeys(fetcher=fetcher, monotonic=lambda: mono[0])

        # First lookup attempts discovery once and fails.
        with self.assertRaises(skc.CheckError) as ctx:
            gk.get_key(_KEY_PRIMARY.kid, now=NOW)
        self.assertEqual(ctx.exception.reason, "key_fetch_failed")
        self.assertEqual(len(calls), 1)

        # Immediate repeat and repeat at 59s fail without new discovery requests.
        for offset in (0.0, 59.0):
            mono[0] = 1000.0 + offset
            with self.assertRaises(skc.CheckError) as ctx:
                gk.get_key(_KEY_PRIMARY.kid, now=NOW + int(offset))
            self.assertEqual(ctx.exception.reason, "key_fetch_failed")
            self.assertEqual(len(calls), 1)

        # At 60s, a new attempt is allowed and succeeds once healthy.
        status[0] = 200
        mono[0] = 1060.0
        self.assertEqual(gk.get_key(_KEY_PRIMARY.kid, now=NOW + 60), _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 3)

    def test_failed_stale_refresh_respects_cooldown_and_never_uses_expired_keys(
        self,
    ) -> None:
        mono = [1000.0]
        status = [200]
        calls: list[str] = []

        def fetcher(url: str, max_bytes: int) -> skc.FetchResponse:
            del max_bytes
            calls.append(url)
            if status[0] != 200:
                return skc.FetchResponse(status=status[0], body=b"")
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
            return skc.FetchResponse(
                status=200,
                body=json.dumps({"keys": [_KEY_PRIMARY.to_jwk()]}).encode("utf-8"),
            )

        gk = skc.GoogleKeys(fetcher=fetcher, monotonic=lambda: mono[0])
        self.assertEqual(gk.get_key(_KEY_PRIMARY.kid, now=NOW), _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 2)

        # After 1 hour, cache is stale and refresh fails with 503.
        status[0] = 503
        mono[0] = 4600.0
        with self.assertRaises(skc.CheckError) as ctx:
            gk.get_key(_KEY_PRIMARY.kid, now=NOW + 3600)
        self.assertEqual(ctx.exception.reason, "key_fetch_failed")
        self.assertEqual(len(calls), 3)

        # Within 1-minute cooldown: must fail without refetching AND must not
        # serve the expired key.
        mono[0] = 4659.0
        with self.assertRaises(skc.CheckError) as ctx:
            gk.get_key(_KEY_PRIMARY.kid, now=NOW + 3659)
        self.assertEqual(ctx.exception.reason, "key_fetch_failed")
        self.assertEqual(len(calls), 3)

        # At 60s after failed stale refresh: retry is allowed and succeeds.
        status[0] = 200
        mono[0] = 4660.0
        self.assertEqual(gk.get_key(_KEY_PRIMARY.kid, now=NOW + 3660), _KEY_PRIMARY.public)
        self.assertEqual(len(calls), 5)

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
        # Valid control without fragment.
        self.assertEqual(
            skc._validate_googleapis_url("https://www.googleapis.com/jwks"),
            ("www.googleapis.com", 443, "/jwks"),
        )
        bad_urls = [
            "https://user:pass@www.googleapis.com/jwks",
            "https://@www.googleapis.com/jwks",
            "https://www.googleapis.com/jwks#frag",
            "https://www.googleapis.com/jwks#",
            "https://www.googleapis.com/#",
            "https://www.googleapis.com:8443/jwks",
            "https://www.googleapis.com:99999/jwks",
            "https://www.googleapis.com/jwks\r\n",
        ]
        for bad_url in bad_urls:
            _, fetcher = self._make_discovery_fetcher(jwks_uri=bad_url)
            gk = skc.GoogleKeys(fetcher=fetcher)
            with self.subTest(url=bad_url):
                with self.assertRaises(skc.CheckError) as ctx:
                    gk.get_key(_KEY_PRIMARY.kid, now=NOW)
                self.assertEqual(ctx.exception.reason, "invalid_key_url", bad_url)

    def test_refuses_duplicate_kid_in_jwks(self) -> None:
        jwk = _KEY_PRIMARY.to_jwk()
        malformed_rsa = dict(jwk, n="AA")
        weak_same_kid = dict(_KEY_WEAK.to_jwk(), kid=jwk["kid"])
        ec_same_kid = {"kty": "EC", "crv": "P-256", "use": "sig", "kid": jwk["kid"]}
        enc_same_kid = dict(jwk, use="enc")

        # Valid control: distinct kids including a non-RSA entry are accepted.
        _, ok_fetcher = self._make_discovery_fetcher(
            jwks_by_call=[
                {
                    "keys": [
                        {"kty": "EC", "crv": "P-256", "kid": "other-ec-kid"},
                        jwk,
                    ]
                }
            ]
        )
        self.assertEqual(
            skc.GoogleKeys(fetcher=ok_fetcher).get_key(jwk["kid"], now=NOW),
            _KEY_PRIMARY.public,
        )

        duplicate_cases = [
            ("identical_valid", [jwk, dict(jwk)]),
            ("malformed_then_valid", [malformed_rsa, jwk]),
            ("valid_then_malformed", [jwk, malformed_rsa]),
            ("weak_then_valid", [weak_same_kid, jwk]),
            ("valid_then_weak", [jwk, weak_same_kid]),
            ("non_rsa_then_valid", [ec_same_kid, jwk]),
            ("valid_then_non_rsa", [jwk, ec_same_kid]),
            ("non_signing_then_valid", [enc_same_kid, jwk]),
            ("valid_then_non_signing", [jwk, enc_same_kid]),
        ]
        for name, entries in duplicate_cases:
            with self.subTest(case=name):
                _, fetcher = self._make_discovery_fetcher(
                    jwks_by_call=[{"keys": entries}]
                )
                gk = skc.GoogleKeys(fetcher=fetcher)
                with self.assertRaises(skc.CheckError) as ctx:
                    gk.get_key(jwk["kid"], now=NOW)
                self.assertEqual(ctx.exception.reason, "invalid_jwks")


# ---------------------------------------------------------------------------
# Envelope checks 1 to 6 with the list signature assumed verified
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
            clock=FIXED_CLOCK,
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
            clock=FIXED_CLOCK,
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
            clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "duplicate_json_key")

    def test_refuses_envelope_token_failure_before_nonce_check(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        # Check 2 rejects the expired token before check 3 compares the nonce.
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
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
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "invalid_document")

    def test_check_order_nonce_before_custody_list_before_digest(self) -> None:
        expired_list = _make_custody_list_bytes(
            issued_at=NOW - 14 * 86400, expires_at=NOW
        )
        doc = _make_document_bytes(custody_list_bytes=expired_list)
        # Check 3 (nonce) fails before check 4 (expired custody list).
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
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "document_binding_mismatch")

        # Check 4 (expired custody list) fails before check 5 (unlisted digest).
        env_unlisted = _make_envelope_bytes(
            document_bytes=doc, image_digest=DIGEST_UNLISTED
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env_unlisted,
                custody_list=expired_list,
                custody_list_integrated_time=NOW - 14 * 86400,
                keys=self.keys,
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "custody_list_expired")

    def test_refuses_non_zero_unused_bits_in_standard_base64(self) -> None:
        # Direct control vs non-zero unused bits ('Zg==' vs 'Zh==', both decode to b'f').
        self.assertEqual(
            skc._decode_standard_b64("Zg==", field="value", reason="bad"), b"f"
        )
        with self.assertRaises(skc.CheckError) as ctx:
            skc._decode_standard_b64("Zh==", field="value", reason="bad")
        self.assertEqual(ctx.exception.reason, "bad")

        # Envelope document control vs non-zero unused bit with valid '='/'==' padding.
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        if len(doc) % 3 == 0:
            doc = doc + b" "
        env_bytes = _make_envelope_bytes(document_bytes=doc)
        res = skc.check_envelope(
            env_bytes,
            custody_list=self.custody_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(res.claims.image_digest, DIGEST_A)

        env_obj = json.loads(env_bytes.decode("utf-8"))
        doc_b64 = env_obj["document"]
        pad_len = len(doc_b64) - len(doc_b64.rstrip("="))
        self.assertIn(pad_len, (1, 2))
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        idx_pos = len(doc_b64) - pad_len - 1
        flipped_char = alphabet[alphabet.index(doc_b64[idx_pos]) ^ 1]
        non_canonical = doc_b64[:idx_pos] + flipped_char + doc_b64[idx_pos + 1 :]
        self.assertEqual(base64.b64decode(non_canonical, validate=True), doc)
        env_obj["document"] = non_canonical
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                json.dumps(env_obj).encode("utf-8"),
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "invalid_envelope")

    def test_refuses_boolean_where_integer_expected_in_document(self) -> None:
        base_doc_obj = json.loads(
            _make_document_bytes(
                custody_list_bytes=self.custody_list,
                pending=[_make_held_summary_dict(EPOCH_PENDING, NOW + 40 * 86400)],
            ).decode("utf-8")
        )
        # Valid control.
        parsed_ok = skc.parse_sealing_key_document(
            json.dumps(base_doc_obj).encode("utf-8")
        )
        self.assertEqual(parsed_ok.v, 1)

        mutations: list[tuple[str, Any]] = [
            ("v=True", lambda o: o.__setitem__("v", True)),
            ("as_of=False", lambda o: o.__setitem__("as_of", False)),
            (
                "custody_list.issued_at=True",
                lambda o: o["custody_list"].__setitem__("issued_at", True),
            ),
            (
                "epoch.created_at=False",
                lambda o: o["epochs"][0].__setitem__("created_at", False),
            ),
            (
                "epoch.seal_not_after=True",
                lambda o: o["epochs"][0].__setitem__("seal_not_after", True),
            ),
            (
                "epoch.open_not_after=True",
                lambda o: o["epochs"][0].__setitem__("open_not_after", True),
            ),
            (
                "epoch.genesis_list_issued_at=False",
                lambda o: o["epochs"][0].__setitem__("genesis_list_issued_at", False),
            ),
            (
                "pending.open_not_after=True",
                lambda o: o["pending"][0].__setitem__("open_not_after", True),
            ),
        ]
        for label, mutate in mutations:
            candidate = json.loads(json.dumps(base_doc_obj))
            mutate(candidate)
            with self.subTest(case=label):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.parse_sealing_key_document(
                        json.dumps(candidate).encode("utf-8")
                    )
                self.assertEqual(ctx.exception.reason, "invalid_document")

    def test_clock_advances_during_key_discovery_refuses_expired_list_and_seal_window(
        self,
    ) -> None:
        expiring_list = _make_custody_list_bytes(
            issued_at=NOW - 600,
            expires_at=NOW + 1,
        )
        doc = _make_document_bytes(
            custody_list_bytes=expiring_list,
            epochs=[
                _make_epoch_dict(
                    epoch_id=EPOCH_1,
                    created_at=NOW - 3600,
                    seal_not_after=NOW + 1,
                    open_not_after=NOW + 30 * 86400,
                    preferred=True,
                )
            ],
        )
        token = _sign_jwt(
            _make_claims_payload(
                nonce_hex=skc.document_binding(doc).hex(),
                exp=NOW + 60,
            )
        )
        env = _make_envelope_bytes(document_bytes=doc, token=token)

        current = [NOW]

        class AdvancingKeySource:
            def __init__(self, advance: int) -> None:
                self.advance = advance

            def get_key(self, kid: str, *, now: int) -> skc.RSAPublicKey | None:
                del now
                current[0] += self.advance
                return _KEY_PRIMARY.public if kid == _KEY_PRIMARY.kid else None

        # Control: clock stays at NOW -> list is valid and epoch is sealable.
        res_ok = skc.check_envelope(
            env,
            custody_list=expiring_list,
            custody_list_integrated_time=NOW - 590,
            keys=AdvancingKeySource(0),
            clock=lambda: current[0],
        )
        self.assertEqual(res_ok.epoch_sealable, {EPOCH_1: True})

        # Clock advances past list expiry during key discovery -> refused.
        current[0] = NOW
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=expiring_list,
                custody_list_integrated_time=NOW - 590,
                keys=AdvancingKeySource(2),
                clock=lambda: current[0],
            )
        self.assertEqual(ctx.exception.reason, "custody_list_expired")

        # Clock advances past seal_not_after after token check -> epoch_sealable False.
        unexpired_list = _make_custody_list_bytes(
            issued_at=NOW - 600,
            expires_at=NOW + 86400,
        )
        doc_seal = _make_document_bytes(
            custody_list_bytes=unexpired_list,
            epochs=[
                _make_epoch_dict(
                    epoch_id=EPOCH_1,
                    created_at=NOW - 3600,
                    seal_not_after=NOW + 1,
                    open_not_after=NOW + 30 * 86400,
                    preferred=True,
                )
            ],
        )
        env_seal = _make_envelope_bytes(
            document_bytes=doc_seal,
            token=_sign_jwt(
                _make_claims_payload(
                    nonce_hex=skc.document_binding(doc_seal).hex(),
                    exp=NOW + 60,
                )
            ),
        )
        readings = iter([NOW, NOW, NOW + 2])
        res_expired_seal = skc.check_envelope(
            env_seal,
            custody_list=unexpired_list,
            custody_list_integrated_time=NOW - 590,
            keys=self.keys,
            clock=lambda: next(readings),
        )
        self.assertEqual(res_expired_seal.epoch_sealable, {EPOCH_1: False})

    def test_token_expired_at_final_clock_is_refused(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        tok = _sign_jwt(
            _make_claims_payload(
                nonce_hex=skc.document_binding(doc).hex(),
                exp=NOW + 1,
            )
        )
        env = _make_envelope_bytes(document_bytes=doc, token=tok)

        # Control: unchanged clock accepts the envelope.
        ok_readings = iter([NOW, NOW, NOW])
        res = skc.check_envelope(
            env,
            custody_list=self.custody_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys,
            clock=lambda: next(ok_readings),
        )
        self.assertEqual(res.claims.exp, NOW + 1)

        # Token expires between token check and final envelope clock reading.
        for final_now in (NOW + 1, NOW + 2):
            late_readings = iter([NOW, NOW, final_now])
            with self.subTest(final_now=final_now):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.check_envelope(
                        env,
                        custody_list=self.custody_list,
                        custody_list_integrated_time=self.integrated_time,
                        keys=self.keys,
                        clock=lambda: next(late_readings),
                    )
                self.assertEqual(ctx.exception.reason, "token_expired")

    def test_token_too_old_at_final_clock_is_refused(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        tok = _sign_jwt(
            _make_claims_payload(
                nonce_hex=skc.document_binding(doc).hex(),
                iat=NOW - skc.MAX_TOKEN_AGE_SECONDS,
            )
        )
        env = _make_envelope_bytes(document_bytes=doc, token=tok)

        # Control: unchanged clock at exact 2-hour age passes.
        ok_readings = iter([NOW, NOW, NOW])
        res = skc.check_envelope(
            env,
            custody_list=self.custody_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys,
            clock=lambda: next(ok_readings),
        )
        self.assertEqual(res.claims.iat, NOW - skc.MAX_TOKEN_AGE_SECONDS)

        # Clock advances 1 second between token check and final reading -> too old.
        late_readings = iter([NOW, NOW, NOW + 1])
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                clock=lambda: next(late_readings),
            )
        self.assertEqual(ctx.exception.reason, "token_too_old")

    def test_envelope_token_nbf_boundary_and_recheck(self) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        binding_hex = skc.document_binding(doc).hex()

        # Without nbf: accepted and claims.nbf is None.
        env_no_nbf = _make_envelope_bytes(document_bytes=doc)
        res_none = skc.check_envelope(
            env_no_nbf,
            custody_list=self.custody_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys,
            clock=FIXED_CLOCK,
        )
        self.assertIsNone(res_none.claims.nbf)

        # nbf at exact +60s boundary: accepted and preserved on Claims.
        tok_ok = _sign_jwt(_make_claims_payload(nonce_hex=binding_hex, nbf=NOW + 60))
        env_ok = _make_envelope_bytes(document_bytes=doc, token=tok_ok)
        res_ok = skc.check_envelope(
            env_ok,
            custody_list=self.custody_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(res_ok.claims.nbf, NOW + 60)

        # nbf at +61s: refused at NOW, accepted once clock advances to NOW + 1.
        tok_future = _sign_jwt(
            _make_claims_payload(nonce_hex=binding_hex, nbf=NOW + 61)
        )
        env_future = _make_envelope_bytes(document_bytes=doc, token=tok_future)
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env_future,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx.exception.reason, "token_not_yet_valid")

        advancing = iter([NOW, NOW + 1, NOW + 1])
        res_adv = skc.check_envelope(
            env_future,
            custody_list=self.custody_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys,
            clock=lambda: next(advancing),
        )
        self.assertEqual(res_adv.claims.nbf, NOW + 61)

        # Confirm check_envelope itself rechecks Claims.nbf at the final reading.
        stub_claims = skc.Claims(
            image_digest=DIGEST_A,
            nonce=skc.document_binding(doc),
            iat=NOW - 10,
            exp=NOW + 600,
            instance_id="1001",
            zone="us-central1-a",
            nbf=NOW + 61,
        )
        with patch.object(skc, "verify_token", return_value=stub_claims):
            with self.assertRaises(skc.CheckError) as ctx:
                skc.check_envelope(
                    env_no_nbf,
                    custody_list=self.custody_list,
                    custody_list_integrated_time=self.integrated_time,
                    keys=self.keys,
                    clock=FIXED_CLOCK,
                )
        self.assertEqual(ctx.exception.reason, "token_not_yet_valid")

    def test_clock_step_back_inside_check_envelope_cannot_revive_list_token_or_seal_window(
        self,
    ) -> None:
        expiring_list = _make_custody_list_bytes(
            issued_at=NOW - 600,
            expires_at=NOW + 1,
        )
        doc_expiring = _make_document_bytes(
            custody_list_bytes=expiring_list,
            epochs=[
                _make_epoch_dict(
                    epoch_id=EPOCH_1,
                    created_at=NOW - 3600,
                    seal_not_after=NOW + 1,
                    open_not_after=NOW + 30 * 86400,
                    preferred=True,
                )
            ],
        )
        tok_long = _sign_jwt(
            _make_claims_payload(
                nonce_hex=skc.document_binding(doc_expiring).hex(),
                exp=NOW + 60,
            )
        )
        env_expiring_list = _make_envelope_bytes(
            document_bytes=doc_expiring, token=tok_long
        )

        # Control: unchanged clock accepts list and seal window.
        ok_readings = iter([NOW, NOW, NOW])
        res_ok = skc.check_envelope(
            env_expiring_list,
            custody_list=expiring_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys,
            clock=lambda: next(ok_readings),
        )
        self.assertEqual(res_ok.epoch_sealable, {EPOCH_1: True})

        # Step back from NOW + 2 to NOW cannot revive the expired custody list.
        back_list = iter([NOW + 2, NOW + 2, NOW])
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env_expiring_list,
                custody_list=expiring_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                clock=lambda: next(back_list),
            )
        self.assertEqual(ctx.exception.reason, "custody_list_expired")

        # Step back from NOW + 2 to NOW cannot revive an expired token.
        doc_unexpired = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[
                _make_epoch_dict(
                    epoch_id=EPOCH_1,
                    created_at=NOW - 3600,
                    seal_not_after=NOW + 1,
                    open_not_after=NOW + 30 * 86400,
                    preferred=True,
                )
            ],
        )
        tok_expiring = _sign_jwt(
            _make_claims_payload(
                nonce_hex=skc.document_binding(doc_unexpired).hex(),
                exp=NOW + 1,
            )
        )
        env_expiring_tok = _make_envelope_bytes(
            document_bytes=doc_unexpired, token=tok_expiring
        )
        back_tok = iter([NOW + 2, NOW, NOW])
        with self.assertRaises(skc.CheckError) as ctx:
            skc.check_envelope(
                env_expiring_tok,
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys,
                clock=lambda: next(back_tok),
            )
        self.assertEqual(ctx.exception.reason, "token_expired")

        # Step back from NOW + 2 to NOW cannot revive an expired epoch seal window.
        tok_long_seal = _sign_jwt(
            _make_claims_payload(
                nonce_hex=skc.document_binding(doc_unexpired).hex(),
                exp=NOW + 60,
            )
        )
        env_expiring_seal = _make_envelope_bytes(
            document_bytes=doc_unexpired, token=tok_long_seal
        )
        back_seal = iter([NOW + 2, NOW + 2, NOW])
        res_seal = skc.check_envelope(
            env_expiring_seal,
            custody_list=self.custody_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys,
            clock=lambda: next(back_seal),
        )
        self.assertEqual(res_seal.epoch_sealable, {EPOCH_1: False})

    def test_clock_exceptions_and_invalid_readings_refused_without_acceptance(
        self,
    ) -> None:
        doc = _make_document_bytes(custody_list_bytes=self.custody_list)
        env = _make_envelope_bytes(document_bytes=doc)
        for index in range(3):
            calls = [0]

            def bad_clock(target: int = index) -> int:
                calls[0] += 1
                if calls[0] == target + 1:
                    raise RuntimeError("clock failed")
                return NOW

            with self.subTest(index=index):
                with self.assertRaisesRegex(RuntimeError, "clock failed"):
                    skc.check_envelope(
                        env,
                        custody_list=self.custody_list,
                        custody_list_integrated_time=self.integrated_time,
                        keys=self.keys,
                        clock=bad_clock,
                    )

        for value in (True, False, -1, 1.5, None, skc.MAX_SAFE_INT + 1):
            with self.subTest(value=value):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc._read_clock(lambda v=value: v)
                self.assertEqual(ctx.exception.reason, "invalid_clock")


# ---------------------------------------------------------------------------
# Tests: Sigstore bundle verification helper
# ---------------------------------------------------------------------------


class CustodyBundleFilesTests(unittest.TestCase):
    def _write_fake_tool(self, directory: Path, name: str, script: str) -> str:
        path = directory / name
        if script.startswith("#!/usr/bin/env python3\n"):
            script = f"#!{sys.executable}\n" + script[len("#!/usr/bin/env python3\n"):]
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
        cert_der: bytes = b"fake-der-cert",
        use_cert_chain: bool = False,
    ) -> dict[str, Any]:
        entries = (
            [{"integratedTime": integrated_time}]
            if tlog_entries is None
            else tlog_entries
        )
        material: dict[str, Any] = {"tlogEntries": entries}
        if use_cert_chain:
            material["x509CertificateChain"] = {
                "certificates": [{"rawBytes": _b64_encode(cert_der)}]
            }
        else:
            material["certificate"] = {"rawBytes": _b64_encode(cert_der)}
        bundle: dict[str, Any] = {
            "mediaType": media_type,
            "verificationMaterial": material,
        }
        if include_dsse:
            bundle["dsseEnvelope"] = {"payload": ""}
        else:
            bundle["messageSignature"] = {"signature": _b64_encode(b"sig")}
        return bundle

    def test_verifies_valid_v03_bundle(self) -> None:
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
                    "'https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main'\n"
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

    def test_refuses_boolean_integrated_time_in_bundle(self) -> None:
        # Control: integer integratedTime succeeds.
        ok_bytes = json.dumps(self._valid_bundle_dict(integrated_time=NOW - 590)).encode(
            "utf-8"
        )
        self.assertEqual(skc._extract_bundle_integrated_time(ok_bytes), NOW - 590)

        for bad_val in (True, False):
            bad_bytes = json.dumps(
                self._valid_bundle_dict(integrated_time=bad_val)
            ).encode("utf-8")
            with self.subTest(integrated_time=bad_val):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc._extract_bundle_integrated_time(bad_bytes)
                self.assertEqual(ctx.exception.reason, "invalid_custody_bundle")

    def test_verifies_private_snapshot_when_original_files_change_and_revert(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "custody-accepted.json"
            bundle_path = root / "custody-accepted.json.bundle"

            unsigned_list = _make_custody_list_bytes(digests=[DIGEST_UNLISTED])
            signed_list = _make_custody_list_bytes(digests=[DIGEST_A, DIGEST_B])
            original_bundle = json.dumps(self._valid_bundle_dict()).encode("utf-8")
            signed_bundle = json.dumps(
                self._valid_bundle_dict(integrated_time=str(NOW - 500))
            ).encode("utf-8")

            list_path.write_bytes(unsigned_list)
            bundle_path.write_bytes(original_bundle)

            observed_dirs: list[Path] = []
            observed_modes: list[int] = []

            def fake_run(command: list[str], **kwargs: Any) -> Any:
                del kwargs
                if command[1] == "x509":
                    # Replace original paths on disk with the separately signed fixture.
                    list_path.write_bytes(signed_list)
                    bundle_path.write_bytes(signed_bundle)
                    return types.SimpleNamespace(returncode=0, stderr="")
                self.assertEqual(command[1], "verify-blob")
                seen_list_path = Path(command[-1])
                seen_bundle_path = Path(command[command.index("--bundle") + 1])
                observed_dirs.append(seen_list_path.parent)
                observed_modes.append(
                    stat.S_IMODE(seen_list_path.parent.stat().st_mode)
                )
                # The verifier must receive private copies, not the original paths.
                self.assertNotEqual(seen_list_path.resolve(), list_path.resolve())
                self.assertNotEqual(seen_bundle_path.resolve(), bundle_path.resolve())
                verified = (
                    seen_list_path.read_bytes() == signed_list
                    and seen_bundle_path.read_bytes() == signed_bundle
                )
                # Restore original paths before verify-blob finishes.
                list_path.write_bytes(unsigned_list)
                bundle_path.write_bytes(original_bundle)
                return types.SimpleNamespace(
                    returncode=0 if verified else 1,
                    stderr="" if verified else "signature mismatch",
                )

            with patch.object(skc.subprocess, "run", side_effect=fake_run):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertEqual(observed_modes, [0o700])
            self.assertFalse(observed_dirs[0].exists())

            # Control: when the original paths hold the signed bytes at read time
            # and are overwritten and restored while cosign runs, verification
            # succeeds and returns the exact bytes cosign saw.
            list_path.write_bytes(signed_list)
            bundle_path.write_bytes(signed_bundle)
            observed_dirs.clear()
            observed_modes.clear()

            def fake_run_control(command: list[str], **kwargs: Any) -> Any:
                del kwargs
                if command[1] == "x509":
                    list_path.write_bytes(unsigned_list)
                    bundle_path.write_bytes(original_bundle)
                    return types.SimpleNamespace(returncode=0, stderr="")
                self.assertEqual(command[1], "verify-blob")
                seen_list_path = Path(command[-1])
                seen_bundle_path = Path(command[command.index("--bundle") + 1])
                observed_dirs.append(seen_list_path.parent)
                observed_modes.append(
                    stat.S_IMODE(seen_list_path.parent.stat().st_mode)
                )
                verified = (
                    seen_list_path.read_bytes() == signed_list
                    and seen_bundle_path.read_bytes() == signed_bundle
                )
                list_path.write_bytes(signed_list)
                bundle_path.write_bytes(signed_bundle)
                return types.SimpleNamespace(
                    returncode=0 if verified else 1,
                    stderr="" if verified else "signature mismatch",
                )

            with patch.object(skc.subprocess, "run", side_effect=fake_run_control):
                got_bytes, got_time = skc.verify_custody_list_files(
                    list_path, bundle_path
                )
            self.assertEqual(got_bytes, signed_list)
            self.assertEqual(got_time, NOW - 500)
            self.assertEqual(observed_modes, [0o700])
            self.assertFalse(observed_dirs[0].exists())

    def test_custody_list_signer_constants_are_pinned(self) -> None:
        self.assertEqual(
            skc.CUSTODY_LIST_SIGNER_IDENTITY,
            "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main",
        )
        self.assertEqual(
            skc.CUSTODY_LIST_SIGNER_ISSUER,
            "https://token.actions.githubusercontent.com",
        )
        self.assertFalse(hasattr(skc, "_load_trust_signature_checker"))
        parser = skc._build_arg_parser()
        buf = io.StringIO()
        with (
            patch.dict(os.environ, {"COLUMNS": "200"}),
            contextlib.redirect_stdout(buf),
        ):
            with self.assertRaises(SystemExit) as ctx:
                parser.parse_args(["monitor", "--help"])
        self.assertEqual(ctx.exception.code, 0)
        help_text = buf.getvalue()
        self.assertIn(
            "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main",
            help_text,
        )
        self.assertIn("https://token.actions.githubusercontent.com", help_text)

    def test_cosign_receives_exact_argument_list_via_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            openssl_record = root / "openssl-record.json"
            cosign_record = root / "cosign-record.json"
            list_path = root / "custody-accepted.json"
            bundle_path = root / "custody-accepted.json.bundle"
            list_bytes = _make_custody_list_bytes()
            list_path.write_bytes(list_bytes)
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )
            self._write_fake_tool(
                bin_dir,
                "openssl",
                (
                    "#!/usr/bin/env python3\n"
                    "import base64, json, sys\n"
                    "data = sys.stdin.buffer.read()\n"
                    f"with open({str(openssl_record)!r}, 'w', encoding='utf-8') as f:\n"
                    "    json.dump({'argv': sys.argv[1:], 'stdin_b64': base64.b64encode(data).decode('ascii')}, f)\n"
                    "sys.exit(0)\n"
                ),
            )
            self._write_fake_tool(
                bin_dir,
                "cosign",
                (
                    "#!/usr/bin/env python3\n"
                    "import json, sys\n"
                    f"with open({str(cosign_record)!r}, 'w', encoding='utf-8') as f:\n"
                    "    json.dump({'argv': sys.argv[1:]}, f)\n"
                    "sys.exit(0)\n"
                ),
            )
            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                got_bytes, got_time = skc.verify_custody_list_files(
                    list_path, bundle_path
                )
            self.assertEqual(got_bytes, list_bytes)
            self.assertEqual(got_time, NOW - 590)

            openssl_seen = json.loads(openssl_record.read_text(encoding="utf-8"))
            self.assertEqual(openssl_seen["argv"], ["x509", "-inform", "DER", "-noout"])
            self.assertEqual(
                base64.b64decode(openssl_seen["stdin_b64"]), b"fake-der-cert"
            )

            cosign_args = json.loads(cosign_record.read_text(encoding="utf-8"))["argv"]
            self.assertEqual(len(cosign_args), 9)
            seen_bundle = cosign_args[3]
            seen_list = cosign_args[8]
            self.assertEqual(
                cosign_args,
                [
                    "verify-blob",
                    "--new-bundle-format",
                    "--bundle",
                    seen_bundle,
                    "--certificate-identity",
                    "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main",
                    "--certificate-oidc-issuer",
                    "https://token.actions.githubusercontent.com",
                    seen_list,
                ],
            )
            self.assertNotEqual(Path(seen_bundle).resolve(), bundle_path.resolve())
            self.assertNotEqual(Path(seen_list).resolve(), list_path.resolve())
            self.assertFalse(Path(seen_bundle).parent.exists())

            # Control: x509CertificateChain is also accepted.
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict(use_cert_chain=True)),
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                got_chain_bytes, got_chain_time = skc.verify_custody_list_files(
                    list_path, bundle_path
                )
            self.assertEqual(got_chain_bytes, list_bytes)
            self.assertEqual(got_chain_time, NOW - 590)

    def test_cosign_double_accepts_only_new_identity_and_issuer(self) -> None:
        new_identity = (
            "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/"
            "custody-list-gcp.yml@refs/heads/main"
        )
        new_issuer = "https://token.actions.githubusercontent.com"
        old_identity = (
            "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/"
            "publish-trust-gcp.yml@refs/heads/main"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            list_path = root / "custody-accepted.json"
            bundle_path = root / "custody-accepted.json.bundle"
            list_bytes = _make_custody_list_bytes()
            list_path.write_bytes(list_bytes)

            self._write_fake_tool(
                bin_dir,
                "openssl",
                "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n",
            )
            # Double enforces exact flags (no regexp flags), extracts the
            # bundle's embedded signer identity and issuer, and accepts only
            # when both match the CLI arguments and the literal new identity/issuer.
            self._write_fake_tool(
                bin_dir,
                "cosign",
                (
                    "#!/usr/bin/env python3\n"
                    "import base64, json, sys\n"
                    "args = sys.argv[1:]\n"
                    "if len(args) != 9 or args[0] != 'verify-blob' or args[1] != '--new-bundle-format' "
                    "or args[2] != '--bundle' or args[4] != '--certificate-identity' "
                    "or args[6] != '--certificate-oidc-issuer':\n"
                    "    sys.stderr.write('unexpected flags\\n')\n"
                    "    sys.exit(1)\n"
                    "bundle = json.loads(open(args[3], 'r', encoding='utf-8').read())\n"
                    "raw_der = base64.b64decode(bundle['verificationMaterial']['certificate']['rawBytes'])\n"
                    "claims = json.loads(raw_der.decode('utf-8'))\n"
                    "if args[5] != claims['identity'] or args[7] != claims['issuer']:\n"
                    "    sys.stderr.write('certificate identity or issuer mismatch\\n')\n"
                    "    sys.exit(1)\n"
                    f"if args[5] != {new_identity!r} or args[7] != {new_issuer!r}:\n"
                    "    sys.stderr.write('unexpected signer\\n')\n"
                    "    sys.exit(1)\n"
                    "sys.exit(0)\n"
                ),
            )

            valid_der = json.dumps(
                {"identity": new_identity, "issuer": new_issuer}
            ).encode("utf-8")
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict(cert_der=valid_der)),
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                got_bytes, got_time = skc.verify_custody_list_files(
                    list_path, bundle_path
                )
            self.assertEqual(got_bytes, list_bytes)
            self.assertEqual(got_time, NOW - 590)

            rejected_cases = [
                ("old_identity", old_identity, new_issuer),
                ("identity_missing_last_char", new_identity[:-1], new_issuer),
                ("identity_extra_char", new_identity + "x", new_issuer),
                ("identity_upper_case", new_identity.upper(), new_issuer),
                ("issuer_trailing_slash", new_identity, new_issuer + "/"),
            ]
            for label, bad_identity, bad_issuer in rejected_cases:
                with self.subTest(bundle_case=label):
                    bad_der = json.dumps(
                        {"identity": bad_identity, "issuer": bad_issuer}
                    ).encode("utf-8")
                    bundle_path.write_text(
                        json.dumps(self._valid_bundle_dict(cert_der=bad_der)),
                        encoding="utf-8",
                    )
                    with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                        with self.assertRaises(skc.CheckError) as ctx:
                            skc.verify_custody_list_files(list_path, bundle_path)
                    self.assertEqual(
                        ctx.exception.reason, "custody_list_signature_invalid"
                    )

            # Also confirm the double rejects those same variants if passed as
            # CLI arguments against a bundle signed by the new identity.
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict(cert_der=valid_der)),
                encoding="utf-8",
            )
            for label, bad_identity, bad_issuer in rejected_cases:
                with self.subTest(arg_case=label):
                    with (
                        patch.dict(os.environ, {"PATH": str(bin_dir)}),
                        patch.object(skc, "CUSTODY_LIST_SIGNER_IDENTITY", bad_identity),
                        patch.object(skc, "CUSTODY_LIST_SIGNER_ISSUER", bad_issuer),
                    ):
                        with self.assertRaises(skc.CheckError) as ctx:
                            skc.verify_custody_list_files(list_path, bundle_path)
                    self.assertEqual(
                        ctx.exception.reason, "custody_list_signature_invalid"
                    )

    def _install_marker_doubles(
        self, bin_dir: Path, root: Path, *, openssl_exit: int = 0
    ) -> tuple[Path, Path]:
        openssl_marker = root / "openssl.called"
        cosign_marker = root / "cosign.called"
        self._write_fake_tool(
            bin_dir,
            "openssl",
            (
                "#!/usr/bin/env python3\n"
                "import sys\n"
                f"open({str(openssl_marker)!r}, 'w', encoding='utf-8').write('1')\n"
                f"sys.exit({openssl_exit})\n"
            ),
        )
        self._write_fake_tool(
            bin_dir,
            "cosign",
            (
                "#!/usr/bin/env python3\n"
                "import sys\n"
                f"open({str(cosign_marker)!r}, 'w', encoding='utf-8').write('1')\n"
                "sys.exit(0)\n"
            ),
        )
        return openssl_marker, cosign_marker

    def test_refuses_bundle_not_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            openssl_marker, cosign_marker = self._install_marker_doubles(bin_dir, root)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bad_bytes = b"{not-json-SECRET-BUNDLE-DATA"
            bundle_path.write_bytes(bad_bytes)

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc._verify_custody_list_signature(
                        bundle_path, list_path, bundle_bytes=bad_bytes
                    )
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertNotIn("SECRET-BUNDLE-DATA", ctx.exception.detail)
            self.assertFalse(openssl_marker.exists())
            self.assertFalse(cosign_marker.exists())

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx2:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx2.exception.reason, "invalid_custody_bundle")
            self.assertFalse(openssl_marker.exists())
            self.assertFalse(cosign_marker.exists())

    def test_refuses_bundle_not_json_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            openssl_marker, cosign_marker = self._install_marker_doubles(bin_dir, root)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bad_bytes = b'["not", "an", "object"]'
            bundle_path.write_bytes(bad_bytes)

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc._verify_custody_list_signature(
                        bundle_path, list_path, bundle_bytes=bad_bytes
                    )
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertFalse(openssl_marker.exists())
            self.assertFalse(cosign_marker.exists())

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx2:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx2.exception.reason, "invalid_custody_bundle")
            self.assertFalse(openssl_marker.exists())
            self.assertFalse(cosign_marker.exists())

    def test_refuses_legacy_bundle_without_media_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            openssl_marker, cosign_marker = self._install_marker_doubles(bin_dir, root)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            # Valid JSON object with a valid certificate, missing only mediaType.
            legacy = self._valid_bundle_dict()
            del legacy["mediaType"]
            legacy_bytes = json.dumps(legacy).encode("utf-8")
            bundle_path.write_bytes(legacy_bytes)

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc._verify_custody_list_signature(
                        bundle_path, list_path, bundle_bytes=legacy_bytes
                    )
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertFalse(openssl_marker.exists())
            self.assertFalse(cosign_marker.exists())

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx2:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx2.exception.reason, "invalid_custody_bundle_media_type")
            self.assertFalse(openssl_marker.exists())
            self.assertFalse(cosign_marker.exists())

    def test_refuses_bundle_with_bare_public_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            openssl_marker, cosign_marker = self._install_marker_doubles(bin_dir, root)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle = self._valid_bundle_dict()
            bundle["verificationMaterial"]["publicKey"] = {"hint": "bare-key"}
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertFalse(openssl_marker.exists())
            self.assertFalse(cosign_marker.exists())

    def test_refuses_bundle_without_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            openssl_marker, cosign_marker = self._install_marker_doubles(bin_dir, root)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle = self._valid_bundle_dict()
            del bundle["verificationMaterial"]["certificate"]
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertFalse(openssl_marker.exists())
            self.assertFalse(cosign_marker.exists())

    def test_refuses_certificate_that_openssl_cannot_parse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            openssl_marker, cosign_marker = self._install_marker_doubles(
                bin_dir, root, openssl_exit=1
            )
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertTrue(openssl_marker.exists())
            self.assertFalse(cosign_marker.exists())

    def test_refuses_when_openssl_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            cosign_marker = root / "cosign.called"
            self._write_fake_tool(
                bin_dir,
                "cosign",
                (
                    "#!/usr/bin/env python3\n"
                    "import sys\n"
                    f"open({str(cosign_marker)!r}, 'w', encoding='utf-8').write('1')\n"
                    "sys.exit(0)\n"
                ),
            )
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertFalse(cosign_marker.exists())

    def test_refuses_when_cosign_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            openssl_marker = root / "openssl.called"
            self._write_fake_tool(
                bin_dir,
                "openssl",
                (
                    "#!/usr/bin/env python3\n"
                    "import sys\n"
                    f"open({str(openssl_marker)!r}, 'w', encoding='utf-8').write('1')\n"
                    "sys.exit(0)\n"
                ),
            )
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )

            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertTrue(openssl_marker.exists())

    def test_refuses_on_openssl_timeout_and_enforces_30s_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )
            calls: list[tuple[list[str], dict[str, Any]]] = []

            def fake_run(command: list[str], **kwargs: Any) -> Any:
                calls.append((command, kwargs))
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])

            with patch.object(skc.subprocess, "run", side_effect=fake_run):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0], ["openssl", "x509", "-inform", "DER", "-noout"])
            self.assertEqual(calls[0][1]["timeout"], 30)
            self.assertFalse(calls[0][1].get("shell", False))

    def test_refuses_on_cosign_timeout_and_enforces_120s_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )
            calls: list[tuple[list[str], dict[str, Any]]] = []
            observed_dir: list[Path] = []

            def fake_run(command: list[str], **kwargs: Any) -> Any:
                calls.append((command, kwargs))
                if command[1] == "x509":
                    return types.SimpleNamespace(returncode=0, stderr=b"")
                observed_dir.append(Path(command[-1]).parent)
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])

            with patch.object(skc.subprocess, "run", side_effect=fake_run):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0][1]["timeout"], 30)
            self.assertEqual(calls[1][1]["timeout"], 120)
            self.assertFalse(calls[1][1].get("shell", False))
            self.assertEqual(len(observed_dir), 1)
            self.assertFalse(observed_dir[0].exists())

    def test_cosign_error_reason_cuts_long_line_and_replaces_control_chars(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            list_path = root / "list.json"
            bundle_path = root / "list.json.bundle"
            list_path.write_bytes(_make_custody_list_bytes())
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )
            self._write_fake_tool(
                bin_dir,
                "openssl",
                "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n",
            )

            # Long last line is cut to 200 characters, and earlier lines are ignored.
            self._write_fake_tool(
                bin_dir,
                "cosign",
                (
                    "#!/usr/bin/env python3\n"
                    "import sys\n"
                    "sys.stderr.write('earlier line\\n' + ('E' * 260) + '\\n')\n"
                    "sys.exit(1)\n"
                ),
            )
            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            self.assertNotIn("earlier line", ctx.exception.detail)
            self.assertIn("E" * 200, ctx.exception.detail)
            self.assertNotIn("E" * 201, ctx.exception.detail)

            # Control characters in the last line are replaced.
            self._write_fake_tool(
                bin_dir,
                "cosign",
                (
                    "#!/usr/bin/env python3\n"
                    "import sys\n"
                    "sys.stderr.write('ignored\\nbad\\x1b[31m\\x00\\x07\\t\\x7f\\x85\\rline\\n')\n"
                    "sys.exit(1)\n"
                ),
            )
            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx2:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx2.exception.reason, "custody_list_signature_invalid")
            detail = ctx2.exception.detail
            self.assertNotIn("ignored", detail)
            self.assertIn("bad", detail)
            self.assertIn("[31m", detail)
            self.assertIn("line", detail)
            self.assertTrue(
                all(
                    ord(ch) >= 0x20 and not (0x7F <= ord(ch) <= 0x9F)
                    for ch in detail
                ),
                f"control character remained in detail: {detail!r}",
            )

    def test_cosign_double_sees_private_copies_when_originals_change_after_read(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            record_path = root / "cosign-seen.json"
            list_path = root / "custody-accepted.json"
            bundle_path = root / "custody-accepted.json.bundle"

            signed_list = _make_custody_list_bytes(digests=[DIGEST_A, DIGEST_B])
            other_list = _make_custody_list_bytes(digests=[DIGEST_UNLISTED])
            signed_bundle = json.dumps(
                self._valid_bundle_dict(integrated_time=str(NOW - 510))
            ).encode("utf-8")
            other_bundle = json.dumps(
                self._valid_bundle_dict(integrated_time=str(NOW - 590))
            ).encode("utf-8")

            # openssl double overwrites the original files after they were read.
            swap_list_target = root / "swap-list.bin"
            swap_bundle_target = root / "swap-bundle.bin"
            self._write_fake_tool(
                bin_dir,
                "openssl",
                (
                    "#!/usr/bin/env python3\n"
                    "import pathlib, sys\n"
                    f"pathlib.Path({str(list_path)!r}).write_bytes(pathlib.Path({str(swap_list_target)!r}).read_bytes())\n"
                    f"pathlib.Path({str(bundle_path)!r}).write_bytes(pathlib.Path({str(swap_bundle_target)!r}).read_bytes())\n"
                    "sys.exit(0)\n"
                ),
            )
            # cosign double checks the files passed to it match signed_list and signed_bundle.
            expected_list_file = root / "expected-list.bin"
            expected_bundle_file = root / "expected-bundle.bin"
            expected_list_file.write_bytes(signed_list)
            expected_bundle_file.write_bytes(signed_bundle)
            self._write_fake_tool(
                bin_dir,
                "cosign",
                (
                    "#!/usr/bin/env python3\n"
                    "import json, pathlib, stat, sys\n"
                    "args = sys.argv[1:]\n"
                    "b_path = pathlib.Path(args[args.index('--bundle') + 1])\n"
                    "l_path = pathlib.Path(args[-1])\n"
                    "info = {\n"
                    "    'bundle_path': str(b_path.resolve()),\n"
                    "    'list_path': str(l_path.resolve()),\n"
                    "    'dir_path': str(l_path.parent),\n"
                    "    'dir_mode': stat.S_IMODE(l_path.parent.stat().st_mode),\n"
                    "    'list_mode': stat.S_IMODE(l_path.stat().st_mode),\n"
                    "    'bundle_mode': stat.S_IMODE(b_path.stat().st_mode),\n"
                    "}\n"
                    f"pathlib.Path({str(record_path)!r}).write_text(json.dumps(info), encoding='utf-8')\n"
                    f"ok = (l_path.read_bytes() == pathlib.Path({str(expected_list_file)!r}).read_bytes() "
                    f"and b_path.read_bytes() == pathlib.Path({str(expected_bundle_file)!r}).read_bytes())\n"
                    "sys.exit(0 if ok else 1)\n"
                ),
            )

            # Case 1: originals hold signed bytes at read time; openssl double
            # overwrites originals with other bytes; cosign sees the private
            # copies holding the original signed bytes and succeeds.
            list_path.write_bytes(signed_list)
            bundle_path.write_bytes(signed_bundle)
            swap_list_target.write_bytes(other_list)
            swap_bundle_target.write_bytes(other_bundle)
            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                got_bytes, got_time = skc.verify_custody_list_files(
                    list_path, bundle_path
                )
            self.assertEqual(got_bytes, signed_list)
            self.assertEqual(got_time, NOW - 510)
            info = json.loads(record_path.read_text(encoding="utf-8"))
            self.assertNotEqual(info["list_path"], str(list_path.resolve()))
            self.assertNotEqual(info["bundle_path"], str(bundle_path.resolve()))
            self.assertEqual(info["dir_mode"], 0o700)
            self.assertEqual(info["list_mode"], 0o600)
            self.assertEqual(info["bundle_mode"], 0o600)
            self.assertFalse(Path(info["dir_path"]).exists())

            # Case 2: originals hold other bytes at read time; openssl double
            # swaps originals to signed bytes; cosign sees the private copies
            # holding the other bytes that were read and refuses.
            list_path.write_bytes(other_list)
            bundle_path.write_bytes(other_bundle)
            swap_list_target.write_bytes(signed_list)
            swap_bundle_target.write_bytes(signed_bundle)
            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.verify_custody_list_files(list_path, bundle_path)
            self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
            info2 = json.loads(record_path.read_text(encoding="utf-8"))
            self.assertFalse(Path(info2["dir_path"]).exists())

    def _make_cert_der(self, commit_bytes: bytes | None) -> bytes:
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.x509.oid import NameOID

        key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "custody-test")])
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc))
            .not_valid_after(datetime.datetime(2035, 1, 1, tzinfo=datetime.timezone.utc))
        )
        if commit_bytes is not None:
            builder = builder.add_extension(
                x509.UnrecognizedExtension(
                    x509.ObjectIdentifier(skc.CUSTODY_LIST_SIGNER_COMMIT_OID),
                    commit_bytes,
                ),
                critical=False,
            )
        cert = builder.sign(private_key=key, algorithm=None)
        return cert.public_bytes(serialization.Encoding.DER)

    def test_custody_list_signer_commit_reads_both_bundle_forms_and_refuses_invalid(
        self,
    ) -> None:
        self.assertEqual(skc.CUSTODY_LIST_SIGNER_COMMIT_OID, "1.3.6.1.4.1.57264.1.3")
        commit = "0123456789abcdef" * 2 + "01234567"
        valid_der = self._make_cert_der(commit.encode("ascii"))

        for use_chain in (False, True):
            with self.subTest(use_cert_chain=use_chain):
                bundle_bytes = json.dumps(
                    self._valid_bundle_dict(
                        cert_der=valid_der, use_cert_chain=use_chain
                    )
                ).encode("utf-8")
                self.assertEqual(
                    skc.custody_list_signer_commit(bundle_bytes), commit
                )

        # Missing extension, wrong lengths, uppercase hex, non-ASCII, unparseable DER.
        bad_ders = [
            ("no_extension", self._make_cert_der(None)),
            ("short_39", self._make_cert_der(commit[:-1].encode("ascii"))),
            ("long_41", self._make_cert_der((commit + "a").encode("ascii"))),
            ("uppercase_hex", self._make_cert_der(commit.upper().encode("ascii"))),
            ("non_hex", self._make_cert_der(b"g" * 40)),
            ("non_ascii", self._make_cert_der(b"\xff" * 40)),
            ("unparseable_cert", b"not-a-der-cert-SECRET-CERT-DATA"),
        ]
        for label, bad_der in bad_ders:
            with self.subTest(der_case=label):
                bundle_bytes = json.dumps(
                    self._valid_bundle_dict(cert_der=bad_der)
                ).encode("utf-8")
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.custody_list_signer_commit(bundle_bytes)
                self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
                self.assertNotIn("SECRET-CERT-DATA", ctx.exception.detail)

        # Bare public key and second certificate form are refused.
        bare_key_bundle = self._valid_bundle_dict(cert_der=valid_der)
        bare_key_bundle["verificationMaterial"]["publicKey"] = {"hint": "bare"}
        both_forms_bundle = self._valid_bundle_dict(cert_der=valid_der)
        both_forms_bundle["verificationMaterial"]["x509CertificateChain"] = {
            "certificates": [{"rawBytes": _b64_encode(valid_der)}]
        }
        no_media_bundle = self._valid_bundle_dict(cert_der=valid_der)
        del no_media_bundle["mediaType"]
        for label, bundle_bytes in (
            ("bare_public_key", json.dumps(bare_key_bundle).encode("utf-8")),
            ("both_cert_forms", json.dumps(both_forms_bundle).encode("utf-8")),
            ("missing_media_type", json.dumps(no_media_bundle).encode("utf-8")),
            ("not_json", b"{bad-json"),
        ):
            with self.subTest(bundle_case=label):
                with self.assertRaises(skc.CheckError) as ctx:
                    skc.custody_list_signer_commit(bundle_bytes)
                self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")

    def test_verify_custody_list_files_passes_signer_commit_and_refuses_malformed(
        self,
    ) -> None:
        commit = "0123456789abcdef" * 2 + "01234567"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            cosign_record = root / "cosign-record.json"
            list_path = root / "custody-accepted.json"
            bundle_path = root / "custody-accepted.json.bundle"
            list_bytes = _make_custody_list_bytes()
            list_path.write_bytes(list_bytes)
            bundle_path.write_text(
                json.dumps(self._valid_bundle_dict()), encoding="utf-8"
            )
            self._write_fake_tool(
                bin_dir,
                "openssl",
                "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n",
            )
            self._write_fake_tool(
                bin_dir,
                "cosign",
                (
                    "#!/usr/bin/env python3\n"
                    "import json, sys\n"
                    f"with open({str(cosign_record)!r}, 'w', encoding='utf-8') as f:\n"
                    "    json.dump({'argv': sys.argv[1:]}, f)\n"
                    "sys.exit(0)\n"
                ),
            )
            with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                got_bytes, got_time = skc.verify_custody_list_files(
                    list_path, bundle_path, signer_commit=commit
                )
            self.assertEqual(got_bytes, list_bytes)
            self.assertEqual(got_time, NOW - 590)

            cosign_args = json.loads(cosign_record.read_text(encoding="utf-8"))["argv"]
            self.assertEqual(len(cosign_args), 11)
            seen_bundle = cosign_args[3]
            seen_list = cosign_args[10]
            self.assertEqual(
                cosign_args,
                [
                    "verify-blob",
                    "--new-bundle-format",
                    "--bundle",
                    seen_bundle,
                    "--certificate-identity",
                    skc.CUSTODY_LIST_SIGNER_IDENTITY,
                    "--certificate-oidc-issuer",
                    skc.CUSTODY_LIST_SIGNER_ISSUER,
                    "--certificate-github-workflow-sha",
                    commit,
                    seen_list,
                ],
            )
            self.assertFalse(Path(seen_bundle).parent.exists())

        # Malformed signer_commit is refused before openssl or cosign runs.
        for bad_commit in ("", commit[:-1], commit + "a", commit.upper(), "g" * 40, 123):
            with self.subTest(bad_commit=bad_commit), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                bin_dir = root / "bin"
                bin_dir.mkdir()
                openssl_marker, cosign_marker = self._install_marker_doubles(bin_dir, root)
                list_path = root / "custody-accepted.json"
                bundle_path = root / "custody-accepted.json.bundle"
                list_path.write_bytes(_make_custody_list_bytes())
                bundle_path.write_text(
                    json.dumps(self._valid_bundle_dict()), encoding="utf-8"
                )
                with patch.dict(os.environ, {"PATH": str(bin_dir)}):
                    with self.assertRaises(skc.CheckError) as ctx:
                        skc.verify_custody_list_files(
                            list_path,
                            bundle_path,
                            signer_commit=bad_commit,  # type: ignore[arg-type]
                        )
                    self.assertEqual(ctx.exception.reason, "custody_list_signature_invalid")
                    with self.assertRaises(skc.CheckError) as ctx2:
                        skc._verify_custody_list_signature(
                            bundle_path,
                            list_path,
                            signer_commit=bad_commit,  # type: ignore[arg-type]
                        )
                    self.assertEqual(ctx2.exception.reason, "custody_list_signature_invalid")
                self.assertFalse(openssl_marker.exists())
                self.assertFalse(cosign_marker.exists())


# ---------------------------------------------------------------------------
# Tests: Single monotonic HTTP deadline (real http.client response parser)
# ---------------------------------------------------------------------------


class _VirtualTrickleRaw(io.RawIOBase):
    """Raw stream yielding bytes slowly on a virtual monotonic clock."""

    def __init__(
        self,
        data: bytes,
        clock_box: list[float],
        *,
        step: float,
        fast_prefix_len: int = 0,
    ) -> None:
        self._data = bytearray(data)
        self._clock = clock_box
        self._step = step
        self._fast_left = fast_prefix_len

    def readable(self) -> bool:
        return True

    def readinto(self, target: Any) -> int:
        if not self._data:
            return 0
        if self._fast_left > 0:
            take = min(self._fast_left, len(target), len(self._data))
            target[:take] = self._data[:take]
            del self._data[:take]
            self._fast_left -= take
            return take
        self._clock[0] += self._step
        target[0] = self._data.pop(0)
        return 1


class _VirtualSocket:
    """In-memory socket stand-in recording settimeout calls."""

    def __init__(
        self,
        raw_response: bytes,
        clock_box: list[float],
        *,
        step: float,
        fast_prefix_len: int = 0,
        buffered_makefile: bool = True,
    ) -> None:
        self._raw_response = raw_response
        self._clock = clock_box
        self._step = step
        self._fast_prefix_len = fast_prefix_len
        self._buffered_makefile = buffered_makefile
        self.timeouts: list[float | None] = []
        self.closed = False

    def settimeout(self, value: float | None) -> None:
        self.timeouts.append(value)

    def send(self, data: Any) -> int:
        return len(data)

    def sendall(self, data: Any) -> None:
        del data

    def makefile(self, *args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        raw = _VirtualTrickleRaw(
            self._raw_response,
            self._clock,
            step=self._step,
            fast_prefix_len=self._fast_prefix_len,
        )
        if self._buffered_makefile:
            return io.BufferedReader(raw)
        return raw

    def close(self) -> None:
        self.closed = True


class HTTPDeadlineTests(unittest.TestCase):
    def _make_fake_conn_cls(
        self,
        raw_response: bytes,
        clock_box: list[float],
        *,
        step: float,
        fast_prefix_len: int = 0,
        buffered_makefile: bool = True,
        use_real_http_conn: bool = True,
    ) -> tuple[type[Any], list[_VirtualSocket], list[Any]]:
        sockets: list[_VirtualSocket] = []
        conns: list[Any] = []

        if use_real_http_conn:
            class _VirtualHTTPConnection(http.client.HTTPConnection):
                def __init__(self, *args: Any, **kwargs: Any) -> None:
                    timeout = kwargs.get("timeout", skc.HTTP_TIMEOUT_SECONDS)
                    self._deadline = kwargs.get("deadline", clock_box[0] + timeout)
                    super().__init__("example.test", port=443, timeout=timeout)
                    conns.append(self)

                def connect(self) -> None:
                    vsock = _VirtualSocket(
                        raw_response,
                        clock_box,
                        step=step,
                        fast_prefix_len=fast_prefix_len,
                        buffered_makefile=buffered_makefile,
                    )
                    sockets.append(vsock)
                    self.sock = skc._DeadlineSocket(vsock, self._deadline)

            return _VirtualHTTPConnection, sockets, conns

        class _MinimalConn:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                del args, kwargs
                vsock = _VirtualSocket(
                    raw_response,
                    clock_box,
                    step=step,
                    fast_prefix_len=fast_prefix_len,
                    buffered_makefile=buffered_makefile,
                )
                sockets.append(vsock)
                self.sock: Any = vsock
                conns.append(self)

            def request(self, *args: Any, **kwargs: Any) -> None:
                del args, kwargs

            def getresponse(self) -> http.client.HTTPResponse:
                resp = http.client.HTTPResponse(self.sock)
                resp.begin()
                return resp

            def close(self) -> None:
                pass

        return _MinimalConn, sockets, conns

    def test_fetch_sealing_key_trickled_headers_stops_at_deadline(self) -> None:
        raw = (
            b"HTTP/1.1 503 Service Unavailable\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        # Valid control: fast headers complete within 1.0s.
        fast_clock = [0.0]
        fast_cls, _, _ = self._make_fake_conn_cls(
            raw, fast_clock, step=0.005, use_real_http_conn=False
        )
        with (
            patch.object(skc, "_PinnedHTTPSConnection", fast_cls),
            patch.object(skc.time, "monotonic", side_effect=lambda: fast_clock[0]),
        ):
            got = skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)
        self.assertEqual(got.status, 503)
        self.assertLessEqual(fast_clock[0], 1.0)

        # Trickled headers (0.25s per byte) must stop at the 1.0s deadline.
        slow_clock = [0.0]
        slow_cls, sockets, _ = self._make_fake_conn_cls(
            raw, slow_clock, step=0.25, use_real_http_conn=False
        )
        with (
            patch.object(skc, "_PinnedHTTPSConnection", slow_cls),
            patch.object(skc.time, "monotonic", side_effect=lambda: slow_clock[0]),
        ):
            with self.assertRaises(TimeoutError):
                skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)
        self.assertLessEqual(slow_clock[0], 1.0)
        # Verify remaining socket timeout shrank on successive reads.
        self.assertGreaterEqual(len(sockets[0].timeouts), 4)
        self.assertAlmostEqual(sockets[0].timeouts[-1], 0.25)

    def test_fetch_sealing_key_trickled_body_stops_at_deadline(self) -> None:
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n"
        body = b"0123456789abcdefghij"
        raw = head + body

        # Valid control: fast body returns exact bytes.
        fast_clock = [0.0]
        fast_cls, _, _ = self._make_fake_conn_cls(
            raw, fast_clock, step=0.01, fast_prefix_len=len(head)
        )
        with (
            patch.object(skc, "_PinnedHTTPSConnection", fast_cls),
            patch.object(skc.time, "monotonic", side_effect=lambda: fast_clock[0]),
        ):
            got = skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)
        self.assertEqual(got.status, 200)
        self.assertEqual(got.body, body)

        # Slow body trickling 0.25s/byte stops at virtual time 1.0s.
        slow_clock = [0.0]
        slow_cls, sockets, _ = self._make_fake_conn_cls(
            raw, slow_clock, step=0.25, fast_prefix_len=len(head)
        )
        with (
            patch.object(skc, "_PinnedHTTPSConnection", slow_cls),
            patch.object(skc.time, "monotonic", side_effect=lambda: slow_clock[0]),
        ):
            with self.assertRaises(TimeoutError):
                skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)
        self.assertLessEqual(slow_clock[0], 1.0)
        self.assertTrue(any(t is not None and t < 0.5 for t in sockets[0].timeouts))

    def test_fetch_sealing_key_connection_close_trickled_body_stops_at_deadline(
        self,
    ) -> None:
        # Connection: close with no Content-Length causes HTTPConnection.getresponse()
        # to set conn.sock = None before body reads begin.
        head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
        body = b"{\"ok\":true,\"data\":\"abcdefghij\"}"
        raw = head + body

        # Valid control: completes when fast.
        fast_clock = [0.0]
        fast_cls, _, fast_conns = self._make_fake_conn_cls(
            raw, fast_clock, step=0.01, fast_prefix_len=len(head)
        )
        with (
            patch.object(skc, "_PinnedHTTPSConnection", fast_cls),
            patch.object(skc.time, "monotonic", side_effect=lambda: fast_clock[0]),
        ):
            got = skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)
        self.assertEqual(got.status, 200)
        self.assertEqual(got.body, body)
        self.assertIsNone(fast_conns[0].sock)

        # Slow body after Connection: close still enforces the 1.0s deadline.
        slow_clock = [0.0]
        slow_cls, sockets, slow_conns = self._make_fake_conn_cls(
            raw, slow_clock, step=0.25, fast_prefix_len=len(head)
        )
        with (
            patch.object(skc, "_PinnedHTTPSConnection", slow_cls),
            patch.object(skc.time, "monotonic", side_effect=lambda: slow_clock[0]),
        ):
            with self.assertRaises(TimeoutError):
                skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)
        self.assertIsNone(slow_conns[0].sock)
        self.assertLessEqual(slow_clock[0], 1.0)
        self.assertAlmostEqual(sockets[0].timeouts[-1], 0.25)

    def test_key_discovery_trickled_head_body_close_and_dns_stop_at_deadline(
        self,
    ) -> None:
        url = "https://www.googleapis.com/service_accounts/v1/jwk/confidentialcomputing"

        # 1. Trickled headers on key discovery stop at 1.0s.
        head_only = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
        c1 = [0.0]
        cls1, _, _ = self._make_fake_conn_cls(head_only, c1, step=0.25)
        with (
            patch.object(skc, "_DeadlineHTTPSConnection", cls1),
            patch.object(skc.time, "monotonic", side_effect=lambda: c1[0]),
        ):
            with self.assertRaises(TimeoutError):
                skc._https_get_no_redirects(url, max_bytes=1024, timeout=1.0)
        self.assertLessEqual(c1[0], 1.0)

        # 2. Connection: close trickled body on key discovery stops at 1.0s.
        close_head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
        close_raw = close_head + b'{"keys":[]}'
        c2 = [0.0]
        cls2, _, conns2 = self._make_fake_conn_cls(
            close_raw, c2, step=0.25, fast_prefix_len=len(close_head)
        )
        with (
            patch.object(skc, "_DeadlineHTTPSConnection", cls2),
            patch.object(skc.time, "monotonic", side_effect=lambda: c2[0]),
        ):
            with self.assertRaises(TimeoutError):
                skc._https_get_no_redirects(url, max_bytes=1024, timeout=1.0)
        self.assertIsNone(conns2[0].sock)
        self.assertLessEqual(c2[0], 1.0)

        # 3. Slow DNS lookup consuming the entire deadline fails before connect.
        c3 = [0.0]

        def slow_resolver(host: str, port: int, deadline: float) -> list[str]:
            del host, port, deadline
            c3[0] += 1.5
            return ["203.0.113.9"]

        with (
            patch.object(
                skc.socket,
                "socket",
                side_effect=AssertionError("connect should not run after DNS deadline"),
            ),
            patch.object(skc.time, "monotonic", side_effect=lambda: c3[0]),
        ):
            with self.assertRaises(TimeoutError):
                skc._https_get_no_redirects(
                    url, max_bytes=1024, timeout=1.0, resolver=slow_resolver
                )

    def _track_resolver_threads(
        self, base: type[threading.Thread] = threading.Thread
    ) -> tuple[list[threading.Thread], Any]:
        self.assertEqual(skc._active_name_lookups, set())
        started: list[threading.Thread] = []

        class _TrackedThread(base):  # type: ignore[valid-type,misc]
            def start(self) -> None:
                started.append(self)
                super().start()

        def _cleanup() -> None:
            for t in started:
                if t.is_alive() or t.ident is not None:
                    t.join(timeout=5.0)
                self.assertFalse(t.is_alive(), "resolver thread did not finish")
            self.assertEqual(skc._active_name_lookups, set())

        self.addCleanup(_cleanup)
        return started, _TrackedThread

    def test_max_outstanding_name_lookups_constant_is_four(self) -> None:
        self.assertEqual(skc.MAX_OUTSTANDING_NAME_LOOKUPS, 4)

    def test_name_lookup_resolves_localhost_in_daemon_thread(self) -> None:
        started, tracked_thread = self._track_resolver_threads()
        deadline = time.monotonic() + 5.0
        with patch.object(skc.threading, "Thread", tracked_thread):
            addresses = skc._resolve_host_with_deadline("localhost", 443, deadline)
        self.assertTrue(addresses)
        self.assertLessEqual(len(addresses), skc.MAX_RESOLVED_ADDRESSES)
        for addr in addresses:
            ipaddress.ip_address(addr)
        self.assertTrue(
            "127.0.0.1" in addresses or "::1" in addresses,
            f"expected loopback address for localhost, got {addresses!r}",
        )
        self.assertEqual(len(started), 1)
        self.assertTrue(started[0].daemon)
        started[0].join(timeout=2.0)
        self.assertFalse(started[0].is_alive())
        self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_blocking_times_out_and_releases_count(self) -> None:
        started, tracked_thread = self._track_resolver_threads()
        entered = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)

        def blocking_getaddrinfo(
            host: str, port: int, family: int, socktype: int
        ) -> list[Any]:
            del host, family, socktype
            entered.set()
            release.wait(timeout=1.5)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", port))]

        start = time.monotonic()
        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(skc.socket, "getaddrinfo", side_effect=blocking_getaddrinfo),
        ):
            with self.assertRaises(TimeoutError):
                skc._resolve_host_with_deadline("example.test", 443, start + 0.15)
        elapsed = time.monotonic() - start
        self.assertGreaterEqual(elapsed, 0.10)
        self.assertLess(elapsed, 0.8)
        self.assertEqual(len(started), 1)
        self.assertTrue(started[0].daemon)
        self.assertTrue(entered.wait(timeout=1.0))
        self.assertTrue(started[0].is_alive())
        self.assertEqual(len(skc._active_name_lookups), 1)

        release.set()
        started[0].join(timeout=2.0)
        self.assertFalse(started[0].is_alive())
        self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_busy_after_four_outstanding_and_recovers_after_release(
        self,
    ) -> None:
        self.assertEqual(skc._active_name_lookups, set())
        real_thread = threading.Thread
        constructed: list[threading.Thread] = []
        started: list[threading.Thread] = []

        class _RecordingThread(real_thread):  # type: ignore[valid-type,misc]
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                constructed.append(self)

            def start(self) -> None:
                started.append(self)
                super().start()

        def _cleanup_threads() -> None:
            for t in started:
                if t.is_alive() or t.ident is not None:
                    t.join(timeout=5.0)
                self.assertFalse(t.is_alive(), "resolver thread did not finish")
            self.assertEqual(skc._active_name_lookups, set())

        self.addCleanup(_cleanup_threads)

        entered_events = [threading.Event() for _ in range(4)]
        release_events = [threading.Event() for _ in range(4)]
        for ev in release_events:
            self.addCleanup(ev.set)
        worker_by_idx: dict[int, threading.Thread] = {}
        worker_lock = threading.Lock()

        wait_calls: list[float | None] = []
        real_state_cls = skc._NameLookupState

        class _RecordingEvent(threading.Event):
            def wait(self, timeout: float | None = None) -> bool:
                wait_calls.append(timeout)
                return super().wait(timeout)

        class _RecordingState(real_state_cls):  # type: ignore[valid-type,misc]
            def __init__(self) -> None:
                super().__init__()
                self.done = _RecordingEvent()

        def blocking_getaddrinfo(
            host: str, port: int, family: int, socktype: int
        ) -> list[Any]:
            del family, socktype
            if host.startswith("slow-"):
                idx = int(host.split("-")[1].split(".")[0])
                with worker_lock:
                    worker_by_idx[idx] = threading.current_thread()
                entered_events[idx].set()
                release_events[idx].wait(timeout=5.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.20", port))]

        setup_outcomes: list[str] = []
        setup_lock = threading.Lock()

        def run_setup_caller(idx: int) -> None:
            try:
                skc._resolve_host_with_deadline(
                    f"slow-{idx}.test", 443, time.monotonic() + 0.08
                )
                outcome = "returned"
            except TimeoutError:
                outcome = "timeout"
            except BaseException as exc:
                outcome = f"{type(exc).__name__}:{exc}"
            with setup_lock:
                setup_outcomes.append(outcome)

        with (
            patch.object(skc.threading, "Thread", _RecordingThread),
            patch.object(skc, "_NameLookupState", _RecordingState),
            patch.object(skc.socket, "getaddrinfo", side_effect=blocking_getaddrinfo),
        ):
            setup_callers = [
                real_thread(target=run_setup_caller, args=(idx,)) for idx in range(4)
            ]
            for c in setup_callers:
                c.start()
            for ev in entered_events:
                self.assertTrue(ev.wait(timeout=2.0))
            for c in setup_callers:
                c.join(timeout=2.0)
                self.assertFalse(c.is_alive())
            self.assertEqual(setup_outcomes, ["timeout", "timeout", "timeout", "timeout"])
            self.assertEqual(len(constructed), 4)
            self.assertEqual(len(started), 4)
            self.assertEqual(len(skc._active_name_lookups), 4)

            waits_before = len(wait_calls)

            # Fifth lookup with a 60-second deadline is refused at once with
            # name_lookup_busy, constructs no thread, and waits on no event.
            t0 = time.monotonic()
            with self.assertRaises(skc.CheckError) as ctx:
                skc._resolve_host_with_deadline("fifth.test", 443, t0 + 60.0)
            elapsed = time.monotonic() - t0
            self.assertEqual(ctx.exception.reason, "name_lookup_busy")
            self.assertLess(elapsed, 1.0)
            self.assertEqual(len(constructed), 4)
            self.assertEqual(len(started), 4)
            self.assertEqual(len(wait_calls), waits_before)

            # GoogleKeys propagates name_lookup_busy without turning it into key_fetch_failed.
            keys = skc.GoogleKeys(timeout=60.0)
            with self.assertRaises(skc.CheckError) as gk_ctx:
                keys.get_key("kid-primary", now=NOW)
            self.assertEqual(gk_ctx.exception.reason, "name_lookup_busy")
            self.assertEqual(len(constructed), 4)
            self.assertEqual(len(wait_calls), waits_before)

            # Release one blocked lookup; once its thread ends, the next call is admitted.
            release_events[0].set()
            worker_by_idx[0].join(timeout=2.0)
            self.assertFalse(worker_by_idx[0].is_alive())
            self.assertEqual(len(skc._active_name_lookups), 3)

            got = skc._resolve_host_with_deadline(
                "recovered.test", 443, time.monotonic() + 2.0
            )
            self.assertEqual(got, ["203.0.113.20"])
            self.assertEqual(len(constructed), 5)
            self.assertEqual(len(started), 5)
            started[-1].join(timeout=2.0)
            self.assertFalse(started[-1].is_alive())
            self.assertEqual(len(skc._active_name_lookups), 3)

            for ev in release_events[1:]:
                ev.set()
            for t in started:
                t.join(timeout=2.0)
                self.assertFalse(t.is_alive())
            self.assertEqual(skc._active_name_lookups, set())

    def _assert_four_block_and_fifth_busy(self) -> None:
        entered = [threading.Event() for _ in range(4)]
        release = threading.Event()
        self.addCleanup(release.set)
        started_workers, tracked_thread = self._track_resolver_threads()
        caller_errors: list[BaseException] = []
        caller_results: list[list[str]] = []
        result_lock = threading.Lock()

        def blocking_lookup(
            host: str, port: int, family: int, socktype: int
        ) -> list[Any]:
            del family, socktype
            idx = int(host.split("-")[1].split(".")[0])
            entered[idx].set()
            release.wait(timeout=5.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.41", port))]

        def run_caller(idx: int) -> None:
            try:
                res = skc._resolve_host_with_deadline(
                    f"cap-{idx}.test", 443, time.monotonic() + 5.0
                )
                with result_lock:
                    caller_results.append(res)
            except BaseException as exc:
                with result_lock:
                    caller_errors.append(exc)

        real_thread = threading.Thread
        callers: list[threading.Thread] = []
        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(skc.socket, "getaddrinfo", side_effect=blocking_lookup),
        ):
            for idx in range(4):
                c = real_thread(target=run_caller, args=(idx,))
                callers.append(c)
                c.start()
            for ev in entered:
                self.assertTrue(ev.wait(timeout=2.0))
            self.assertEqual(len(skc._active_name_lookups), 4)
            with self.assertRaises(skc.CheckError) as ctx:
                skc._resolve_host_with_deadline(
                    "cap-fifth.test", 443, time.monotonic() + 5.0
                )
            self.assertEqual(ctx.exception.reason, "name_lookup_busy")
            release.set()
            for c in callers:
                c.join(timeout=2.0)
                self.assertFalse(c.is_alive())
            for w in started_workers:
                if w.is_alive() or w.ident is not None:
                    w.join(timeout=2.0)
                self.assertFalse(w.is_alive())
        self.assertEqual(caller_errors, [])
        self.assertEqual(len(caller_results), 4)
        self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_interrupt_at_every_caller_line_preserves_capacity(
        self,
    ) -> None:
        target_code = skc._resolve_host_with_deadline.__code__
        candidate_lines = sorted(
            {
                lineno
                for _, lineno in dis.findlinestarts(target_code)
                if lineno is not None
            }
        )
        self.assertTrue(candidate_lines)
        main_thread = threading.current_thread()
        interrupted_lines = 0

        for line_no in candidate_lines:
            started, tracked_thread = self._track_resolver_threads()
            fired = [False]

            def _trace(
                frame: Any,
                event: str,
                arg: Any,
                *,
                _line_no: int = line_no,
                _fired: list[bool] = fired,
            ) -> Any:
                del arg
                if (
                    not _fired[0]
                    and threading.current_thread() is main_thread
                    and frame.f_code is target_code
                    and event == "line"
                    and frame.f_lineno == _line_no
                ):
                    _fired[0] = True
                    raise KeyboardInterrupt(f"interrupt at line {_line_no}")
                return _trace

            old_trace = sys.gettrace()
            raised_interrupt = False
            with (
                patch.object(skc.threading, "Thread", tracked_thread),
                patch.object(
                    skc.socket,
                    "getaddrinfo",
                    return_value=[
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.40", 443))
                    ],
                ),
            ):
                sys.settrace(_trace)
                try:
                    skc._resolve_host_with_deadline(
                        "trace.test", 443, time.monotonic() + 2.0
                    )
                except KeyboardInterrupt:
                    raised_interrupt = True
                finally:
                    sys.settrace(old_trace)

            for t in started:
                if t.is_alive() or t.ident is not None:
                    t.join(timeout=2.0)
                self.assertFalse(t.is_alive())
            self.assertEqual(skc._active_name_lookups, set())
            if fired[0]:
                self.assertTrue(raised_interrupt)
                interrupted_lines += 1
                self._assert_four_block_and_fifth_busy()
            else:
                self.assertFalse(raised_interrupt)

        self.assertGreaterEqual(interrupted_lines, 10)

    def test_name_lookup_interrupt_during_native_start_bounds_active_lookups(
        self,
    ) -> None:
        real_thread = threading.Thread
        start_lines, start_first = inspect.getsourcelines(real_thread.start)
        wait_line = start_first + next(
            i for i, line in enumerate(start_lines) if "self._started.wait()" in line
        )
        main_thread = threading.current_thread()

        for mark_abandoned in (True, False):
            boot_entered = threading.Event()
            boot_release = threading.Event()
            boot_done = threading.Event()
            dns_release = threading.Event()
            self.addCleanup(boot_release.set)
            self.addCleanup(dns_release.set)

            class _DelayedBootstrap(real_thread):  # type: ignore[valid-type,misc]
                def _bootstrap_inner(self) -> None:
                    boot_entered.set()
                    boot_release.wait(timeout=5.0)
                    try:
                        super()._bootstrap_inner()
                    finally:
                        boot_done.set()

            started_delayed, tracked_delayed = self._track_resolver_threads(
                _DelayedBootstrap
            )
            started_more, tracked_more = self._track_resolver_threads(real_thread)

            in_lookup_lock = threading.Lock()
            in_lookup_count = [0]
            max_in_lookup = [0]
            entered_hosts: list[str] = []
            entered_by_host: dict[str, threading.Event] = {
                "interrupted.test": threading.Event(),
                **{f"extra-{i}.test": threading.Event() for i in range(5)},
            }

            def blocking_lookup(
                host: str, port: int, family: int, socktype: int
            ) -> list[Any]:
                del family, socktype
                with in_lookup_lock:
                    in_lookup_count[0] += 1
                    if in_lookup_count[0] > max_in_lookup[0]:
                        max_in_lookup[0] = in_lookup_count[0]
                    entered_hosts.append(host)
                ev = entered_by_host.get(host)
                if ev is not None:
                    ev.set()
                try:
                    dns_release.wait(timeout=5.0)
                    return [
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.50", port))
                    ]
                finally:
                    with in_lookup_lock:
                        in_lookup_count[0] -= 1

            real_state_cls = skc._NameLookupState

            class _NonAbandoningState(real_state_cls):  # type: ignore[valid-type,misc]
                abandoned = property(lambda self: False, lambda self, value: None)

            state_cls = real_state_cls if mark_abandoned else _NonAbandoningState
            signaled = [False]

            def _interrupt_start(frame: Any, event: str, arg: Any) -> Any:
                del arg
                if (
                    not signaled[0]
                    and threading.current_thread() is main_thread
                    and frame.f_code is real_thread.start.__code__
                    and event == "line"
                    and frame.f_lineno == wait_line
                ):
                    signaled[0] = True
                    if not boot_entered.wait(timeout=2.0):
                        raise AssertionError("native thread did not reach bootstrap")
                    signal.raise_signal(signal.SIGINT)
                return _interrupt_start

            with (
                patch.object(skc.socket, "getaddrinfo", side_effect=blocking_lookup),
                patch.object(skc, "_NameLookupState", state_cls),
            ):
                old_trace = sys.gettrace()
                with patch.object(skc.threading, "Thread", tracked_delayed):
                    sys.settrace(_interrupt_start)
                    try:
                        with self.assertRaises(KeyboardInterrupt):
                            skc._resolve_host_with_deadline(
                                "interrupted.test", 443, time.monotonic() + 2.0
                            )
                    finally:
                        sys.settrace(old_trace)
                self.assertTrue(signaled[0])
                self.assertEqual(len(started_delayed), 1)
                self.assertEqual(skc._active_name_lookups, set())

                boot_release.set()
                if mark_abandoned:
                    self.assertTrue(boot_done.wait(timeout=2.0))
                    started_delayed[0].join(timeout=2.0)
                    self.assertFalse(started_delayed[0].is_alive())
                    self.assertNotIn("interrupted.test", entered_hosts)
                    self.assertEqual(in_lookup_count[0], 0)
                    self.assertEqual(len(skc._active_name_lookups), 0)
                else:
                    self.assertTrue(entered_by_host["interrupted.test"].wait(timeout=2.0))
                    self.assertEqual(in_lookup_count[0], 1)
                    self.assertEqual(len(skc._active_name_lookups), 1)

                # Make five more calls; active lookups inside getaddrinfo never
                # exceed 4 and always equal len(_active_name_lookups).
                callers: list[threading.Thread] = []
                busy_count = [0]
                caller_lock = threading.Lock()
                expected_admitted = 4 if mark_abandoned else 3

                def run_extra(idx: int) -> None:
                    try:
                        skc._resolve_host_with_deadline(
                            f"extra-{idx}.test", 443, time.monotonic() + 5.0
                        )
                    except skc.CheckError as exc:
                        if exc.reason == "name_lookup_busy":
                            with caller_lock:
                                busy_count[0] += 1
                        else:
                            raise

                with patch.object(skc.threading, "Thread", tracked_more):
                    for idx in range(expected_admitted):
                        c = real_thread(target=run_extra, args=(idx,))
                        callers.append(c)
                        c.start()
                        self.assertTrue(
                            entered_by_host[f"extra-{idx}.test"].wait(timeout=2.0)
                        )
                        with in_lookup_lock:
                            active_now = in_lookup_count[0]
                        self.assertLessEqual(active_now, 4)
                        self.assertEqual(active_now, len(skc._active_name_lookups))

                    for idx in range(expected_admitted, 5):
                        with self.assertRaises(skc.CheckError) as ctx:
                            skc._resolve_host_with_deadline(
                                f"extra-{idx}.test", 443, time.monotonic() + 5.0
                            )
                        self.assertEqual(ctx.exception.reason, "name_lookup_busy")
                        with in_lookup_lock:
                            active_now = in_lookup_count[0]
                        self.assertEqual(active_now, 4)
                        self.assertEqual(len(skc._active_name_lookups), 4)

                    self.assertEqual(max_in_lookup[0], 4)
                    self.assertEqual(busy_count[0], 0)
                    dns_release.set()
                    for c in callers:
                        c.join(timeout=2.0)
                        self.assertFalse(c.is_alive())
                    if not mark_abandoned:
                        self.assertTrue(boot_done.wait(timeout=2.0))
                        started_delayed[0].join(timeout=2.0)
                        self.assertFalse(started_delayed[0].is_alive())
                    for t in started_more:
                        if t.is_alive() or t.ident is not None:
                            t.join(timeout=2.0)
                        self.assertFalse(t.is_alive())
                self.assertEqual(in_lookup_count[0], 0)
                self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_twenty_concurrent_callers_with_four_blocked(self) -> None:
        started, tracked_thread = self._track_resolver_threads()
        gate = threading.Event()
        self.addCleanup(gate.set)
        barrier = threading.Barrier(21)
        results: list[str] = []
        result_lock = threading.Lock()
        in_lookup_lock = threading.Lock()
        in_lookup_count = [0]
        max_in_lookup = [0]

        def blocking_lookup(
            host: str, port: int, family: int, socktype: int
        ) -> list[Any]:
            del host, family, socktype
            with in_lookup_lock:
                in_lookup_count[0] += 1
                if in_lookup_count[0] > max_in_lookup[0]:
                    max_in_lookup[0] = in_lookup_count[0]
            try:
                gate.wait(timeout=5.0)
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.55", port))
                ]
            finally:
                with in_lookup_lock:
                    in_lookup_count[0] -= 1

        def caller(idx: int) -> None:
            barrier.wait(timeout=5.0)
            try:
                skc._resolve_host_with_deadline(
                    f"burst-{idx}.test", 443, time.monotonic() + 0.25
                )
                outcome = "returned"
            except skc.CheckError as exc:
                outcome = exc.reason
            except TimeoutError:
                outcome = "timeout"
            with result_lock:
                results.append(outcome)

        real_thread = threading.Thread
        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(skc.socket, "getaddrinfo", side_effect=blocking_lookup),
        ):
            callers = [real_thread(target=caller, args=(i,)) for i in range(20)]
            for c in callers:
                c.start()
            barrier.wait(timeout=5.0)
            for c in callers:
                c.join(timeout=5.0)
                self.assertFalse(c.is_alive())
            self.assertEqual(results.count("timeout"), 4)
            self.assertEqual(results.count("name_lookup_busy"), 16)
            self.assertEqual(max_in_lookup[0], 4)
            self.assertEqual(in_lookup_count[0], 4)
            self.assertEqual(len(skc._active_name_lookups), 4)
            gate.set()
            for t in started:
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())
        self.assertEqual(in_lookup_count[0], 0)
        self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_two_callers_past_shortcut_with_three_running(self) -> None:
        real_thread = threading.Thread
        entered_base = [threading.Event() for _ in range(3)]
        fourth_entered = threading.Event()
        release_lookups = threading.Event()
        both_past_shortcut = threading.Event()
        release_race_workers = threading.Event()
        self.addCleanup(release_lookups.set)
        self.addCleanup(release_race_workers.set)

        race_lock = threading.Lock()
        race_ready = [0]
        lookup_lock = threading.Lock()
        lookup_calls = [0]

        class _GatedRaceThread(real_thread):  # type: ignore[valid-type,misc]
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                t_args = kwargs.get("args", ())
                self._is_race = bool(t_args) and str(t_args[0]).startswith("race-")

            def run(self) -> None:
                if self._is_race:
                    with race_lock:
                        race_ready[0] += 1
                        if race_ready[0] == 2:
                            both_past_shortcut.set()
                    release_race_workers.wait(timeout=5.0)
                super().run()

        started, tracked_thread = self._track_resolver_threads(_GatedRaceThread)

        def blocking_lookup(
            host: str, port: int, family: int, socktype: int
        ) -> list[Any]:
            del family, socktype
            with lookup_lock:
                lookup_calls[0] += 1
            if host.startswith("base-"):
                idx = int(host.split("-")[1].split(".")[0])
                entered_base[idx].set()
            elif host.startswith("race-"):
                fourth_entered.set()
            release_lookups.wait(timeout=5.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.60", port))]

        race_outcomes: dict[str, Any] = {}
        race_outcome_lock = threading.Lock()

        def run_base(idx: int) -> None:
            skc._resolve_host_with_deadline(
                f"base-{idx}.test", 443, time.monotonic() + 5.0
            )

        def run_race(name: str) -> None:
            try:
                res = skc._resolve_host_with_deadline(name, 443, time.monotonic() + 5.0)
                outcome: Any = ("ok", res)
            except skc.CheckError as exc:
                outcome = ("check_error", exc.reason)
            with race_outcome_lock:
                race_outcomes[name] = outcome

        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(skc.socket, "getaddrinfo", side_effect=blocking_lookup),
        ):
            base_callers = [real_thread(target=run_base, args=(i,)) for i in range(3)]
            for c in base_callers:
                c.start()
            for ev in entered_base:
                self.assertTrue(ev.wait(timeout=2.0))
            self.assertEqual(len(skc._active_name_lookups), 3)

            race_callers = [
                real_thread(target=run_race, args=("race-a.test",)),
                real_thread(target=run_race, args=("race-b.test",)),
            ]
            for c in race_callers:
                c.start()
            self.assertTrue(both_past_shortcut.wait(timeout=2.0))
            self.assertEqual(len(started), 5)

            release_race_workers.set()
            self.assertTrue(fourth_entered.wait(timeout=2.0))
            # Wait for the busy caller to return while lookups remain blocked.
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with race_outcome_lock:
                    if race_outcomes:
                        break
                time.sleep(0.005)
            with race_outcome_lock:
                self.assertEqual(len(race_outcomes), 1)
                self.assertEqual(
                    list(race_outcomes.values()), [("check_error", "name_lookup_busy")]
                )
            self.assertEqual(len(skc._active_name_lookups), 4)
            self.assertEqual(lookup_calls[0], 4)

            release_lookups.set()
            for c in base_callers + race_callers:
                c.join(timeout=2.0)
                self.assertFalse(c.is_alive())
            for t in started:
                t.join(timeout=2.0)
                self.assertFalse(t.is_alive())

        self.assertEqual(lookup_calls[0], 4)
        self.assertEqual(
            sorted(race_outcomes.values()),
            [("check_error", "name_lookup_busy"), ("ok", ["203.0.113.60"])],
        )
        self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_thread_start_runtime_error_and_keyboard_interrupt(
        self,
    ) -> None:
        real_thread = threading.Thread
        created: list[threading.Thread] = []

        class _FailingStartThread(real_thread):  # type: ignore[valid-type,misc]
            error_to_raise: BaseException = RuntimeError("can't start new thread")

            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                created.append(self)

            def start(self) -> None:
                raise self.error_to_raise

        self.assertEqual(skc._active_name_lookups, set())

        # 1. RuntimeError from Thread.start becomes OSError (preserving cause)
        #    and key_fetch_failed through GoogleKeys.
        _FailingStartThread.error_to_raise = RuntimeError("can't start new thread")
        with patch.object(skc.threading, "Thread", _FailingStartThread):
            with self.assertRaises(OSError) as os_ctx:
                skc._resolve_host_with_deadline(
                    "start-fail.test", 443, time.monotonic() + 2.0
                )
            self.assertIsInstance(os_ctx.exception.__cause__, RuntimeError)
            self.assertEqual(skc._active_name_lookups, set())

            keys = skc.GoogleKeys(timeout=1.0)
            with self.assertRaises(skc.CheckError) as gk_ctx:
                keys.get_key("kid-primary", now=NOW)
            self.assertEqual(gk_ctx.exception.reason, "key_fetch_failed")
            self.assertEqual(skc._active_name_lookups, set())

        # 2. KeyboardInterrupt from Thread.start comes out unchanged.
        _FailingStartThread.error_to_raise = KeyboardInterrupt("stop")
        with patch.object(skc.threading, "Thread", _FailingStartThread):
            with self.assertRaises(KeyboardInterrupt):
                skc._resolve_host_with_deadline(
                    "start-int.test", 443, time.monotonic() + 2.0
                )
            self.assertEqual(skc._active_name_lookups, set())

            keys = skc.GoogleKeys(timeout=1.0)
            with self.assertRaises(KeyboardInterrupt):
                keys.get_key("kid-primary", now=NOW)
            self.assertEqual(skc._active_name_lookups, set())

        # 3. SystemExit from Thread.start comes out unchanged.
        _FailingStartThread.error_to_raise = SystemExit(2)
        with patch.object(skc.threading, "Thread", _FailingStartThread):
            with self.assertRaises(SystemExit):
                skc._resolve_host_with_deadline(
                    "start-exit.test", 443, time.monotonic() + 2.0
                )
            self.assertEqual(skc._active_name_lookups, set())

        self.assertTrue(created)
        for t in created:
            self.assertFalse(t.is_alive())
        self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_result_observed_after_deadline_is_refused(self) -> None:
        started, tracked_thread = self._track_resolver_threads()
        real_state_cls = skc._NameLookupState

        for advance_to, expect_timeout in ((0.5, False), (2.0, True)):
            clock = [0.0]
            wait_entered = threading.Event()
            self.addCleanup(wait_entered.set)

            class _ClockAdvancingEvent(threading.Event):
                def wait(self, timeout: float | None = None) -> bool:
                    wait_entered.set()
                    return super().wait(timeout)

                def set(self) -> None:
                    clock[0] = advance_to
                    super().set()

            class _ClockAdvancingState(real_state_cls):  # type: ignore[valid-type,misc]
                def __init__(self) -> None:
                    super().__init__()
                    self.done = _ClockAdvancingEvent()

            def gated_getaddrinfo(
                host: str, port: int, family: int, socktype: int
            ) -> list[Any]:
                del host, family, socktype
                wait_entered.wait(timeout=2.0)
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.70", port))
                ]

            with (
                patch.object(skc.threading, "Thread", tracked_thread),
                patch.object(skc, "_NameLookupState", _ClockAdvancingState),
                patch.object(skc.socket, "getaddrinfo", side_effect=gated_getaddrinfo),
                patch.object(skc.time, "monotonic", side_effect=lambda: clock[0]),
            ):
                if expect_timeout:
                    with self.assertRaises(TimeoutError):
                        skc._resolve_host_with_deadline("late.test", 443, 1.0)
                else:
                    got = skc._resolve_host_with_deadline("ontime.test", 443, 1.0)
                    self.assertEqual(got, ["203.0.113.70"])
            started[-1].join(timeout=2.0)
            self.assertFalse(started[-1].is_alive())
            self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_abandoned_result_cannot_reach_later_call(self) -> None:
        started, tracked_thread = self._track_resolver_threads()
        old_entered = threading.Event()
        old_release = threading.Event()
        self.addCleanup(old_release.set)

        def fake_getaddrinfo(
            host: str, port: int, family: int, socktype: int
        ) -> list[Any]:
            del family, socktype
            if host == "old.test":
                old_entered.set()
                old_release.wait(timeout=5.0)
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.71", port))
                ]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.72", port))]

        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(skc.socket, "getaddrinfo", side_effect=fake_getaddrinfo),
        ):
            with self.assertRaises(TimeoutError):
                skc._resolve_host_with_deadline(
                    "old.test", 443, time.monotonic() + 0.08
                )
            self.assertTrue(old_entered.wait(timeout=2.0))
            self.assertEqual(len(skc._active_name_lookups), 1)

            self.assertEqual(
                skc._resolve_host_with_deadline(
                    "new.test", 443, time.monotonic() + 2.0
                ),
                ["203.0.113.72"],
            )
            old_release.set()
            for t in started:
                t.join(timeout=2.0)
                self.assertFalse(t.is_alive())
            self.assertEqual(skc._active_name_lookups, set())

            self.assertEqual(
                skc._resolve_host_with_deadline(
                    "next.test", 443, time.monotonic() + 2.0
                ),
                ["203.0.113.72"],
            )
            started[-1].join(timeout=2.0)
            self.assertFalse(started[-1].is_alive())
            self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_keyboard_interrupt_propagates_and_thread_ends_on_release(
        self,
    ) -> None:
        started, tracked_thread = self._track_resolver_threads()
        entered = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)

        def blocking_getaddrinfo(
            host: str, port: int, family: int, socktype: int
        ) -> list[Any]:
            del host, family, socktype
            entered.set()
            release.wait(timeout=5.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.30", port))]

        real_state_cls = skc._NameLookupState

        class _InterruptingEvent(threading.Event):
            def wait(self, timeout: float | None = None) -> bool:
                del timeout
                entered.wait(timeout=1.0)
                raise KeyboardInterrupt("simulated interrupt during wait")

        class _InterruptingState(real_state_cls):  # type: ignore[valid-type,misc]
            def __init__(self) -> None:
                super().__init__()
                self.done = _InterruptingEvent()

        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(skc, "_NameLookupState", _InterruptingState),
            patch.object(skc.socket, "getaddrinfo", side_effect=blocking_getaddrinfo),
        ):
            with self.assertRaises(KeyboardInterrupt):
                skc._resolve_host_with_deadline(
                    "interrupt.test", 443, time.monotonic() + 2.0
                )

        self.assertEqual(len(started), 1)
        self.assertTrue(started[0].daemon)
        self.assertTrue(entered.is_set())
        self.assertTrue(started[0].is_alive())
        self.assertEqual(len(skc._active_name_lookups), 1)

        release.set()
        started[0].join(timeout=2.0)
        self.assertFalse(started[0].is_alive())
        self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_gaierror_and_result_validation(self) -> None:
        started, tracked_thread = self._track_resolver_threads()

        # 1. socket.gaierror becomes OSError directly and key_fetch_failed via GoogleKeys.
        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(
                skc.socket,
                "getaddrinfo",
                side_effect=socket.gaierror(socket.EAI_NONAME, "name not known"),
            ),
        ):
            with self.assertRaises(socket.gaierror):
                skc._resolve_host_with_deadline(
                    "missing.test", 443, time.monotonic() + 2.0
                )
            keys = skc.GoogleKeys(timeout=2.0)
            with self.assertRaises(skc.CheckError) as ctx:
                keys.get_key("kid-primary", now=NOW)
            self.assertEqual(ctx.exception.reason, "key_fetch_failed")

        # 2. More than 16 valid IP entries are capped at 16.
        many_infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"203.0.113.{i}", 443))
            for i in range(1, 21)
        ]
        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(skc.socket, "getaddrinfo", return_value=many_infos),
        ):
            got = skc._resolve_host_with_deadline(
                "many.test", 443, time.monotonic() + 2.0
            )
        self.assertEqual(len(got), skc.MAX_RESOLVED_ADDRESSES)
        self.assertEqual(got[0], "203.0.113.1")
        self.assertEqual(got[-1], "203.0.113.16")

        # 3. Non-IP entry is refused with OSError.
        bad_infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 443)),
        ]
        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(skc.socket, "getaddrinfo", return_value=bad_infos),
        ):
            with self.assertRaises(OSError):
                skc._resolve_host_with_deadline(
                    "bad-ip.test", 443, time.monotonic() + 2.0
                )

        # 4. Empty result is refused with OSError.
        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(skc.socket, "getaddrinfo", return_value=[]),
        ):
            with self.assertRaises(OSError):
                skc._resolve_host_with_deadline(
                    "empty.test", 443, time.monotonic() + 2.0
                )

        for t in started:
            t.join(timeout=2.0)
            self.assertFalse(t.is_alive())
        self.assertEqual(skc._active_name_lookups, set())

    def test_name_lookup_ip_literal_starts_no_thread(self) -> None:
        started, tracked_thread = self._track_resolver_threads()
        with (
            patch.object(skc.threading, "Thread", tracked_thread),
            patch.object(
                skc.socket,
                "getaddrinfo",
                side_effect=AssertionError("getaddrinfo must not run for IP literal"),
            ),
        ):
            self.assertEqual(
                skc._resolve_host_with_deadline(
                    "203.0.113.7", 443, time.monotonic() + 2.0
                ),
                ["203.0.113.7"],
            )
            self.assertEqual(
                skc._resolve_host_with_deadline(
                    "2001:0db8::1", 443, time.monotonic() + 2.0
                ),
                ["2001:db8::1"],
            )
        self.assertEqual(started, [])
        self.assertEqual(skc._active_name_lookups, set())

    def test_pinned_fetch_does_not_run_name_lookup(self) -> None:
        clock_box = [0.0]
        events: list[tuple[str, Any]] = []

        class FakeSock:
            closed = False

            def settimeout(self, value: float | None) -> None:
                events.append(("timeout", value))

            def connect(self, addr: Any) -> None:
                events.append(("connect", addr))
                clock_box[0] += 0.2

            def close(self) -> None:
                self.closed = True

        raw = FakeSock()
        tls = FakeSock()
        context = ssl.create_default_context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

        def fake_wrap(sock: Any, **kwargs: Any) -> Any:
            events.append(("tls", kwargs["server_hostname"]))
            self.assertIs(sock, raw)
            clock_box[0] += 0.2
            return tls

        with (
            patch.object(
                skc,
                "_resolve_host_with_deadline",
                side_effect=AssertionError("name lookup must not run for numeric IP"),
            ),
            patch.object(skc.time, "monotonic", side_effect=lambda: clock_box[0]),
            patch.object(
                skc.socket,
                "getaddrinfo",
                return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.1", 443))
                ],
            ) as dns_mock,
            patch.object(skc.socket, "socket", return_value=raw),
            patch.object(skc.ssl, "create_default_context", return_value=context),
            patch.object(context, "wrap_socket", side_effect=fake_wrap),
        ):
            conn = skc._PinnedHTTPSConnection("203.0.113.1", "example.test", timeout=1.0)
            conn.connect()
            conn.close()

        self.assertEqual(dns_mock.call_args.args[:2], ("203.0.113.1", 443))
        self.assertEqual(dns_mock.call_args.kwargs["flags"], socket.AI_NUMERICHOST)
        self.assertIn(("connect", ("203.0.113.1", 443)), events)
        self.assertIn(("tls", "example.test"), events)
        self.assertTrue(tls.closed)

    def test_deadline_connection_uses_resolver_function_and_connect_tls_send_budget(
        self,
    ) -> None:
        # Control: resolver returns an IP, connect + TLS use original hostname for SNI.
        clock_ok = [0.0]
        seen_sni: list[str] = []

        class OkSock:
            closed = False

            def settimeout(self, value: float | None) -> None:
                del value

            def connect(self, addr: Any) -> None:
                self.addr = addr
                clock_ok[0] += 0.1

            def close(self) -> None:
                self.closed = True

        raw_ok = OkSock()
        tls_ok = OkSock()

        def ok_wrap(sock: Any, **kwargs: Any) -> Any:
            self.assertIs(sock, raw_ok)
            seen_sni.append(kwargs["server_hostname"])
            clock_ok[0] += 0.1
            return tls_ok

        ctx_ok = types.SimpleNamespace(
            wrap_socket=ok_wrap,
            verify_mode=ssl.CERT_REQUIRED,
            check_hostname=True,
            post_handshake_auth=True,
        )
        with (
            patch.object(
                skc,
                "_resolve_host_with_deadline",
                side_effect=AssertionError("custom resolver should replace default lookup"),
            ),
            patch.object(skc.time, "monotonic", side_effect=lambda: clock_ok[0]),
            patch.object(skc.socket, "socket", return_value=raw_ok),
        ):
            conn = skc._DeadlineHTTPSConnection(
                "www.googleapis.com",
                context=ctx_ok,  # type: ignore[arg-type]
                deadline=1.0,
                timeout=1.0,
                resolver=lambda h, p, d: ["203.0.113.9"],
            )
            conn.connect()
            conn.close()
        self.assertEqual(raw_ok.addr, ("203.0.113.9", 443))
        self.assertEqual(seen_sni, ["www.googleapis.com"])
        self.assertTrue(tls_ok.closed)

        # Late completion during connect, TLS handshake, or send is refused and closes socket.
        for phase in ("connect", "tls", "send"):
            clock_box = [0.0]

            class PhaseSock:
                closed = False

                def settimeout(self, value: float | None) -> None:
                    self.timeout = value

                def connect(self, addr: Any) -> None:
                    del addr
                    clock_box[0] = 1.2 if phase == "connect" else 0.3

                def close(self) -> None:
                    self.closed = True

                def send(self, data: Any) -> int:
                    clock_box[0] = 1.2
                    return len(data)

            raw = PhaseSock()
            tls = PhaseSock()

            def wrap_phase(sock: Any, **kwargs: Any) -> Any:
                del sock, kwargs
                clock_box[0] = 1.2 if phase == "tls" else 0.6
                return tls

            ctx_phase = types.SimpleNamespace(
                wrap_socket=wrap_phase,
                verify_mode=ssl.CERT_REQUIRED,
                check_hostname=True,
                post_handshake_auth=True,
            )
            with (
                patch.object(skc.time, "monotonic", side_effect=lambda: clock_box[0]),
                patch.object(skc.socket, "socket", return_value=raw),
            ):
                conn = skc._DeadlineHTTPSConnection(
                    "example.test",
                    context=ctx_phase,  # type: ignore[arg-type]
                    deadline=1.0,
                    timeout=1.0,
                    resolver=lambda h, p, d: ["203.0.113.1"],
                )
                with self.subTest(phase=phase), self.assertRaises(TimeoutError):
                    conn.connect()
                    assert conn.sock is not None
                    conn.sock.sendall(b"hello")
                conn.close()
            self.assertTrue(raw.closed if phase == "connect" else tls.closed)

    def test_raw_read_after_deadline_is_refused_for_raw_and_buffered_streams(
        self,
    ) -> None:
        for buffered in (False, True):
            # Fast control: read starts at 0.0 and finishes at 0.5 <= 1.0.
            fast_clock = [0.0]

            class FastRaw(io.RawIOBase):
                def readable(self) -> bool:
                    return True

                def readinto(self, target: Any) -> int:
                    fast_clock[0] = 0.5
                    target[0] = 65
                    return 1

            fast_underlying: Any = FastRaw()
            if buffered:
                fast_underlying = io.BufferedReader(fast_underlying)
            fast_sock = types.SimpleNamespace(settimeout=lambda value: None)
            fast_stream = skc._DeadlineRawIO(fast_underlying, fast_sock, 1.0)
            fast_buf = bytearray(16)
            with patch.object(skc.time, "monotonic", side_effect=lambda: fast_clock[0]):
                with self.subTest(buffered=buffered, case="fast_control"):
                    n = fast_stream.readinto(fast_buf)
                    self.assertEqual(n, 1)
                    self.assertEqual(bytes(fast_buf[:1]), b"A")
            fast_stream.close()

            # Late read: starts inside deadline (0.0), returns data after deadline (1.25).
            late_clock = [0.0]

            class LateRaw(io.RawIOBase):
                def readable(self) -> bool:
                    return True

                def readinto(self, target: Any) -> int:
                    late_clock[0] = 1.25
                    target[0] = 65
                    return 1

            late_underlying: Any = LateRaw()
            if buffered:
                late_underlying = io.BufferedReader(late_underlying)
            late_sock = types.SimpleNamespace(settimeout=lambda value: None)
            late_stream = skc._DeadlineRawIO(late_underlying, late_sock, 1.0)
            with patch.object(skc.time, "monotonic", side_effect=lambda: late_clock[0]):
                with self.subTest(buffered=buffered, case="late_read"):
                    with self.assertRaises(TimeoutError):
                        late_stream.readinto(bytearray(16))
            late_stream.close()

    def test_buffered_non_200_head_completing_after_deadline_is_refused(self) -> None:
        raw = (
            b"HTTP/1.1 503 Unavailable\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        original_parse = skc.http.client.parse_headers
        url = "https://www.googleapis.com/service_accounts/v1/jwk/confidentialcomputing"

        # Fast control: buffered 503 completes inside deadline.
        fast_clock = [0.0]
        fast_cls, _, _ = self._make_fake_conn_cls(
            raw, fast_clock, step=0.0, fast_prefix_len=len(raw)
        )

        def fast_parse(*args: Any, **kwargs: Any) -> Any:
            result = original_parse(*args, **kwargs)
            fast_clock[0] = 0.5
            return result

        with (
            patch.object(skc, "_PinnedHTTPSConnection", fast_cls),
            patch.object(skc.time, "monotonic", side_effect=lambda: fast_clock[0]),
            patch.object(skc.http.client, "parse_headers", side_effect=fast_parse),
        ):
            got = skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)
        self.assertEqual(got.status, 503)

        # Late completion: buffered 503 finishes parsing at 1.25 > 1.0 -> TimeoutError.
        late_clock = [0.0]
        late_cls, _, _ = self._make_fake_conn_cls(
            raw, late_clock, step=0.0, fast_prefix_len=len(raw)
        )

        def late_parse(*args: Any, **kwargs: Any) -> Any:
            result = original_parse(*args, **kwargs)
            late_clock[0] = 1.25
            return result

        with (
            patch.object(skc, "_PinnedHTTPSConnection", late_cls),
            patch.object(skc.time, "monotonic", side_effect=lambda: late_clock[0]),
            patch.object(skc.http.client, "parse_headers", side_effect=late_parse),
        ):
            with self.assertRaises(TimeoutError):
                skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)

        # Same for discovery path: late buffered 503 raises TimeoutError, not key_fetch_failed.
        late_disc_clock = [0.0]
        late_disc_cls, _, _ = self._make_fake_conn_cls(
            raw, late_disc_clock, step=0.0, fast_prefix_len=len(raw)
        )

        def late_disc_parse(*args: Any, **kwargs: Any) -> Any:
            result = original_parse(*args, **kwargs)
            late_disc_clock[0] = 1.25
            return result

        with (
            patch.object(skc, "_DeadlineHTTPSConnection", late_disc_cls),
            patch.object(skc.time, "monotonic", side_effect=lambda: late_disc_clock[0]),
            patch.object(skc.http.client, "parse_headers", side_effect=late_disc_parse),
        ):
            with self.assertRaises(TimeoutError):
                skc._https_get_no_redirects(url, max_bytes=1024, timeout=1.0)

    def test_body_with_late_final_eof_read_is_refused(self) -> None:
        # 1. Buffered EOF where resp.read returns b"" directly without touching raw stream.
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"
        body = b"abcd"
        raw = head + body
        url = "https://www.googleapis.com/service_accounts/v1/jwk/confidentialcomputing"

        def make_eof_conn_cls(clock_box: list[float], eof_time: float) -> type[Any]:
            base_cls, _, _ = self._make_fake_conn_cls(
                raw, clock_box, step=0.0, fast_prefix_len=len(raw)
            )

            class _EOFConn(base_cls):  # type: ignore[valid-type,misc]
                def getresponse(self) -> http.client.HTTPResponse:
                    resp = super().getresponse()
                    orig_read = resp.read

                    def tracked_read(amt: int | None = None) -> bytes:
                        chunk = orig_read(amt)
                        if not chunk:
                            clock_box[0] = eof_time
                        else:
                            clock_box[0] = 0.5
                        return chunk

                    resp.read = tracked_read  # type: ignore[method-assign]
                    return resp

            return _EOFConn

        # Fast control: final EOF finishes at 0.6 <= 1.0.
        fast_clock = [0.0]
        with (
            patch.object(
                skc, "_PinnedHTTPSConnection", make_eof_conn_cls(fast_clock, 0.6)
            ),
            patch.object(skc.time, "monotonic", side_effect=lambda: fast_clock[0]),
        ):
            got = skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)
        self.assertEqual(got.status, 200)
        self.assertEqual(got.body, body)

        # Late final EOF on fetch_sealing_key (1.25 > 1.0) -> TimeoutError.
        late_clock = [0.0]
        with (
            patch.object(
                skc, "_PinnedHTTPSConnection", make_eof_conn_cls(late_clock, 1.25)
            ),
            patch.object(skc.time, "monotonic", side_effect=lambda: late_clock[0]),
        ):
            with self.assertRaises(TimeoutError):
                skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)

        # Late final EOF on _https_get_no_redirects (1.25 > 1.0) -> TimeoutError.
        late_disc_clock = [0.0]
        with (
            patch.object(
                skc,
                "_DeadlineHTTPSConnection",
                make_eof_conn_cls(late_disc_clock, 1.25),
            ),
            patch.object(skc.time, "monotonic", side_effect=lambda: late_disc_clock[0]),
        ):
            with self.assertRaises(TimeoutError):
                skc._https_get_no_redirects(url, max_bytes=1024, timeout=1.0)

        # 2. Connection: close response whose raw EOF read completes after deadline.
        close_head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
        close_raw = close_head + body

        for eof_time, expect_timeout in ((0.6, False), (1.25, True)):
            c_box = [0.0]

            class LateEOFRaw(io.RawIOBase):
                def __init__(self) -> None:
                    self._buf = bytearray(close_raw)

                def readable(self) -> bool:
                    return True

                def readinto(self, target: Any) -> int:
                    if not self._buf:
                        c_box[0] = eof_time
                        return 0
                    take = min(len(target), len(self._buf))
                    target[:take] = self._buf[:take]
                    del self._buf[:take]
                    c_box[0] = 0.5
                    return take

            class LateEOFSock:
                def settimeout(self, value: float | None) -> None:
                    del value

                def send(self, data: Any) -> int:
                    return len(data)

                def makefile(self, *args: Any, **kwargs: Any) -> Any:
                    del args, kwargs
                    return LateEOFRaw()

                def close(self) -> None:
                    pass

            class LateEOFConn(http.client.HTTPConnection):
                def __init__(self, *args: Any, **kwargs: Any) -> None:
                    timeout = kwargs.get("timeout", skc.HTTP_TIMEOUT_SECONDS)
                    self._deadline = kwargs.get("deadline", c_box[0] + timeout)
                    super().__init__("example.test", port=443, timeout=timeout)

                def connect(self) -> None:
                    self.sock = skc._DeadlineSocket(LateEOFSock(), self._deadline)

            with (
                patch.object(skc, "_PinnedHTTPSConnection", LateEOFConn),
                patch.object(skc.time, "monotonic", side_effect=lambda: c_box[0]),
                self.subTest(eof_time=eof_time),
            ):
                if expect_timeout:
                    with self.assertRaises(TimeoutError):
                        skc.fetch_sealing_key("203.0.113.1", "example.test", timeout=1.0)
                else:
                    got_close = skc.fetch_sealing_key(
                        "203.0.113.1", "example.test", timeout=1.0
                    )
                    self.assertEqual(got_close.body, body)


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
        clock: Callable[[], int] | None = FIXED_CLOCK,
        custody_list: bytes | None = None,
        integrated_time: int | None = None,
        keys: skc.KeySource | None = None,
    ) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        cl_bytes = self.custody_list if custody_list is None else custody_list
        cl_time = self.integrated_time if integrated_time is None else integrated_time

        def verify_list_fn(list_path: Path, bundle_path: Path) -> tuple[bytes, int]:
            del list_path, bundle_path
            return cl_bytes, cl_time

        kwargs: dict[str, Any] = {
            "verify_list_fn": verify_list_fn,
            "keys": self.keys if keys is None else keys,
            "fetcher": fetcher,
            "policy": skc.PRODUCTION_POLICY,
        }
        if clock is not None:
            kwargs["clock"] = clock
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = skc.main(argv, **kwargs)
        return code, out.getvalue(), err.getvalue()

    def test_monitor_only_two_custody_headers(self) -> None:
        self.assertEqual(skc.CUSTODY_HEADERS, {
            "X-TR-Sealing-Key-State": "custody_state",
            "X-TR-Sealing-Key-Error": "custody_error",
        })
        report = skc.monitor_instances(
            host="example.test", ips=["203.0.113.1"],
            custody_list=self.custody_list,
            custody_list_integrated_time=self.integrated_time,
            keys=self.keys, clock=FIXED_CLOCK,
            fetcher=lambda ip, host: skc.FetchResponse(503, headers={
                "X-TR-Sealing-Key-State": "no_list",
                "X-TR-Sealing-Key-Error": "mint_peer",
                "X-TR-Sealing-Key-List": "fetch_failed",
                "X-TR-Sealing-Key-List-Refusal": "malformed",
            }),
        )
        item = json.loads(skc.format_monitor_json(report))["instances"][0]
        self.assertEqual(item["outcome"], "unavailable")
        self.assertEqual(item["custody_state"], "no_list")
        self.assertEqual(item["custody_error"], "mint_peer")
        self.assertNotIn("custody_list", item)
        self.assertEqual(skc.format_monitor_text(report).splitlines()[0],
                         "203.0.113.1 unavailable custody_state=no_list custody_error=mint_peer")

    def test_monitor_custody_status_headers(self) -> None:
        for value in ("no_epoch", "mint_peer", "", "Bad", "a1", "bad-name", "bad\r\nextra", "é", "a" * 49, "a" * 48):
            with self.subTest(value=value):
                headers = {name.lower(): value for name in skc.CUSTODY_HEADERS}
                report = skc.monitor_instances(
                    host="example.test", ips=["203.0.113.1"],
                    custody_list=self.custody_list,
                    custody_list_integrated_time=self.integrated_time,
                    keys=self.keys, clock=FIXED_CLOCK,
                    fetcher=lambda ip, host: skc.FetchResponse(503, headers=headers),
                )
                self.assertEqual(report.instances[0].outcome, "unavailable")
                text = skc.format_monitor_text(report)
                item = json.loads(skc.format_monitor_json(report))["instances"][0]
                valid = value in ("no_epoch", "mint_peer", "a" * 48)
                for name in skc.CUSTODY_HEADERS.values():
                    if valid:
                        self.assertEqual(item[name], value)
                        self.assertIn(f" {name}={value}", text)
                    else:
                        self.assertNotIn(name, item)
                        self.assertNotIn(f" {name}=", text)

    def test_monitor_custody_headers_only_on_503(self) -> None:
        for status in (404, 302, 500, 200):
            report = skc.monitor_instances(
                host="example.test", ips=["203.0.113.1"],
                custody_list=self.custody_list,
                custody_list_integrated_time=self.integrated_time,
                keys=self.keys, clock=FIXED_CLOCK,
                fetcher=lambda ip, host: skc.FetchResponse(
                    status, headers={name: "no_epoch" for name in skc.CUSTODY_HEADERS}
                ),
            )
            item = json.loads(skc.format_monitor_json(report))["instances"][0]
            for name in skc.CUSTODY_HEADERS.values():
                self.assertNotIn(name, item)

    def test_fetch_custody_status_headers(self) -> None:
        class Response:
            status = 503
            def getheader(self, name, default=""):
                return {"X-TR-Sealing-Key-State": "no_epoch"}.get(name, default)
            def close(self):
                pass

        class Connection:
            sock = None
            def __init__(self, *args, **kwargs):
                pass
            def request(self, *args, **kwargs):
                pass
            def getresponse(self):
                return Response()
            def close(self):
                pass

        with patch.object(skc, "_PinnedHTTPSConnection", Connection):
            response = skc.fetch_sealing_key("203.0.113.1", "example.test")
        self.assertEqual(response.status, 503)
        self.assertEqual(response.body, b"")
        self.assertEqual(skc.custody_status_headers(response.headers), {"custody_state": "no_epoch"})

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

    def test_monitor_clock_advances_during_fetch_refuses_expired_credentials(
        self,
    ) -> None:
        expiring_cl = _make_custody_list_bytes(
            issued_at=NOW - 600,
            expires_at=NOW + 1,
        )
        doc = _make_document_bytes(custody_list_bytes=expiring_cl)
        expiring_token = _sign_jwt(
            _make_claims_payload(
                nonce_hex=skc.document_binding(doc).hex(),
                exp=NOW + 1,
            )
        )
        expiring_env = _make_envelope_bytes(document_bytes=doc, token=expiring_token)
        long_token_env = _make_envelope_bytes(
            document_bytes=doc,
            token=_sign_jwt(
                _make_claims_payload(
                    nonce_hex=skc.document_binding(doc).hex(),
                    exp=NOW + 60,
                )
            ),
        )
        base_args = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
            "--strict",
        ]

        # Valid control: clock stays at NOW during fetch.
        code_ok, out_ok, _ = self._run_cli(
            base_args,
            fetcher=lambda ip, host: skc.FetchResponse(200, expiring_env),
            clock=_fixed_clock(NOW),
            custody_list=expiring_cl,
            integrated_time=NOW - 590,
        )
        self.assertEqual(code_ok, 0)
        self.assertEqual(out_ok.splitlines()[0].split()[1], "ok")

        # Clock advances by 2s during fetch -> token expires and strict exits 1.
        current = [NOW]

        def slow_fetch_token(ip: str, host: str) -> skc.FetchResponse:
            del ip, host
            current[0] += 2
            return skc.FetchResponse(200, expiring_env)

        code_tok, out_tok, _ = self._run_cli(
            base_args,
            fetcher=slow_fetch_token,
            clock=lambda: current[0],
            custody_list=expiring_cl,
            integrated_time=NOW - 590,
        )
        self.assertEqual(code_tok, 1)
        self.assertEqual(out_tok.splitlines()[0].split()[1], "token_expired")

        # Default wall clock in main() also reads time after fetch.
        wall = [float(NOW)]

        def slow_fetch_list(ip: str, host: str) -> skc.FetchResponse:
            del ip, host
            wall[0] += 2.0
            return skc.FetchResponse(200, long_token_env)

        with patch.object(skc.time, "time", side_effect=lambda: wall[0]):
            code_list, out_list, _ = self._run_cli(
                base_args,
                fetcher=slow_fetch_list,
                clock=None,
                custody_list=expiring_cl,
                integrated_time=NOW - 590,
            )
        self.assertEqual(code_list, 1)
        self.assertEqual(out_list.splitlines()[0].split()[1], "custody_list_expired")

    def test_monitor_escapes_instance_and_zone_values_in_text_keeps_json_plain(
        self,
    ) -> None:
        tricky_zone = "us-central1-a instance=other list_issued_at=0 \\x20\n\x1b[31m"
        tricky_id = "id=1001 zone=fake\\n\t\r\x7f"
        doc = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[_make_epoch_dict(epoch_id=EPOCH_1, preferred=True)],
        )
        env = _make_envelope_bytes(
            document_bytes=doc,
            zone=tricky_zone,
            instance_id=tricky_id,
        )
        base_args = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
        ]

        code, stdout, stderr = self._run_cli(
            base_args, fetcher=lambda ip, host: skc.FetchResponse(200, env)
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        lines = stdout.strip().splitlines()
        # No embedded newlines may split the instance line.
        self.assertEqual(len(lines), 2)
        tokens = lines[0].split()
        # ip, outcome, and 8 key=value fields: each value is one single token.
        self.assertEqual(len(tokens), 10)
        self.assertEqual(tokens[0], "203.0.113.1")
        self.assertEqual(tokens[1], "ok")
        fields: dict[str, str] = {}
        for tok in tokens[2:]:
            key, sep, val = tok.partition("=")
            self.assertEqual(sep, "=")
            self.assertNotIn(key, fields)
            self.assertNotIn("=", val)
            self.assertTrue(all(0x21 <= ord(ch) <= 0x7E for ch in val))
            fields[key] = val
        self.assertEqual(
            set(fields),
            {
                "digest",
                "zone",
                "instance",
                "list_issued_at",
                "epochs",
                "epoch_sealable",
                "pending",
                "open_only",
            },
        )
        self.assertIn("\\\\x20", fields["zone"])
        self.assertIn("\\x20", fields["zone"])
        self.assertIn("\\x3d", fields["zone"])
        self.assertIn("\\x0a", fields["zone"])
        self.assertIn("\\x1b", fields["zone"])
        self.assertIn("\\x3d", fields["instance"])
        self.assertIn("\\\\n", fields["instance"])
        self.assertIn("\\x09", fields["instance"])
        self.assertIn("\\x0d", fields["instance"])
        self.assertIn("\\x7f", fields["instance"])

        # JSON output stays ordinary JSON without text-escaping.
        code_j, stdout_j, _ = self._run_cli(
            base_args + ["--json"],
            fetcher=lambda ip, host: skc.FetchResponse(200, env),
        )
        self.assertEqual(code_j, 0)
        parsed = json.loads(stdout_j)
        self.assertEqual(parsed["instances"][0]["zone"], tricky_zone)
        self.assertEqual(parsed["instances"][0]["instance_id"], tricky_id)

    def test_monitor_reports_seal_window_and_strict_fails_on_expired_advertised_epoch(
        self,
    ) -> None:
        base_args = [
            "monitor",
            "--host", "api.trustedrouter.com",
            "--ip", "203.0.113.1",
            "--custody-list", "list.json",
            "--custody-bundle", "list.json.bundle",
        ]

        # Valid control: advertised epoch inside seal window (seal_not_after = NOW + 1),
        # alongside pending and open_only epochs -> ok and strict exit 0.
        ok_doc = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[
                _make_epoch_dict(
                    epoch_id=EPOCH_1,
                    created_at=NOW - 3600,
                    seal_not_after=NOW + 1,
                    open_not_after=NOW + 30 * 86400,
                    preferred=True,
                )
            ],
            pending=[_make_held_summary_dict(EPOCH_PENDING, NOW + 40 * 86400)],
            open_only=[_make_held_summary_dict(EPOCH_OPEN_ONLY, NOW + 10 * 86400)],
        )
        ok_env = _make_envelope_bytes(document_bytes=ok_doc)
        code_ok, out_ok, _ = self._run_cli(
            base_args + ["--strict"],
            fetcher=lambda ip, host: skc.FetchResponse(200, ok_env),
        )
        self.assertEqual(code_ok, 0)
        self.assertIn("203.0.113.1 ok", out_ok)
        self.assertIn(f"epoch_sealable={EPOCH_1[:8]}:true", out_ok)
        self.assertIn(f"pending={EPOCH_PENDING[:8]}", out_ok)
        self.assertIn(f"open_only={EPOCH_OPEN_ONLY[:8]}", out_ok)

        # Boundary case: sole preferred epoch at seal_not_after == NOW -> not ok,
        # strict exits 1, epochs and pending/open_only still printed.
        expired_pref_doc = _make_document_bytes(
            custody_list_bytes=self.custody_list,
            epochs=[
                _make_epoch_dict(
                    epoch_id=EPOCH_1,
                    created_at=NOW - 3600,
                    seal_not_after=NOW,
                    open_not_after=NOW + 30 * 86400,
                    preferred=True,
                )
            ],
            pending=[_make_held_summary_dict(EPOCH_PENDING, NOW + 40 * 86400)],
            open_only=[_make_held_summary_dict(EPOCH_OPEN_ONLY, NOW + 10 * 86400)],
        )
        expired_pref_env = _make_envelope_bytes(document_bytes=expired_pref_doc)
        code_ns, out_ns, _ = self._run_cli(
            base_args,
            fetcher=lambda ip, host: skc.FetchResponse(200, expired_pref_env),
        )
        self.assertEqual(code_ns, 0)
        line0 = out_ns.splitlines()[0]
        self.assertIn("203.0.113.1 seal_window_expired", line0)
        self.assertIn(f"epochs={EPOCH_1[:8]}*", line0)
        self.assertIn(f"epoch_sealable={EPOCH_1[:8]}:false", line0)
        self.assertIn(f"pending={EPOCH_PENDING[:8]}", line0)
        self.assertIn(f"open_only={EPOCH_OPEN_ONLY[:8]}", line0)

        code_s, _, _ = self._run_cli(
            base_args + ["--strict"],
            fetcher=lambda ip, host: skc.FetchResponse(200, expired_pref_env),
        )
        self.assertEqual(code_s, 1)

        code_j, out_j, _ = self._run_cli(
            base_args + ["--json", "--strict"],
            fetcher=lambda ip, host: skc.FetchResponse(200, expired_pref_env),
        )
        self.assertEqual(code_j, 1)
        parsed = json.loads(out_j)
        inst = parsed["instances"][0]
        self.assertEqual(inst["outcome"], "seal_window_expired")
        self.assertEqual(inst["epochs"], [EPOCH_1])
        self.assertEqual(inst["epoch_sealable"], {EPOCH_1: False})
        self.assertEqual(inst["epoch_sealable_short"], {EPOCH_1[:8]: False})
        self.assertEqual(inst["pending"], [EPOCH_PENDING])
        self.assertEqual(inst["open_only"], [EPOCH_OPEN_ONLY])
        self.assertFalse(parsed["summary"]["all_ok"])
        self.assertEqual(parsed["summary"]["ok"], 0)

        # Non-preferred advertised epoch past seal window also fails --strict.
        mixed_doc = _make_document_bytes(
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
                    seal_not_after=NOW,
                    open_not_after=NOW + 20 * 86400,
                    preferred=False,
                ),
            ],
        )
        mixed_env = _make_envelope_bytes(document_bytes=mixed_doc)
        code_m, out_m, _ = self._run_cli(
            base_args + ["--strict"],
            fetcher=lambda ip, host: skc.FetchResponse(200, mixed_env),
        )
        self.assertEqual(code_m, 1)
        self.assertIn("203.0.113.1 seal_window_expired", out_m)
        self.assertIn(
            f"epoch_sealable={EPOCH_1[:8]}:true,{EPOCH_2[:8]}:false", out_m
        )
        code_mj, out_mj, _ = self._run_cli(
            base_args + ["--json", "--strict"],
            fetcher=lambda ip, host: skc.FetchResponse(200, mixed_env),
        )
        self.assertEqual(code_mj, 1)
        parsed_m = json.loads(out_mj)
        self.assertEqual(
            parsed_m["instances"][0]["epoch_sealable"],
            {EPOCH_1: True, EPOCH_2: False},
        )


class TestSuiteStructureTests(unittest.TestCase):
    def test_no_duplicate_test_method_definitions(self) -> None:
        source = Path(__file__).read_text(encoding="utf-8")
        tree = ast.parse(source, filename=__file__)
        duplicates: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                seen: set[str] = set()
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if item.name in seen:
                            duplicates.append(f"{node.name}.{item.name}")
                        seen.add(item.name)
        self.assertEqual(
            duplicates,
            [],
            f"duplicate method definitions found: {', '.join(duplicates)}",
        )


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
