#!/usr/bin/env python3
"""Second implementation of the byte formats of sealed batches, step 3.

Made from the design documents alone, not from the gateway's code:
docs/design/sealed-batches-step-3.md (Appendix C), docs/design/sealed-batches.md
(Appendices A and B, "Epochs") and docs/design/sealed-batches-step-4.md ("Test
vectors", "The sealed job file", "Suites"). The gateway's Go implementation of
step 3 and the SDKs of step 4 are held to the vectors it writes.

What it holds:

- ML-KEM-768 (FIPS 203) in pure Python, for vectors and tests only: it is not
  constant time and must not hold a key that matters. The installed
  cryptography offers ML-KEM-768 with its own randomness only; fixed vectors
  need encapsulation with given randomness, so the algorithm is carried here
  and checked against published vectors and against cryptography's
  implementation.
- The two HPKE suites of Appendix A, DHKEM(X25519, HKDF-SHA256) and X-Wing
  (MLKEM768-X25519, KEM 0x647a, as Go 1.26 crypto/hpke implements it), with
  HKDF-SHA256 and AES-256-GCM, in RFC 9180's base mode.
- Appendix A's canonical bytes and step 1's derivation of an epoch's keys.
- Every structure of Appendix C; a writer and a strict reader for every JSON
  object of its table (Appendix B's one spelling); the client's checks of
  "What the client checks"; and a stand-in for the enclave's side.
- The generator of testdata/sealed-batches/ (subcommands `generate`, `check`).

Sealing randomness can be fixed only through the private entry points (names
that begin with an underscore), which the generator and the tests use. Every
public function that seals draws fresh randomness, and an HPKE context is made
only by the functions that set one up.
"""

from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import struct
import sys
from typing import Any, Callable, Mapping, Sequence

import cryptography

# The oldest cryptography this module is written for (the floor that
# tools/verify-attestation.py declares); an older one is refused by name here
# rather than failing later on a missing method.
CRYPTOGRAPHY_FLOOR = (42, 0)


def _require_cryptography(version: str) -> None:
    match = re.match(r"(\d+)\.(\d+)", version)
    found = (int(match.group(1)), int(match.group(2))) if match else (0, 0)
    if found < CRYPTOGRAPHY_FLOOR:
        raise ImportError(
            f"tools/sealed_batch_formats.py needs cryptography {CRYPTOGRAPHY_FLOOR[0]}.{CRYPTOGRAPHY_FLOOR[1]} "
            f"or later; this Python has {version}")


_require_cryptography(cryptography.__version__)

from cryptography.exceptions import InvalidSignature, InvalidTag  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (  # noqa: E402
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # noqa: E402


__all__ = [
    # errors
    "FormatError", "CheckError",
    # constants
    "SUITE_X25519", "SUITE_XWING", "SUITES", "Suite", "CRYPTOGRAPHY_FLOOR",
    "REFUSAL_REASONS", "SUMMARY_STATUSES", "DELETION_BY", "POOL_DEFAULTS",
    "MAX_HEADER_BYTES", "MAX_REQUESTS", "MAX_CREATE_BODY_BYTES",
    # ML-KEM-768 and X-Wing
    "mlkem768_encapsulate", "mlkem768_decapsulate", "mlkem768_check_encapsulation_key",
    "mlkem768_keygen",
    "xwing_public_key", "xwing_encapsulate", "xwing_decapsulate",
    # HPKE (a context is made only by hpke_sender and hpke_recipient)
    "derive_key_pair", "generate_key_pair", "public_key_from_private",
    "check_public_key", "hpke_sender", "hpke_recipient", "hpke_seal_single",
    "hpke_open_single",
    # Ed25519
    "ed25519_public_key", "ed25519_sign", "ed25519_verify",
    # Appendix A and step 1
    "canonical", "field_u64", "field_text", "EpochRecord", "EpochKeys",
    "derive_epoch_keys", "key_id",
    # Appendix C structures
    "PoolTerms", "Header", "parse_header", "header_hash", "compute_batch_id",
    "owner_hash", "item_aad", "receipt_message", "refusal_message",
    "create_error_info", "create_error_message", "answer_info", "answer_message",
    "summary_unsigned_bytes", "summary_message", "parse_kept_items",
    "kept_runs_by_index", "answer_object_name", "stored_receipt_name",
    "final_summary_name", "deletion_marker_name", "deletion_marker_counts",
    # JSON objects
    "SealBlock", "encode_seal_block", "parse_seal_block",
    "encode_sealed_request", "parse_sealed_request",
    "encode_api_seal", "parse_api_seal", "encode_handed_on_receipt",
    "encode_stored_receipt", "parse_stored_receipt",
    "encode_signed_refusal", "parse_signed_refusal",
    "encode_sealed_detail", "parse_sealed_detail",
    "encode_detail_plaintext", "parse_detail_plaintext", "DetailPlaintext",
    "encode_artifact_v3", "parse_artifact_v3",
    "encode_manifest_v2", "parse_manifest_v2",
    "encode_stored_answer", "parse_stored_answer",
    "answer_as_returned", "parse_returned_answer",
    "encode_final_summary", "parse_final_summary",
    "encode_deletion_marker", "parse_deletion_marker",
    "SealedCreateBody", "encode_create_body", "parse_sealed_create",
    "encode_refusal_answer", "encode_rejected_answer", "encode_read_response",
    # both sides
    "SealedCreate", "seal_create", "open_sealed_create", "sign_receipt",
    "make_signed_refusal", "SealedAnswer", "seal_answer", "seal_validation_detail",
    "make_final_summary", "make_deletion_marker",
    # the client's checks
    "OpenedAnswer", "check_receipt", "check_api_seal", "check_handed_on_receipt",
    "check_refusal", "refusal_from_answer", "detail_from_answer", "open_validation_detail",
    "check_finished_answers", "read_response_parts",
    # vectors
    "VECTOR_DIR", "VECTOR_FILES", "build_vector_files", "write_vector_files",
    "check_vector_files", "main",
]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class FormatError(ValueError):
    """A refusal with a stable reason code. It never carries key material."""

    def __init__(self, reason: str, detail: str = "", *, index: int | None = None) -> None:
        self.reason = reason
        self.detail = detail
        self.index = index
        super().__init__(f"{reason}: {detail}" if detail else reason)


class CheckError(FormatError):
    """A refusal by one of the client's checks of step 3 (numbered 1 to 4)."""

    def __init__(self, check: int, reason: str, detail: str = "", *,
                 index: int | None = None) -> None:
        super().__init__(reason, detail, index=index)
        self.check = check


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SUITE_X25519 = "x25519-hkdf-sha256-aes-256-gcm"
SUITE_XWING = "xwing-hkdf-sha256-aes-256-gcm"

LABEL_HEADER = "trustedrouter-sealed-v1/batch-header"
LABEL_HEADER_POOL = "trustedrouter-sealed-v1/batch-header-pool"
LABEL_BATCH_ID = "trustedrouter-sealed-v1/batch-id"
LABEL_ITEM = "trustedrouter-sealed-v1/batch-item"
LABEL_RECEIPT = "trustedrouter-sealed-v1/batch-receipt"
LABEL_REFUSAL = "trustedrouter-sealed-v1/batch-refusal"
LABEL_CREATE_ERROR = "trustedrouter-sealed-v1/batch-create-error"
LABEL_CREATE_ERROR_SIG = "trustedrouter-sealed-v1/batch-create-error-sig"
LABEL_ANSWER = "trustedrouter-sealed-v1/batch-answer"
LABEL_ANSWER_SIG = "trustedrouter-sealed-v1/batch-answer-sig"
LABEL_FINAL = "trustedrouter-sealed-v1/batch-final"
LABEL_EPOCH = "trustedrouter-sealed-v1/epoch"
LABEL_KEY_ID = "trustedrouter-sealed-v1/key-id"
EPOCH_SUB_X25519 = b"trustedrouter-sealed-v1/epoch/hpke-x25519"
EPOCH_SUB_XWING = b"trustedrouter-sealed-v1/epoch/hpke-xwing"
EPOCH_SUB_RESULT_SIGN = b"trustedrouter-sealed-v1/epoch/result-sign"
EPOCH_RULE = "release-list-v1"

HEADER_VERSION = 1
MAX_HEADER_BYTES = 4096
MAX_SEALED_READ_HEADERS_BYTES = 8192
MAX_ENDPOINT_BYTES = 256
MAX_MODEL_BYTES = 1024
MAX_POOL_TEXT_BYTES = 128
MAX_REQUESTS = 50_000
MAX_CREATE_BODY_BYTES = 32 * 1024 * 1024
MAX_SEAL_BLOCK_BYTES = 4096
MAX_STORED_RECEIPT_BYTES = 4096
MAX_DETAIL_BYTES = 16 * 1024
MAX_DETAIL_PLAINTEXT_BYTES = 8 * 1024
MAX_DETAIL_MESSAGE_BYTES = 4096
MAX_MANIFEST_BYTES = 16 * 1024
MAX_STORED_ANSWER_BYTES = 256 * 1024 * 1024
MAX_ANSWER_PLAINTEXT_BYTES = 64 * 1024 * 1024
MAX_SUMMARY_BYTES = 4 * 1024 * 1024
MAX_DELETION_MARKER_BYTES = 4096
# The table of Appendix C names no limit for these three objects; a reader has
# to check a size before it looks at a byte (Appendix B). Decided with the
# design's owner (testdata/sealed-batches/README.md, "Decisions"), as are the
# limits of the two answers that carry such objects.
MAX_API_SEAL_BYTES = 4096
MAX_SIGNED_REFUSAL_BYTES = 4096
MAX_RETURNED_ANSWER_BYTES = MAX_STORED_ANSWER_BYTES
MAX_HANDED_ON_BYTES = 4096
MAX_REFUSAL_ANSWER_BYTES = 4096

MIN_SEALED_CIPHERTEXT_BYTES = 17
MIN_ARTIFACT_CIPHERTEXT_BYTES = 16
SIGNATURE_BYTES = 64
MAX_JSON_INT = 1 << 53

REFUSAL_REASONS = ("seal_window_closed", "hard_end_beyond_epoch")
SUMMARY_STATUSES = ("completed", "expired", "cancelled", "failed")
DELETION_BY = ("owner", "age")
POOL_FIELDS = ("max_price", "finish_within", "on_deadline", "min_privacy")
POOL_DEFAULTS = {"on_deadline": "spot", "min_privacy": "confidential"}
ZERO_OWNER = "0" * 64

_HEX_RE = {n: re.compile(r"\A[0-9a-f]{%d}\Z" % n, re.ASCII) for n in (32, 64)}
_BATCH_ID_RE = re.compile(r"\Abatch_(?:pool_)?[0-9a-f]{32}\Z", re.ASCII)
_RULE_RE = re.compile(r"\A[a-z0-9_]{1,64}\Z", re.ASCII)
# A Pool run is "<generation of the write that took the job>-<n>"
# (docs/design/batch-api.md): decimal digits only, with no sign and no leading
# zeros, n at least 1, and each part within int64's range, since the gateway writes
# both as int64. The pattern keeps a part to 19 digits; _check_run checks the value.
_RUN_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,18})-[1-9][0-9]{0,18}\Z", re.ASCII)
_INT64_MAX = (1 << 63) - 1
_ITEMS_PART_RE = re.compile(r"\A(0|[1-9][0-9]{0,15})(?:-(0|[1-9][0-9]{0,15}))?\Z", re.ASCII)


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: Any, what: str) -> bytes:
    """Standard base64 with padding, in its one spelling."""
    if not isinstance(value, str) or not value:
        raise FormatError("invalid_value", f"{what} must be non-empty base64")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        raise FormatError("invalid_value", f"{what} is not standard base64") from None
    if _b64e(decoded) != value:
        raise FormatError("invalid_value", f"{what} is not canonical base64")
    return decoded


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _require_bytes(value: Any, what: str, size: int | None = None) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise FormatError("invalid_value", f"{what} must be bytes")
    value = bytes(value)
    if size is not None and len(value) != size:
        raise FormatError("invalid_value", f"{what} must be {size} bytes")
    return value


# ---------------------------------------------------------------------------
# ML-KEM-768 (FIPS 203), pure Python
# ---------------------------------------------------------------------------

_Q = 3329
MLKEM768_ENCAPSULATION_KEY_BYTES = 1184
MLKEM768_DECAPSULATION_KEY_BYTES = 2400
MLKEM768_CIPHERTEXT_BYTES = 1088
MLKEM768_SEED_BYTES = 64


def _bitrev7(value: int) -> int:
    return int(f"{value:07b}"[::-1], 2)


_ZETAS = tuple(pow(17, _bitrev7(i), _Q) for i in range(128))
_GAMMAS = tuple(pow(17, 2 * _bitrev7(i) + 1, _Q) for i in range(128))


def _ntt(poly: Sequence[int]) -> list[int]:
    """Algorithm 9."""
    f = list(poly)
    k = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % _Q
                a = f[j]
                f[j + length] = (a - t) % _Q
                f[j] = (a + t) % _Q
        length >>= 1
    return f


def _ntt_inverse(poly: Sequence[int]) -> list[int]:
    """Algorithm 10."""
    f = list(poly)
    k = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = f[j]
                u = f[j + length]
                f[j] = (t + u) % _Q
                f[j + length] = zeta * (u - t) % _Q
        length <<= 1
    return [x * 3303 % _Q for x in f]


def _ntt_dot(row: Sequence[Sequence[int]], column: Sequence[Sequence[int]]) -> list[int]:
    """The sum of MultiplyNTTs (Algorithms 11 and 12) over a row and a column."""
    h = [0] * 256
    for f, g in zip(row, column):
        for i in range(128):
            a0 = f[2 * i]
            a1 = f[2 * i + 1]
            b0 = g[2 * i]
            b1 = g[2 * i + 1]
            h[2 * i] += a0 * b0 + a1 * b1 % _Q * _GAMMAS[i]
            h[2 * i + 1] += a0 * b1 + a1 * b0
    return [x % _Q for x in h]


def _sample_ntt(seed: bytes) -> list[int]:
    """Algorithm 7, SampleNTT, over SHAKE128 of the 34-byte seed."""
    length = 840
    while True:
        stream = hashlib.shake_128(seed).digest(length)
        out: list[int] = []
        for offset in range(0, length, 3):
            c0 = stream[offset]
            c1 = stream[offset + 1]
            c2 = stream[offset + 2]
            d1 = c0 | ((c1 & 15) << 8)
            d2 = (c1 >> 4) | (c2 << 4)
            if d1 < _Q:
                out.append(d1)
                if len(out) == 256:
                    return out
            if d2 < _Q:
                out.append(d2)
                if len(out) == 256:
                    return out
        length += 840


def _sample_cbd2(seed: bytes, counter: int) -> list[int]:
    """Algorithm 8 with eta = 2 over PRF_2(seed, counter) = SHAKE256(seed || counter)."""
    stream = hashlib.shake_256(seed + bytes((counter,))).digest(128)
    out = []
    for b in stream:
        out.append(((b & 1) + ((b >> 1) & 1) - ((b >> 2) & 1) - ((b >> 3) & 1)) % _Q)
        out.append((((b >> 4) & 1) + ((b >> 5) & 1) - ((b >> 6) & 1) - ((b >> 7) & 1)) % _Q)
    return out


def _byte_encode(values: Sequence[int], d: int) -> bytes:
    """Algorithm 5, ByteEncode_d."""
    acc = 0
    for i, value in enumerate(values):
        acc |= value << (d * i)
    return acc.to_bytes(len(values) * d // 8, "little")


def _byte_decode(data: bytes, d: int) -> list[int]:
    """Algorithm 6, ByteDecode_d, without the reduction modulo q."""
    acc = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    return [(acc >> (d * i)) & mask for i in range(len(data) * 8 // d)]


def _compress(values: Sequence[int], d: int) -> list[int]:
    mask = (1 << d) - 1
    return [(((x << (d + 1)) + _Q) // (2 * _Q)) & mask for x in values]


def _decompress(values: Sequence[int], d: int) -> list[int]:
    half = 1 << (d - 1)
    return [(_Q * y + half) >> d for y in values]


def _matrix(rho: bytes) -> list[list[list[int]]]:
    """A-hat[i][j] = SampleNTT(rho || j || i)."""
    return [[_sample_ntt(rho + bytes((j, i))) for j in range(3)] for i in range(3)]


def _kpke_keygen(d: bytes) -> tuple[bytes, bytes]:
    """Algorithm 13, K-PKE.KeyGen, with k = 3 and eta1 = 2."""
    g = hashlib.sha3_512(d + bytes((3,))).digest()
    rho, sigma = g[:32], g[32:]
    a_hat = _matrix(rho)
    s_hat = [_ntt(_sample_cbd2(sigma, n)) for n in range(3)]
    e_hat = [_ntt(_sample_cbd2(sigma, n)) for n in range(3, 6)]
    t_hat = []
    for i in range(3):
        product = _ntt_dot(a_hat[i], s_hat)
        t_hat.append([(x + y) % _Q for x, y in zip(product, e_hat[i])])
    ek = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
    dk = b"".join(_byte_encode(p, 12) for p in s_hat)
    return ek, dk


def _kpke_encrypt(ek: bytes, m: bytes, r: bytes) -> bytes:
    """Algorithm 14, K-PKE.Encrypt, with du = 10 and dv = 4."""
    t_hat = [_byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(3)]
    a_hat = _matrix(ek[1152:1184])
    y_hat = [_ntt(_sample_cbd2(r, n)) for n in range(3)]
    e1 = [_sample_cbd2(r, n) for n in range(3, 6)]
    e2 = _sample_cbd2(r, 6)
    u = []
    for i in range(3):
        column = [a_hat[j][i] for j in range(3)]
        product = _ntt_inverse(_ntt_dot(column, y_hat))
        u.append([(x + y) % _Q for x, y in zip(product, e1[i])])
    mu = _decompress(_byte_decode(m, 1), 1)
    v = _ntt_inverse(_ntt_dot(t_hat, y_hat))
    v = [(x + y + z) % _Q for x, y, z in zip(v, e2, mu)]
    c1 = b"".join(_byte_encode(_compress(p, 10), 10) for p in u)
    return c1 + _byte_encode(_compress(v, 4), 4)


def _kpke_decrypt(dk_pke: bytes, c: bytes) -> bytes:
    """Algorithm 15, K-PKE.Decrypt."""
    u = [_decompress(_byte_decode(c[320 * i:320 * (i + 1)], 10), 10) for i in range(3)]
    v = _decompress(_byte_decode(c[960:1088], 4), 4)
    s_hat = [[x % _Q for x in _byte_decode(dk_pke[384 * i:384 * (i + 1)], 12)] for i in range(3)]
    w = _ntt_inverse(_ntt_dot(s_hat, [_ntt(p) for p in u]))
    w = [(x - y) % _Q for x, y in zip(v, w)]
    return _byte_encode(_compress(w, 1), 1)


def mlkem768_check_encapsulation_key(ek: bytes) -> None:
    """The type and modulus checks of ML-KEM.Encaps (FIPS 203, 7.2)."""
    ek = _require_bytes(ek, "ML-KEM-768 encapsulation key", MLKEM768_ENCAPSULATION_KEY_BYTES)
    if any(x >= _Q for x in _byte_decode(ek[:1152], 12)):
        raise FormatError("invalid_public_key", "ML-KEM-768 coefficient not reduced")


def mlkem768_keygen(seed: bytes) -> tuple[bytes, bytes]:
    """ML-KEM.KeyGen_internal(d, z) of the 64-byte seed d || z: (ek, dk)."""
    seed = _require_bytes(seed, "ML-KEM-768 seed", MLKEM768_SEED_BYTES)
    ek, dk_pke = _kpke_keygen(seed[:32])
    return ek, dk_pke + ek + hashlib.sha3_256(ek).digest() + seed[32:]


def _mlkem768_encaps_internal(ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """Algorithm 17, ML-KEM.Encaps_internal: (shared key, ciphertext)."""
    mlkem768_check_encapsulation_key(ek)
    m = _require_bytes(m, "ML-KEM-768 randomness", 32)
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    return g[:32], _kpke_encrypt(ek, m, g[32:])


def mlkem768_encapsulate(ek: bytes) -> tuple[bytes, bytes]:
    """ML-KEM.Encaps with fresh randomness: (shared key, ciphertext)."""
    return _mlkem768_encaps_internal(ek, os.urandom(32))


def mlkem768_decapsulate(dk: bytes, c: bytes) -> bytes:
    """Algorithm 18 with the input checks of FIPS 203, 7.3."""
    dk = _require_bytes(dk, "ML-KEM-768 decapsulation key", MLKEM768_DECAPSULATION_KEY_BYTES)
    c = _require_bytes(c, "ML-KEM-768 ciphertext", MLKEM768_CIPHERTEXT_BYTES)
    dk_pke, ek, h, z = dk[:1152], dk[1152:2336], dk[2336:2368], dk[2368:]
    if not hmac.compare_digest(hashlib.sha3_256(ek).digest(), h):
        raise FormatError("invalid_private_key", "ML-KEM-768 hash check")
    m = _kpke_decrypt(dk_pke, c)
    g = hashlib.sha3_512(m + h).digest()
    rejected = hashlib.shake_256(z + c).digest(32)
    if hmac.compare_digest(c, _kpke_encrypt(ek, m, g[32:])):
        return g[:32]
    return rejected


# ---------------------------------------------------------------------------
# X25519 (cryptography) and X-Wing
# ---------------------------------------------------------------------------


def _x25519_public(private: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()


def _x25519_shared(private: bytes, public: bytes) -> bytes:
    try:
        return X25519PrivateKey.from_private_bytes(private).exchange(
            X25519PublicKey.from_public_bytes(public))
    except ValueError:
        # An all-zero result: the peer's point has a small order.
        raise FormatError("x25519_small_order") from None


# Any scalar serves: X25519 clamps it to a multiple of 8, which maps a point of
# small order (and only such a point) to the all-zero result, so this one
# exchange is the trial encapsulation of an X25519 public key.
_X25519_TRIAL_SCALAR = bytes([0x01]) * 32


def _x25519_check_point(public: bytes) -> None:
    _x25519_shared(_X25519_TRIAL_SCALAR, public)


# X-Wing's combiner label, the six ASCII characters backslash . / / ^ backslash.
_XWING_LABEL = b"\\.//^\\"


def _xwing_expand(private: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """X-Wing's 32-byte private key expanded with SHAKE256 to 96 bytes."""
    private = _require_bytes(private, "X-Wing private key", 32)
    expanded = hashlib.shake_256(private).digest(96)
    ek_m, dk_m = mlkem768_keygen(expanded[:64])
    sk_x = expanded[64:]
    return ek_m, dk_m, sk_x, _x25519_public(sk_x)


def xwing_public_key(private: bytes) -> bytes:
    ek_m, _, _, pk_x = _xwing_expand(private)
    return ek_m + pk_x


def _xwing_combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL).digest()


def _xwing_encaps_derand(public: bytes, eseed: bytes) -> tuple[bytes, bytes]:
    """Encapsulation with the 64 bytes eseed = m || the ephemeral X25519 key."""
    public = _require_bytes(public, "X-Wing public key", 1216)
    eseed = _require_bytes(eseed, "X-Wing randomness", 64)
    pk_m, pk_x = public[:1184], public[1184:]
    ct_x = _x25519_public(eseed[32:])
    ss_x = _x25519_shared(eseed[32:], pk_x)
    ss_m, ct_m = _mlkem768_encaps_internal(pk_m, eseed[:32])
    return _xwing_combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def xwing_encapsulate(public: bytes) -> tuple[bytes, bytes]:
    """X-Wing encapsulation with fresh randomness: (shared secret, ciphertext)."""
    return _xwing_encaps_derand(public, os.urandom(64))


def xwing_decapsulate(private: bytes, ciphertext: bytes) -> bytes:
    ciphertext = _require_bytes(ciphertext, "X-Wing ciphertext", 1120)
    _, dk_m, sk_x, pk_x = _xwing_expand(private)
    ct_m, ct_x = ciphertext[:1088], ciphertext[1088:]
    ss_m = mlkem768_decapsulate(dk_m, ct_m)
    ss_x = _x25519_shared(sk_x, ct_x)
    return _xwing_combine(ss_m, ss_x, ct_x, pk_x)


# ---------------------------------------------------------------------------
# HPKE, RFC 9180 base mode
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Suite:
    name: str
    kem_id: int
    kdf_id: int
    aead_id: int
    enc_bytes: int
    public_bytes: int
    private_bytes: int


SUITES = {
    SUITE_X25519: Suite(SUITE_X25519, 0x0020, 0x0001, 0x0002, 32, 32, 32),
    SUITE_XWING: Suite(SUITE_XWING, 0x647A, 0x0001, 0x0002, 1120, 1216, 32),
}
_KEM_DHKEM_X25519 = 0x0020
_KEM_MLKEM768 = 0x0041
_KEM_XWING = 0x647A
# (enc, public key, private key) sizes of the KEMs this module carries. ML-KEM-768
# alone is here only for the published HPKE vectors that check the algorithm.
_KEM_SIZES = {
    _KEM_DHKEM_X25519: (32, 32, 32),
    _KEM_MLKEM768: (1088, 1184, 64),
    _KEM_XWING: (1120, 1216, 32),
}
_AEAD_KEY_BYTES = {0x0001: 16, 0x0002: 32, 0x0003: 32}


def _suite(name: Any) -> Suite:
    if not isinstance(name, str) or name not in SUITES:
        raise FormatError("unknown_suite")
    return SUITES[name]


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if not 0 <= length <= 255 * 32:
        raise FormatError("invalid_value", "HKDF output length")
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _hkdf_extract(salt, b"HPKE-v1" + suite_id + label + ikm)


def _labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return _hkdf_expand(prk, length.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + info, length)


def _shake256_labeled_derive(suite_id: bytes, ikm: bytes, label: bytes, context: bytes,
                             length: int) -> bytes:
    """LabeledDerive of the one-stage SHAKE256 KDF (draft-ietf-hpke-pq), as Go 1.26 has it."""
    data = (ikm + b"HPKE-v1" + suite_id + len(label).to_bytes(2, "big") + label
            + length.to_bytes(2, "big") + context)
    return hashlib.shake_256(data).digest(length)


def _kem_suite_id(kem_id: int) -> bytes:
    return b"KEM" + kem_id.to_bytes(2, "big")


def _kem_derive_key_pair(kem_id: int, ikm: bytes) -> tuple[bytes, bytes]:
    """DeriveKeyPair: RFC 9180, 7.1.3 for X25519; draft-ietf-hpke-pq for the others."""
    ikm = _require_bytes(ikm, "ikm")
    suite_id = _kem_suite_id(kem_id)
    if kem_id == _KEM_DHKEM_X25519:
        prk = _labeled_extract(suite_id, b"", b"dkp_prk", ikm)
        private = _labeled_expand(suite_id, prk, b"sk", b"", 32)
        return private, _x25519_public(private)
    if kem_id == _KEM_MLKEM768:
        seed = _shake256_labeled_derive(suite_id, ikm, b"DeriveKeyPair", b"", 64)
        return seed, mlkem768_keygen(seed)[0]
    if kem_id == _KEM_XWING:
        private = _shake256_labeled_derive(suite_id, ikm, b"DeriveKeyPair", b"", 32)
        return private, xwing_public_key(private)
    raise FormatError("unknown_suite")


def _kem_public(kem_id: int, private: bytes) -> bytes:
    if kem_id == _KEM_DHKEM_X25519:
        return _x25519_public(_require_bytes(private, "X25519 private key", 32))
    if kem_id == _KEM_MLKEM768:
        return mlkem768_keygen(private)[0]
    if kem_id == _KEM_XWING:
        return xwing_public_key(private)
    raise FormatError("unknown_suite")


def _kem_check_public(kem_id: int, public: Any) -> bytes:
    """What an encapsulation to this key needs: its size; FIPS 203's checks of an
    ML-KEM-768 part; an X25519 point (or X-Wing's X25519 half) not of small order."""
    public = _require_bytes(public, "public key", _KEM_SIZES[kem_id][1])
    if kem_id == _KEM_DHKEM_X25519:
        _x25519_check_point(public)
    elif kem_id == _KEM_MLKEM768:
        mlkem768_check_encapsulation_key(public)
    elif kem_id == _KEM_XWING:
        mlkem768_check_encapsulation_key(public[:1184])
        _x25519_check_point(public[1184:])
    return public


def _kem_encap(kem_id: int, public: bytes, ikm_e: bytes) -> tuple[bytes, bytes]:
    """Encapsulation with given randomness, in the convention of the published
    HPKE vectors: for DHKEM the ephemeral pair is DeriveKeyPair(ikm_e); for
    ML-KEM-768 ikm_e is the 32 bytes m; for X-Wing it is m || the ephemeral
    X25519 private key (64 bytes)."""
    public = _kem_check_public(kem_id, public)
    if kem_id == _KEM_DHKEM_X25519:
        sk_e, pk_e = _kem_derive_key_pair(kem_id, ikm_e)
        dh = _x25519_shared(sk_e, public)
        suite_id = _kem_suite_id(kem_id)
        prk = _labeled_extract(suite_id, b"", b"eae_prk", dh)
        return _labeled_expand(suite_id, prk, b"shared_secret", pk_e + public, 32), pk_e
    if kem_id == _KEM_MLKEM768:
        return _mlkem768_encaps_internal(public, ikm_e)
    if kem_id == _KEM_XWING:
        return _xwing_encaps_derand(public, ikm_e)
    raise FormatError("unknown_suite")


def _kem_decap(kem_id: int, private: bytes, enc: bytes) -> bytes:
    enc = _require_bytes(enc, "enc", _KEM_SIZES[kem_id][0])
    if kem_id == _KEM_DHKEM_X25519:
        private = _require_bytes(private, "X25519 private key", 32)
        dh = _x25519_shared(private, enc)
        suite_id = _kem_suite_id(kem_id)
        prk = _labeled_extract(suite_id, b"", b"eae_prk", dh)
        return _labeled_expand(suite_id, prk, b"shared_secret", enc + _x25519_public(private), 32)
    if kem_id == _KEM_MLKEM768:
        return mlkem768_decapsulate(mlkem768_keygen(private)[1], enc)
    if kem_id == _KEM_XWING:
        return xwing_decapsulate(private, enc)
    raise FormatError("unknown_suite")


def _kem_randomness_bytes(kem_id: int) -> int:
    return 64 if kem_id == _KEM_XWING else 32


@dataclass(frozen=True)
class _Schedule:
    suite_id: bytes
    shared_secret: bytes
    key: bytes
    base_nonce: bytes
    exporter_secret: bytes


def _key_schedule(kem_id: int, kdf_id: int, aead_id: int, shared_secret: bytes,
                  info: bytes) -> _Schedule:
    """KeySchedule of RFC 9180, 5.1, in mode_base with the default empty psk."""
    if kdf_id != 0x0001 or aead_id not in _AEAD_KEY_BYTES:
        raise FormatError("unknown_suite")
    suite_id = (b"HPKE" + kem_id.to_bytes(2, "big") + kdf_id.to_bytes(2, "big")
                + aead_id.to_bytes(2, "big"))
    psk_id_hash = _labeled_extract(suite_id, b"", b"psk_id_hash", b"")
    info_hash = _labeled_extract(suite_id, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = _labeled_extract(suite_id, shared_secret, b"secret", b"")
    return _Schedule(
        suite_id=suite_id,
        shared_secret=shared_secret,
        key=_labeled_expand(suite_id, secret, b"key", context, _AEAD_KEY_BYTES[aead_id]),
        base_nonce=_labeled_expand(suite_id, secret, b"base_nonce", context, 12),
        exporter_secret=_labeled_expand(suite_id, secret, b"exp", context, 32),
    )


class _HpkeContext:
    """A sender's (seal) or a recipient's (open) base-mode HPKE context.

    The sequence number advances on every seal and on every open that
    succeeds, as RFC 9180 says; a message cannot be skipped, repeated or
    moved without the next open failing. It is private: a context comes only
    from hpke_sender, hpke_recipient and the single-shot functions, so no
    public entry takes a key schedule.
    """

    def __init__(self, schedule: _Schedule, aead_id: int, role: str) -> None:
        self._aead = (AESGCM(schedule.key) if aead_id in (0x0001, 0x0002)
                      else ChaCha20Poly1305(schedule.key))
        self._base_nonce = schedule.base_nonce
        self._exporter_secret = schedule.exporter_secret
        self._suite_id = schedule.suite_id
        self._role = role
        self._sequence = 0

    def __repr__(self) -> str:
        return f"_HpkeContext(role={self._role!r}, sequence={self._sequence})"

    @property
    def sequence(self) -> int:
        return self._sequence

    def _nonce(self) -> bytes:
        if self._sequence >= (1 << 96) - 1:
            raise FormatError("hpke_sequence_overflow")
        sequence = self._sequence.to_bytes(12, "big")
        return bytes(a ^ b for a, b in zip(self._base_nonce, sequence))

    def seal(self, aad: bytes, plaintext: bytes) -> bytes:
        if self._role != "sender":
            raise FormatError("hpke_role", "a recipient context does not seal")
        ciphertext = self._aead.encrypt(self._nonce(), bytes(plaintext), bytes(aad))
        self._sequence += 1
        return ciphertext

    def open(self, aad: bytes, ciphertext: bytes) -> bytes:
        if self._role != "recipient":
            raise FormatError("hpke_role", "a sender context does not open")
        try:
            plaintext = self._aead.decrypt(self._nonce(), bytes(ciphertext), bytes(aad))
        except InvalidTag:
            raise FormatError("hpke_open") from None
        self._sequence += 1
        return plaintext

    def export(self, context: bytes, length: int) -> bytes:
        if not 0 <= length <= 0xFFFF:
            raise FormatError("invalid_value", "export length")
        return _labeled_expand(self._suite_id, self._exporter_secret, b"sec", bytes(context), length)


def _hpke_sender(kem_id: int, kdf_id: int, aead_id: int, public: bytes, info: bytes,
                 ikm_e: bytes) -> tuple[bytes, _HpkeContext, _Schedule]:
    """SetupBaseS with the given sender randomness (tests and vectors only)."""
    shared_secret, enc = _kem_encap(kem_id, public, ikm_e)
    schedule = _key_schedule(kem_id, kdf_id, aead_id, shared_secret, bytes(info))
    return enc, _HpkeContext(schedule, aead_id, "sender"), schedule


def _hpke_recipient(kem_id: int, kdf_id: int, aead_id: int, private: bytes, enc: bytes,
                    info: bytes) -> tuple[_HpkeContext, _Schedule]:
    shared_secret = _kem_decap(kem_id, private, enc)
    schedule = _key_schedule(kem_id, kdf_id, aead_id, shared_secret, bytes(info))
    return _HpkeContext(schedule, aead_id, "recipient"), schedule


def derive_key_pair(suite: str, ikm: bytes) -> tuple[bytes, bytes]:
    """The suite's DeriveKeyPair: (private key, public key).

    X25519: RFC 9180, 7.1.3; the private key is the 32 derived bytes.
    X-Wing: Go 1.26 crypto/hpke's MLKEM768X25519().DeriveKeyPair, that is
    draft-ietf-hpke-pq's SHAKE256 LabeledDerive to X-Wing's 32-byte private key.
    """
    return _kem_derive_key_pair(_suite(suite).kem_id, ikm)


def generate_key_pair(suite: str) -> tuple[bytes, bytes, bytes]:
    """A new key pair from a random 32-byte seed: (seed, private key, public key)."""
    seed = os.urandom(32)
    private, public = derive_key_pair(suite, seed)
    return seed, private, public


def public_key_from_private(suite: str, private: bytes) -> bytes:
    return _kem_public(_suite(suite).kem_id, private)


def check_public_key(suite: str, public: bytes) -> None:
    """The size of a suite's public key, and for X-Wing its ML-KEM-768 part's checks."""
    _kem_check_public(_suite(suite).kem_id, public)


def hpke_sender(suite: str, public: bytes, info: bytes) -> tuple[bytes, _HpkeContext]:
    """SetupBaseS with fresh randomness: (enc, sender context)."""
    s = _suite(suite)
    enc, context, _ = _hpke_sender(s.kem_id, s.kdf_id, s.aead_id, public, info,
                                   os.urandom(_kem_randomness_bytes(s.kem_id)))
    return enc, context


def hpke_recipient(suite: str, private: bytes, enc: bytes, info: bytes) -> _HpkeContext:
    s = _suite(suite)
    return _hpke_recipient(s.kem_id, s.kdf_id, s.aead_id, private, enc, info)[0]


def hpke_seal_single(suite: str, public: bytes, info: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """One single-shot message with empty additional data: (enc, ciphertext)."""
    enc, context = hpke_sender(suite, public, info)
    return enc, context.seal(b"", plaintext)


def hpke_open_single(suite: str, private: bytes, enc: bytes, info: bytes, ciphertext: bytes) -> bytes:
    return hpke_recipient(suite, private, enc, info).open(b"", ciphertext)


# ---------------------------------------------------------------------------
# Ed25519 (cryptography)
# ---------------------------------------------------------------------------


def ed25519_public_key(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(_require_bytes(seed, "Ed25519 seed", 32)).public_key().public_bytes_raw()


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(_require_bytes(seed, "Ed25519 seed", 32)).sign(bytes(message))


def ed25519_verify(public: bytes, signature: bytes, message: bytes) -> bool:
    if not isinstance(public, (bytes, bytearray)) or len(public) != 32:
        return False
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes(public)).verify(bytes(signature), bytes(message))
    except (InvalidSignature, ValueError):
        return False
    return True


# ---------------------------------------------------------------------------
# Appendix A: canonical bytes, and step 1's epoch keys
# ---------------------------------------------------------------------------


def canonical(label: str, *fields: bytes) -> bytes:
    """ASCII(label) || 0x00 || F(f1) || F(f2) || ..., with F(x) = u32be(len(x)) || x."""
    out = bytearray(label.encode("ascii"))
    out.append(0)
    for value in fields:
        value = _require_bytes(value, "canonical field")
        if len(value) > 0xFFFFFFFF:
            raise FormatError("invalid_value", "canonical field too long")
        out += struct.pack(">I", len(value))
        out += value
    return bytes(out)


def _split_canonical(raw: bytes, label: str, count: int) -> list[bytes]:
    prefix = label.encode("ascii") + b"\x00"
    if not raw.startswith(prefix):
        raise FormatError("invalid_canonical", "label")
    position = len(prefix)
    fields = []
    for _ in range(count):
        if position + 4 > len(raw):
            raise FormatError("invalid_canonical", "truncated length")
        (size,) = struct.unpack(">I", raw[position:position + 4])
        position += 4
        if position + size > len(raw):
            raise FormatError("invalid_canonical", "truncated field")
        fields.append(raw[position:position + size])
        position += size
    if position != len(raw):
        raise FormatError("invalid_canonical", "trailing bytes")
    return fields


def field_u64(value: int) -> bytes:
    """8 bytes big-endian; a negative or missing value is an error."""
    if type(value) is not int or not 0 <= value < (1 << 64):
        raise FormatError("invalid_value", "u64")
    return value.to_bytes(8, "big")


def _read_u64(raw: bytes, what: str) -> int:
    if len(raw) != 8:
        raise FormatError("invalid_header", f"{what} must be 8 bytes")
    return int.from_bytes(raw, "big")


def field_text(value: str) -> bytes:
    """The ASCII bytes of a text field."""
    if not isinstance(value, str):
        raise FormatError("invalid_value", "text")
    try:
        return value.encode("ascii")
    except UnicodeEncodeError:
        raise FormatError("invalid_value", "text must be ASCII") from None


@dataclass(frozen=True)
class EpochRecord:
    version: int
    epoch_id: bytes
    created_at: int
    seal_not_after: int
    open_not_after: int
    rule: str
    genesis_digest: str
    genesis_list_issued_at: int

    def canonical(self) -> bytes:
        return canonical(
            LABEL_EPOCH,
            field_u64(self.version),
            _require_bytes(self.epoch_id, "epoch_id", 16),
            field_u64(self.created_at),
            field_u64(self.seal_not_after),
            field_u64(self.open_not_after),
            field_text(self.rule),
            field_text(self.genesis_digest),
            field_u64(self.genesis_list_issued_at),
        )


@dataclass(frozen=True)
class EpochKeys:
    x25519_ikm: bytes
    x25519_private: bytes
    x25519_public: bytes
    x25519_key_id: str
    xwing_ikm: bytes
    xwing_private: bytes
    xwing_public: bytes
    xwing_key_id: str
    result_signing_seed: bytes
    result_signing_public: bytes

    def __repr__(self) -> str:
        return f"EpochKeys(x25519={self.x25519_key_id}, xwing={self.xwing_key_id})"

    def private_for(self, suite: str) -> bytes:
        return self.x25519_private if _suite(suite).name == SUITE_X25519 else self.xwing_private

    def public_for(self, suite: str) -> bytes:
        return self.x25519_public if _suite(suite).name == SUITE_X25519 else self.xwing_public

    def key_id_for(self, suite: str) -> str:
        return self.x25519_key_id if _suite(suite).name == SUITE_X25519 else self.xwing_key_id


def key_id(suite: str, public: bytes) -> str:
    """The first 16 bytes of SHA-256(canonical(key-id, suite text, public key bytes)), in hex."""
    _suite(suite)
    return _sha256(canonical(LABEL_KEY_ID, field_text(suite), _require_bytes(public, "public key")))[:16].hex()


def derive_epoch_keys(seed: bytes, record: EpochRecord) -> EpochKeys:
    """Step 1, "Epochs": every key from the seed and the record."""
    seed = _require_bytes(seed, "epoch seed", 32)
    prk = _hkdf_extract(_sha256(record.canonical()), seed)

    def sub(label: bytes) -> bytes:
        return _hkdf_expand(prk, label, 32)

    x_ikm, w_ikm, sign_seed = sub(EPOCH_SUB_X25519), sub(EPOCH_SUB_XWING), sub(EPOCH_SUB_RESULT_SIGN)
    x_private, x_public = derive_key_pair(SUITE_X25519, x_ikm)
    w_private, w_public = derive_key_pair(SUITE_XWING, w_ikm)
    return EpochKeys(
        x25519_ikm=x_ikm, x25519_private=x_private, x25519_public=x_public,
        x25519_key_id=key_id(SUITE_X25519, x_public),
        xwing_ikm=w_ikm, xwing_private=w_private, xwing_public=w_public,
        xwing_key_id=key_id(SUITE_XWING, w_public),
        result_signing_seed=sign_seed, result_signing_public=ed25519_public_key(sign_seed),
    )


# ---------------------------------------------------------------------------
# Appendix C: the header, the batch id and the canonical inputs
# ---------------------------------------------------------------------------


def _check_text(value: Any, what: str, max_bytes: int, *, allow_empty: bool = False) -> str:
    """A text: printable ASCII other than the quotation mark and the backslash."""
    if not isinstance(value, str):
        raise FormatError("invalid_value", f"{what} must be a string")
    if not value and not allow_empty:
        raise FormatError("invalid_value", f"{what} must not be empty")
    for ch in value:
        if not 0x20 <= ord(ch) <= 0x7E or ch in "\"\\":
            raise FormatError("invalid_value", f"{what} holds a character a text may not hold")
    if len(value) > max_bytes:
        raise FormatError("invalid_value", f"{what} is longer than {max_bytes} bytes")
    return value


def _check_hex(value: Any, what: str, digits: int) -> str:
    if not isinstance(value, str) or _HEX_RE[digits].fullmatch(value) is None:
        raise FormatError("invalid_value", f"{what} must be {digits} lowercase hex digits")
    return value


def _check_batch_id(value: Any, what: str = "batch_id") -> str:
    if not isinstance(value, str) or _BATCH_ID_RE.fullmatch(value) is None:
        raise FormatError("invalid_value", f"{what} is not a well-formed batch id")
    return value


def _is_pool_batch(batch_id: str) -> bool:
    return _check_batch_id(batch_id).startswith("batch_pool_")


def _check_count(value: Any, what: str = "count") -> int:
    if type(value) is not int or not 1 <= value <= MAX_REQUESTS:
        raise FormatError("invalid_value", f"{what} must be from 1 to {MAX_REQUESTS}")
    return value


def _check_run(value: Any, what: str = "run", *, allow_empty: bool) -> str:
    if value == "" and allow_empty:
        return value
    if (not isinstance(value, str) or _RUN_RE.fullmatch(value) is None
            or any(int(part) > _INT64_MAX for part in value.split("-"))):
        raise FormatError("invalid_value", f"{what} is not a well-formed run name")
    return value


def owner_hash(api_key: str) -> str:
    """The owner, step 2's: SHA-256 in lower-case hex of the API key as the gateway's
    lookupHash takes it, the bearer value after `Bearer ` in Authorization or the trimmed
    `x-api-key`. `api_key` is that value."""
    if not isinstance(api_key, str) or not api_key:
        raise FormatError("invalid_value", "API key")
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PoolTerms:
    """The four Pool terms the header binds, as the create sends them."""

    max_price: str
    finish_within: str
    on_deadline: str = POOL_DEFAULTS["on_deadline"]
    min_privacy: str = POOL_DEFAULTS["min_privacy"]

    def __post_init__(self) -> None:
        for name in POOL_FIELDS:
            _check_text(getattr(self, name), f"pool.{name}", MAX_POOL_TEXT_BYTES)

    @classmethod
    def from_create(cls, pool: Mapping[str, Any]) -> "PoolTerms":
        """The create's `pool` object with its defaults written out."""
        if not isinstance(pool, Mapping):
            raise FormatError("invalid_value", "pool must be an object")
        unknown = [name for name in pool if name not in POOL_FIELDS]
        if unknown:
            raise FormatError("invalid_fields", "pool has an unknown field")
        for name in ("max_price", "finish_within"):
            if name not in pool:
                raise FormatError("invalid_fields", f"pool.{name} is required")
        values = dict(POOL_DEFAULTS)
        values.update(pool)
        return cls(**{name: values[name] for name in POOL_FIELDS})

    def encode(self) -> bytes:
        return canonical(LABEL_HEADER_POOL, *(field_text(getattr(self, n)) for n in POOL_FIELDS))


@dataclass(frozen=True)
class Header:
    """The header of a sealed batch (Appendix C)."""

    suite: str
    key_id: str
    endpoint: str
    model: str
    count: int
    owner: str
    seal_id: bytes
    result_suite: str
    result_public_key: bytes
    pool: PoolTerms | None = None

    def __post_init__(self) -> None:
        _suite(self.suite)
        _check_hex(self.key_id, "key_id", 32)
        _check_text(self.endpoint, "endpoint", MAX_ENDPOINT_BYTES)
        _check_text(self.model, "model", MAX_MODEL_BYTES)
        _check_count(self.count)
        _check_hex(self.owner, "owner", 64)
        _require_bytes(self.seal_id, "seal_id", 16)
        result = _suite(self.result_suite)
        _require_bytes(self.result_public_key, "result public key", result.public_bytes)
        if self.pool is not None and not isinstance(self.pool, PoolTerms):
            raise FormatError("invalid_value", "pool")

    @property
    def kind(self) -> str:
        return "managed" if self.pool is None else "pool"

    def encode(self) -> bytes:
        raw = canonical(
            LABEL_HEADER,
            field_u64(HEADER_VERSION),
            field_text(self.suite),
            field_text(self.key_id),
            field_text(self.endpoint),
            field_text(self.model),
            field_u64(self.count),
            field_text(self.owner),
            bytes(self.seal_id),
            field_text(self.result_suite),
            bytes(self.result_public_key),
            b"" if self.pool is None else self.pool.encode(),
        )
        if len(raw) > MAX_HEADER_BYTES:
            raise FormatError("header_too_large")
        return raw


def _ascii(raw: bytes, what: str) -> str:
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        raise FormatError("invalid_header", f"{what} is not ASCII") from None


def parse_header(raw: bytes) -> Header:
    """The header's canonical bytes back to its fields, refusing any other bytes."""
    raw = _require_bytes(raw, "header")
    if len(raw) > MAX_HEADER_BYTES:
        raise FormatError("header_too_large")
    try:
        fields = _split_canonical(raw, LABEL_HEADER, 11)
        if _read_u64(fields[0], "v") != HEADER_VERSION:
            raise FormatError("invalid_header", "v")
        pool = None
        if fields[10]:
            pool_fields = _split_canonical(fields[10], LABEL_HEADER_POOL, 4)
            pool = PoolTerms(*(_ascii(f, "pool term") for f in pool_fields))
        header = Header(
            suite=_ascii(fields[1], "suite"),
            key_id=_ascii(fields[2], "key id"),
            endpoint=_ascii(fields[3], "endpoint"),
            model=_ascii(fields[4], "model"),
            count=_read_u64(fields[5], "count"),
            owner=_ascii(fields[6], "owner"),
            seal_id=fields[7],
            result_suite=_ascii(fields[8], "result suite"),
            result_public_key=fields[9],
            pool=pool,
        )
    except FormatError as exc:
        if exc.reason == "header_too_large":
            raise
        raise FormatError("invalid_header", exc.detail or exc.reason) from None
    if header.encode() != raw:
        raise FormatError("invalid_header", "not the canonical bytes")
    return header


def header_hash(header: bytes) -> bytes:
    return _sha256(_require_bytes(header, "header"))


def compute_batch_id(header: bytes, enc: bytes) -> str:
    """`batch_` or `batch_pool_`, then the first 16 bytes of SHA-256 of the batch-id input."""
    parsed = parse_header(header)
    enc = _require_bytes(enc, "enc", _suite(parsed.suite).enc_bytes)
    digest = _sha256(canonical(LABEL_BATCH_ID, bytes(header), enc))[:16].hex()
    return ("batch_pool_" if parsed.pool is not None else "batch_") + digest


def item_aad(index: int) -> bytes:
    """The additional data of sealed request i."""
    return canonical(LABEL_ITEM, field_u64(index))


def receipt_message(batch_id: str, header_hash_: bytes) -> bytes:
    return canonical(LABEL_RECEIPT, field_text(_check_batch_id(batch_id)),
                     _require_bytes(header_hash_, "header hash", 32))


def refusal_message(batch_id: str, header_hash_: bytes, reason: str) -> bytes:
    if reason not in REFUSAL_REASONS:
        raise FormatError("invalid_value", "reason")
    return canonical(LABEL_REFUSAL, field_text(_check_batch_id(batch_id)),
                     _require_bytes(header_hash_, "header hash", 32), field_text(reason))


def create_error_info(batch_id: str, header_hash_: bytes) -> bytes:
    return canonical(LABEL_CREATE_ERROR, field_text(_check_batch_id(batch_id)),
                     _require_bytes(header_hash_, "header hash", 32))


def create_error_message(batch_id: str, header_hash_: bytes, enc: bytes, ciphertext: bytes) -> bytes:
    return canonical(LABEL_CREATE_ERROR_SIG, field_text(_check_batch_id(batch_id)),
                     _require_bytes(header_hash_, "header hash", 32),
                     _sha256(_require_bytes(enc, "enc")), _sha256(_require_bytes(ciphertext, "ciphertext")))


def answer_info(batch_id: str, header_hash_: bytes, index: int, count: int, run: str) -> bytes:
    return canonical(LABEL_ANSWER, field_text(_check_batch_id(batch_id)),
                     _require_bytes(header_hash_, "header hash", 32), field_u64(index),
                     field_u64(count), field_text(run))


def answer_message(batch_id: str, header_hash_: bytes, index: int, count: int, run: str,
                   enc: bytes, ciphertext: bytes) -> bytes:
    return canonical(LABEL_ANSWER_SIG, field_text(_check_batch_id(batch_id)),
                     _require_bytes(header_hash_, "header hash", 32), field_u64(index),
                     field_u64(count), field_text(run), _sha256(_require_bytes(enc, "enc")),
                     _sha256(_require_bytes(ciphertext, "ciphertext")))


_SIG_FIELD = b',"sig":'


def summary_unsigned_bytes(summary: bytes) -> bytes:
    """The stored bytes before `,"sig":`, followed by the closing brace."""
    summary = _require_bytes(summary, "summary")
    if summary.count(_SIG_FIELD) != 1:
        raise FormatError("invalid_summary", "sig field")
    return summary[:summary.index(_SIG_FIELD)] + b"}"


def summary_message(batch_id: str, summary: bytes) -> bytes:
    return canonical(LABEL_FINAL, field_text(_check_batch_id(batch_id)),
                     _sha256(summary_unsigned_bytes(summary)))


def answer_object_name(batch_id: str, index: int, run: str) -> str:
    """artifacts/<id>/answers/<8 digits>.json; for Pool, <id>/answers/<8 digits>/<run>.json
    under the Pool artifact prefix."""
    if type(index) is not int or not 0 <= index < MAX_REQUESTS:
        raise FormatError("invalid_value", "index")
    if _is_pool_batch(batch_id):
        return f"{batch_id}/answers/{index:08d}/{_check_run(run, allow_empty=False)}.json"
    _check_run(run, allow_empty=True)
    if run:
        raise FormatError("invalid_value", "a managed job's answer has no run")
    return f"artifacts/{batch_id}/answers/{index:08d}.json"


def stored_receipt_name(batch_id: str) -> str:
    return f"accepted/{_check_batch_id(batch_id)}.json"


def final_summary_name(batch_id: str) -> str:
    return f"final/{_check_batch_id(batch_id)}.json"


def deletion_marker_name(batch_id: str) -> str:
    return f"deleted/{_check_batch_id(batch_id)}.json"


def parse_kept_items(items: str) -> list[tuple[int, int]]:
    """`items` of a kept entry: ascending, disjoint ranges `a` or `a-b` (a < b),
    not adjacent, in decimal without leading zeros (README.md, "Decisions", 4)."""
    if not isinstance(items, str) or not items:
        raise FormatError("invalid_value", "kept items")
    ranges: list[tuple[int, int]] = []
    previous = -2
    for part in items.split(","):
        match = _ITEMS_PART_RE.fullmatch(part)
        if match is None:
            raise FormatError("invalid_value", "kept items")
        first = int(match.group(1))
        last = first if match.group(2) is None else int(match.group(2))
        if match.group(2) is not None and not first < last:
            raise FormatError("invalid_value", "kept items range")
        if first <= previous + 1:
            raise FormatError("invalid_value", "kept items order")
        ranges.append((first, last))
        previous = last
    return ranges


def _format_kept_items(indexes: Sequence[int]) -> str:
    ordered = sorted(set(indexes))
    if not ordered:
        raise FormatError("invalid_value", "kept items")
    parts = []
    start = previous = ordered[0]
    for value in ordered[1:] + [None]:
        if value is not None and value == previous + 1:
            previous = value
            continue
        parts.append(str(start) if start == previous else f"{start}-{previous}")
        if value is not None:
            start = previous = value
    return ",".join(parts)


def kept_runs_by_index(kept: Sequence[Mapping[str, str]], count: int) -> list[str]:
    """The run that `kept` names for each index 0..count-1, each named exactly once."""
    runs: list[str | None] = [None] * count
    for entry in kept:
        for first, last in parse_kept_items(entry["items"]):
            if last >= count:
                raise FormatError("invalid_value", "kept names an index beyond count")
            for index in range(first, last + 1):
                if runs[index] is not None:
                    raise FormatError("invalid_value", "kept names an index twice")
                runs[index] = entry["run"]
    if any(run is None for run in runs):
        raise FormatError("invalid_value", "kept does not name every index")
    return [str(run) for run in runs]


# ---------------------------------------------------------------------------
# Appendix B's one spelling: a writer and a strict reader
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Field:
    name: str
    check: Callable[[Any, str], Any]
    optional: bool = False


def _uint(minimum: int = 0) -> Callable[[Any, str], int]:
    def check(value: Any, what: str) -> int:
        if type(value) is not int or not minimum <= value <= MAX_JSON_INT:
            raise FormatError("invalid_value", f"{what} must be an integer from {minimum} to 2^53")
        return value
    return check


def _const(expected: int) -> Callable[[Any, str], int]:
    def check(value: Any, what: str) -> int:
        if type(value) is not int or value != expected:
            raise FormatError("invalid_value", f"{what} must be {expected}")
        return value
    return check


def _hex(digits: int) -> Callable[[Any, str], str]:
    def check(value: Any, what: str) -> str:
        return _check_hex(value, what, digits)
    return check


def _b64(*, sizes: Sequence[int] | None = None, minimum: int | None = None) -> Callable[[Any, str], str]:
    def check(value: Any, what: str) -> str:
        decoded = _b64d(value, what)
        if sizes is not None and len(decoded) not in sizes:
            raise FormatError("invalid_value", f"{what} has the wrong length")
        if minimum is not None and len(decoded) < minimum:
            raise FormatError("invalid_value", f"{what} is too short")
        return value
    return check


def _text(max_bytes: int = MAX_JSON_INT) -> Callable[[Any, str], str]:
    def check(value: Any, what: str) -> str:
        return _check_text(value, what, max_bytes)
    return check


def _enum(*values: str) -> Callable[[Any, str], str]:
    def check(value: Any, what: str) -> str:
        if not isinstance(value, str) or value not in values:
            raise FormatError("invalid_value", f"{what} is not one of its values")
        return value
    return check


def _bool(value: Any, what: str) -> bool:
    if value is not True and value is not False:
        raise FormatError("invalid_value", f"{what} must be true or false")
    return value


def _batch_id_field(value: Any, what: str) -> str:
    return _check_batch_id(value, what)


def _run_field(value: Any, what: str) -> str:
    return _check_run(value, what, allow_empty=True)


def _named_run_field(value: Any, what: str) -> str:
    return _check_run(value, what, allow_empty=False)


def _items_field(value: Any, what: str) -> str:
    _check_text(value, what, MAX_JSON_INT)
    parse_kept_items(value)
    return value


def _object(fields: Sequence[_Field]) -> Callable[[Any, str], dict]:
    def check(value: Any, what: str) -> dict:
        return _check_object(value, fields, what)
    return check


def _list_of(item: Callable[[Any, str], Any], minimum: int = 0) -> Callable[[Any, str], list]:
    def check(value: Any, what: str) -> list:
        if not isinstance(value, list) or len(value) < minimum:
            raise FormatError("invalid_value", f"{what} must be a list")
        return [item(element, f"{what}[{i}]") for i, element in enumerate(value)]
    return check


def _check_object(value: Any, fields: Sequence[_Field], what: str) -> dict:
    if not isinstance(value, dict):
        raise FormatError("invalid_value", f"{what} must be an object")
    names = [f.name for f in fields if not f.optional or f.name in value]
    if list(value) != names:
        raise FormatError("invalid_fields", f"{what} does not have exactly its fields in order")
    return {f.name: f.check(value[f.name], f"{what}.{f.name}") for f in fields if f.name in value}


def _encode_json(value: Any) -> str:
    """Compact JSON for checked values, which never need an escape."""
    if isinstance(value, dict):
        return "{" + ",".join(f'"{k}":{_encode_json(v)}' for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_encode_json(v) for v in value) + "]"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) is int:
        return str(value)
    if isinstance(value, str):
        return f'"{value}"'
    raise TypeError(f"cannot encode {type(value).__name__}")


def _pairs_without_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise FormatError("duplicate_field", key)
        out[key] = value
    return out


def _refuse_constant(value: str) -> Any:
    raise FormatError("not_json", f"constant {value}")


def _refuse_fraction(value: str) -> Any:
    raise FormatError("not_one_spelling", "a number with a fraction or an exponent")


def _read_one_spelling(raw: bytes, *, limit: int, fields: Sequence[_Field], what: str) -> dict:
    """Size first, then the one spelling and the values, and nothing else."""
    raw = _require_bytes(raw, what)
    if len(raw) > limit:
        raise FormatError("too_large", f"{what} exceeds {limit} bytes")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise FormatError("not_one_spelling", f"{what} holds a byte that is not ASCII") from None
    try:
        value = json.loads(text, object_pairs_hook=_pairs_without_duplicates,
                           parse_constant=_refuse_constant, parse_float=_refuse_fraction)
    except FormatError:
        raise
    except (ValueError, RecursionError):
        raise FormatError("not_json", what) from None
    checked = _check_object(value, fields, what)
    if _encode_json(checked).encode("ascii") != raw:
        raise FormatError("not_one_spelling", what)
    return checked


def _write_one_spelling(value: dict, *, limit: int, fields: Sequence[_Field], what: str) -> bytes:
    raw = _encode_json(_check_object(value, fields, what)).encode("ascii")
    if len(raw) > limit:
        raise FormatError("too_large", f"{what} exceeds {limit} bytes")
    return raw


_SUITE_FIELD = _enum(SUITE_X25519, SUITE_XWING)
_ENC_FIELD = _b64(sizes=(32, 1120))
_SIG_FIELD_CHECK = _b64(sizes=(SIGNATURE_BYTES,))

_SEAL_BLOCK_FIELDS = (
    _Field("v", _const(1)),
    _Field("suite", _SUITE_FIELD),
    _Field("key_id", _hex(32)),
    _Field("enc", _ENC_FIELD),
    _Field("seal_id", _hex(32)),
    _Field("result_key", _object((_Field("suite", _SUITE_FIELD),
                                  _Field("public_key", _b64(sizes=(32, 1216)))))),
    _Field("count", _uint(1)),
)
_API_SEAL_FIELDS = (
    _Field("epoch", _hex(32)),
    _Field("header_hash", _hex(64)),
    _Field("receipt", _SIG_FIELD_CHECK),
)
_STORED_RECEIPT_FIELDS = (
    _Field("v", _const(1)),
    _Field("batch_id", _batch_id_field),
    _Field("header_hash", _hex(64)),
    _Field("epoch", _hex(32)),
    _Field("receipt", _SIG_FIELD_CHECK),
)
_SIGNED_REFUSAL_FIELDS = (
    _Field("batch_id", _batch_id_field),
    _Field("epoch", _hex(32)),
    _Field("reason", _enum(*REFUSAL_REASONS)),
    _Field("sig", _SIG_FIELD_CHECK),
)
_SEALED_DETAIL_FIELDS = (
    _Field("enc", _ENC_FIELD),
    _Field("ciphertext", _b64(minimum=MIN_SEALED_CIPHERTEXT_BYTES)),
    _Field("sig", _SIG_FIELD_CHECK),
)
_ARTIFACT_V3_FIELDS = (
    _Field("version", _const(3)),
    _Field("epoch", _hex(32)),
    _Field("wrapped_dek", _b64(sizes=(60,))),
    _Field("nonce", _b64(sizes=(12,))),
    _Field("ciphertext", _b64(minimum=MIN_ARTIFACT_CIPHERTEXT_BYTES)),
)
_RETURNED_ANSWER_FIELDS = (
    _Field("index", _uint()),
    _Field("run", _run_field),
    _Field("enc", _ENC_FIELD),
    _Field("ciphertext", _b64(minimum=MIN_SEALED_CIPHERTEXT_BYTES)),
    _Field("sig", _SIG_FIELD_CHECK),
)
_STORED_ANSWER_FIELDS = (
    (_Field("v", _const(1)),) + _RETURNED_ANSWER_FIELDS
    + (_Field("state", _object(_ARTIFACT_V3_FIELDS)),)
)
_USAGE_FIELDS = (
    _Field("prompt_tokens", _uint()),
    _Field("completion_tokens", _uint()),
    _Field("cost_microdollars", _uint()),
    _Field("is_byok", _bool),
)
_KEPT_FIELDS = (_Field("run", _named_run_field), _Field("items", _items_field))
_SUMMARY_FIELDS = (
    _Field("v", _const(1)),
    _Field("batch_id", _batch_id_field),
    _Field("header_hash", _hex(64)),
    _Field("epoch", _hex(32)),
    _Field("status", _enum(*SUMMARY_STATUSES)),
    _Field("count", _uint()),
    _Field("completed", _uint()),
    _Field("failed", _uint()),
    _Field("created_at", _uint()),
    _Field("finalized_at", _uint()),
    _Field("ended_at", _uint()),
    _Field("usage", _object(_USAGE_FIELDS)),
    _Field("kept", _list_of(_object(_KEPT_FIELDS), minimum=1), optional=True),
    _Field("sig", _SIG_FIELD_CHECK),
)
_DELETION_MARKER_FIELDS = (
    _Field("v", _const(1)),
    _Field("batch_id", _batch_id_field),
    _Field("owner", _hex(64)),
    _Field("by", _enum(*DELETION_BY)),
    _Field("at", _uint(1)),
)
_MANIFEST_POOL_FIELDS = (
    _Field("order_id", _text(MAX_POOL_TEXT_BYTES)),
    _Field("grade", _text(MAX_POOL_TEXT_BYTES)),
    _Field("limit_bps", _uint()),
    _Field("lifetime_seconds", _uint(1)),
    _Field("on_deadline", _text(MAX_POOL_TEXT_BYTES)),
    _Field("min_privacy", _text(MAX_POOL_TEXT_BYTES)),
    _Field("max_price", _text(MAX_POOL_TEXT_BYTES)),
    _Field("finish_within", _text(MAX_POOL_TEXT_BYTES)),
    _Field("instant", _bool),
)
_MANIFEST_V2_FIELDS = (
    _Field("v", _const(2)),
    _Field("batch_id", _batch_id_field),
    _Field("kind", _enum("managed", "pool")),
    _Field("sealed", _bool),
    _Field("owner", _hex(64)),
    _Field("endpoint", _text(MAX_ENDPOINT_BYTES)),
    _Field("model", _text(MAX_MODEL_BYTES)),
    _Field("count", _uint(1)),
    _Field("created_at", _uint(1)),
    _Field("deadline_bound", _uint()),
    _Field("epoch", _hex(32)),
    _Field("end_bound", _uint()),
    _Field("seal", _object((_Field("header_hash", _hex(64)),
                            _Field("result_suite", _SUITE_FIELD),
                            _Field("result_key", _b64(sizes=(32, 1216))))), optional=True),
    _Field("pool", _object(_MANIFEST_POOL_FIELDS), optional=True),
)


# --- the `seal` block of a create -------------------------------------------


@dataclass(frozen=True)
class SealBlock:
    suite: str
    key_id: str
    enc: bytes
    seal_id: bytes
    result_suite: str
    result_public_key: bytes
    count: int


def encode_seal_block(block: SealBlock) -> bytes:
    value = {
        "v": 1, "suite": block.suite, "key_id": block.key_id, "enc": _b64e(block.enc),
        "seal_id": _require_bytes(block.seal_id, "seal_id", 16).hex(),
        "result_key": {"suite": block.result_suite, "public_key": _b64e(block.result_public_key)},
        "count": block.count,
    }
    raw = _write_one_spelling(value, limit=MAX_SEAL_BLOCK_BYTES, fields=_SEAL_BLOCK_FIELDS, what="seal")
    parse_seal_block(raw)
    return raw


def parse_seal_block(raw: bytes) -> SealBlock:
    obj = _read_one_spelling(raw, limit=MAX_SEAL_BLOCK_BYTES, fields=_SEAL_BLOCK_FIELDS, what="seal")
    enc = _b64d(obj["enc"], "seal.enc")
    if len(enc) != SUITES[obj["suite"]].enc_bytes:
        raise FormatError("invalid_value", "seal.enc does not have its suite's length")
    result = obj["result_key"]
    public = _b64d(result["public_key"], "seal.result_key.public_key")
    if len(public) != SUITES[result["suite"]].public_bytes:
        raise FormatError("invalid_value", "seal.result_key.public_key does not have its suite's length")
    return SealBlock(obj["suite"], obj["key_id"], enc, bytes.fromhex(obj["seal_id"]),
                     result["suite"], public, obj["count"])


# --- a sealed request ---------------------------------------------------------


def encode_sealed_request(ciphertext: bytes) -> bytes:
    ciphertext = _require_bytes(ciphertext, "sealed request")
    if len(ciphertext) < MIN_SEALED_CIPHERTEXT_BYTES:
        raise FormatError("invalid_value", "a sealed request is at least 17 bytes")
    return b'"' + _b64e(ciphertext).encode("ascii") + b'"'


def parse_sealed_request(raw: bytes) -> bytes:
    """One element of `requests`: a JSON string, without escapes, of base64."""
    raw = _require_bytes(raw, "sealed request")
    if len(raw) < 2 or raw[:1] != b'"' or raw[-1:] != b'"':
        raise FormatError("invalid_request", "a sealed request is a string")
    try:
        value = raw[1:-1].decode("ascii")
    except UnicodeDecodeError:
        raise FormatError("invalid_request", "not base64") from None
    try:
        ciphertext = _b64d(value, "sealed request")
    except FormatError:
        raise FormatError("invalid_request", "not base64") from None
    if len(ciphertext) < MIN_SEALED_CIPHERTEXT_BYTES:
        raise FormatError("invalid_request", "a sealed request is at least 17 bytes")
    return ciphertext


# --- the `seal` object of the API's answers, and the stored receipt ---------


def encode_api_seal(*, epoch: str, header_hash_: bytes, receipt: bytes) -> bytes:
    """The `seal` object of the API's answers: `receipt` is in every one."""
    value = {"epoch": epoch, "header_hash": _require_bytes(header_hash_, "header hash", 32).hex(),
             "receipt": _b64e(_require_bytes(receipt, "receipt", SIGNATURE_BYTES))}
    return _write_one_spelling(value, limit=MAX_API_SEAL_BYTES, fields=_API_SEAL_FIELDS, what="seal")


def parse_api_seal(raw: bytes) -> dict:
    return _read_one_spelling(raw, limit=MAX_API_SEAL_BYTES, fields=_API_SEAL_FIELDS, what="seal")


def encode_handed_on_receipt(*, batch_id: str, epoch: str, header_hash_: bytes, receipt: bytes) -> bytes:
    """`{"id":..,"sealed":true,"seal":{..}}`: a stored receipt handed on, with no status."""
    seal = encode_api_seal(epoch=epoch, header_hash_=header_hash_, receipt=receipt)
    return b'{"id":"' + _check_batch_id(batch_id).encode("ascii") + b'","sealed":true,"seal":' + seal + b"}"


def encode_stored_receipt(*, batch_id: str, header_hash_: bytes, epoch: str, receipt: bytes) -> bytes:
    value = {"v": 1, "batch_id": batch_id, "header_hash": _require_bytes(header_hash_, "header hash", 32).hex(),
             "epoch": epoch, "receipt": _b64e(_require_bytes(receipt, "receipt", SIGNATURE_BYTES))}
    return _write_one_spelling(value, limit=MAX_STORED_RECEIPT_BYTES, fields=_STORED_RECEIPT_FIELDS,
                               what="stored receipt")


def parse_stored_receipt(raw: bytes) -> dict:
    return _read_one_spelling(raw, limit=MAX_STORED_RECEIPT_BYTES, fields=_STORED_RECEIPT_FIELDS,
                              what="stored receipt")


# --- the signed refusal and a validation error's sealed detail --------------


def encode_signed_refusal(*, batch_id: str, epoch: str, reason: str, sig: bytes) -> bytes:
    value = {"batch_id": batch_id, "epoch": epoch, "reason": reason,
             "sig": _b64e(_require_bytes(sig, "sig", SIGNATURE_BYTES))}
    return _write_one_spelling(value, limit=MAX_SIGNED_REFUSAL_BYTES, fields=_SIGNED_REFUSAL_FIELDS,
                               what="signed refusal")


def parse_signed_refusal(raw: bytes) -> dict:
    return _read_one_spelling(raw, limit=MAX_SIGNED_REFUSAL_BYTES, fields=_SIGNED_REFUSAL_FIELDS,
                              what="signed refusal")


def encode_sealed_detail(*, enc: bytes, ciphertext: bytes, sig: bytes) -> bytes:
    value = {"enc": _b64e(enc), "ciphertext": _b64e(ciphertext),
             "sig": _b64e(_require_bytes(sig, "sig", SIGNATURE_BYTES))}
    return _write_one_spelling(value, limit=MAX_DETAIL_BYTES, fields=_SEALED_DETAIL_FIELDS, what="detail")


def parse_sealed_detail(raw: bytes) -> dict:
    return _read_one_spelling(raw, limit=MAX_DETAIL_BYTES, fields=_SEALED_DETAIL_FIELDS, what="detail")


@dataclass(frozen=True)
class DetailPlaintext:
    index: int
    rule: str
    message: str


def _cut_utf8(message: str, limit: int) -> str:
    return message.encode("utf-8")[:limit].decode("utf-8", "ignore")


def _lone_surrogates_replaced(text: str) -> str:
    """`text` with each lone surrogate (U+D800 to U+DFFF, which a JSON escape can give
    but UTF-8 cannot carry) replaced by U+FFFD, as Go's JSON parser reads such an
    escape. JavaScript's JSON.parse keeps the lone surrogate; writing the string as
    UTF-8, or toWellFormed(), makes it U+FFFD. A pair of escapes that makes one
    character is not a surrogate here: the JSON parser has already joined it."""
    return "".join(chr(0xFFFD) if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in text)


def encode_detail_plaintext(index: int, rule: str, message: str) -> bytes:
    """The detail's plaintext, its `message` cut to fit 4096 bytes and the whole to 8 KiB."""
    if type(index) is not int or not 0 <= index < MAX_REQUESTS:
        raise FormatError("invalid_value", "index")
    if not isinstance(rule, str) or _RULE_RE.fullmatch(rule) is None:
        raise FormatError("invalid_value", "rule")
    if not isinstance(message, str):
        raise FormatError("invalid_value", "message")
    message = _cut_utf8(_lone_surrogates_replaced(message), MAX_DETAIL_MESSAGE_BYTES)
    while True:
        raw = json.dumps({"index": index, "rule": rule, "message": message},
                         separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(raw) <= MAX_DETAIL_PLAINTEXT_BYTES:
            return raw
        message = message[:-1]


def _whole_number(value: Any) -> int | None:
    """What a JSON number stands for as an index: its IEEE 754 binary64 value, the value
    every SDK's JSON parser gives, when that is a whole number. 1.0, 1e0, 10e-1 and
    1.0000000000000001 are 1, 1e-400 is 0; None for a value that is not whole (1.5,
    0.9999999999999999), that overflows to infinity (1e400), or that is not a number."""
    if type(value) is int:
        try:
            binary64 = float(value)
        except OverflowError:
            return None
    elif type(value) is float:
        binary64 = value
    else:
        return None
    if not binary64.is_integer():
        return None
    return int(binary64)


def parse_detail_plaintext(raw: bytes, *, count: int) -> DetailPlaintext:
    """The plaintext of a validation error's detail: JSON in UTF-8 as any JSON parser
    reads it, not in one spelling.

    Member names are compared exactly (after JSON's escapes are read); of a member
    given twice, the last counts; any other member is ignored. `index` is a number
    whose binary64 value is a whole number from 0 to count - 1; `rule` is 1 to 64 of
    the characters a-z, 0-9 and _; `message` is a string of at most 4096 bytes in UTF-8,
    in which an escape of a lone surrogate reads as U+FFFD and counts as its 3 bytes.
    A detail that lacks one of the three or has one of another type is refused. The
    bytes are valid UTF-8, which is checked before they are parsed: Go's JSON parser,
    and JavaScript's decoder when it is not fatal, would read an invalid byte as U+FFFD.
    """
    raw = _require_bytes(raw, "detail plaintext")
    if len(raw) > MAX_DETAIL_PLAINTEXT_BYTES:
        raise FormatError("too_large", "detail plaintext")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FormatError("not_utf8", "detail plaintext") from None
    try:
        value = json.loads(text, parse_constant=_refuse_constant)
    except FormatError:
        raise
    except (ValueError, RecursionError):
        raise FormatError("not_json", "detail plaintext") from None
    if not isinstance(value, dict):
        raise FormatError("invalid_value", "detail plaintext must be an object")
    for name in ("index", "rule", "message"):
        if name not in value:
            raise FormatError("invalid_fields", f"detail plaintext lacks {name}")
    index, rule, message = _whole_number(value["index"]), value["rule"], value["message"]
    if index is None or not 0 <= index < count:
        raise FormatError("invalid_value", "detail index")
    if not isinstance(rule, str) or _RULE_RE.fullmatch(rule) is None:
        raise FormatError("invalid_value", "detail rule")
    if not isinstance(message, str):
        raise FormatError("invalid_value", "detail message")
    message = _lone_surrogates_replaced(message)
    size = len(message.encode("utf-8"))
    if size > MAX_DETAIL_MESSAGE_BYTES:
        raise FormatError("invalid_value", "detail message is longer than 4096 bytes")
    return DetailPlaintext(index, rule, message)


# --- format 3 artifact (Appendix B), the manifest of schema 2 --------------


def encode_artifact_v3(*, epoch: str, wrapped_dek: bytes, nonce: bytes, ciphertext: bytes) -> dict:
    """A format 3 artifact as a checked object (it is nested in a stored answer)."""
    value = {"version": 3, "epoch": epoch, "wrapped_dek": _b64e(wrapped_dek), "nonce": _b64e(nonce),
             "ciphertext": _b64e(ciphertext)}
    return _check_object(value, _ARTIFACT_V3_FIELDS, "artifact")


def parse_artifact_v3(raw: bytes) -> dict:
    return _read_one_spelling(raw, limit=MAX_STORED_ANSWER_BYTES, fields=_ARTIFACT_V3_FIELDS,
                              what="artifact")


def _check_manifest_v2(obj: dict) -> dict:
    """The value rules of a manifest: those of step 2's reader (the id's form follows
    the kind, `pool` is present exactly for a Pool job, `deadline_bound`) and those the
    design states for schema 2 (`seal` present exactly when `sealed` is true, the
    result key's length). What a Pool term says, and `end_bound`'s value, are not a
    reader's rule."""
    pool_kind = obj["kind"] == "pool"
    if pool_kind != obj["batch_id"].startswith("batch_pool_"):
        raise FormatError("invalid_value", "manifest kind and batch id disagree")
    if pool_kind != ("pool" in obj):
        raise FormatError("invalid_value", "manifest pool block")
    if obj["sealed"] != ("seal" in obj):
        raise FormatError("invalid_value", "manifest seal object")
    if "seal" in obj:
        result_key = _b64d(obj["seal"]["result_key"], "manifest.seal.result_key")
        if len(result_key) != SUITES[obj["seal"]["result_suite"]].public_bytes:
            raise FormatError("invalid_value", "manifest result key length")
    if pool_kind:
        deadline = obj["created_at"] + obj["pool"]["lifetime_seconds"] + 3600
    else:
        deadline = obj["created_at"] + 86400
    if obj["deadline_bound"] != deadline:
        raise FormatError("invalid_value", "manifest deadline_bound")
    return obj


def encode_manifest_v2(value: Mapping[str, Any]) -> bytes:
    """A manifest of schema 2 from its fields (in their order; `seal` and `pool` as dicts)."""
    order = [f.name for f in _MANIFEST_V2_FIELDS]
    ordered = {name: value[name] for name in order if name in value}
    if len(ordered) != len(value):
        raise FormatError("invalid_fields", "manifest has an unknown field")
    if "pool" in ordered:
        ordered["pool"] = {f.name: ordered["pool"][f.name] for f in _MANIFEST_POOL_FIELDS
                           if f.name in ordered["pool"]}
    raw = _write_one_spelling(ordered, limit=MAX_MANIFEST_BYTES, fields=_MANIFEST_V2_FIELDS,
                              what="manifest")
    parse_manifest_v2(raw)
    return raw


def parse_manifest_v2(raw: bytes) -> dict:
    obj = _read_one_spelling(raw, limit=MAX_MANIFEST_BYTES, fields=_MANIFEST_V2_FIELDS, what="manifest")
    return _check_manifest_v2(obj)


# --- the stored answer, the answer as returned ------------------------------


def encode_stored_answer(*, index: int, run: str, enc: bytes, ciphertext: bytes, sig: bytes,
                         state: Mapping[str, Any]) -> bytes:
    value = {"v": 1, "index": index, "run": run, "enc": _b64e(enc), "ciphertext": _b64e(ciphertext),
             "sig": _b64e(_require_bytes(sig, "sig", SIGNATURE_BYTES)), "state": dict(state)}
    return _write_one_spelling(value, limit=MAX_STORED_ANSWER_BYTES, fields=_STORED_ANSWER_FIELDS,
                               what="stored answer")


def parse_stored_answer(raw: bytes) -> dict:
    return _read_one_spelling(raw, limit=MAX_STORED_ANSWER_BYTES, fields=_STORED_ANSWER_FIELDS,
                              what="stored answer")


def answer_as_returned(stored: bytes) -> bytes:
    """`index`, `run`, `enc`, `ciphertext`, `sig` as stored; `v` and `state` left out."""
    obj = parse_stored_answer(stored)
    value = {name: obj[name] for name in ("index", "run", "enc", "ciphertext", "sig")}
    return _write_one_spelling(value, limit=MAX_RETURNED_ANSWER_BYTES, fields=_RETURNED_ANSWER_FIELDS,
                               what="answer")


def _encode_returned_answer(*, index: int, run: str, enc: bytes, ciphertext: bytes, sig: bytes) -> bytes:
    value = {"index": index, "run": run, "enc": _b64e(enc), "ciphertext": _b64e(ciphertext),
             "sig": _b64e(sig)}
    return _write_one_spelling(value, limit=MAX_RETURNED_ANSWER_BYTES, fields=_RETURNED_ANSWER_FIELDS,
                               what="answer")


def parse_returned_answer(raw: bytes) -> dict:
    return _read_one_spelling(raw, limit=MAX_RETURNED_ANSWER_BYTES, fields=_RETURNED_ANSWER_FIELDS,
                              what="answer")


# --- the final summary, the deletion marker ----------------------------------


def _check_summary(obj: dict) -> dict:
    if obj["ended_at"] > obj["finalized_at"]:
        raise FormatError("invalid_value", "ended_at is later than finalized_at")
    if _is_pool_batch(obj["batch_id"]) != ("kept" in obj):
        raise FormatError("invalid_value", "kept is present exactly for a Pool job")
    if "kept" in obj:
        runs = [entry["run"] for entry in obj["kept"]]
        if len(set(runs)) != len(runs):
            raise FormatError("invalid_value", "kept names a run twice")
        # The record's order: by the first index each entry names.
        firsts = [parse_kept_items(entry["items"])[0][0] for entry in obj["kept"]]
        if any(a >= b for a, b in zip(firsts, firsts[1:])):
            raise FormatError("invalid_value", "kept is not in the order of each entry's first index")
    return obj


def encode_final_summary(*, batch_id: str, header_hash_: bytes, epoch: str, status: str, count: int,
                         completed: int, failed: int, created_at: int, finalized_at: int,
                         ended_at: int, usage: Mapping[str, Any],
                         kept: Sequence[Mapping[str, str]] | None, sig: bytes) -> bytes:
    value: dict[str, Any] = {
        "v": 1, "batch_id": batch_id, "header_hash": _require_bytes(header_hash_, "header hash", 32).hex(),
        "epoch": epoch, "status": status, "count": count, "completed": completed, "failed": failed,
        "created_at": created_at, "finalized_at": finalized_at, "ended_at": ended_at,
        "usage": {name: usage[name] for name in ("prompt_tokens", "completion_tokens",
                                                 "cost_microdollars", "is_byok")},
    }
    if kept is not None:
        value["kept"] = [{"run": entry["run"], "items": entry["items"]} for entry in kept]
    value["sig"] = _b64e(_require_bytes(sig, "sig", SIGNATURE_BYTES))
    raw = _write_one_spelling(value, limit=MAX_SUMMARY_BYTES, fields=_SUMMARY_FIELDS, what="summary")
    parse_final_summary(raw)
    return raw


def parse_final_summary(raw: bytes) -> dict:
    obj = _read_one_spelling(raw, limit=MAX_SUMMARY_BYTES, fields=_SUMMARY_FIELDS, what="summary")
    return _check_summary(obj)


def encode_deletion_marker(*, batch_id: str, owner: str, by: str, at: int) -> bytes:
    value = {"v": 1, "batch_id": batch_id, "owner": owner, "by": by, "at": at}
    return _write_one_spelling(value, limit=MAX_DELETION_MARKER_BYTES, fields=_DELETION_MARKER_FIELDS,
                               what="deletion marker")


def parse_deletion_marker(raw: bytes) -> dict:
    return _read_one_spelling(raw, limit=MAX_DELETION_MARKER_BYTES, fields=_DELETION_MARKER_FIELDS,
                              what="deletion marker")


def deletion_marker_counts(name: str, raw: bytes) -> bool:
    """A marker counts only under deleted/<batch id>.json of its own well-formed `batch_id`."""
    try:
        marker = parse_deletion_marker(raw)
    except FormatError:
        return False
    return isinstance(name, str) and name == deletion_marker_name(marker["batch_id"])


# ---------------------------------------------------------------------------
# The create body
# ---------------------------------------------------------------------------


def _skip_ws(data: bytes, position: int) -> int:
    while position < len(data) and data[position] in b" \t\n\r":
        position += 1
    return position


def _skip_string(data: bytes, position: int) -> int:
    position += 1
    while data[position] != 0x22:
        position += 2 if data[position] == 0x5C else 1
    return position + 1


def _skip_value(data: bytes, position: int) -> int:
    """The end of the value that starts at `position` in a document that is valid JSON."""
    if data[position] == 0x22:
        return _skip_string(data, position)
    if data[position] in b"{[":
        depth = 0
        while True:
            byte = data[position]
            if byte == 0x22:
                position = _skip_string(data, position)
                continue
            if byte in b"{[":
                depth += 1
            elif byte in b"}]":
                depth -= 1
                if depth == 0:
                    return position + 1
            position += 1
    while position < len(data) and data[position] not in b",]} \t\n\r":
        position += 1
    return position


def _member_spans(data: bytes, position: int) -> list[tuple[str, int, int]]:
    """The members of the object at `position` (valid JSON): (key, value start, value end)."""
    position = _skip_ws(data, position) + 1
    members = []
    position = _skip_ws(data, position)
    if data[position] == 0x7D:
        return members
    while True:
        start = _skip_ws(data, position)
        end = _skip_string(data, start)
        key = json.loads(data[start:end].decode("utf-8"))
        position = _skip_ws(data, end) + 1
        value_start = _skip_ws(data, position)
        value_end = _skip_value(data, value_start)
        members.append((key, value_start, value_end))
        position = _skip_ws(data, value_end)
        if data[position] == 0x7D:
            return members
        position += 1


def _element_spans(data: bytes, position: int) -> list[tuple[int, int]]:
    position = _skip_ws(data, position) + 1
    elements = []
    position = _skip_ws(data, position)
    if data[position] == 0x5D:
        return elements
    while True:
        start = _skip_ws(data, position)
        end = _skip_value(data, start)
        elements.append((start, end))
        position = _skip_ws(data, end)
        if data[position] == 0x5D:
            return elements
        position += 1


@dataclass(frozen=True)
class SealedCreateBody:
    endpoint: str
    model: str
    seal: SealBlock
    pool: PoolTerms | None
    pool_as_sent: dict | None
    requests: tuple[bytes, ...]


def _create_body_bytes(*, endpoint: str, model: str, seal_block: bytes,
                       pool: Mapping[str, str] | None, ciphertexts: Sequence[bytes]) -> bytes:
    out = [b'{"endpoint":"', _check_text(endpoint, "endpoint", MAX_ENDPOINT_BYTES).encode("ascii"),
           b'","model":"', _check_text(model, "model", MAX_MODEL_BYTES).encode("ascii"),
           b'","seal":', bytes(seal_block)]
    if pool is not None:
        PoolTerms.from_create(pool)
        out += [b',"pool":', _encode_json(dict(pool)).encode("ascii")]
    out += [b',"requests":[', b",".join(encode_sealed_request(c) for c in ciphertexts), b"]}"]
    return b"".join(out)


def encode_create_body(*, endpoint: str, model: str, seal_block: bytes,
                       pool: Mapping[str, str] | None, ciphertexts: Sequence[bytes]) -> bytes:
    """A sealed create in compact JSON: endpoint, model, seal, pool if there is one, requests."""
    if parse_seal_block(seal_block).count != len(ciphertexts):
        raise FormatError("count_mismatch")
    body = _create_body_bytes(endpoint=endpoint, model=model, seal_block=seal_block, pool=pool,
                              ciphertexts=ciphertexts)
    if len(body) > MAX_CREATE_BODY_BYTES:
        raise FormatError("create_too_large")
    return body


def _check_result_key(suite: str, public: bytes) -> None:
    """A rule about the clear part of a create: the suite can seal to the result key (a
    trial encapsulation succeeds). It refuses an X25519 point of small order, the
    all-zero key among them; an X-Wing key whose ML-KEM-768 part fails FIPS 203's
    modulus check; and an X-Wing key whose X25519 half is of small order."""
    try:
        check_public_key(suite, public)
    except FormatError as exc:
        raise FormatError("result_key_unusable", exc.reason) from None


def parse_sealed_create(body: bytes) -> SealedCreateBody:
    """A create with a `seal` block: fields in their fixed order, the `seal` block in its
    one spelling, every request a string. White space between tokens is as today's."""
    body = _require_bytes(body, "create")
    if len(body) > MAX_CREATE_BODY_BYTES:
        raise FormatError("create_too_large")
    try:
        document = json.loads(body.decode("utf-8"), object_pairs_hook=_pairs_without_duplicates,
                              parse_constant=_refuse_constant)
    except FormatError:
        raise
    except (ValueError, RecursionError):
        raise FormatError("create_not_json") from None
    if not isinstance(document, dict):
        raise FormatError("create_fields")
    expected = ["endpoint", "model", "seal"] + (["pool"] if "pool" in document else []) + ["requests"]
    if list(document) != expected:
        raise FormatError("create_fields", "endpoint, model, seal, pool if any, requests")
    spans = {key: (start, end) for key, start, end in _member_spans(body, 0)}
    endpoint = _check_text(document["endpoint"], "endpoint", MAX_ENDPOINT_BYTES)
    model = _check_text(document["model"], "model", MAX_MODEL_BYTES)
    seal = parse_seal_block(body[spans["seal"][0]:spans["seal"][1]])
    _check_result_key(seal.result_suite, seal.result_public_key)
    pool = None
    pool_as_sent = None
    if "pool" in document:
        pool = PoolTerms.from_create(document["pool"])
        pool_as_sent = dict(document["pool"])
    if not isinstance(document["requests"], list):
        raise FormatError("create_fields", "requests")
    if not all(isinstance(element, str) for element in document["requests"]):
        raise FormatError("invalid_request", "with a seal block every request is a string")
    requests = tuple(parse_sealed_request(body[start:end])
                     for start, end in _element_spans(body, spans["requests"][0]))
    if not 1 <= len(requests) <= MAX_REQUESTS:
        raise FormatError("invalid_request", "number of requests")
    if seal.count != len(requests):
        raise FormatError("count_mismatch")
    return SealedCreateBody(endpoint, model, seal, pool, pool_as_sent, requests)


# ---------------------------------------------------------------------------
# Sealing and opening: the client's side and a stand-in for the enclave's
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SealedCreate:
    header: bytes
    enc: bytes
    batch_id: str
    header_hash: bytes
    seal_block: bytes
    ciphertexts: tuple[bytes, ...]
    body: bytes

    def __repr__(self) -> str:
        return f"SealedCreate(batch_id={self.batch_id!r}, count={len(self.ciphertexts)})"


def _seal_create(*, endpoint: str, model: str, requests: Sequence[bytes], sealing_suite: str,
                 sealing_public_key: bytes, owner: str, result_suite: str, result_public_key: bytes,
                 pool: Mapping[str, str] | None, seal_id: bytes,
                 ikm_e: bytes) -> tuple[SealedCreate, _Schedule]:
    """The create sealed with the given seal id and sender randomness."""
    suite = _suite(sealing_suite)
    check_public_key(result_suite, result_public_key)
    header = Header(
        suite=suite.name, key_id=key_id(suite.name, sealing_public_key), endpoint=endpoint,
        model=model, count=len(requests), owner=owner, seal_id=seal_id, result_suite=result_suite,
        result_public_key=bytes(result_public_key),
        pool=None if pool is None else PoolTerms.from_create(pool),
    ).encode()
    enc, context, schedule = _hpke_sender(suite.kem_id, suite.kdf_id, suite.aead_id,
                                          sealing_public_key, header, ikm_e)
    ciphertexts = tuple(context.seal(item_aad(i), request) for i, request in enumerate(requests))
    seal_block = encode_seal_block(SealBlock(
        suite=suite.name, key_id=key_id(suite.name, sealing_public_key), enc=enc, seal_id=seal_id,
        result_suite=result_suite, result_public_key=bytes(result_public_key), count=len(requests)))
    body = encode_create_body(endpoint=endpoint, model=model, seal_block=seal_block, pool=pool,
                              ciphertexts=ciphertexts)
    sealed = SealedCreate(header=header, enc=enc, batch_id=compute_batch_id(header, enc),
                          header_hash=header_hash(header), seal_block=seal_block,
                          ciphertexts=ciphertexts, body=body)
    return sealed, schedule


def seal_create(*, endpoint: str, model: str, requests: Sequence[bytes], sealing_suite: str,
                sealing_public_key: bytes, owner: str, result_suite: str, result_public_key: bytes,
                pool: Mapping[str, str] | None = None) -> SealedCreate:
    """What the client does: a random seal id, one HPKE sender context to the sealing key
    with the header as info, request i sealed as the context's i-th message."""
    return _seal_create(endpoint=endpoint, model=model, requests=requests, sealing_suite=sealing_suite,
                        sealing_public_key=sealing_public_key, owner=owner, result_suite=result_suite,
                        result_public_key=result_public_key, pool=pool, seal_id=os.urandom(16),
                        ikm_e=os.urandom(_kem_randomness_bytes(_suite(sealing_suite).kem_id)))[0]


@dataclass(frozen=True)
class OpenedCreate:
    header: bytes
    batch_id: str
    header_hash: bytes
    body: SealedCreateBody
    requests: tuple[bytes, ...]

    def __repr__(self) -> str:
        return f"OpenedCreate(batch_id={self.batch_id!r}, count={len(self.requests)})"


def open_sealed_create(body: bytes, *, owner: str,
                       sealing_keys: Mapping[str, tuple[str, bytes]]) -> OpenedCreate:
    """The enclave's steps 2, 3, 5 and 6 for a sealed create. `sealing_keys` maps a key
    id to (suite, private key). The first request that does not open is the index of
    `sealed_request_invalid`."""
    create = parse_sealed_create(body)
    seal = create.seal
    _check_result_key(seal.result_suite, seal.result_public_key)
    if seal.key_id not in sealing_keys:
        raise FormatError("sealing_key_unknown")
    suite_name, private = sealing_keys[seal.key_id]
    if suite_name != seal.suite:
        raise FormatError("sealing_key_unknown")
    header = Header(
        suite=seal.suite, key_id=seal.key_id, endpoint=create.endpoint, model=create.model,
        count=seal.count, owner=owner, seal_id=seal.seal_id, result_suite=seal.result_suite,
        result_public_key=seal.result_public_key, pool=create.pool,
    ).encode()
    suite = _suite(seal.suite)
    try:
        context = _hpke_recipient(suite.kem_id, suite.kdf_id, suite.aead_id, private, seal.enc, header)[0]
    except FormatError:
        raise FormatError("sealed_request_invalid", index=0) from None
    opened = []
    for index, ciphertext in enumerate(create.requests):
        try:
            opened.append(context.open(item_aad(index), ciphertext))
        except FormatError:
            raise FormatError("sealed_request_invalid", f"index {index}", index=index) from None
    return OpenedCreate(header=header, batch_id=compute_batch_id(header, seal.enc),
                        header_hash=header_hash(header), body=create, requests=tuple(opened))


def sign_receipt(signing_seed: bytes, batch_id: str, header_hash_: bytes) -> bytes:
    return ed25519_sign(signing_seed, receipt_message(batch_id, header_hash_))


def make_signed_refusal(signing_seed: bytes, *, batch_id: str, header_hash_: bytes, epoch: str,
                        reason: str) -> bytes:
    sig = ed25519_sign(signing_seed, refusal_message(batch_id, header_hash_, reason))
    return encode_signed_refusal(batch_id=batch_id, epoch=epoch, reason=reason, sig=sig)


@dataclass(frozen=True)
class SealedAnswer:
    index: int
    run: str
    enc: bytes
    ciphertext: bytes
    sig: bytes

    def __repr__(self) -> str:
        return f"SealedAnswer(index={self.index}, run={self.run!r})"

    def stored(self, state: Mapping[str, Any]) -> bytes:
        return encode_stored_answer(index=self.index, run=self.run, enc=self.enc,
                                    ciphertext=self.ciphertext, sig=self.sig, state=state)

    def returned(self) -> bytes:
        return _encode_returned_answer(index=self.index, run=self.run, enc=self.enc,
                                       ciphertext=self.ciphertext, sig=self.sig)


def _seal_answer_and_schedule(*, batch_id: str, header_hash_: bytes, index: int, count: int, run: str,
                              result_suite: str, result_public_key: bytes, plaintext: bytes,
                              signing_seed: bytes, ikm_e: bytes) -> tuple[SealedAnswer, _Schedule]:
    """An answer sealed with the given sender randomness and signed by the epoch, with
    the KEM's output and the key schedule that sealed it (for the vectors)."""
    if len(plaintext) > MAX_ANSWER_PLAINTEXT_BYTES:
        raise FormatError("answer_too_large")
    if _is_pool_batch(batch_id):
        _check_run(run, allow_empty=False)
    elif run != "":
        raise FormatError("invalid_value", "a managed job's answer has no run")
    suite = _suite(result_suite)
    info = answer_info(batch_id, header_hash_, index, count, run)
    enc, context, schedule = _hpke_sender(suite.kem_id, suite.kdf_id, suite.aead_id, result_public_key,
                                          info, ikm_e)
    ciphertext = context.seal(b"", plaintext)
    sig = ed25519_sign(signing_seed, answer_message(batch_id, header_hash_, index, count, run, enc, ciphertext))
    return SealedAnswer(index, run, enc, ciphertext, sig), schedule


def _seal_answer(*, batch_id: str, header_hash_: bytes, index: int, count: int, run: str,
                 result_suite: str, result_public_key: bytes, plaintext: bytes, signing_seed: bytes,
                 ikm_e: bytes) -> SealedAnswer:
    """An answer sealed with the given sender randomness and signed by the epoch."""
    return _seal_answer_and_schedule(
        batch_id=batch_id, header_hash_=header_hash_, index=index, count=count, run=run,
        result_suite=result_suite, result_public_key=result_public_key, plaintext=plaintext,
        signing_seed=signing_seed, ikm_e=ikm_e)[0]


def seal_answer(*, batch_id: str, header_hash_: bytes, index: int, count: int, run: str,
                result_suite: str, result_public_key: bytes, plaintext: bytes,
                signing_seed: bytes) -> SealedAnswer:
    """What the enclave does with an item's result: sealed to the result key with an
    encapsulation of its own, and signed by the epoch."""
    return _seal_answer(batch_id=batch_id, header_hash_=header_hash_, index=index, count=count, run=run,
                        result_suite=result_suite, result_public_key=result_public_key,
                        plaintext=plaintext, signing_seed=signing_seed,
                        ikm_e=os.urandom(_kem_randomness_bytes(_suite(result_suite).kem_id)))


def _seal_validation_detail_and_schedule(*, batch_id: str, header_hash_: bytes, result_suite: str,
                                         result_public_key: bytes, plaintext: bytes, signing_seed: bytes,
                                         ikm_e: bytes) -> tuple[bytes, _Schedule]:
    if len(plaintext) > MAX_DETAIL_PLAINTEXT_BYTES:
        raise FormatError("too_large", "detail plaintext")
    suite = _suite(result_suite)
    info = create_error_info(batch_id, header_hash_)
    enc, context, schedule = _hpke_sender(suite.kem_id, suite.kdf_id, suite.aead_id, result_public_key,
                                          info, ikm_e)
    ciphertext = context.seal(b"", plaintext)
    sig = ed25519_sign(signing_seed, create_error_message(batch_id, header_hash_, enc, ciphertext))
    return encode_sealed_detail(enc=enc, ciphertext=ciphertext, sig=sig), schedule


def _seal_validation_detail(*, batch_id: str, header_hash_: bytes, result_suite: str,
                            result_public_key: bytes, plaintext: bytes, signing_seed: bytes,
                            ikm_e: bytes) -> bytes:
    return _seal_validation_detail_and_schedule(
        batch_id=batch_id, header_hash_=header_hash_, result_suite=result_suite,
        result_public_key=result_public_key, plaintext=plaintext, signing_seed=signing_seed, ikm_e=ikm_e)[0]


def seal_validation_detail(*, batch_id: str, header_hash_: bytes, result_suite: str,
                           result_public_key: bytes, plaintext: bytes, signing_seed: bytes) -> bytes:
    """A validation error's detail: sealed to the result key as an answer is, signed by the epoch."""
    return _seal_validation_detail(batch_id=batch_id, header_hash_=header_hash_, result_suite=result_suite,
                                   result_public_key=result_public_key, plaintext=plaintext,
                                   signing_seed=signing_seed,
                                   ikm_e=os.urandom(_kem_randomness_bytes(_suite(result_suite).kem_id)))


def make_final_summary(signing_seed: bytes, *, batch_id: str, header_hash_: bytes, epoch: str,
                       status: str, count: int, completed: int, failed: int, created_at: int,
                       finalized_at: int, ended_at: int, usage: Mapping[str, Any],
                       kept: Sequence[Mapping[str, str]] | None) -> bytes:
    """The final summary, signed over its bytes without `sig`."""
    placeholder = bytes(SIGNATURE_BYTES)
    unsigned = summary_unsigned_bytes(encode_final_summary(
        batch_id=batch_id, header_hash_=header_hash_, epoch=epoch, status=status, count=count,
        completed=completed, failed=failed, created_at=created_at, finalized_at=finalized_at,
        ended_at=ended_at, usage=usage, kept=kept, sig=placeholder))
    sig = ed25519_sign(signing_seed, canonical(LABEL_FINAL, field_text(batch_id), _sha256(unsigned)))
    summary = encode_final_summary(
        batch_id=batch_id, header_hash_=header_hash_, epoch=epoch, status=status, count=count,
        completed=completed, failed=failed, created_at=created_at, finalized_at=finalized_at,
        ended_at=ended_at, usage=usage, kept=kept, sig=sig)
    if summary_unsigned_bytes(summary) != unsigned:
        raise FormatError("invalid_summary", "unsigned bytes")
    return summary


def make_deletion_marker(*, batch_id: str, owner: str, by: str, at: int) -> bytes:
    return encode_deletion_marker(batch_id=batch_id, owner=owner, by=by, at=at)


# ---------------------------------------------------------------------------
# The client's checks
# ---------------------------------------------------------------------------


def _client_view(header: bytes, enc: bytes) -> tuple[Header, str, bytes]:
    parsed = parse_header(header)
    return parsed, compute_batch_id(header, enc), header_hash(header)


def check_receipt(receipt: bytes, *, batch_id: str, header_hash_: bytes, signing_public_key: bytes) -> None:
    """The receipt verifies with the epoch's result-signing key, for this id and header."""
    if not ed25519_verify(signing_public_key, receipt, receipt_message(batch_id, header_hash_)):
        raise FormatError("receipt_signature")


def check_api_seal(raw: bytes, *, header: bytes, enc: bytes, signing_public_key: bytes) -> dict:
    """The `seal` object of a reply: this header's hash, and a receipt that verifies."""
    _, batch_id, hh = _client_view(header, enc)
    seal = parse_api_seal(raw)
    if seal["header_hash"] != hh.hex():
        raise FormatError("receipt_header_hash")
    check_receipt(_b64d(seal["receipt"], "receipt"), batch_id=batch_id, header_hash_=hh,
                  signing_public_key=signing_public_key)
    return seal


def _answer_text(raw: bytes, what: str) -> str:
    """The bytes of an answer of the API as text: valid UTF-8 with no byte order mark,
    checked before they are parsed (not decoded leniently, and not as utf-8-sig)."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FormatError("not_utf8", what) from None
    if text.startswith(chr(0xFEFF)):
        raise FormatError("byte_order_mark", what)
    return text


def _as_binary64(value: Any) -> Any:
    """The numbers of a parsed answer as every SDK's JSON parser gives them: by their IEEE
    754 binary64 value, a whole one as the integer it is (3.0 and 0e0 are 3 and 0). A
    number that is not whole, or does not fit binary64, is left for the field's check to
    refuse."""
    if isinstance(value, dict):
        return {key: _as_binary64(member) for key, member in value.items()}
    if isinstance(value, list):
        return [_as_binary64(element) for element in value]
    if type(value) in (int, float):
        whole = _whole_number(value)
        return value if whole is None else whole
    return value


def _rebuilt(value: Any, fields: Sequence[_Field], what: str) -> bytes:
    """An object taken from an answer of the API, written again in its one spelling from
    its parsed members (names compared exactly, integers by their binary64 value)."""
    ordered = _in_order(_as_binary64(value), [f.name for f in fields])
    return _encode_json(_check_object(ordered, fields, what)).encode("ascii")


def _read_answer(raw: bytes, limit: int, what: str) -> Any:
    """An answer of the API that holds an Appendix C object: its size first, its bytes as
    UTF-8 with no byte order mark, then ordinary JSON, as a stock parser reads it: members
    in any order, white space as today's, and of a member given twice the last; names
    are compared exactly. Only the objects that are checked are written again in their
    one spelling, so a member given twice cannot change what verifies."""
    raw = _require_bytes(raw, what)
    if len(raw) > limit:
        raise FormatError("too_large", f"{what} exceeds {limit} bytes")
    text = _answer_text(raw, what)
    try:
        return json.loads(text, parse_constant=_refuse_constant)
    except FormatError:
        raise
    except (ValueError, RecursionError):
        raise FormatError("not_json", what) from None


def _in_order(value: Any, names: Sequence[str]) -> Any:
    """An object's members in the order of its one spelling (unknown members kept, last)."""
    if not isinstance(value, dict):
        return value
    ordered = {name: value[name] for name in names if name in value}
    ordered.update({name: member for name, member in value.items() if name not in ordered})
    return ordered


def check_handed_on_receipt(raw: bytes, *, header: bytes, enc: bytes, signing_public_key: bytes) -> dict:
    """`{"id":..,"sealed":true,"seal":{..}}` from an instance without the epoch. Like every
    answer of the API it is ordinary JSON, its members in any order; the `seal` object
    is written again in its one spelling, and that is what is checked."""
    _, batch_id, _ = _client_view(header, enc)
    document = _read_answer(raw, MAX_HANDED_ON_BYTES, "handed-on answer")
    if not isinstance(document, dict) or document.get("id") != batch_id:
        raise FormatError("receipt_batch_id")
    if document.get("sealed") is not True:
        raise FormatError("not_sealed", "handed-on answer")
    return check_api_seal(_rebuilt(document.get("seal"), _API_SEAL_FIELDS, "seal"),
                          header=header, enc=enc, signing_public_key=signing_public_key)


REFUSAL_ANSWER_CODE = "sealing_key_expired"


def encode_refusal_answer(refusal: bytes) -> bytes:
    """The body of `409 sealing_key_expired`: {"error":{"code":..,"refusal":{..}}}, the
    signed refusal in its one spelling."""
    parse_signed_refusal(refusal)
    return b'{"error":{"code":"' + REFUSAL_ANSWER_CODE.encode("ascii") + b'","refusal":' + bytes(refusal) + b"}}"


def refusal_from_answer(raw: bytes) -> bytes:
    """The signed refusal of a 409's body, written in its one spelling: the bytes a client
    checks, and those whose base64 the sealed job file keeps as `refusal`."""
    document = _read_answer(raw, MAX_REFUSAL_ANSWER_BYTES, "refusal answer")
    error = document.get("error") if isinstance(document, dict) else None
    if not isinstance(error, dict) or error.get("code") != REFUSAL_ANSWER_CODE or "refusal" not in error:
        raise FormatError("refusal_answer")
    refusal = _rebuilt(error["refusal"], _SIGNED_REFUSAL_FIELDS, "signed refusal")
    parse_signed_refusal(refusal)
    return refusal


REJECTED_ANSWER_CODE = "sealed_request_rejected"
_REJECTED_ENVELOPE = (b'{"error":{"code":"' + REJECTED_ANSWER_CODE.encode("ascii") + b'","detail":', b"}}")
# The body of 400 sealed_request_rejected: the detail's 16 KiB and the 54 bytes around it.
MAX_REJECTED_ANSWER_BYTES = MAX_DETAIL_BYTES + sum(len(part) for part in _REJECTED_ENVELOPE)


def encode_rejected_answer(detail: bytes) -> bytes:
    """The body of `400 sealed_request_rejected`: {"error":{"code":..,"detail":{..}}}, the
    sealed detail in its one spelling."""
    parse_sealed_detail(detail)
    return _REJECTED_ENVELOPE[0] + bytes(detail) + _REJECTED_ENVELOPE[1]


def detail_from_answer(raw: bytes) -> bytes:
    """The sealed detail of a 400's body, read as every answer of the API is and written in
    its one spelling: the bytes whose signature a client checks before it opens them."""
    document = _read_answer(raw, MAX_REJECTED_ANSWER_BYTES, "rejected answer")
    error = document.get("error") if isinstance(document, dict) else None
    if not isinstance(error, dict) or error.get("code") != REJECTED_ANSWER_CODE or "detail" not in error:
        raise FormatError("rejected_answer")
    detail = _rebuilt(error["detail"], _SEALED_DETAIL_FIELDS, "detail")
    parse_sealed_detail(detail)
    return detail


def check_refusal(raw: bytes, *, header: bytes, enc: bytes, signing_public_key: bytes) -> str:
    """A signed refusal for this batch: its reason. It says nothing about whether the batch exists."""
    _, batch_id, hh = _client_view(header, enc)
    refusal = parse_signed_refusal(raw)
    if refusal["batch_id"] != batch_id:
        raise FormatError("refusal_batch_id")
    message = refusal_message(batch_id, hh, refusal["reason"])
    if not ed25519_verify(signing_public_key, _b64d(refusal["sig"], "sig"), message):
        raise FormatError("refusal_signature")
    return refusal["reason"]


def open_validation_detail(raw: bytes, *, header: bytes, enc: bytes, result_private_key: bytes,
                           signing_public_key: bytes) -> DetailPlaintext:
    """The detail is shown only when its signature verifies, it opens and its plaintext holds."""
    parsed, batch_id, hh = _client_view(header, enc)
    detail = parse_sealed_detail(raw)
    detail_enc = _b64d(detail["enc"], "enc")
    ciphertext = _b64d(detail["ciphertext"], "ciphertext")
    if len(detail_enc) != _suite(parsed.result_suite).enc_bytes:
        raise FormatError("detail_enc_length", "enc of another length than the result suite's")
    if not ed25519_verify(signing_public_key, _b64d(detail["sig"], "sig"),
                          create_error_message(batch_id, hh, detail_enc, ciphertext)):
        raise FormatError("detail_signature")
    try:
        plaintext = hpke_open_single(parsed.result_suite, result_private_key, detail_enc,
                                     create_error_info(batch_id, hh), ciphertext)
    except FormatError:
        raise FormatError("detail_open") from None
    try:
        return parse_detail_plaintext(plaintext, count=parsed.count)
    except FormatError as exc:
        raise FormatError("detail_plaintext", exc.reason) from None


@dataclass(frozen=True)
class OpenedAnswer:
    index: int
    run: str
    plaintext: bytes

    def __repr__(self) -> str:
        return f"OpenedAnswer(index={self.index}, run={self.run!r}, bytes={len(self.plaintext)})"


def encode_read_response(*, batch_id: str, status: str, summary: bytes, answers: Sequence[bytes]) -> bytes:
    """The finished-answers branch's answer, with the members Appendix C names: the
    summary as stored in `final`, the answers as returned in `results`. A gateway's
    answer may hold other members of a batch object beside them."""
    parse_final_summary(summary)
    for answer in answers:
        parse_returned_answer(answer)
    return (b'{"id":"' + _check_batch_id(batch_id).encode("ascii") + b'","status":"' +
            _check_text(status, "status", 64).encode("ascii") + b'","sealed":true,"final":' + bytes(summary) +
            b',"results":[' + b",".join(bytes(a) for a in answers) + b"]}")


def read_response_parts(raw: bytes) -> tuple[bytes, list[bytes]]:
    """The summary and the answers of a read of a finished sealed job, each written back
    in its one spelling: the stored bytes that the signatures cover. The read itself is
    ordinary JSON, as _read_answer reads an answer of the API."""
    text = _answer_text(_require_bytes(raw, "read answer"), "read answer")
    try:
        document = json.loads(text, parse_constant=_refuse_constant)
    except FormatError:
        raise
    except (ValueError, RecursionError):
        raise FormatError("not_json", "read answer") from None
    if not isinstance(document, dict):
        raise FormatError("read_answer", "not an object")
    if document.get("sealed") is not True:
        raise FormatError("not_sealed", "read answer")
    final, results = document.get("final"), document.get("results")
    if not isinstance(final, dict) or not isinstance(results, list):
        raise FormatError("read_answer", "final and results")
    final = _in_order(_as_binary64(final), [f.name for f in _SUMMARY_FIELDS])
    final["usage"] = _in_order(final.get("usage"), [f.name for f in _USAGE_FIELDS])
    if isinstance(final.get("kept"), list):
        final["kept"] = [_in_order(entry, [f.name for f in _KEPT_FIELDS]) for entry in final["kept"]]
    summary = _encode_json(_check_object(final, _SUMMARY_FIELDS, "summary")).encode("ascii")
    answers = [_rebuilt(r, _RETURNED_ANSWER_FIELDS, "answer") for r in results]
    return summary, answers


def check_finished_answers(summary: bytes, answers: Sequence[bytes], *, header: bytes, enc: bytes,
                           epoch: str, result_private_key: bytes,
                           signing_public_key: bytes) -> list[OpenedAnswer]:
    """Step 3, "What the client checks", 1 to 4, with nothing but the sealed job file
    (its header, enc, epoch id, result key and the epoch's result-signing key).

    Nothing is opened before the whole set has passed checks 1 to 3.
    """
    parsed, batch_id, hh = _client_view(header, enc)
    _check_hex(epoch, "epoch", 32)
    # 1. The summary: its form, its batch id, header hash, epoch and count, its signature.
    try:
        obj = parse_final_summary(summary)
    except FormatError as exc:
        raise CheckError(1, "summary_spelling", exc.reason) from None
    if obj["batch_id"] != batch_id:
        raise CheckError(1, "summary_batch_id")
    if obj["header_hash"] != hh.hex():
        raise CheckError(1, "summary_header_hash")
    if obj["epoch"] != epoch:
        raise CheckError(1, "summary_epoch")
    if obj["count"] != parsed.count:
        raise CheckError(1, "summary_count")
    if not ed25519_verify(signing_public_key, _b64d(obj["sig"], "sig"), summary_message(batch_id, summary)):
        raise CheckError(1, "summary_signature")
    if parsed.pool is not None:
        try:
            runs = kept_runs_by_index(obj["kept"], parsed.count)
        except FormatError as exc:
            raise CheckError(1, "summary_kept", exc.detail) from None
    else:
        runs = [""] * parsed.count
    # 2. Exactly one answer for every index from 0 to count - 1.
    parsed_answers = []
    for position, raw in enumerate(answers):
        try:
            parsed_answers.append(parse_returned_answer(raw))
        except FormatError as exc:
            raise CheckError(2, "answer_spelling", exc.reason, index=position) from None
    indexes = sorted(a["index"] for a in parsed_answers)
    if indexes != list(range(parsed.count)):
        raise CheckError(2, "answer_set")
    # 3. Each answer's signature, with the run that the summary's kept names.
    result_enc_bytes = _suite(parsed.result_suite).enc_bytes
    for answer in parsed_answers:
        index = answer["index"]
        if answer["run"] != runs[index]:
            raise CheckError(3, "answer_run", index=index)
        answer_enc = _b64d(answer["enc"], "enc")
        ciphertext = _b64d(answer["ciphertext"], "ciphertext")
        message = answer_message(batch_id, hh, index, parsed.count, runs[index], answer_enc, ciphertext)
        if len(answer_enc) != result_enc_bytes:
            raise CheckError(3, "answer_enc_length", index=index)
        if not ed25519_verify(signing_public_key, _b64d(answer["sig"], "sig"), message):
            raise CheckError(3, "answer_signature", index=index)
    # 4. Each answer opens under the result key's private half.
    opened = []
    for answer in sorted(parsed_answers, key=lambda a: a["index"]):
        index = answer["index"]
        try:
            plaintext = hpke_open_single(
                parsed.result_suite, result_private_key, _b64d(answer["enc"], "enc"),
                answer_info(batch_id, hh, index, parsed.count, runs[index]),
                _b64d(answer["ciphertext"], "ciphertext"))
        except FormatError:
            raise CheckError(4, "answer_open", index=index) from None
        opened.append(OpenedAnswer(index, runs[index], plaintext))
    return opened


# ---------------------------------------------------------------------------
# The vectors of testdata/sealed-batches/
# ---------------------------------------------------------------------------

VECTOR_DIR = Path(__file__).resolve().parents[1] / "testdata" / "sealed-batches"
VECTOR_FILES = (
    "epochs.json",
    "header-and-id.json",
    "sealing.json",
    "receipt-refusal-detail.json",
    "answers.json",
    "deletion-marker.json",
    "spelling.json",
)
# The second salt: the first one's output spelled, by chance, a word this
# repository keeps out of its text inside one base64 value.
_VECTOR_SALT = b"trustedrouter-sealed-v1/test-vectors/2"


def _vector_bytes(name: str, size: int) -> bytes:
    """The fixed seeds and randomness of the vectors: SHAKE256 of a salt and a name."""
    return hashlib.shake_256(_VECTOR_SALT + b"\x00" + name.encode("ascii")).digest(size)


_EPOCH_SPECS = (("epoch", 1801000000), ("other-epoch", 1801086400))
_CALLERS = ("vector-caller-one-0001", "vector-caller-two-0002")
def _kept_of(runs: Sequence[str]) -> list[dict]:
    """`kept` for a Pool job whose index i counts the answer of runs[i], in the record's
    order: by the first index each entry names."""
    by_run: dict[str, list[int]] = {}
    for index, run in enumerate(runs):
        by_run.setdefault(run, []).append(index)
    return [{"run": run, "items": _format_kept_items(indexes)}
            for run, indexes in sorted(by_run.items(), key=lambda item: min(item[1]))]


_RUN_A = "1801101300000001-1"
_RUN_B = "1801101900000002-2"


@dataclass(frozen=True)
class _Case:
    name: str
    suite: str
    result_suite: str
    endpoint: str
    model: str
    count: int
    pool: dict | None
    created_at: int
    runs: tuple[str, ...] = ()


_CASES = (
    _Case("managed-x25519", SUITE_X25519, SUITE_X25519, "/v1/chat/completions",
          "meta-llama/llama-3.3-70b-instruct", 3, None, 1801100000),
    _Case("managed-xwing", SUITE_XWING, SUITE_XWING, "/v1/responses", "openai/gpt-oss-120b", 3,
          None, 1801100600),
    _Case("pool-x25519", SUITE_X25519, SUITE_X25519, "/v1/chat/completions",
          "trustedrouter/professional", 4, {"max_price": "150%", "finish_within": "2d"}, 1801101200,
          (_RUN_A, _RUN_A, _RUN_B, _RUN_A)),
    _Case("pool-xwing", SUITE_XWING, SUITE_XWING, "/v1/messages", "efficient", 4,
          {"max_price": "50.25%", "finish_within": "instant", "on_deadline": "spot", "min_privacy": "open"},
          1801101800, (_RUN_A, _RUN_A, _RUN_B, _RUN_A)),
    _Case("managed-xwing-result-x25519", SUITE_XWING, SUITE_X25519, "/v1/chat/completions",
          "qwen/qwen3-32b", 3, None, 1801102400),
    # Run 9-1 holds items 0-1 and run 10-1 item 2: the order of `kept` by first
    # index differs from the order of the run names.
    _Case("pool-x25519-kept-order", SUITE_X25519, SUITE_X25519, "/v1/chat/completions",
          "trustedrouter/efficient", 3, {"max_price": "75%", "finish_within": "6h"}, 1801103000,
          ("9-1", "9-1", "10-1")),
)

# What the client's checks make of each variant of answers.json: the number of
# the check that refuses it; only "valid" is accepted (step 3, "What the client
# checks").
_CLIENT_CHECK_OF_VARIANT = {
    "valid": None,
    "answers_in_another_order": None,
    "summary_signed_by_another_key": 1,
    "summary_changed_after_signing": 1,
    "summary_of_another_batch": 1,
    "summary_of_another_header": 1,
    "summary_of_another_epoch": 1,
    "summary_with_another_count": 1,
    "summary_with_kept_that_does_not_fit": 1,
    "shortened_set": 2,
    "answer_repeated": 2,
    "answer_repeated_in_place_of_another": 2,
    "answer_of_an_index_beyond_count": 2,
    "answer_of_another_batch": 3,
    "answer_of_another_index": 3,
    "answer_of_another_run": 3,
    "changed_byte": 3,
    "answer_with_an_enc_of_another_length": 3,
    "answer_that_does_not_open": 4,
}


def _lifetime_seconds(finish_within: str) -> int:
    """A Pool order's lifetime from its finish time as the create sends it (batch-api.md)."""
    if finish_within == "instant":
        return 60
    match = re.fullmatch(r"([1-9][0-9]*)([smhd])", finish_within)
    if match is None:
        raise FormatError("invalid_value", "finish_within")
    return int(match.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]


def _epochs() -> dict[str, tuple[bytes, EpochRecord, EpochKeys]]:
    out = {}
    for name, created_at in _EPOCH_SPECS:
        seed = _vector_bytes(f"{name}/seed", 32)
        record = EpochRecord(
            version=1, epoch_id=_vector_bytes(f"{name}/epoch_id", 16), created_at=created_at,
            seal_not_after=created_at + 7 * 86400, open_not_after=created_at + 42 * 86400,
            rule=EPOCH_RULE, genesis_digest="sha256:" + _vector_bytes(f"{name}/genesis", 32).hex(),
            genesis_list_issued_at=created_at - 3600)
        out[name] = (seed, record, derive_epoch_keys(seed, record))
    return out


def _request_plaintext(case: _Case, index: int) -> bytes:
    if case.endpoint == "/v1/responses":
        body: dict[str, Any] = {"input": f"Name a prime number larger than {10 * index + 7}.",
                                "max_output_tokens": 32}
    else:
        body = {"messages": [{"role": "user", "content": f"Say hello in language number {index}."}],
                "max_tokens": 32}
    return json.dumps({"custom_id": f"request-{index}", "body": body}, separators=(",", ":")).encode()


def _answer_plaintext(case: _Case, index: int) -> tuple[bytes, bool, int, int]:
    """(plaintext, failed, prompt tokens, completion tokens) of item `index`."""
    if index == 1:
        result = {"custom_id": f"request-{index}", "response": None,
                  "error": {"code": "batch_item_not_run", "message": "The item did not run before the job's hard end."}}
        return json.dumps(result, separators=(",", ":")).encode(), True, 0, 0
    prompt, completion = 11 + index, 3 + index
    result = {"custom_id": f"request-{index}", "response": {"status_code": 200, "body": {
        "id": f"gen-vector-{index}", "object": "chat.completion", "model": case.model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": f"Hello {index}."},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": completion,
                  "total_tokens": prompt + completion}}}, "error": None}
    return json.dumps(result, separators=(",", ":")).encode(), False, prompt, completion


def _decoy_plaintext(tag: str) -> bytes:
    """The plaintext of an answer that a client must refuse: never one of the real ones."""
    result = {"custom_id": f"decoy-{tag}", "response": None,
              "error": {"code": "decoy", "message": f"A decoy answer ({tag}) that a client refuses."}}
    return json.dumps(result, separators=(",", ":")).encode()


def _sealed_batch(case: _Case, tag: str, epoch: EpochKeys, owner: str,
                  result_public: bytes) -> tuple[SealedCreate, _Schedule]:
    suite = _suite(case.suite)
    requests = [_request_plaintext(case, i) for i in range(case.count)]
    return _seal_create(
        endpoint=case.endpoint, model=case.model, requests=requests, sealing_suite=case.suite,
        sealing_public_key=epoch.public_for(case.suite), owner=owner, result_suite=case.result_suite,
        result_public_key=result_public, pool=case.pool,
        seal_id=_vector_bytes(f"{case.name}/{tag}/seal_id", 16),
        ikm_e=_vector_bytes(f"{case.name}/{tag}/ikm_e", _kem_randomness_bytes(suite.kem_id)))


def _randomness(name: str, suite: str) -> bytes:
    return _vector_bytes(name, _kem_randomness_bytes(_suite(suite).kem_id))


def _state_artifact(name: str, epoch_id: str) -> dict:
    """A format 3 artifact in its form, as the item's state; its bytes are placeholders."""
    return encode_artifact_v3(epoch=epoch_id, wrapped_dek=_vector_bytes(f"{name}/wrapped_dek", 60),
                              nonce=_vector_bytes(f"{name}/nonce", 12),
                              ciphertext=_vector_bytes(f"{name}/ciphertext", 48))


def _ephemeral_x25519(ikm_e: bytes) -> dict:
    private, public = _kem_derive_key_pair(_KEM_DHKEM_X25519, ikm_e)
    return {"ephemeral_private_hex": private.hex(), "ephemeral_public_b64": _b64e(public)}


def _randomness_doc(suite: str, ikm_e: bytes) -> dict:
    doc: dict[str, Any] = {"ikm_e_hex": ikm_e.hex()}
    if suite == SUITE_X25519:
        doc.update(_ephemeral_x25519(ikm_e))
    else:
        doc["mlkem_m_hex"] = ikm_e[:32].hex()
        doc["ephemeral_x25519_private_hex"] = ikm_e[32:].hex()
    return doc


def _hpke_doc(enc: bytes, schedule: _Schedule) -> dict:
    """The KEM's output and the key schedule of one sealed message."""
    return {"enc_b64": _b64e(enc), "shared_secret_hex": schedule.shared_secret.hex(),
            "key_hex": schedule.key.hex(), "base_nonce_hex": schedule.base_nonce.hex(),
            "exporter_secret_hex": schedule.exporter_secret.hex()}


def _replace_json_field(raw: bytes, field: str, value: str) -> bytes:
    obj = json.loads(raw)
    obj[field] = value
    return _encode_json(obj).encode("ascii")


def _flip_b64_byte(value: str, position: int) -> str:
    data = bytearray(base64.b64decode(value))
    data[position] ^= 0x01
    return _b64e(bytes(data))


def _changed(text: str, old: str, new: str) -> str:
    """`text` with its one `old` replaced by `new`."""
    if text.count(old) != 1:
        raise AssertionError(f"not exactly one {old[:40]!r}")
    return text.replace(old, new)


class _Material:
    """Everything one case's vectors need, made once."""

    def __init__(self, case: _Case, epochs: dict) -> None:
        self.case = case
        self.epoch_seed, self.epoch_record, self.epoch = epochs["epoch"]
        self.other_epoch = epochs["other-epoch"][2]
        self.epoch_id = self.epoch_record.epoch_id.hex()
        self.other_epoch_id = epochs["other-epoch"][1].epoch_id.hex()
        self.api_key = _CALLERS[0]
        self.owner = owner_hash(self.api_key)
        self.other_owner = owner_hash(_CALLERS[1])
        self.result_seed = _vector_bytes(f"{case.name}/result/seed", 32)
        self.result_private, self.result_public = derive_key_pair(case.result_suite, self.result_seed)
        self.other_result_private, self.other_result_public = derive_key_pair(
            case.result_suite, _vector_bytes(f"{case.name}/other-result/seed", 32))
        self.sealed, self.schedule = _sealed_batch(case, "create", self.epoch, self.owner, self.result_public)
        self.sibling, _ = _sealed_batch(case, "sibling", self.epoch, self.owner, self.result_public)
        self.signing_seed = self.epoch.result_signing_seed
        self.pool = case.pool is not None

    # -- answers ----------------------------------------------------------------

    def runs(self) -> list[str]:
        if not self.pool:
            return [""] * self.case.count
        if len(self.case.runs) != self.case.count:
            raise AssertionError(f"{self.case.name}: a run for every index")
        return list(self.case.runs)

    def unkept_run(self, index: int) -> str:
        """A well-formed run whose answer for `index` does not count."""
        others = [run for run in self.runs() if run and run != self.runs()[index]]
        return others[0] if others else _RUN_A

    def answer_and_schedule(self, sealed: SealedCreate, index: int, run: str, *, tag: str = "answer",
                            result_public: bytes | None = None,
                            plaintext: bytes | None = None) -> tuple[SealedAnswer, _Schedule]:
        name = f"{self.case.name}/{tag}/{sealed.batch_id}/{index}/{run}"
        return _seal_answer_and_schedule(
            batch_id=sealed.batch_id, header_hash_=sealed.header_hash, index=index, count=self.case.count,
            run=run, result_suite=self.case.result_suite,
            result_public_key=self.result_public if result_public is None else result_public,
            plaintext=_answer_plaintext(self.case, index)[0] if plaintext is None else plaintext,
            signing_seed=self.signing_seed, ikm_e=_randomness(f"{name}/ikm_e", self.case.result_suite))

    def answer(self, sealed: SealedCreate, index: int, run: str, **options: Any) -> SealedAnswer:
        return self.answer_and_schedule(sealed, index, run, **options)[0]

    def answers(self, sealed: SealedCreate) -> list[tuple[SealedAnswer, _Schedule]]:
        return [self.answer_and_schedule(sealed, index, run) for index, run in enumerate(self.runs())]

    def summary_fields(self, sealed: SealedCreate) -> dict:
        case = self.case
        completed = failed = prompt = completion = 0
        for index in range(case.count):
            _, is_failed, p, c = _answer_plaintext(case, index)
            failed += is_failed
            completed += not is_failed
            prompt += p
            completion += c
        if self.pool:
            end_bound = case.created_at + _lifetime_seconds(case.pool["finish_within"]) + 3600 + 86400
            finalized_at, ended_at = end_bound + 120, end_bound
            status = "expired" if case.pool["finish_within"] == "instant" else "completed"
            kept = _kept_of(self.runs())
        else:
            finalized_at = ended_at = case.created_at + 1800
            status, kept = "completed", None
        return dict(batch_id=sealed.batch_id, header_hash_=sealed.header_hash, epoch=self.epoch_id,
                    status=status, count=case.count, completed=completed, failed=failed,
                    created_at=case.created_at, finalized_at=finalized_at, ended_at=ended_at,
                    usage={"prompt_tokens": prompt, "completion_tokens": completion,
                           "cost_microdollars": 17 * prompt + 61 * completion, "is_byok": False},
                    kept=kept)

    def summary(self, sealed: SealedCreate, seed: bytes | None = None, **changes: Any) -> bytes:
        fields = self.summary_fields(sealed)
        fields.update(changes)
        return make_final_summary(self.signing_seed if seed is None else seed, **fields)


def _epochs_set(epochs: dict) -> dict:
    out = {}
    for name, (seed, record, keys) in epochs.items():
        out[name] = {
            "seed_hex": seed.hex(),
            "record": {"version": record.version, "epoch_id": record.epoch_id.hex(),
                       "created_at": record.created_at, "seal_not_after": record.seal_not_after,
                       "open_not_after": record.open_not_after, "rule": record.rule,
                       "genesis_digest": record.genesis_digest,
                       "genesis_list_issued_at": record.genesis_list_issued_at},
            "record_canonical_hex": record.canonical().hex(),
            "salt_hex": _sha256(record.canonical()).hex(),
            "suites": {
                SUITE_X25519: {"derive_ikm_hex": keys.x25519_ikm.hex(), "private_hex": keys.x25519_private.hex(),
                               "public_b64": _b64e(keys.x25519_public), "id": keys.x25519_key_id},
                SUITE_XWING: {"derive_ikm_hex": keys.xwing_ikm.hex(), "private_hex": keys.xwing_private.hex(),
                              "public_b64": _b64e(keys.xwing_public), "id": keys.xwing_key_id},
            },
            "result_signing": {"alg": "Ed25519", "seed_hex": keys.result_signing_seed.hex(),
                               "public_b64": _b64e(keys.result_signing_public)},
        }
    return {
        "set": "epochs",
        "about": ("Test epochs, made from a seed and a record as step 1 says under \"Epochs\". "
                  "Every other set seals to and signs with \"epoch\"; \"other-epoch\" is the other key "
                  "of the cases that must not verify. An X25519 private key is listed unclamped, as "
                  "DeriveKeyPair gives it; Go's PrivateKey.Bytes() returns it clamped, and the public "
                  "key is the same either way."),
        "epochs": out,
    }


def _header_inputs(material: _Material, sealed: SealedCreate) -> dict:
    case = material.case
    return {
        "suite": case.suite, "key_id": material.epoch.key_id_for(case.suite), "endpoint": case.endpoint,
        "model": case.model, "count": case.count, "api_key_preimage": material.api_key,
        "owner": material.owner, "seal_id": parse_header(sealed.header).seal_id.hex(),
        "result_suite": case.result_suite, "result_public_b64": _b64e(material.result_public),
        "pool_as_sent": case.pool,
    }


def _header_set(materials: Sequence[_Material]) -> dict:
    cases = []
    for material in materials:
        sealed = material.sealed
        parsed = parse_header(sealed.header)
        cases.append({
            "name": material.case.name,
            "kind": parsed.kind,
            "inputs": _header_inputs(material, sealed),
            "pool_terms": None if parsed.pool is None else {n: getattr(parsed.pool, n) for n in POOL_FIELDS},
            "pool_block_hex": "" if parsed.pool is None else parsed.pool.encode().hex(),
            "header_hex": sealed.header.hex(),
            "header_b64": _b64e(sealed.header),
            "header_hash_hex": sealed.header_hash.hex(),
            "enc_b64": _b64e(sealed.enc),
            "batch_id_input_sha256_hex": _sha256(canonical(LABEL_BATCH_ID, sealed.header, sealed.enc)).hex(),
            "batch_id": sealed.batch_id,
        })
    base = materials[0]
    inputs = _header_inputs(base, base.sealed)
    refused = []
    for variant, changes in (
        ("model_with_quotation_mark", {"model": 'meta-llama/llama"3'}),
        ("model_with_backslash", {"model": "meta-llama\\llama"}),
        ("model_not_ascii", {"model": "meta-llama/llamà"}),
        ("model_with_tab", {"model": "meta-llama/\tllama"}),
        ("model_empty", {"model": ""}),
        ("model_too_long", {"model": "m" * (MAX_MODEL_BYTES + 1)}),
        ("endpoint_too_long", {"endpoint": "/" + "e" * MAX_ENDPOINT_BYTES}),
        ("pool_term_too_long", {"pool_as_sent": {"max_price": "1" * (MAX_POOL_TEXT_BYTES + 1),
                                                 "finish_within": "2d"}}),
        ("pool_without_finish_within", {"pool_as_sent": {"max_price": "150%"}}),
        ("pool_with_unknown_term", {"pool_as_sent": {"max_price": "150%", "finish_within": "2d",
                                                     "deadline": "spot"}}),
        ("count_zero", {"count": 0}),
        ("count_above_limit", {"count": MAX_REQUESTS + 1}),
        ("owner_upper_case", {"owner": base.owner.upper()}),
        ("key_id_too_short", {"key_id": inputs["key_id"][:31]}),
        ("result_public_key_of_another_suite", {"result_suite": SUITE_XWING}),
        ("unknown_suite", {"suite": "x448-hkdf-sha512-aes-256-gcm"}),
    ):
        changed = dict(inputs)
        changed.update(changes)
        try:
            Header(suite=changed["suite"], key_id=changed["key_id"], endpoint=changed["endpoint"],
                   model=changed["model"], count=changed["count"], owner=changed["owner"],
                   seal_id=bytes.fromhex(changed["seal_id"]), result_suite=changed["result_suite"],
                   result_public_key=base64.b64decode(changed["result_public_b64"]),
                   pool=None if changed["pool_as_sent"] is None else PoolTerms.from_create(changed["pool_as_sent"]))
        except FormatError:
            refused.append({"variant": variant, "inputs": changed, "expect": "refused"})
            continue
        raise AssertionError(f"header variant {variant} was not refused")
    return {
        "set": "header and id",
        "about": ("The header's canonical bytes (Appendix C), its SHA-256, and the batch id, which is "
                  "the first 16 bytes of SHA-256 over canonical(batch-id, header, enc) in hex after "
                  "batch_ or batch_pool_. `owner` is SHA-256 of `api_key_preimage` in lower-case hex: "
                  "the API key as the gateway takes it (README.md). `pool_as_sent` is the create's pool "
                  "object; `pool_terms` has its defaults written out."),
        "cases": cases,
        "refused_inputs": refused,
    }


def _open_expectation(body: bytes, owner: str, keys: Mapping[str, tuple[str, bytes]]) -> dict:
    try:
        open_sealed_create(body, owner=owner, sealing_keys=keys)
    except FormatError as exc:
        if exc.reason == "sealed_request_invalid":
            return {"opens": False, "first_failing_index": exc.index}
        return {"opens": False, "refused": exc.reason}
    return {"opens": True}


def _keys_of(material: _Material) -> dict[str, tuple[str, bytes]]:
    suite = material.case.suite
    return {material.epoch.key_id_for(suite): (suite, material.epoch.private_for(suite))}


def _body_with(material: _Material, **changes: Any) -> bytes:
    """The case's create body with some of its parts changed; the count is the number of
    requests unless `count` is given."""
    case, sealed = material.case, material.sealed
    seal = parse_seal_block(sealed.seal_block)
    values = dict(endpoint=case.endpoint, model=case.model, pool=case.pool, ciphertexts=list(sealed.ciphertexts),
                  enc=sealed.enc, result_public=material.result_public, count=None)
    values.update(changes)
    count = len(values["ciphertexts"]) if values["count"] is None else values["count"]
    block = encode_seal_block(SealBlock(
        suite=case.suite, key_id=seal.key_id, enc=values["enc"], seal_id=seal.seal_id,
        result_suite=case.result_suite, result_public_key=values["result_public"], count=count))
    return _create_body_bytes(endpoint=values["endpoint"], model=values["model"], seal_block=block,
                              pool=values["pool"], ciphertexts=values["ciphertexts"])


# A point of order 8 on Curve25519, little-endian: X25519 maps it to the all-zero result.
_X25519_ORDER_EIGHT = bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")


def _refused_bodies(materials: Sequence[_Material]) -> list[dict]:
    """Creates that are refused before anything is opened: their structure, and result
    keys that the suite cannot seal to."""
    x25519, xwing = materials[0], materials[1]
    if (x25519.case.result_suite, xwing.case.result_suite) != (SUITE_X25519, SUITE_XWING):
        raise AssertionError("the bodies of the refused creates")
    body = x25519.sealed.body.decode("ascii")
    case = x25519.case
    first = '"' + _b64e(x25519.sealed.ciphertexts[0]) + '"'
    cts = list(x25519.sealed.ciphertexts)
    unreduced = bytes([0x01, 0xFD]) + xwing.result_public[2:]  # first coefficient 0xD01 = 3329 = q
    out = []
    for variant, material, raw, reason in (
        ("fields_out_of_order", x25519,
         _changed(body, f'{{"endpoint":"{case.endpoint}","model":"{case.model}",',
                  f'{{"model":"{case.model}","endpoint":"{case.endpoint}",'), "create_fields"),
        ("a_field_name_in_another_case", x25519, _changed(body, '{"endpoint":', '{"Endpoint":'), "create_fields"),
        ("an_unknown_field", x25519, body[:-1] + ',"extra":1}', "create_fields"),
        ("a_duplicate_field", x25519, _changed(body, '"model":', '"model":"x","model":'), "duplicate_field"),
        ("a_mix_of_kinds", x25519, _changed(body, first, '{"custom_id":"a","body":{}}'), "invalid_request"),
        ("an_escape_in_a_request", x25519, _changed(body, first, first[:1] + "\\u0041" + first[2:]),
         "invalid_request"),
        ("white_space_in_the_seal_block", x25519, _changed(body, '"seal":{"v":1,', '"seal":{"v": 1,'),
         "not_one_spelling"),
        ("no_requests", x25519, body[:body.index('"requests":[')] + '"requests":[]}', "invalid_request"),
        ("count_differs_from_the_requests", x25519,
         _body_with(x25519, ciphertexts=cts[:1] + cts[2:], count=case.count).decode("ascii"), "count_mismatch"),
        ("result_key_x25519_all_zero", x25519,
         _body_with(x25519, result_public=bytes(32)).decode("ascii"), "result_key_unusable"),
        ("result_key_x25519_of_small_order", x25519,
         _body_with(x25519, result_public=_X25519_ORDER_EIGHT).decode("ascii"), "result_key_unusable"),
        ("result_key_xwing_mlkem_not_reduced", xwing,
         _body_with(xwing, result_public=unreduced).decode("ascii"), "result_key_unusable"),
        ("result_key_xwing_x25519_half_of_small_order", xwing,
         _body_with(xwing, result_public=xwing.result_public[:1184] + bytes(32)).decode("ascii"),
         "result_key_unusable"),
    ):
        expect = _open_expectation(raw.encode("ascii"), material.owner, _keys_of(material))
        if expect != {"opens": False, "refused": reason}:
            raise AssertionError(f"{variant}: {expect}")
        out.append({"variant": variant, "case": material.case.name, "owner": material.owner,
                    "body_json": raw, "expect": {"refused": reason}})
    return out


def _sealing_set(materials: Sequence[_Material]) -> dict:
    cases = []
    for material in materials:
        case, sealed, epoch = material.case, material.sealed, material.epoch
        suite = case.suite
        keys = _keys_of(material)
        requests = []
        for index, ciphertext in enumerate(sealed.ciphertexts):
            nonce = bytes(a ^ b for a, b in zip(material.schedule.base_nonce, index.to_bytes(12, "big")))
            requests.append({"index": index, "plaintext": _request_plaintext(case, index).decode("ascii"),
                             "aad_hex": item_aad(index).hex(), "nonce_hex": nonce.hex(),
                             "ciphertext_b64": _b64e(ciphertext)})
        variants = []
        cts = list(sealed.ciphertexts)
        changed_byte = list(cts)
        changed_byte[1] = bytes([changed_byte[1][0] ^ 1]) + changed_byte[1][1:]
        other_pool = None if case.pool is None else dict(case.pool, max_price="151%")
        for variant, owner, body in (
            ("another_owner", material.other_owner, sealed.body),
            ("another_endpoint", material.owner,
             _body_with(material, endpoint="/v1/messages" if case.endpoint != "/v1/messages"
                        else "/v1/chat/completions")),
            ("another_model", material.owner, _body_with(material, model=case.model + "-instruct")),
            ("another_count", material.owner, _body_with(material, ciphertexts=cts[:-1])),
            ("another_result_key", material.owner, _body_with(material, result_public=material.other_result_public)),
            ("another_pool", material.owner,
             _body_with(material, pool=other_pool) if case.pool is not None
             else _body_with(material, pool={"max_price": "150%", "finish_within": "2d"})),
            ("another_enc", material.owner, _body_with(material, enc=material.sibling.enc)),
            ("request_left_out_count_lowered", material.owner, _body_with(material, ciphertexts=cts[:1] + cts[2:])),
            ("request_left_out_count_kept_by_a_repeat", material.owner,
             _body_with(material, ciphertexts=cts[:1] + cts[2:] + cts[-1:])),
            ("requests_moved", material.owner, _body_with(material, ciphertexts=[cts[1], cts[0]] + cts[2:])),
            ("request_repeated", material.owner, _body_with(material, ciphertexts=[cts[0], cts[0]] + cts[2:])),
            ("request_changed_byte", material.owner, _body_with(material, ciphertexts=changed_byte)),
        ):
            expect = _open_expectation(body, owner, keys)
            if expect.get("opens", True) or "first_failing_index" not in expect:
                raise AssertionError(f"{case.name}: {variant}: {expect}")
            variants.append({"variant": variant, "owner": owner, "body_json": body.decode("ascii"),
                             "expect": expect})
        if _open_expectation(sealed.body, material.owner, keys) != {"opens": True}:
            raise AssertionError(f"{case.name}: the create does not open")
        cases.append({
            "name": case.name,
            "recipient": {"suite": suite, "epoch": "epoch", "key_id": epoch.key_id_for(suite),
                          "private_hex": epoch.private_for(suite).hex(),
                          "public_b64": _b64e(epoch.public_for(suite))},
            "sender_randomness": _randomness_doc(suite, _randomness(f"{case.name}/create/ikm_e", suite)),
            "owner": material.owner,
            "info_hex": sealed.header.hex(),
            "enc_b64": _b64e(sealed.enc),
            "key_schedule": {"shared_secret_hex": material.schedule.shared_secret.hex(),
                             "key_hex": material.schedule.key.hex(),
                             "base_nonce_hex": material.schedule.base_nonce.hex(),
                             "exporter_secret_hex": material.schedule.exporter_secret.hex()},
            "requests": requests,
            "seal_block_json": sealed.seal_block.decode("ascii"),
            "create_body_json": sealed.body.decode("ascii"),
            "batch_id": sealed.batch_id,
            "header_hash_hex": sealed.header_hash.hex(),
            "bodies_that_must_not_open": variants,
        })
    return {
        "set": "sealing",
        "about": ("One HPKE sender context per create (RFC 9180 base mode, empty psk) to the epoch's key "
                  "of the case's suite, with the header as info; request i is the context's i-th message, "
                  "with canonical(batch-item, i) as additional data. Sender randomness: for X25519 the "
                  "ephemeral key pair is DeriveKeyPair(ikm_e); for X-Wing ikm_e is ML-KEM-768's m (32 bytes) "
                  "followed by the ephemeral X25519 private key (32 bytes). In bodies_that_must_not_open, "
                  "`owner` is the caller's key hash that the opening instance computes, and the body is read "
                  "and its header built but a request does not open: `first_failing_index` is the index of "
                  "`400 sealed_request_invalid`. bodies_that_are_refused are refused before anything is "
                  "opened, with `400` (their `refused` word is this implementation's name for the rule)."),
        "cases": cases,
        "bodies_that_are_refused": _refused_bodies(materials),
    }


def _batch_doc(sealed: SealedCreate) -> dict:
    return {"batch_id": sealed.batch_id, "header_b64": _b64e(sealed.header), "enc_b64": _b64e(sealed.enc),
            "header_hash_hex": sealed.header_hash.hex()}


def _out_of_order(raw: bytes) -> bytes:
    """`raw` as another JSON writer might send it: the members of every object in reverse
    order, and white space between the tokens."""
    def reverse(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: reverse(value[key]) for key in reversed(list(value))}
        if isinstance(value, list):
            return [reverse(element) for element in value]
        return value
    out = json.dumps(reverse(json.loads(raw)), indent=1).encode("ascii")
    if out == raw or b"\n" not in out:
        raise AssertionError("out of order")
    return out


def _given_twice(raw: bytes, member: bytes, other: bytes, *, last_right: bool) -> bytes:
    """`raw` with `member` (`"name":value`, once in it) given twice: `other` first and
    `member` last, or `member` first and `other` last."""
    if raw.count(member) != 1 or member == other or member.split(b":")[0] != other.split(b":")[0]:
        raise AssertionError("member given twice")
    return raw.replace(member, other + b"," + member if last_right else member + b"," + other)


def _once(raw: bytes, old: bytes, new: bytes) -> bytes:
    if raw.count(old) != 1:
        raise AssertionError(f"not once: {old!r}")
    return raw.replace(old, new)


# The cases whose answers are also given as a client may receive them: how a client reads
# an answer does not depend on the suite or the kind of job.
_AS_RECEIVED_CASES = ("managed-x25519", "pool-xwing")
_NOT_UTF8_MEMBER = b'"note":"\xff",'
# The same member with a byte that is UTF-8: a member other than those shown is ignored, so
# a reader that refused it would refuse the bytes above for another reason than theirs.
_ANOTHER_MEMBER = b'"note":"m",'
_BYTE_ORDER_MARK = b"\xef\xbb\xbf"


def _answers_as_received(material: _Material, *, refusal_answer: bytes, handed_on: bytes,
                         rejected_answer: bytes, with_size_limit: bool) -> list[dict]:
    """The 409 body, the handed-on answer and the 400 body as a client may receive them,
    each with what the client makes of it: bytes that are not UTF-8 or that begin with a
    byte order mark, a member name in another case or with an escape, and for the 400
    body its one spelling, another order, a member given twice and its size limit."""
    sealed = material.sealed
    public = material.epoch.result_signing_public
    escape = b"\x5cu00"
    detail = parse_sealed_detail(detail_from_answer(rejected_answer))
    detail_message = create_error_message(sealed.batch_id, sealed.header_hash, _b64d(detail["enc"], "enc"),
                                          _b64d(detail["ciphertext"], "ciphertext"))
    right_sig = b'"sig":"' + detail["sig"].encode("ascii") + b'"'
    wrong_sig = b'"sig":"' + _b64e(ed25519_sign(material.other_epoch.result_signing_seed,
                                                detail_message)).encode("ascii") + b'"'

    def verdict(kind: str, body: bytes) -> dict:
        try:
            if kind == "409":
                check_refusal(refusal_from_answer(body), header=sealed.header, enc=sealed.enc,
                              signing_public_key=public)
            elif kind == "handed_on":
                check_handed_on_receipt(body, header=sealed.header, enc=sealed.enc, signing_public_key=public)
            else:
                open_validation_detail(detail_from_answer(body), header=sealed.header, enc=sealed.enc,
                                       result_private_key=material.result_private, signing_public_key=public)
        except FormatError as exc:
            return {"accepted": False, "reason": exc.reason}
        return {"accepted": True}

    out = []
    for kind, body, name, other_case, escaped in (
        ("409", refusal_answer, b'"reason":', b'"Reason":', b'"re' + escape + b'61son":'),
        ("handed_on", handed_on, b'"receipt":', b'"Receipt":', b'"rec' + escape + b'65ipt":'),
        ("400", rejected_answer, b'"sig":', b'"Sig":', b'"s' + escape + b'69g":'),
    ):
        variants = [
            ("with_another_member", body[:1] + _ANOTHER_MEMBER + body[1:], True),
            ("with_a_byte_that_is_not_utf8", body[:1] + _NOT_UTF8_MEMBER + body[1:], False),
            ("with_a_byte_order_mark", _BYTE_ORDER_MARK + body, False),
            ("with_a_member_name_in_another_case", _once(body, name, other_case), False),
            ("with_an_escape_in_a_member_name", _once(body, name, escaped), True),
        ]
        if kind == "handed_on":
            variants += [
                ("not_sealed", _once(body, b'"sealed":true', b'"sealed":false'), False),
                ("without_sealed", _once(body, b'"sealed":true,', b""), False),
            ]
        if kind == "400":
            variants += [
                ("in_its_one_spelling", body, True),
                ("in_another_order", _out_of_order(body), True),
                ("sig_given_twice_last_right", _given_twice(body, right_sig, wrong_sig, last_right=True), True),
                ("sig_given_twice_last_wrong", _given_twice(body, right_sig, wrong_sig, last_right=False), False),
            ]
        if with_size_limit:
            # White space after the first brace, to the limit and one byte past it: the one
            # byte over is refused before it is parsed.
            limit = {"409": MAX_REFUSAL_ANSWER_BYTES, "handed_on": MAX_HANDED_ON_BYTES,
                     "400": MAX_REJECTED_ANSWER_BYTES}[kind]
            for variant, size, accepted in (("at_its_size_limit", limit, True),
                                            ("one_byte_over_its_size_limit", limit + 1, False)):
                padded = body[:1] + b" " * (size - len(body)) + body[1:]
                if len(padded) != size:
                    raise AssertionError(variant)
                variants.append((variant, padded, accepted))
        for variant, raw, accepted in variants:
            expect = verdict(kind, raw)
            if expect["accepted"] != accepted:
                raise AssertionError(f"{kind}_{variant}: {expect}")
            out.append({"variant": f"{kind}_{variant}", "answer": kind, "body_b64": _b64e(raw), "expect": expect})
    return out


def _reads_as_received(material: _Material, read_response: bytes) -> list[dict]:
    """The read of a finished job as a client may receive it, with what the client makes
    of it: bytes that are not UTF-8 or begin with a byte order mark, a member name in
    another case or with an escape, and integers of a rebuilt object in other forms."""
    sealed, case = material.sealed, material.case
    created_at = parse_final_summary(read_response_parts(read_response)[0])["created_at"]
    escape = b"\x5cu00"
    variants = [
        ("with_another_member", read_response[:1] + _ANOTHER_MEMBER + read_response[1:], True),
        ("not_sealed", _once(read_response, b'"sealed":true', b'"sealed":false'), False),
        ("without_sealed", _once(read_response, b'"sealed":true,', b""), False),
        ("with_a_byte_that_is_not_utf8", read_response[:1] + _NOT_UTF8_MEMBER + read_response[1:], False),
        ("with_a_byte_order_mark", _BYTE_ORDER_MARK + read_response, False),
        ("with_a_member_name_in_another_case", _once(read_response, b'"created_at":', b'"Created_at":'), False),
        ("with_an_escape_in_a_member_name", _once(read_response, b'"created_at":', b'"cre' + escape + b'61ted_at":'),
         True),
        ("count_with_a_fraction", _once(read_response, b'"count":%d,' % case.count, b'"count":%d.0,' % case.count),
         True),
        ("index_with_an_exponent", _once(read_response, b'"index":0,', b'"index":0e0,'), True),
        ("created_at_not_whole", _once(read_response, b'"created_at":%d,' % created_at,
                                       b'"created_at":%d.5,' % created_at), False),
        ("created_at_outside_its_range", _once(read_response, b'"created_at":%d,' % created_at,
                                               b'"created_at":-1,'), False),
    ]
    out = []
    for variant, raw, accepted in variants:
        try:
            check_finished_answers(*read_response_parts(raw), header=sealed.header, enc=sealed.enc,
                                   epoch=material.epoch_id, result_private_key=material.result_private,
                                   signing_public_key=material.epoch.result_signing_public)
        except CheckError as exc:
            expect: dict[str, Any] = {"accepted": False, "check": exc.check, "reason": exc.reason}
        except FormatError as exc:
            expect = {"accepted": False, "reason": exc.reason}
        else:
            expect = {"accepted": True}
        if expect["accepted"] != accepted:
            raise AssertionError(f"{variant}: {expect}")
        out.append({"variant": variant, "body_b64": _b64e(raw), "expect": expect})
    return out


def _enc_of_another_length(result_suite: str, label: str) -> bytes:
    """Fixed bytes of the other suite's encapsulation length, for an `enc` of `result_suite`."""
    lengths = {_suite(SUITE_X25519).enc_bytes, _suite(SUITE_XWING).enc_bytes}
    length = (lengths - {_suite(result_suite).enc_bytes}).pop()
    return hashlib.shake_256(label.encode("ascii")).digest(length)


def _escape_of(*code_units: int) -> bytes:
    """JSON's escapes of UTF-16 code units, as they stand in a JSON string."""
    return b"".join(b"\x5cu%04x" % unit for unit in code_units)


def _detail_plaintext_cases() -> list[dict]:
    """The plaintext of a validation error's detail as a JSON parser reads it (count 3)."""
    count = 3
    out = []
    in_message = b'{"index":1,"rule":"x","message":"'
    for variant, raw in (
        ("valid", b'{"index":1,"rule":"duplicate_custom_id","message":"m"}'),
        ("members_in_another_order", b'{"message":"m","rule":"duplicate_custom_id","index":1}'),
        ("white_space", b'{ "index" : 1 ,\n "rule" : "duplicate_custom_id" , "message" : "m" }'),
        ("message_not_ascii", '{"index":1,"rule":"x","message":"café \\"q\\" \\u00e9"}'.encode()),
        ("index_with_a_fraction", b'{"index":1.0,"rule":"x","message":"m"}'),
        ("index_with_an_exponent", b'{"index":1e0,"rule":"x","message":"m"}'),
        ("index_with_a_fraction_and_an_exponent", b'{"index":10e-1,"rule":"x","message":"m"}'),
        ("index_negative_zero", b'{"index":-0,"rule":"x","message":"m"}'),
        # The index is the number's binary64 value: at the boundary of a whole number,
        # what the value rounds to decides.
        ("index_whose_binary64_value_is_whole", b'{"index":1.0000000000000001,"rule":"x","message":"m"}'),
        ("index_rounding_up_to_a_whole_number", b'{"index":0.99999999999999999,"rule":"x","message":"m"}'),
        ("index_just_below_a_whole_number", b'{"index":0.9999999999999999,"rule":"x","message":"m"}'),
        ("index_underflowing_to_zero", b'{"index":1e-400,"rule":"x","message":"m"}'),
        ("index_not_whole", b'{"index":1.5,"rule":"x","message":"m"}'),
        ("index_beyond_count", b'{"index":3,"rule":"x","message":"m"}'),
        ("index_beyond_count_by_its_exponent", b'{"index":1e2,"rule":"x","message":"m"}'),
        ("index_overflowing_to_infinity", b'{"index":1e400,"rule":"x","message":"m"}'),
        ("index_integer_overflowing_to_infinity", b'{"index":1' + b"0" * 400 + b',"rule":"x","message":"m"}'),
        ("index_negative", b'{"index":-1,"rule":"x","message":"m"}'),
        ("index_a_string", b'{"index":"1","rule":"x","message":"m"}'),
        ("index_true", b'{"index":true,"rule":"x","message":"m"}'),
        ("member_given_twice_the_last_counts", b'{"index":2,"rule":"x","message":"m","index":1}'),
        ("member_given_twice_the_last_is_not_valid", b'{"index":1,"rule":"x","message":"m","index":"1"}'),
        ("name_in_another_case", b'{"Index":1,"rule":"x","message":"m"}'),
        ("name_with_an_escape", b'{"\\u0069ndex":1,"rule":"x","message":"m"}'),
        ("other_members_ignored", b'{"index":1,"rule":"x","message":"m","position":[1,2.5],"extra":{"a":null}}'),
        ("without_message", b'{"index":1,"rule":"x"}'),
        ("rule_empty", b'{"index":1,"rule":"","message":"m"}'),
        ("rule_upper_case", b'{"index":1,"rule":"Duplicate","message":"m"}'),
        ("rule_with_a_dash", b'{"index":1,"rule":"a-b","message":"m"}'),
        ("rule_of_64_characters", b'{"index":1,"rule":"' + b"r" * 64 + b'","message":"m"}'),
        ("rule_of_65_characters", b'{"index":1,"rule":"' + b"r" * 65 + b'","message":"m"}'),
        ("message_of_4096_bytes", '{"index":1,"rule":"x","message":"'.encode() + "é".encode() * 2048
         + b'"}'),
        ("message_of_4097_bytes", '{"index":1,"rule":"x","message":"'.encode() + "é".encode() * 2048
         + b'm"}'),
        # An escape of a lone surrogate reads as U+FFFD (3 bytes in UTF-8); a pair of
        # escapes that makes one character is that character.
        ("message_with_a_lone_surrogate", in_message + b"a" + _escape_of(0xD800) + b'b"}'),
        ("message_with_a_lone_low_surrogate", in_message + b"a" + _escape_of(0xDC00) + b'b"}'),
        ("message_with_surrogates_in_the_wrong_order", in_message + b"a" + _escape_of(0xDC00, 0xD800) + b'b"}'),
        ("message_with_a_surrogate_pair", in_message + b"a" + _escape_of(0xD83D, 0xDE00) + b'b"}'),
        ("message_of_4096_bytes_with_a_replacement", in_message + _escape_of(0xD800) + "é".encode() * 2046
         + b'm"}'),
        ("message_of_4097_bytes_with_a_replacement", in_message + _escape_of(0xD800) + "é".encode() * 2046
         + b'mm"}'),
        ("message_of_4096_bytes_with_a_surrogate_pair", in_message + _escape_of(0xD83D, 0xDE00)
         + "é".encode() * 2046 + b'"}'),
        ("message_null", b'{"index":1,"rule":"x","message":null}'),
        ("not_an_object", b'[1,"x","m"]'),
        ("not_utf8", b'{"index":1,"rule":"x","message":"\xff"}'),
        # The bytes themselves must be valid UTF-8, unlike an escape: an encoded surrogate,
        # an overlong form and a byte order mark (which is not JSON's white space) are refused.
        ("message_with_an_encoded_surrogate", in_message + b'a\xed\xa0\x80b"}'),
        ("message_with_an_overlong_encoding", in_message + b'a\xc0\xafb"}'),
        ("plaintext_with_a_byte_order_mark", b'\xef\xbb\xbf{"index":1,"rule":"x","message":"m"}'),
        ("larger_than_8_kib", b'{"index":1,"rule":"x","message":"m","pad":"' + b"p" * 8192 + b'"}'),
    ):
        try:
            parsed = parse_detail_plaintext(raw, count=count)
        except FormatError:
            expect: dict[str, Any] = {"shown": False}
        else:
            expect = {"shown": True, "index": parsed.index, "rule": parsed.rule, "message": parsed.message}
        out.append({"variant": variant, "count": count, "plaintext_b64": _b64e(raw), "expect": expect})
    shown = {entry["variant"] for entry in out if entry["expect"]["shown"]}
    if shown != {"valid", "members_in_another_order", "white_space", "message_not_ascii", "index_with_a_fraction",
                 "index_with_an_exponent", "index_with_a_fraction_and_an_exponent", "index_negative_zero",
                 "index_whose_binary64_value_is_whole", "index_rounding_up_to_a_whole_number",
                 "index_underflowing_to_zero", "member_given_twice_the_last_counts", "name_with_an_escape",
                 "other_members_ignored", "rule_of_64_characters", "message_of_4096_bytes",
                 "message_with_a_lone_surrogate", "message_with_a_lone_low_surrogate",
                 "message_with_surrogates_in_the_wrong_order", "message_with_a_surrogate_pair",
                 "message_of_4096_bytes_with_a_replacement", "message_of_4096_bytes_with_a_surrogate_pair"}:
        raise AssertionError(f"detail plaintexts shown: {sorted(shown)}")
    return out


def _receipt_set(materials: Sequence[_Material]) -> dict:
    cases = []
    as_received: list[dict] = []
    for material in materials:
        sealed, sibling = material.sealed, material.sibling
        seed, epoch_id = material.signing_seed, material.epoch_id
        bid, hh = sealed.batch_id, sealed.header_hash
        batches = {"this_batch": sealed, "another_batch": sibling}
        keys = {"epoch": material.epoch.result_signing_public,
                "other-epoch": material.other_epoch.result_signing_public}
        public = keys["epoch"]
        receipt = sign_receipt(seed, bid, hh)
        check_receipt(receipt, batch_id=bid, header_hash_=hh, signing_public_key=public)
        refusal_sig = ed25519_sign(seed, refusal_message(bid, hh, REFUSAL_REASONS[0]))
        receipt_not = []
        for variant, id_of, header_of, key, sig in (
            ("another_id", "another_batch", "this_batch", "epoch", receipt),
            ("another_header", "this_batch", "another_batch", "epoch", receipt),
            ("another_key", "this_batch", "this_batch", "other-epoch", receipt),
            ("refusal_signature_as_receipt", "this_batch", "this_batch", "epoch", refusal_sig),
        ):
            b, h = batches[id_of].batch_id, batches[header_of].header_hash
            try:
                check_receipt(sig, batch_id=b, header_hash_=h, signing_public_key=keys[key])
            except FormatError:
                receipt_not.append({"variant": variant, "batch_id": b, "header_hash_hex": h.hex(),
                                    "signing_key": key, "receipt_b64": _b64e(sig)})
                continue
            raise AssertionError(variant)
        api_seal = encode_api_seal(epoch=epoch_id, header_hash_=hh, receipt=receipt)
        check_api_seal(api_seal, header=sealed.header, enc=sealed.enc, signing_public_key=public)
        stored = encode_stored_receipt(batch_id=bid, header_hash_=hh, epoch=epoch_id, receipt=receipt)
        handed_on = encode_handed_on_receipt(batch_id=bid, epoch=epoch_id, header_hash_=hh, receipt=receipt)
        handed_on_seal = check_handed_on_receipt(handed_on, header=sealed.header, enc=sealed.enc,
                                                 signing_public_key=public)
        handed_on_moved = _out_of_order(handed_on)
        if check_handed_on_receipt(handed_on_moved, header=sealed.header, enc=sealed.enc,
                                   signing_public_key=public) != handed_on_seal:
            raise AssertionError("handed-on answer out of order")
        planted = []
        for variant, raw in (
            ("receipt_of_another_batch", encode_handed_on_receipt(
                batch_id=bid, epoch=epoch_id, header_hash_=hh,
                receipt=sign_receipt(seed, sibling.batch_id, sibling.header_hash))),
            ("header_hash_and_receipt_of_another_batch", encode_handed_on_receipt(
                batch_id=bid, epoch=epoch_id, header_hash_=sibling.header_hash,
                receipt=sign_receipt(seed, sibling.batch_id, sibling.header_hash))),
            ("receipt_signed_by_another_key", encode_handed_on_receipt(
                batch_id=bid, epoch=epoch_id, header_hash_=hh,
                receipt=sign_receipt(material.other_epoch.result_signing_seed, bid, hh))),
            ("handed_on_for_another_id", encode_handed_on_receipt(
                batch_id=sibling.batch_id, epoch=epoch_id, header_hash_=hh, receipt=receipt)),
            ("seal_object_without_its_receipt",
             _changed(handed_on.decode("ascii"), ',"receipt":"' + _b64e(receipt) + '"', "").encode("ascii")),
        ):
            try:
                check_handed_on_receipt(raw, header=sealed.header, enc=sealed.enc, signing_public_key=public)
            except FormatError as exc:
                planted.append({"variant": variant, "handed_on_json": raw.decode("ascii"),
                                "expect": {"accepted": False, "reason": exc.reason}})
                continue
            raise AssertionError(variant)
        given_twice = []
        for kind, raw, member, other in (
            ("409", None, None, None),
            ("handed_on", handed_on, b'"receipt":"' + _b64e(receipt).encode("ascii") + b'"',
             b'"receipt":"' + _b64e(sign_receipt(material.other_epoch.result_signing_seed, bid, hh)).encode("ascii")
             + b'"'),
        ):
            if kind == "409":
                own_refusal = make_signed_refusal(seed, batch_id=bid, header_hash_=hh, epoch=epoch_id,
                                                  reason=REFUSAL_REASONS[0])
                raw = encode_refusal_answer(own_refusal)
                member = b'"reason":"' + REFUSAL_REASONS[0].encode("ascii") + b'"'
                other = b'"reason":"' + REFUSAL_REASONS[1].encode("ascii") + b'"'
            for last_right in (True, False):
                twice = _given_twice(raw, member, other, last_right=last_right)
                name = member.split(b":")[0].strip(b'"').decode("ascii")
                variant = f"{kind}_{name}_given_twice_last_{'right' if last_right else 'wrong'}"
                try:
                    if kind == "409":
                        check_refusal(refusal_from_answer(twice), header=sealed.header, enc=sealed.enc,
                                      signing_public_key=public)
                    else:
                        check_handed_on_receipt(twice, header=sealed.header, enc=sealed.enc,
                                                signing_public_key=public)
                except FormatError as exc:
                    expect: dict[str, Any] = {"accepted": False, "reason": exc.reason}
                else:
                    expect = {"accepted": True}
                if expect["accepted"] != last_right or expect.get("reason", "") not in (
                        "", "refusal_signature", "receipt_signature"):
                    raise AssertionError(f"{variant}: {expect}")
                given_twice.append({"variant": variant, "answer": kind, "json": twice.decode("ascii"),
                                    "expect": expect})
        refusals = []
        for reason in REFUSAL_REASONS:
            raw = make_signed_refusal(seed, batch_id=bid, header_hash_=hh, epoch=epoch_id, reason=reason)
            if check_refusal(raw, header=sealed.header, enc=sealed.enc, signing_public_key=public) != reason:
                raise AssertionError(reason)
            answer = encode_refusal_answer(raw)
            answer_moved = _out_of_order(answer)
            if refusal_from_answer(answer) != raw or refusal_from_answer(answer_moved) != raw:
                raise AssertionError("refusal answer")
            refusals.append({"reason": reason, "message_hex": refusal_message(bid, hh, reason).hex(),
                             "json": raw.decode("ascii"), "answer_409_json": answer.decode("ascii"),
                             "answer_409_out_of_order_json": answer_moved.decode("ascii"),
                             "job_file_refusal_b64": _b64e(raw)})
        own = refusals[0]["json"].encode("ascii")
        own_sig = base64.b64decode(json.loads(own)["sig"])
        refusal_sig_not = []
        for variant, id_of, header_of, reason, key in (
            ("another_id", "another_batch", "this_batch", REFUSAL_REASONS[0], "epoch"),
            ("another_header", "this_batch", "another_batch", REFUSAL_REASONS[0], "epoch"),
            ("another_reason", "this_batch", "this_batch", REFUSAL_REASONS[1], "epoch"),
            ("another_key", "this_batch", "this_batch", REFUSAL_REASONS[0], "other-epoch"),
        ):
            b, h = batches[id_of].batch_id, batches[header_of].header_hash
            if ed25519_verify(keys[key], own_sig, refusal_message(b, h, reason)):
                raise AssertionError(variant)
            refusal_sig_not.append({"variant": variant, "batch_id": b, "header_hash_hex": h.hex(),
                                    "reason": reason, "signing_key": key, "sig_b64": _b64e(own_sig)})
        refusal_not = []
        for variant, raw, key in (
            ("refusal_of_another_batch", make_signed_refusal(
                seed, batch_id=sibling.batch_id, header_hash_=sibling.header_hash, epoch=epoch_id,
                reason=REFUSAL_REASONS[0]), "epoch"),
            ("reason_changed_after_signing", _replace_json_field(own, "reason", REFUSAL_REASONS[1]), "epoch"),
            ("signed_by_another_key", own, "other-epoch"),
            ("receipt_signature_as_refusal", _replace_json_field(own, "sig", _b64e(receipt)), "epoch"),
        ):
            try:
                check_refusal(raw, header=sealed.header, enc=sealed.enc, signing_public_key=keys[key])
            except FormatError as exc:
                refusal_not.append({"variant": variant, "json": raw.decode("ascii"), "signing_key": key,
                                    "expect": {"accepted": False, "reason": exc.reason}})
                continue
            raise AssertionError(variant)
        detail_doc = _detail_vectors(material)
        if material.case.name in _AS_RECEIVED_CASES:
            as_received += [dict(entry, case=material.case.name) for entry in _answers_as_received(
                material, refusal_answer=refusals[0]["answer_409_json"].encode("ascii"), handed_on=handed_on,
                rejected_answer=detail_doc["answer_400_json"].encode("ascii"),
                with_size_limit=material.case.name == _AS_RECEIVED_CASES[0])]
        cases.append({
            "name": material.case.name,
            "this_batch": _batch_doc(sealed),
            "another_batch": _batch_doc(sibling),
            "epoch": epoch_id,
            "receipt": {"message_hex": receipt_message(bid, hh).hex(), "receipt_b64": _b64e(receipt)},
            "receipts_that_must_not_verify": receipt_not,
            "api_seal_json": api_seal.decode("ascii"),
            "stored_receipt": {"name": stored_receipt_name(bid), "json": stored.decode("ascii"),
                               "handed_on_json": handed_on.decode("ascii"),
                               "handed_on_out_of_order_json": handed_on_moved.decode("ascii")},
            "handed_on_that_must_not_be_accepted": planted,
            "answers_with_a_member_given_twice": given_twice,
            "refusals": refusals,
            "refusal_signatures_that_must_not_verify": refusal_sig_not,
            "refusals_that_must_not_be_accepted": refusal_not,
            "validation_detail": detail_doc,
        })
    return {
        "set": "receipt, refusal, detail",
        "about": ("Ed25519 signatures by the result-signing key of epochs.json's \"epoch\" over the "
                  "canonical inputs of Appendix C; `signing_key` names an epoch of epochs.json. Each case "
                  "that must not verify or be accepted changes one thing; `this_batch` and `another_batch` "
                  "are two batches of the same requests with two seal ids. A signed refusal comes in the body "
                  "of `409 sealing_key_expired` (answer_409_json), and the sealed job file keeps the base64 "
                  "of the refusal object's bytes (job_file_refusal_b64). An answer of the API is ordinary "
                  "JSON: answer_409_out_of_order_json and handed_on_out_of_order_json are the same answers "
                  "with the members of every object in reverse order and white space, and a client reads "
                  "the same refusal and the same seal object from them. Of a member given twice the last "
                  "counts, as stock JSON parsers read it: answers_with_a_member_given_twice has, for the "
                  "409 body and the handed-on answer, a member given twice whose last value is the right "
                  "one (accepted) and one whose last value is wrong (refused by the signature). The body "
                  "of `400 sealed_request_rejected` is validation_detail's answer_400_json (and "
                  "answer_400_out_of_order_json). answers_as_received holds, for the cases it names, the 409 "
                  "body, the handed-on answer and the 400 body as a client may receive them, in body_b64 "
                  "with what the client makes of each: a member other than those shown (accepted: it is "
                  "ignored), bytes that are not UTF-8 or begin with a byte order mark (refused), a "
                  "member name in another case (refused) or with an escape (accepted), and for the 400 "
                  "body its one spelling, another order and a member given twice; for the handed-on answer "
                  "`sealed` false or missing (refused); and, in the first case, each body at its size limit "
                  "(4096 bytes for the 409 and handed-on answers, 16438 for the 400) and one byte over, "
                  "which is refused before it is parsed. A validation error's detail is one "
                  "single-shot HPKE message to the result key (answers.json gives the case's result key) with "
                  "the batch-create-error info and empty additional data, signed over the hashes of enc and "
                  "of the ciphertext; `checked_by` names the batch whose header and enc the client holds. "
                  "detail_plaintexts are plaintexts of a detail as a JSON parser reads them."),
        "cases": cases,
        "detail_plaintexts": _detail_plaintext_cases(),
        "answers_as_received": as_received,
    }


def _rejected_answer_checked(detail: bytes) -> bytes:
    answer = encode_rejected_answer(detail)
    if detail_from_answer(answer) != detail or detail_from_answer(_out_of_order(answer)) != detail:
        raise AssertionError("rejected answer")
    return answer


def _detail_vectors(material: _Material) -> dict:
    case, sealed, sibling = material.case, material.sealed, material.sibling
    public = material.epoch.result_signing_public
    batches = {"this_batch": sealed, "another_batch": sibling}
    message = 'custom_id "request-0" is used by requests 0 and 1'
    plaintext = encode_detail_plaintext(1, "duplicate_custom_id", message)
    name = f"{case.name}/detail"

    def detail(raw_plaintext: bytes, tag: str, target: SealedCreate = sealed) -> tuple[bytes, dict]:
        raw, schedule = _seal_validation_detail_and_schedule(
            batch_id=target.batch_id, header_hash_=target.header_hash, result_suite=case.result_suite,
            result_public_key=material.result_public, plaintext=raw_plaintext,
            signing_seed=material.signing_seed, ikm_e=_randomness(f"{name}/{tag}/ikm_e", case.result_suite))
        return raw, _hpke_doc(base64.b64decode(json.loads(raw)["enc"]), schedule)

    raw, hpke_doc = detail(plaintext, "valid")
    opened = open_validation_detail(raw, header=sealed.header, enc=sealed.enc,
                                    result_private_key=material.result_private, signing_public_key=public)
    if (opened.index, opened.rule, opened.message) != (1, "duplicate_custom_id", message):
        raise AssertionError("detail")
    obj = parse_sealed_detail(raw)
    changed = _replace_json_field(raw, "ciphertext", _flip_b64_byte(obj["ciphertext"], 0))
    other_enc = _enc_of_another_length(case.result_suite, f"{name}/enc-of-another-length")
    detail_ciphertext = base64.b64decode(obj["ciphertext"])
    other_length = encode_sealed_detail(enc=other_enc, ciphertext=detail_ciphertext, sig=ed25519_sign(
        material.signing_seed, create_error_message(sealed.batch_id, sealed.header_hash, other_enc,
                                                    detail_ciphertext)))
    refused = []
    for variant, candidate, checked_by in (
        ("same_detail_under_another_batch", (raw, None), "another_batch"),
        ("changed_byte", (changed, None), "this_batch"),
        ("enc_of_another_length", (other_length, None), "this_batch"),
        ("detail_of_another_batch", detail(plaintext, "sibling", sibling), "this_batch"),
        ("plaintext_without_message", detail(b'{"index":1,"rule":"duplicate_custom_id"}', "no-message"),
         "this_batch"),
        ("plaintext_index_is_a_string",
         detail(b'{"index":"1","rule":"duplicate_custom_id","message":"m"}', "string-index"), "this_batch"),
        ("plaintext_index_beyond_count",
         detail(json.dumps({"index": case.count, "rule": "duplicate_custom_id", "message": "m"},
                           separators=(",", ":")).encode(), "index-beyond"), "this_batch"),
        ("plaintext_rule_upper_case",
         detail(b'{"index":1,"rule":"Duplicate","message":"m"}', "upper-rule"), "this_batch"),
    ):
        target = batches[checked_by]
        detail_json, detail_hpke = candidate
        try:
            open_validation_detail(detail_json, header=target.header, enc=target.enc,
                                   result_private_key=material.result_private, signing_public_key=public)
        except FormatError as exc:
            entry: dict[str, Any] = {"variant": variant, "detail_json": detail_json.decode("ascii"),
                                     "checked_by": checked_by, "expect": {"shown": False, "reason": exc.reason}}
            if detail_hpke is not None:
                entry["hpke"] = detail_hpke
            refused.append(entry)
            continue
        raise AssertionError(variant)
    return {
        "plaintext": plaintext.decode("utf-8"),
        "index": 1, "rule": "duplicate_custom_id", "message": message,
        "info_hex": create_error_info(sealed.batch_id, sealed.header_hash).hex(),
        "sender_randomness": _randomness_doc(case.result_suite,
                                             _randomness(f"{name}/valid/ikm_e", case.result_suite)),
        "hpke": hpke_doc,
        "detail_json": raw.decode("ascii"),
        "answer_400_json": _rejected_answer_checked(raw).decode("ascii"),
        "answer_400_out_of_order_json": _out_of_order(_rejected_answer_checked(raw)).decode("ascii"),
        "signature_message_hex": create_error_message(
            sealed.batch_id, sealed.header_hash, base64.b64decode(obj["enc"]),
            base64.b64decode(obj["ciphertext"])).hex(),
        "details_that_must_not_be_shown": refused,
    }


def _client_case(material: _Material, variant: str, summaries: Mapping[str, bytes],
                 answers: Mapping[str, bytes], summary_name: str, answer_names: Sequence[str]) -> dict:
    """One set of answers.json's client_checks, with what the client's checks make of it. Only
    the variants "valid" and "answers_in_another_order" may be accepted, and each other is
    refused by the check it is made for."""
    sealed = material.sealed
    want = _CLIENT_CHECK_OF_VARIANT[variant]
    try:
        opened = check_finished_answers(summaries[summary_name], [answers[n] for n in answer_names],
                                        header=sealed.header, enc=sealed.enc, epoch=material.epoch_id,
                                        result_private_key=material.result_private,
                                        signing_public_key=material.epoch.result_signing_public)
    except CheckError as exc:
        if exc.check != want:
            raise AssertionError(f"{material.case.name}: {variant} refused by check {exc.check}, not {want}")
        expect: dict[str, Any] = {"accepted": False, "check": exc.check, "reason": exc.reason}
        if exc.index is not None:
            expect["index"] = exc.index
    else:
        wanted = [_answer_plaintext(material.case, i)[0] for i in range(material.case.count)]
        if want is not None or [o.plaintext for o in opened] != wanted:
            raise AssertionError(f"{material.case.name}: {variant} was accepted")
        expect = {"accepted": True}
    return {"variant": variant, "summary": summary_name, "answers": list(answer_names), "expect": expect}


def _summary_with_kept_that_does_not_fit(material: _Material, sealed: SealedCreate) -> bytes:
    """A summary that the epoch signed whose `kept` does not fit the job: for a Pool job
    one that leaves the last index out, for a managed job one that is there at all."""
    if material.pool:
        return material.summary(sealed, kept=_kept_of(material.runs()[:-1]))
    unsigned = summary_unsigned_bytes(material.summary(sealed))
    kept_json = '"kept":[{"run":"%s","items":"0-%d"}]' % (_RUN_A, material.case.count - 1)
    unsigned = unsigned[:-1] + b"," + kept_json.encode("ascii") + b"}"
    sig = ed25519_sign(material.signing_seed, canonical(LABEL_FINAL, field_text(sealed.batch_id),
                                                          _sha256(unsigned)))
    summary = unsigned[:-1] + _SIG_FIELD + b'"' + _b64e(sig).encode("ascii") + b'"}'
    if summary_unsigned_bytes(summary) != unsigned:
        raise AssertionError("summary with kept")
    return summary


def _signed_with_run(material: _Material, index: int, run: str) -> SealedAnswer:
    """An answer of a managed job that the epoch signed as if it had a run."""
    sealed, case = material.sealed, material.case
    info = canonical(LABEL_ANSWER, field_text(sealed.batch_id), sealed.header_hash, field_u64(index),
                     field_u64(case.count), field_text(run))
    suite = _suite(case.result_suite)
    enc, context, _ = _hpke_sender(suite.kem_id, suite.kdf_id, suite.aead_id, material.result_public, info,
                                   _randomness(f"{case.name}/run-answer/{run}/ikm_e", case.result_suite))
    ciphertext = context.seal(b"", _decoy_plaintext("answer of another run"))
    message = canonical(LABEL_ANSWER_SIG, field_text(sealed.batch_id), sealed.header_hash, field_u64(index),
                        field_u64(case.count), field_text(run), _sha256(enc), _sha256(ciphertext))
    return SealedAnswer(index, run, enc, ciphertext, ed25519_sign(material.signing_seed, message))


def _run_name_cases() -> list[dict]:
    """A Pool run's name as a reader judges it, at the bound of int64's range."""
    largest = _INT64_MAX
    out = []
    for variant, run in (
        ("smallest", "0-1"),
        ("generation_of_16_digits", "1801101300000001-12"),
        ("generation_at_the_largest_int64", f"{largest}-1"),
        ("n_at_the_largest_int64", f"1-{largest}"),
        ("parts_at_the_largest_int64", f"{largest}-{largest}"),
        ("generation_one_above_the_largest_int64", f"{largest + 1}-1"),
        ("n_one_above_the_largest_int64", f"1-{largest + 1}"),
        ("generation_of_19_digits_above_int64", "9" * 19 + "-1"),
        ("n_of_19_digits_above_int64", "1-" + "9" * 19),
        ("generation_of_20_digits", "1" + "0" * 19 + "-1"),
        ("n_of_20_digits", "1-1" + "0" * 19),
        ("generation_with_a_leading_zero", "01-1"),
        ("n_with_a_leading_zero", "1-01"),
        ("n_zero", "1-0"),
        ("generation_only", "1"),
        ("three_parts", "1-1-1"),
        ("not_digits", "a-1"),
        ("sign", "+1-1"),
        ("generation_with_a_minus_sign", "-1-1"),
        ("n_with_a_minus_sign", "1--1"),
        ("n_with_a_plus_sign", "1-+1"),
        ("empty", ""),
    ):
        try:
            _check_run(run, allow_empty=False)
        except FormatError:
            accepted = False
        else:
            accepted = True
        out.append({"variant": variant, "run": run, "expect": {"accepted": accepted}})
    accepted_variants = {entry["variant"] for entry in out if entry["expect"]["accepted"]}
    if accepted_variants != {"smallest", "generation_of_16_digits", "generation_at_the_largest_int64",
                             "n_at_the_largest_int64", "parts_at_the_largest_int64"}:
        raise AssertionError(f"run names accepted: {sorted(accepted_variants)}")
    return out


def _answers_set(materials: Sequence[_Material]) -> dict:
    cases = []
    reads_as_received: list[dict] = []
    for material in materials:
        case, sealed, sibling = material.case, material.sealed, material.sibling
        sealed_answers = material.answers(sealed)
        answers = [answer for answer, _ in sealed_answers]
        runs = material.runs()
        stored = []
        for answer, schedule in sealed_answers:
            plaintext = _answer_plaintext(case, answer.index)[0]
            state = _state_artifact(f"{case.name}/state/{answer.index}", material.epoch_id)
            name = f"{case.name}/answer/{sealed.batch_id}/{answer.index}/{answer.run}"
            raw = answer.stored(state)
            if answer_as_returned(raw) != answer.returned():
                raise AssertionError("returned answer")
            stored.append({
                "index": answer.index, "run": answer.run, "plaintext": plaintext.decode("ascii"),
                "info_hex": answer_info(sealed.batch_id, sealed.header_hash, answer.index, case.count,
                                        answer.run).hex(),
                "sender_randomness": _randomness_doc(case.result_suite,
                                                     _randomness(f"{name}/ikm_e", case.result_suite)),
                "hpke": _hpke_doc(answer.enc, schedule),
                "signature_message_hex": answer_message(sealed.batch_id, sealed.header_hash, answer.index,
                                                        case.count, answer.run, answer.enc,
                                                        answer.ciphertext).hex(),
                "name": answer_object_name(sealed.batch_id, answer.index, answer.run),
                "stored_json": raw.decode("ascii"),
                "returned_json": answer.returned().decode("ascii"),
            })
        summary = material.summary(sealed)
        forged = summary.replace(b'"failed":1,', b'"failed":0,', 1)
        if forged == summary:
            raise AssertionError("forged summary")
        extra_summaries = {
            "summary-signed-by-another-key": material.summary(sealed, material.other_epoch.result_signing_seed),
            "summary-changed-after-signing": forged,
            "summary-of-another-batch": material.summary(sibling),
            # This batch's id, epoch and count, signed by the epoch, with another header hash.
            "summary-of-another-header": material.summary(sealed, header_hash_=sibling.header_hash),
            "summary-of-another-epoch": material.summary(sealed, epoch=material.other_epoch_id),
            "summary-with-another-count": material.summary(sealed, count=case.count + 1),
            "summary-with-kept-that-does-not-fit": _summary_with_kept_that_does_not_fit(material, sealed),
        }
        moved = answers[1]
        changed = parse_returned_answer(answers[1].returned())
        decoys: dict[str, tuple[SealedAnswer, _Schedule | None]] = {
            "answer-1-of-another-batch": material.answer_and_schedule(
                sibling, 1, runs[1], tag="decoy", plaintext=_decoy_plaintext("answer of another batch")),
            "answer-1-moved-to-index-0": (SealedAnswer(0, runs[0], moved.enc, moved.ciphertext, moved.sig), None),
            "answer-2-of-another-run": (
                material.answer_and_schedule(sealed, 2, material.unkept_run(2), tag="unkept",
                                             plaintext=_decoy_plaintext("answer of another run"))
                if material.pool else (_signed_with_run(material, 2, _RUN_A), None)),
            "answer-1-sealed-to-another-key": material.answer_and_schedule(
                sealed, 1, runs[1], tag="other-key", result_public=material.other_result_public,
                plaintext=_decoy_plaintext("answer sealed to another key")),
        }
        extra_answers = {name: answer.returned() for name, (answer, _) in decoys.items()}
        extra_answers["answer-1-with-a-changed-byte"] = _replace_json_field(
            answers[1].returned(), "ciphertext", _flip_b64_byte(changed["ciphertext"], 0))
        # An answer that the epoch signed for index `count`, which no index of the job is.
        beyond, _ = material.answer_and_schedule(sealed, case.count, runs[-1], tag="beyond-count",
                                                 plaintext=_decoy_plaintext("answer beyond the count"))
        extra_answers["answer-of-index-count"] = beyond.returned()
        # Answer 1 with an `enc` of the other suite's length, signed by the epoch over it.
        other_enc = _enc_of_another_length(case.result_suite, f"{case.name}/answer-1/enc-of-another-length")
        extra_answers["answer-1-with-an-enc-of-another-length"] = SealedAnswer(
            1, runs[1], other_enc, answers[1].ciphertext,
            ed25519_sign(material.signing_seed, answer_message(sealed.batch_id, sealed.header_hash, 1, case.count,
                                                               runs[1], other_enc, answers[1].ciphertext))).returned()
        extra_hpke = {name: _hpke_doc(answer.enc, schedule) for name, (answer, schedule) in decoys.items()
                      if schedule is not None}
        summaries = dict(extra_summaries, summary=summary)
        table = dict(extra_answers)
        names = []
        for answer in answers:
            names.append(f"answer-{answer.index}")
            table[names[-1]] = answer.returned()

        def replaced(position: int, name: str) -> list[str]:
            out = list(names)
            out[position] = name
            return out

        checks = [_client_case(material, variant, summaries, table, summary_name, answer_names)
                  for variant, summary_name, answer_names in (
                      ("valid", "summary", names),
                      ("answers_in_another_order", "summary", names[::-1]),
                      ("summary_signed_by_another_key", "summary-signed-by-another-key", names),
                      ("summary_changed_after_signing", "summary-changed-after-signing", names),
                      ("summary_of_another_batch", "summary-of-another-batch", names),
                      ("summary_of_another_header", "summary-of-another-header", names),
                      ("summary_of_another_epoch", "summary-of-another-epoch", names),
                      ("summary_with_another_count", "summary-with-another-count", names),
                      ("summary_with_kept_that_does_not_fit", "summary-with-kept-that-does-not-fit", names),
                      ("shortened_set", "summary", names[:-1]),
                      ("answer_repeated", "summary", names + names[:1]),
                      ("answer_repeated_in_place_of_another", "summary", replaced(1, names[0])),
                      ("answer_of_an_index_beyond_count", "summary", replaced(case.count - 1, "answer-of-index-count")),
                      ("answer_of_another_batch", "summary", replaced(1, "answer-1-of-another-batch")),
                      ("answer_of_another_index", "summary", replaced(0, "answer-1-moved-to-index-0")),
                      ("answer_of_another_run", "summary", replaced(2, "answer-2-of-another-run")),
                      ("changed_byte", "summary", replaced(1, "answer-1-with-a-changed-byte")),
                      ("answer_with_an_enc_of_another_length", "summary",
                       replaced(1, "answer-1-with-an-enc-of-another-length")),
                      ("answer_that_does_not_open", "summary", replaced(1, "answer-1-sealed-to-another-key")),
                  )]
        if [check["variant"] for check in checks] != list(_CLIENT_CHECK_OF_VARIANT):
            raise AssertionError("client checks")
        status = parse_final_summary(summary)["status"]
        read_response = encode_read_response(batch_id=sealed.batch_id, status=status, summary=summary,
                                             answers=[answer.returned() for answer in answers])
        read_response_moved = _out_of_order(read_response)
        if case.name in _AS_RECEIVED_CASES:
            reads_as_received += [dict(entry, case=case.name) for entry in _reads_as_received(material, read_response)]
        for response in (read_response, read_response_moved):
            if read_response_parts(response) != (summary, [answer.returned() for answer in answers]):
                raise AssertionError("read response")
        created_at = parse_final_summary(summary)["created_at"]
        reads_given_twice = []
        for last_right in (True, False):
            twice = _given_twice(read_response, b'"created_at":%d' % created_at,
                                 b'"created_at":%d' % (created_at + 1), last_right=last_right)
            variant = f"created_at_given_twice_last_{'right' if last_right else 'wrong'}"
            try:
                check_finished_answers(*read_response_parts(twice), header=sealed.header, enc=sealed.enc,
                                       epoch=material.epoch_id, result_private_key=material.result_private,
                                       signing_public_key=material.epoch.result_signing_public)
            except CheckError as exc:
                read_expect: dict[str, Any] = {"accepted": False, "check": exc.check, "reason": exc.reason}
            else:
                read_expect = {"accepted": True}
            if read_expect != ({"accepted": True} if last_right else
                               {"accepted": False, "check": 1, "reason": "summary_signature"}):
                raise AssertionError(f"{variant}: {read_expect}")
            reads_given_twice.append({"variant": variant, "json": twice.decode("ascii"), "expect": read_expect})
        cases.append({
            "name": case.name,
            "kind": parse_header(sealed.header).kind,
            "batch_id": sealed.batch_id, "header_b64": _b64e(sealed.header), "enc_b64": _b64e(sealed.enc),
            "header_hash_hex": sealed.header_hash.hex(), "count": case.count,
            "epoch": material.epoch_id, "signing_key": "epoch",
            "result_key": {"suite": case.result_suite, "seed_hex": material.result_seed.hex(),
                           "private_hex": material.result_private.hex(),
                           "public_b64": _b64e(material.result_public)},
            "answers": stored,
            "summary": {"name": final_summary_name(sealed.batch_id), "json": summary.decode("ascii"),
                        "unsigned_json": summary_unsigned_bytes(summary).decode("ascii"),
                        "signature_message_hex": summary_message(sealed.batch_id, summary).hex()},
            "read_response_json": read_response.decode("ascii"),
            "read_response_out_of_order_json": read_response_moved.decode("ascii"),
            "reads_with_a_member_given_twice": reads_given_twice,
            "extra_summaries": {k: v.decode("ascii") for k, v in extra_summaries.items()},
            "extra_answers": {k: v.decode("ascii") for k, v in extra_answers.items()},
            "extra_answers_hpke": extra_hpke,
            "client_checks": checks,
        })
    return {
        "set": "answers",
        "about": ("Each answer is one single-shot HPKE message to the result key (the suite's DeriveKeyPair "
                  "of seed_hex) with the batch-answer info and empty additional data, signed by epochs.json's "
                  "\"epoch\"; `hpke` gives the KEM's output and the key schedule of each. The `state` of a "
                  "stored answer is a format 3 artifact in its form whose bytes are placeholders. "
                  "read_response_json is a read of the finished job with the members Appendix C names (a "
                  "gateway's answer may hold other members of a batch object); "
                  "read_response_out_of_order_json is the same read with the members of every object in "
                  "reverse order and white space, from which a client gets the same parts; of a member "
                  "given twice the last counts, and reads_with_a_member_given_twice has the summary's "
                  "created_at given twice, last right (accepted) and last wrong (refused by check 1). "
                  "reads_as_received holds, for the cases it names, the read as a client may receive it, "
                  "in body_b64: a member other than those shown (accepted), `sealed` false or missing "
                  "(refused), bytes that are "
                  "not UTF-8 or begin with a byte order mark, a member name in another case or with an "
                  "escape, and integers of the summary or an answer in another form (3.0 and 0e0 are read "
                  "as 3 and 0; a value that is not whole or is outside its range is refused). "
                  "client_checks runs \"What the "
                  "client checks\" with nothing but the case's header, enc, epoch, result key and signing key: "
                  "`summary` names \"summary\" (summary.json) or an entry of extra_summaries, and `answers` "
                  "lists, in the order returned, \"answer-<i>\" (answers[i].returned_json) or entries of "
                  "extra_answers. An entry of extra_answers never carries the plaintext of the answer it "
                  "stands in for: answer-1-moved-to-index-0 carries answer 1's at index 0, and each other "
                  "carries a plaintext of its own or does not open. The variants \"valid\" and "
                  "\"answers_in_another_order\" are accepted (the client checks the set of answers, not "
                  "their order); each other breaks one rule and `check` is the rule's number (1 to 4). "
                  "A summary's `kept` that does not fit the job (a Pool job's that leaves an index out, or "
                  "one in a managed job's summary) breaks check 1. run_names: a Pool "
                  "run's name, \"<generation>-<n>\", as a reader judges it wherever it stands (an answer's "
                  "`run`, a kept entry's `run`, an answer's object name): digits only, no leading zeros, n at "
                  "least 1, each part a decimal integer within int64's range (at most 9223372036854775807); a "
                  "managed job's run is the empty text."),
        "cases": cases,
        "run_names": _run_name_cases(),
        "reads_as_received": reads_as_received,
    }


def _deletion_set(materials: Sequence[_Material]) -> dict:
    markers = []
    managed, pool = materials[0], materials[2]
    for material, by, owner, at in (
        (managed, "owner", managed.owner, 1801200000),
        (pool, "age", pool.owner, 1802000000),
        (pool, "age", ZERO_OWNER, 1802000060),
    ):
        raw = make_deletion_marker(batch_id=material.sealed.batch_id, owner=owner, by=by, at=at)
        name = deletion_marker_name(material.sealed.batch_id)
        if not deletion_marker_counts(name, raw):
            raise AssertionError("marker")
        markers.append({"name": name, "json": raw.decode("ascii"), "batch_id": material.sealed.batch_id,
                        "owner": owner, "by": by, "at": at})
    raw = markers[0]["json"].encode("ascii")
    not_counted = []
    for variant, name, candidate in (
        ("under_another_batch_name", deletion_marker_name(managed.sibling.batch_id), raw),
        ("under_a_name_outside_deleted", f"lost/{managed.sealed.batch_id}.json", raw),
        ("batch_id_not_well_formed", "deleted/batch_ABC.json",
         raw.replace(managed.sealed.batch_id.encode(), b"batch_ABC")),
        ("by_neither_owner_nor_age", deletion_marker_name(managed.sealed.batch_id),
         raw.replace(b'"by":"owner"', b'"by":"admin"')),
        ("at_zero", deletion_marker_name(managed.sealed.batch_id), raw.replace(b'"at":1801200000', b'"at":0')),
    ):
        if deletion_marker_counts(name, candidate):
            raise AssertionError(variant)
        not_counted.append({"variant": variant, "name": name, "json": candidate.decode("ascii"),
                            "expect": "does_not_count"})
    return {
        "set": "deletion marker",
        "about": ("The marker at deleted/<batch id>.json. It counts only under the name of a well-formed "
                  "batch id that is also its batch_id. `owner` is 64 zeros when nothing states one."),
        "markers": markers,
        "markers_that_do_not_count": not_counted,
    }


_CONSTANT_FIELDS = ("v", "version")


def _spelling_variants(raw: bytes, limit: int) -> list[dict]:
    """Each way the one spelling can be broken that applies to this object."""
    members = _member_spans(raw, 0)
    variants: list[tuple[str, bytes]] = []
    first_key, first_start, first_end = members[0]
    first_member_start = raw.index(b'"' + first_key.encode() + b'"')
    first_member = raw[first_member_start:first_end]
    second = members[1] if len(members) > 1 else None
    variants.append(("white_space", raw.replace(b":", b": ", 1)))
    variants.append(("trailing_new_line", raw + b"\n"))
    variants.append(("unknown_field", raw[:-1] + b',"extra":1}'))
    variants.append(("duplicate_field", raw[:first_end] + b"," + first_member + raw[first_end:]))
    if second is not None:
        variants.append(("missing_field", b"{" + raw[first_end + 1:]))
        second_member_start = raw.index(b'"' + second[0].encode() + b'"', first_end)
        second_member = raw[second_member_start:second[2]]
        variants.append(("fields_reordered", b"{" + second_member + b"," + first_member + raw[second[2]:]))
    for key, start, end in members:
        value = raw[start:end]
        if value[:1] == b'"' and re.fullmatch(rb'"[0-9a-f]{32,64}"', value) and re.search(rb"[a-f]", value):
            variants.append(("upper_case_hex", raw[:start] + value.upper() + raw[end:]))
            break
    for key, start, end in members:
        value = raw[start:end]
        if value.endswith(b'="'):
            variants.append(("base64_without_padding", raw[:start] + value.rstrip(b'="') + b'"' + raw[end:]))
            decoded = base64.b64decode(value[1:-1])
            stripped = _b64e(decoded).rstrip("=")
            last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".index(stripped[-1])
            loose = stripped[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[last | 1]
            padded = loose + "=" * (len(value) - 2 - len(stripped))
            if padded != value[1:-1].decode():
                variants.append(("base64_not_canonical", raw[:start] + b'"' + padded.encode() + b'"' + raw[end:]))
            break
    # The first integer that is not a constant (`v`, `version`), so that each
    # variant breaks the rule for integers and not the field's one value.
    for key, start, end in members:
        value = raw[start:end]
        if key not in _CONSTANT_FIELDS and re.fullmatch(rb"[0-9]+", value):
            magnitude = value if value != b"0" else b"1"
            for variant, replacement in (("integer_with_leading_zero", b"0" + value),
                                         ("integer_above_2_53", str(MAX_JSON_INT + 1).encode()),
                                         ("negative_integer", b"-" + magnitude),
                                         ("integer_with_fraction", value + b".0"),
                                         ("integer_with_exponent", value + b"e0")):
                variants.append((variant, raw[:start] + replacement + raw[end:]))
            break
    for key, start, end in members:
        value = raw[start:end]
        if value[:1] == b'"' and len(value) > 3:
            escaped = b'"\\u%04x' % value[1] + value[2:]
            variants.append(("escaped_character", raw[:start] + escaped + raw[end:]))
            variants.append(("byte_that_is_not_ascii", raw[:start] + b'"\xc3\xa9' + value[1:] + raw[end:]))
            break
    return [{"variant": name, "json_b64": _b64e(candidate), "expect": "refused"} for name, candidate in variants]


def _spelling_set(materials: Sequence[_Material]) -> dict:
    managed, pool = materials[0], materials[2]
    answers_doc = _answers_set([managed, pool])
    receipt_doc = _receipt_set([managed])["cases"][0]
    deletion = _deletion_set(materials)["markers"][0]["json"].encode("ascii")
    lifetime = _lifetime_seconds(pool.case.pool["finish_within"])
    manifest = encode_manifest_v2({
        "v": 2, "batch_id": pool.sealed.batch_id, "kind": "pool", "sealed": True, "owner": pool.owner,
        "endpoint": pool.case.endpoint, "model": pool.case.model, "count": pool.case.count,
        "created_at": pool.case.created_at, "deadline_bound": pool.case.created_at + lifetime + 3600,
        "epoch": pool.epoch_id, "end_bound": pool.case.created_at + lifetime + 3600 + 86400,
        "seal": {"header_hash": pool.sealed.header_hash.hex(), "result_suite": pool.case.result_suite,
                 "result_key": _b64e(pool.result_public)},
        "pool": {"order_id": "ord_" + pool.sealed.batch_id[11:27], "grade": "professional", "limit_bps": 15000,
                 "lifetime_seconds": lifetime, "on_deadline": "spot", "min_privacy": "confidential",
                 "max_price": "150%", "finish_within": "2d", "instant": False},
    })
    objects = [
        ("seal block of a create", parse_seal_block, MAX_SEAL_BLOCK_BYTES, managed.sealed.seal_block),
        ("seal object in the API's answers", parse_api_seal, MAX_API_SEAL_BYTES,
         receipt_doc["api_seal_json"].encode()),
        ("stored receipt", parse_stored_receipt, MAX_STORED_RECEIPT_BYTES,
         receipt_doc["stored_receipt"]["json"].encode()),
        ("signed refusal", parse_signed_refusal, MAX_SIGNED_REFUSAL_BYTES,
         receipt_doc["refusals"][0]["json"].encode()),
        ("sealed detail of a validation error", parse_sealed_detail, MAX_DETAIL_BYTES,
         receipt_doc["validation_detail"]["detail_json"].encode()),
        ("manifest, v 2", parse_manifest_v2, MAX_MANIFEST_BYTES, manifest),
        ("stored answer", parse_stored_answer, MAX_STORED_ANSWER_BYTES,
         answers_doc["cases"][1]["answers"][0]["stored_json"].encode()),
        ("answer as returned", parse_returned_answer, MAX_RETURNED_ANSWER_BYTES,
         answers_doc["cases"][1]["answers"][0]["returned_json"].encode()),
        ("final summary", parse_final_summary, MAX_SUMMARY_BYTES,
         answers_doc["cases"][1]["summary"]["json"].encode()),
        ("deletion marker", parse_deletion_marker, MAX_DELETION_MARKER_BYTES, deletion),
    ]
    out = []
    for name, parser, limit, raw in objects:
        parser(raw)
        variants = _spelling_variants(raw, limit)
        for variant in variants:
            candidate = base64.b64decode(variant["json_b64"])
            try:
                parser(candidate)
            except FormatError:
                continue
            raise AssertionError(f"{name}: {variant['variant']} was accepted")
        out.append({"object": name, "limit": limit, "valid_json": raw.decode("ascii"),
                    "invalid": variants})
    return {
        "set": "spelling",
        "about": ("Appendix B's one spelling for every JSON object of Appendix C's table: the valid bytes, "
                  "and variants that a reader refuses. A variant is given in base64 (json_b64) because some "
                  "are not ASCII or not JSON. The integer variants change the first integer that is not a "
                  "constant. A reader also refuses any object longer than its `limit`, before it looks at a "
                  "byte; README.md gives the limits that Appendix C's table leaves out."),
        "objects": out,
    }


def build_vector_files() -> dict[str, bytes]:
    """Every generated file of testdata/sealed-batches/, by name."""
    epochs = _epochs()
    materials = [_Material(case, epochs) for case in _CASES]
    documents = {
        "epochs.json": _epochs_set(epochs),
        "header-and-id.json": _header_set(materials),
        "sealing.json": _sealing_set(materials),
        "receipt-refusal-detail.json": _receipt_set(materials),
        "answers.json": _answers_set(materials),
        "deletion-marker.json": _deletion_set(materials),
        "spelling.json": _spelling_set(materials),
    }
    return {name: (json.dumps(documents[name], indent=1, ensure_ascii=True) + "\n").encode("ascii")
            for name in VECTOR_FILES}


def write_vector_files(directory: Path = VECTOR_DIR) -> list[str]:
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for name, data in build_vector_files().items():
        (directory / name).write_bytes(data)
        written.append(name)
    return written


def check_vector_files(directory: Path = VECTOR_DIR) -> list[str]:
    """The names whose bytes differ from what the generator makes (or are missing)."""
    differences = []
    for name, data in build_vector_files().items():
        path = directory / name
        if not path.is_file() or path.read_bytes() != data:
            differences.append(name)
    present = {p.name for p in directory.glob("*.json")} if directory.is_dir() else set()
    differences += sorted(present - set(VECTOR_FILES))
    return differences


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sealed batches step 3: the vectors of testdata/sealed-batches/.")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("generate", "check"):
        p = sub.add_parser(command)
        p.add_argument("--dir", type=Path, default=VECTOR_DIR)
    args = parser.parse_args(argv)
    if args.command == "generate":
        for name in write_vector_files(args.dir):
            print(f"wrote {args.dir / name}")
        return 0
    differences = check_vector_files(args.dir)
    for name in differences:
        print(f"differs: {name}", file=sys.stderr)
    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
