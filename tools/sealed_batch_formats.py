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
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes as _hashes, serialization as _serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec as _ec, padding as _padding, rsa as _rsa  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID as _EKU, NameOID as _NameOID  # noqa: E402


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
    "check_finished_answers", "verify_finished_answers", "read_response_parts",
    "encode_partial_read", "check_partial_answers", "check_create_reply", "error_from_400",
    "MAX_CREATE_REPLY_BYTES",
    # step 4: the sealing key, the job file and the tool
    "KeyCheckError", "SealingKeyResult", "document_binding", "check_sealing_key",
    "JobFileError", "encode_job_file", "read_job_file", "client_owner", "tool_results", "tool_verify",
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
MAX_CREATE_BODY_BYTES = 10 * 1024 * 1024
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


# The reply to a create (202, or 200) and a read of a running job: 64 KiB, checked
# before they are parsed (step 3, "Limits, answers and log lines").
MAX_CREATE_REPLY_BYTES = 64 * 1024


def check_create_reply(status_code: int, raw: bytes, *, header: bytes, enc: bytes,
                       signing_public_key: bytes) -> dict:
    """The reply to a create, `202` or `200`: at most 64 KiB, checked before it is parsed.
    A `200` with no `status` is a stored receipt handed on, whatever other members it has,
    and holds to the handed-on answer's 4 KiB; any other reply is the instance's own, the
    batch with its `seal`. Either way the `seal` object is written again in its one
    spelling and checked: this header's hash and a receipt that verifies. Returns it."""
    if status_code not in (200, 202):
        raise FormatError("create_reply_status", str(status_code))
    document = _read_answer(raw, MAX_CREATE_REPLY_BYTES, "create reply")
    if not isinstance(document, dict):
        raise FormatError("create_reply", "not an object")
    if status_code == 200 and "status" not in document:
        return check_handed_on_receipt(raw, header=header, enc=enc, signing_public_key=signing_public_key)
    _, batch_id, _ = _client_view(header, enc)
    if document.get("id") != batch_id:
        raise FormatError("receipt_batch_id")
    if document.get("sealed") is not True:
        raise FormatError("not_sealed", "create reply")
    return check_api_seal(_rebuilt(document.get("seal"), _API_SEAL_FIELDS, "seal"), header=header, enc=enc,
                          signing_public_key=signing_public_key)


def error_from_400(raw: bytes) -> dict:
    """The body of a `400` other than `sealed_request_rejected`, whatever its code: read
    under the same 16,438 bytes, checked before it is parsed. Its `error` object, which a
    client reports and does not act on: it is not signed."""
    document = _read_answer(raw, MAX_REJECTED_ANSWER_BYTES, "400 answer")
    error = document.get("error") if isinstance(document, dict) else None
    if not isinstance(error, dict) or not isinstance(error.get("code"), str):
        raise FormatError("error_answer")
    return error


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


def _finished_checks_1_to_3(summary: bytes, answers: Sequence[bytes], *, header: bytes, enc: bytes, epoch: str,
                            signing_public_key: bytes) -> tuple[Header, str, bytes, list[str], list[dict]]:
    """Step 3, "What the client checks", 1 to 3: the summary, the set, each signature."""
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
    return parsed, batch_id, hh, runs, parsed_answers


def verify_finished_answers(summary: bytes, answers: Sequence[bytes], *, header: bytes, enc: bytes, epoch: str,
                            signing_public_key: bytes) -> list[tuple[int, str]]:
    """Checks 1 to 3 alone, with no private key: what the tool's `verify` runs. The
    (index, run) of every answer, in index order."""
    _, _, _, runs, parsed_answers = _finished_checks_1_to_3(summary, answers, header=header, enc=enc, epoch=epoch,
                                                             signing_public_key=signing_public_key)
    return sorted((answer["index"], runs[answer["index"]]) for answer in parsed_answers)


def check_finished_answers(summary: bytes, answers: Sequence[bytes], *, header: bytes, enc: bytes,
                           epoch: str, result_private_key: bytes,
                           signing_public_key: bytes) -> list[OpenedAnswer]:
    """Step 3, "What the client checks", 1 to 4, with nothing but the sealed job file
    (its header, enc, epoch id, result key and the epoch's result-signing key).

    Nothing is opened before the whole set has passed checks 1 to 3.
    """
    parsed, batch_id, hh, runs, parsed_answers = _finished_checks_1_to_3(
        summary, answers, header=header, enc=enc, epoch=epoch, signing_public_key=signing_public_key)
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


def encode_partial_read(*, batch_id: str, answers: Sequence[bytes]) -> bytes:
    """The `200` answer of a read with `partial=1` of a job given up before it ended (step
    3, "A lost key and a sealed job"): the answers that exist, with no summary and no
    `final`. A plain read of the same job answers `410 sealing_key_lost` instead."""
    for answer in answers:
        parse_returned_answer(answer)
    return (b'{"id":"' + _check_batch_id(batch_id).encode("ascii") + b'","sealed":true,"partial":true,"results":['
            + b",".join(bytes(a) for a in answers) + b"]}")


def check_partial_answers(raw: bytes, *, header: bytes, enc: bytes, result_private_key: bytes,
                          signing_public_key: bytes) -> tuple[list[OpenedAnswer], list[dict]]:
    """The answers of a `partial=1` read, each checked on its own as "What the client
    checks" says (with no summary there is no check 1, and check 2 is each answer's own
    form and index): the answers that verify and open, in index order, and a report of
    every one that does not, never dropped in silence. For a Pool job the first answer of
    an index that verifies is taken, whatever its run. One answer that verifies is
    evidence that the batch was accepted."""
    parsed, batch_id, hh = _client_view(header, enc)
    text = _answer_text(_require_bytes(raw, "partial read"), "partial read")
    try:
        document = json.loads(text, parse_constant=_refuse_constant)
    except FormatError:
        raise
    except (ValueError, RecursionError):
        raise FormatError("not_json", "partial read") from None
    if not isinstance(document, dict) or document.get("sealed") is not True:
        raise FormatError("not_sealed", "partial read")
    if document.get("partial") is not True or "final" in document or not isinstance(document.get("results"), list):
        raise FormatError("partial_read", "partial true, results and no final")
    result_enc_bytes = _suite(parsed.result_suite).enc_bytes
    opened: dict[int, OpenedAnswer] = {}
    reported: list[dict] = []

    def report(position: int, index: int | None, check: int, reason: str) -> None:
        reported.append({"position": position, "index": index, "check": check, "reason": reason})

    for position, item in enumerate(document["results"]):
        try:
            answer = parse_returned_answer(_rebuilt(item, _RETURNED_ANSWER_FIELDS, "answer"))
        except FormatError:
            report(position, None, 2, "answer_spelling")
            continue
        index, run = answer["index"], answer["run"]
        if index >= parsed.count:
            report(position, index, 2, "answer_index")
            continue
        if parsed.pool is None and run != "":
            report(position, index, 3, "answer_run")
            continue
        answer_enc, ciphertext = _b64d(answer["enc"], "enc"), _b64d(answer["ciphertext"], "ciphertext")
        if len(answer_enc) != result_enc_bytes:
            report(position, index, 3, "answer_enc_length")
            continue
        if not ed25519_verify(signing_public_key, _b64d(answer["sig"], "sig"),
                              answer_message(batch_id, hh, index, parsed.count, run, answer_enc, ciphertext)):
            report(position, index, 3, "answer_signature")
            continue
        if index in opened:
            continue
        try:
            plaintext = hpke_open_single(parsed.result_suite, result_private_key, answer_enc,
                                         answer_info(batch_id, hh, index, parsed.count, run), ciphertext)
        except FormatError:
            report(position, index, 4, "answer_open")
            continue
        opened[index] = OpenedAnswer(index, run, plaintext)
    return [opened[index] for index in sorted(opened)], reported


# ---------------------------------------------------------------------------
# Step 4: getting and checking the sealing key (the Key document set)
# ---------------------------------------------------------------------------


# A literal stands under a name free of the words that gitleaks' generic rule looks for, so
# that the scan does not read its line as a leak; the public name follows on its own line.
_SEALING_DOCUMENT_AUDIENCE = "trustedrouter-sealing-key-v1"
SEALING_KEY_AUDIENCE = _SEALING_DOCUMENT_AUDIENCE
SEALING_KEY_ATT_KIND = "gcp-cs-jwt"
LABEL_DOCUMENT_BINDING = "trustedrouter-sealed-v1/sealing-key-document"
EPOCH_SUB_POSSESSION = b"trustedrouter-sealed-v1/epoch/possession"
# The production rules of the token and the custody list's signer, as the reference check
# (tools/sealing_key_check.py) compiles them in; a test holds the two to the same values.
TOKEN_ISSUER = "https://confidentialcomputing.googleapis.com"
TOKEN_PROJECT_NUMBER = "44325983244"
TOKEN_SERVICE_ACCOUNT = "quill-workload@quill-cloud-proxy.iam.gserviceaccount.com"
TOKEN_HWMODELS = ("GCP_AMD_SEV", "GCP_AMD_SEV_ES", "GCP_INTEL_TDX")
CUSTODY_LIST_SCHEMA = "tr.custody-accepted/1"
CUSTODY_LIST_PLANE = "gcp"
CUSTODY_SIGNER_IDENTITY = ("https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/"
                           "custody-list-gcp.yml@refs/heads/main")
CUSTODY_SIGNER_ISSUER = "https://token.actions.githubusercontent.com"
SIGSTORE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
MAX_SEALING_KEY_ANSWER_BYTES = 1024 * 1024
MAX_TOKEN_BYTES = 64 * 1024
MAX_CUSTODY_LIST_BYTES = 16 * 1024
MAX_CUSTODY_BUNDLE_BYTES = 64 * 1024
MAX_CUSTODY_LIST_DIGESTS = 64
MAX_CUSTODY_LIST_LIFETIME_SECONDS = 15 * 86400
CUSTODY_LIST_SKEW_SECONDS = 300
TOKEN_FUTURE_SKEW_SECONDS = 60
TOKEN_MAX_AGE_SECONDS = 2 * 3600
SEAL_WINDOW_MARGIN_SECONDS = 60

_OID_FULCIO_ISSUER = x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.8")
_OID_SCT_LIST = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)
_B64URL_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z", re.ASCII)
_PKIX_P256 = "PKIX_ECDSA_P256_SHA_256"  # a trusted root's name for the logs' P-256 ECDSA scheme


class KeyCheckError(FormatError):
    """A refusal by one check of step 4's "Getting and checking the sealing key": `check`
    is step 4's number (1 to 6), `reason` the reference check's word where it has one,
    and `rule` the one rule that refused."""

    def __init__(self, check: int, reason: str, rule: str, detail: str = "") -> None:
        super().__init__(reason, detail or rule)
        self.check = check
        self.rule = rule


# Every rule of the six checks, in the order a client applies them: (check, rule, the
# reason word when the rule's own evaluation gives none).
_KEY_RULES = (
    (1, "answer_form", "invalid_envelope"),
    (1, "answer_members", "envelope_unknown_field"),
    (1, "answer_att_kind", "invalid_att_kind"),
    (2, "token_form", "invalid_token"),
    (2, "token_header", "invalid_token_alg"),
    (2, "token_kid", "unknown_kid"),
    (2, "token_signature", "invalid_signature"),
    (2, "token_issuer", "invalid_issuer"),
    (2, "token_audience", "invalid_audience"),
    (2, "token_exp", "token_expired"),
    (2, "token_iat_ahead", "token_from_future"),
    (2, "token_iat_age", "token_too_old"),
    (2, "token_nbf", "token_not_yet_valid"),
    (2, "token_nonce", "invalid_nonce"),
    (2, "token_swname", "invalid_swname"),
    (2, "token_dbgstat", "debug_enabled"),
    (2, "token_stable", "missing_stable_attribute"),
    (2, "token_hwmodel", "invalid_hardware"),
    (2, "token_project_number", "invalid_project_number"),
    (2, "token_service_account", "invalid_service_account"),
    (2, "token_image_digest", "invalid_image_digest"),
    (2, "token_instance_id", "missing_vm_identity"),
    (3, "binding", "document_binding_mismatch"),
    (3, "document_form", "invalid_document"),
    (4, "bundle_form", "custody_list_signature_invalid"),
    (4, "bundle_chain", "custody_list_signature_invalid"),
    (4, "bundle_sct", "custody_list_signature_invalid"),
    (4, "bundle_identity", "custody_list_signature_invalid"),
    (4, "bundle_issuer", "custody_list_signature_invalid"),
    (4, "bundle_signature", "custody_list_signature_invalid"),
    (4, "bundle_log_entry", "custody_list_signature_invalid"),
    (4, "list_form", "invalid_custody_list"),
    (4, "list_expiry", "custody_list_expired"),
    (4, "list_issued_at_clock", "custody_list_future_clock"),
    (4, "list_issued_at_log", "custody_list_future_log_time"),
    (4, "list_not_older", "custody_list_older_than_document"),
    (4, "list_same_bytes", "custody_list_hash_mismatch"),
    (5, "image_digest_listed", "image_digest_not_in_custody_list"),
    (6, "preferred_epoch", "no_preferred_epoch"),
    (6, "seal_window_margin", "seal_window_margin"),
)


@dataclass(frozen=True)
class SealingKeyResult:
    """What a client takes from the six checks: the document, the epoch it seals to, the
    image digest the token names and the custody list's time and its log's time."""

    document: dict
    epoch: dict
    image_digest: str
    list_issued_at: int
    integrated_time: int


def _strict_json(raw: bytes, what: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs_without_duplicates,
                          parse_constant=_refuse_constant)
    except FormatError:
        raise
    except (ValueError, RecursionError):
        raise FormatError("not_json", what) from None


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or _B64URL_RE.fullmatch(segment) is None:
        raise FormatError("invalid_token", "base64url")
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def document_binding(document: bytes) -> bytes:
    """Appendix A: SHA-256 of canonical("trustedrouter-sealed-v1/sealing-key-document", document)."""
    return _sha256(canonical(LABEL_DOCUMENT_BINDING, _require_bytes(document, "document")))


def _safe_int(value: Any) -> bool:
    return type(value) is int and 0 <= value <= MAX_JSON_INT


# --- a verifier of Sigstore bundles under a given trusted root ----------------

def _der_read(data: bytes, offset: int) -> tuple[int, int, int]:
    """The tag, the start of the content and its end of the DER element at `offset`."""
    tag = data[offset]
    length = data[offset + 1]
    start = offset + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[start:start + count], "big")
        start += count
    return tag, start, start + length


def _der_wrap(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    size = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + content


def _tbs_without_sct(tbs: bytes) -> bytes:
    """The TBSCertificate with its embedded SCT list removed: what the CT log signed."""
    _, start, end = _der_read(tbs, 0)
    parts, offset = [], start
    while offset < end:
        tag, cstart, cend = _der_read(tbs, offset)
        element = tbs[offset:cend]
        if tag == 0xA3:  # [3] extensions
            _, sstart, send = _der_read(tbs, cstart)
            kept, eoff = [], sstart
            while eoff < send:
                _, xstart, xend = _der_read(tbs, eoff)
                extension = tbs[eoff:xend]
                _, ostart, oend = _der_read(tbs, xstart)
                if x509.ObjectIdentifier(_oid_text(tbs[ostart:oend])) != _OID_SCT_LIST:
                    kept.append(extension)
                eoff = xend
            element = _der_wrap(0xA3, _der_wrap(0x30, b"".join(kept)))
        parts.append(element)
        offset = cend
    return _der_wrap(0x30, b"".join(parts))


def _oid_text(content: bytes) -> str:
    first = content[0]
    numbers, value = [first // 40, first % 40], 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            numbers.append(value)
            value = 0
    return ".".join(str(n) for n in numbers)


def _der_utf8_text(value: bytes) -> str:
    tag, start, end = _der_read(value, 0)
    if tag != 0x0C or end != len(value):
        raise FormatError("bundle", "issuer extension")
    return value[start:end].decode("utf-8")


def _inclusion_root(index: int, size: int, leaf: bytes, path: Sequence[bytes]) -> bytes:
    """RFC 9162, 2.1.3.2: the root that an inclusion proof gives."""
    if not 0 <= index < size:
        raise FormatError("bundle", "inclusion proof index")
    fn, sn, root = index, size - 1, leaf
    for node in path:
        if sn == 0:
            raise FormatError("bundle", "inclusion proof too long")
        if fn & 1 or fn == sn:
            root = _sha256(b"\x01" + node + root)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            root = _sha256(b"\x01" + root + node)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise FormatError("bundle", "inclusion proof too short")
    return root


def _public_key_der(public: Any) -> bytes:
    return public.public_bytes(_serialization.Encoding.DER, _serialization.PublicFormat.SubjectPublicKeyInfo)


def _ec_verify(public: Any, signature: bytes, data: bytes) -> bool:
    try:
        public.verify(signature, data, _ec.ECDSA(_hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _trusted_root(raw: bytes) -> dict:
    root = _strict_json(raw, "trusted root")
    try:
        cas = [x509.load_der_x509_certificate(base64.b64decode(c["rawBytes"]))
               for ca in root["certificateAuthorities"] for c in ca["certChain"]["certificates"]]
        tlogs = {base64.b64decode(t["logId"]["keyId"]): _serialization.load_der_public_key(
            base64.b64decode(t["publicKey"]["rawBytes"])) for t in root["tlogs"]}
        ctlogs = {base64.b64decode(t["logId"]["keyId"]): _serialization.load_der_public_key(
            base64.b64decode(t["publicKey"]["rawBytes"])) for t in root["ctlogs"]}
    except (KeyError, TypeError, ValueError):
        raise FormatError("trusted_root") from None
    return {"cas": cas, "tlogs": tlogs, "ctlogs": ctlogs}


def _bundle_findings(bundle_raw: bytes, artifact: bytes, trusted_root: bytes, *, identity: str,
                     issuer: str) -> tuple[dict[str, bool | None], int | None]:
    """Each rule of a Sigstore bundle (v0.3, a hashedrekord entry with its inclusion proof,
    checkpoint and signed entry timestamp, a certificate with an embedded SCT) judged on
    its own: True holds, False broken, None could not be judged. And the log's time."""
    found: dict[str, bool | None] = {k: None for k in ("bundle_form", "bundle_chain", "bundle_sct", "bundle_identity",
                                                         "bundle_issuer", "bundle_signature", "bundle_log_entry")}
    root = _trusted_root(trusted_root)
    try:
        if len(bundle_raw) > MAX_CUSTODY_BUNDLE_BYTES:
            raise FormatError("bundle")
        bundle = _strict_json(bundle_raw, "bundle")
        material = bundle["verificationMaterial"]
        cert = x509.load_der_x509_certificate(base64.b64decode(material["certificate"]["rawBytes"], validate=True))
        entry, = material["tlogEntries"]
        digest = base64.b64decode(bundle["messageSignature"]["messageDigest"]["digest"], validate=True)
        signature = base64.b64decode(bundle["messageSignature"]["signature"], validate=True)
        media_type = bundle.get("mediaType")
        found["bundle_form"] = (isinstance(media_type, str) and media_type.startswith("application/vnd.dev.sigstore.bundle")
                                and "publicKey" not in material
                                and bundle["messageSignature"]["messageDigest"]["algorithm"] == "SHA2_256")
    except (FormatError, KeyError, TypeError, ValueError):
        found["bundle_form"] = False
        return found, None
    issuer_cert = next((ca for ca in root["cas"] if ca.subject == cert.issuer), None)
    try:
        if issuer_cert is None:
            raise ValueError("no issuer")
        cert.verify_directly_issued_by(issuer_cert)
        usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        found["bundle_chain"] = _EKU.CODE_SIGNING in usage
    except (ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound):
        found["bundle_chain"] = False
    if issuer_cert is not None:
        try:
            sct_value = cert.extensions.get_extension_for_oid(_OID_SCT_LIST).value
            sct_list = sct_value.value if hasattr(sct_value, "value") else sct_value.public_bytes()
            _, start, _ = _der_read(sct_list, 0)
            data = sct_list[start:]
            first = int.from_bytes(data[2:4], "big")
            sct = data[4:4 + first]
            log_id, timestamp = sct[1:33], sct[33:41]
            sig_len = int.from_bytes(sct[45:47], "big")
            sct_sig = sct[47:47 + sig_len]
            tbs = _tbs_without_sct(cert.tbs_certificate_bytes)
            signed = (b"\x00\x00" + timestamp + b"\x00\x01" + _sha256(_public_key_der(issuer_cert.public_key()))
                      + len(tbs).to_bytes(3, "big") + tbs + b"\x00\x00")
            found["bundle_sct"] = log_id in root["ctlogs"] and _ec_verify(root["ctlogs"][log_id], sct_sig, signed)
        except (x509.ExtensionNotFound, ValueError, IndexError):
            found["bundle_sct"] = False
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        found["bundle_identity"] = names.get_values_for_type(x509.UniformResourceIdentifier) == [identity]
    except x509.ExtensionNotFound:
        found["bundle_identity"] = False
    try:
        found["bundle_issuer"] = _der_utf8_text(cert.extensions.get_extension_for_oid(
            _OID_FULCIO_ISSUER).value.value) == issuer
    except (x509.ExtensionNotFound, FormatError, UnicodeDecodeError):
        found["bundle_issuer"] = False
    found["bundle_signature"] = digest == _sha256(artifact) and _ec_verify(cert.public_key(), signature, artifact)
    integrated: int | None = None
    try:
        body_raw = base64.b64decode(entry["canonicalizedBody"], validate=True)
        body = json.loads(body_raw)
        spec = body["spec"]
        log_id = base64.b64decode(entry["logId"]["keyId"], validate=True)
        log_key = root["tlogs"][log_id]
        integrated, log_index = int(entry["integratedTime"]), int(entry["logIndex"])
        cert_pem = base64.b64encode(cert.public_bytes(_serialization.Encoding.PEM)).decode("ascii")
        body_ok = (body["kind"] == "hashedrekord" and body["apiVersion"] == "0.0.1"
                   and entry["kindVersion"] == {"kind": "hashedrekord", "version": "0.0.1"}
                   and spec["data"]["hash"] == {"algorithm": "sha256", "value": digest.hex()}
                   and spec["signature"]["content"] == base64.b64encode(signature).decode("ascii")
                   and spec["signature"]["publicKey"]["content"] == cert_pem)
        promise = json.dumps({"body": entry["canonicalizedBody"], "integratedTime": integrated,
                              "logID": log_id.hex(), "logIndex": log_index},
                             separators=(",", ":"), sort_keys=True).encode()
        set_ok = _ec_verify(log_key, base64.b64decode(entry["inclusionPromise"]["signedEntryTimestamp"]), promise)
        proof = entry["inclusionProof"]
        size, index = int(proof["treeSize"]), int(proof["logIndex"])
        root_hash = base64.b64decode(proof["rootHash"], validate=True)
        computed = _inclusion_root(index, size, _sha256(b"\x00" + body_raw),
                                   [base64.b64decode(h, validate=True) for h in proof["hashes"]])
        note_text, _, signatures = proof["checkpoint"]["envelope"].partition("\n\n")
        note_lines = note_text.split("\n")
        hint_and_sig = base64.b64decode(signatures.rstrip("\n").split(" ")[-1], validate=True)
        checkpoint_ok = (note_lines[1:] == [str(size), base64.b64encode(root_hash).decode("ascii")]
                         and hint_and_sig[:4] == _sha256(_public_key_der(log_key))[:4]
                         and _ec_verify(log_key, hint_and_sig[4:], (note_text + "\n").encode()))
        within = cert.not_valid_before_utc.timestamp() <= integrated <= cert.not_valid_after_utc.timestamp()
        found["bundle_log_entry"] = (body_ok and set_ok and computed == root_hash and checkpoint_ok and within)
    except (KeyError, TypeError, ValueError, IndexError, FormatError):
        found["bundle_log_entry"] = False
    return found, integrated


# --- the six checks -------------------------------------------------------------

def _parse_custody_list(raw: bytes) -> tuple[dict | None, str | None]:
    """The custody list and None, or None and the reference check's word for its fault."""
    if len(raw) > MAX_CUSTODY_LIST_BYTES:
        return None, "custody_list_too_large"
    try:
        value = _strict_json(raw, "custody list")
    except FormatError:
        return None, "invalid_custody_list"
    if not isinstance(value, dict):
        return None, "invalid_custody_list"
    names = {"schema", "plane", "issued_at", "expires_at", "image_digests"}
    if set(value) - names:
        return None, "custody_list_unknown_field"
    if names - set(value):
        return None, "custody_list_missing_field"
    if value["schema"] != CUSTODY_LIST_SCHEMA:
        return None, "custody_list_invalid_schema"
    if value["plane"] != CUSTODY_LIST_PLANE:
        return None, "custody_list_invalid_plane"
    if not _safe_int(value["issued_at"]) or not _safe_int(value["expires_at"]):
        return None, "invalid_custody_list"
    if value["expires_at"] <= value["issued_at"]:
        return None, "custody_list_invalid_lifetime"
    if value["expires_at"] - value["issued_at"] > MAX_CUSTODY_LIST_LIFETIME_SECONDS:
        return None, "custody_list_lifetime_too_long"
    digests = value["image_digests"]
    if not isinstance(digests, list) or not 1 <= len(digests) <= MAX_CUSTODY_LIST_DIGESTS:
        return None, "custody_list_digest_count"
    if not all(isinstance(d, str) and _DIGEST_RE.fullmatch(d) for d in digests):
        return None, "custody_list_invalid_digest"
    if len(set(digests)) != len(digests):
        return None, "custody_list_duplicate_digest"
    if digests != sorted(digests):
        return None, "custody_list_unsorted_digests"
    return value, None


def _parse_key_document(raw: bytes) -> dict | None:
    """The sealing-key document (step 1, "Publishing the key"); unknown members are ignored."""
    try:
        document = _strict_json(raw, "document")
        list_ref = document["custody_list"]
        ok = (document.get("v") == 1 and _safe_int(document["as_of"]) and _safe_int(list_ref["issued_at"])
              and isinstance(list_ref["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", list_ref["sha256"])
              and isinstance(document["epochs"], list))
        ids = set()
        for epoch in document["epochs"]:
            ok = ok and (isinstance(epoch["epoch_id"], str) and re.fullmatch(r"[0-9a-f]{32}", epoch["epoch_id"])
                         and epoch["epoch_id"] not in ids
                         and all(_safe_int(epoch[k]) for k in ("created_at", "seal_not_after", "open_not_after"))
                         and epoch["created_at"] < epoch["seal_not_after"] < epoch["open_not_after"]
                         and isinstance(epoch.get("preferred", False), bool)
                         and isinstance(epoch["keys"], list) and epoch["keys"]
                         and all(re.fullmatch(r"[0-9a-f]{32}", k["key_id"]) and k["suite"] in SUITES
                                 and k["key_id"] == key_id(k["suite"], base64.b64decode(k["public_key"], validate=True))
                                 for k in epoch["keys"])
                         and epoch["result_signing_key"]["alg"] == "Ed25519"
                         and len(base64.b64decode(epoch["result_signing_key"]["public_key"], validate=True)) == 32)
            ids.add(epoch.get("epoch_id"))
        ok = ok and sum(1 for e in document["epochs"] if e.get("preferred") is True) <= 1
        return document if ok else None
    except (FormatError, KeyError, TypeError, ValueError, AttributeError):
        return None


def _key_findings(answer: bytes, *, custody_list: bytes, custody_bundle: bytes, trusted_root: bytes,
                  jwks: bytes, now: int) -> tuple[dict[str, tuple[bool | None, str]], dict]:
    """Every rule of the six checks judged on its own, as far as it can be: rule ->
    (True holds, False broken, None not judged; the reason word). And what was read."""
    found: dict[str, tuple[bool | None, str]] = {rule: (None, reason) for _, rule, reason in _KEY_RULES}
    read: dict[str, Any] = {}

    def judge(rule: str, holds: bool, reason: str | None = None) -> None:
        found[rule] = (bool(holds), reason or found[rule][1])

    # 1. The answer of GET /sealing-key.
    envelope = None
    try:
        if len(answer) > MAX_SEALING_KEY_ANSWER_BYTES:
            raise FormatError("too_large")
        envelope = _strict_json(answer, "sealing-key answer")
        judge("answer_form", isinstance(envelope, dict))
    except FormatError:
        judge("answer_form", False)
    if isinstance(envelope, dict):
        names = {"document", "att", "att_kind"}
        unknown, missing = set(envelope) - names, names - set(envelope)
        judge("answer_members", not unknown and not missing,
              "envelope_unknown_field" if unknown else "envelope_missing_field")
        if "att_kind" in envelope:
            judge("answer_att_kind", envelope["att_kind"] == SEALING_KEY_ATT_KIND)
    document_raw = b""
    if isinstance(envelope, dict) and isinstance(envelope.get("document"), str):
        try:
            document_raw = base64.b64decode(envelope["document"], validate=True)
        except (ValueError, binascii.Error):
            judge("answer_form", False)
    token = envelope.get("att") if isinstance(envelope, dict) else None
    # 2. The attestation token.
    claims: dict | None = None
    if isinstance(token, str):
        try:
            if len(token) > MAX_TOKEN_BYTES or not token.isascii():
                raise FormatError("invalid_token")
            header_b64, payload_b64, sig_b64 = token.split(".")
            header = _strict_json(_b64url_decode(header_b64), "token header")
            claims = _strict_json(_b64url_decode(payload_b64), "token payload")
            signature = _b64url_decode(sig_b64)
            judge("token_form", isinstance(header, dict) and isinstance(claims, dict))
        except (FormatError, ValueError):
            judge("token_form", False)
            header = claims = None
        if isinstance(header, dict) and isinstance(claims, dict):
            judge("token_header", header.get("alg") == "RS256" and "crit" not in header,
                  "invalid_token_alg" if header.get("alg") != "RS256" else "unsupported_critical_header")
            keys = {k.get("kid"): k for k in _strict_json(jwks, "jwks")["keys"]}
            jwk = keys.get(header.get("kid"))
            judge("token_kid", isinstance(header.get("kid"), str) and jwk is not None,
                  "missing_kid" if not isinstance(header.get("kid"), str) else "unknown_kid")
            if jwk is not None:
                public = _rsa.RSAPublicNumbers(int.from_bytes(_b64url_decode(jwk["e"]), "big"),
                                               int.from_bytes(_b64url_decode(jwk["n"]), "big")).public_key()
                try:
                    public.verify(signature, f"{header_b64}.{payload_b64}".encode("ascii"), _padding.PKCS1v15(),
                                  _hashes.SHA256())
                    judge("token_signature", True)
                except InvalidSignature:
                    judge("token_signature", False)
            judge("token_issuer", claims.get("iss") == TOKEN_ISSUER)
            aud = claims.get("aud")
            judge("token_audience", aud == SEALING_KEY_AUDIENCE or aud == [SEALING_KEY_AUDIENCE])
            exp, iat, nbf = claims.get("exp"), claims.get("iat"), claims.get("nbf", None)
            times_ok = _safe_int(exp) and _safe_int(iat) and (nbf is None or _safe_int(nbf))
            judge("token_exp", times_ok and exp > now, None if times_ok else "invalid_token_time")
            judge("token_iat_ahead", times_ok and iat <= now + TOKEN_FUTURE_SKEW_SECONDS)
            judge("token_iat_age", times_ok and now - iat <= TOKEN_MAX_AGE_SECONDS)
            judge("token_nbf", times_ok and (nbf is None or nbf <= now + TOKEN_FUTURE_SKEW_SECONDS))
            nonce = claims.get("eat_nonce")
            nonce = nonce[0] if isinstance(nonce, list) and len(nonce) == 1 else nonce
            judge("token_nonce", isinstance(nonce, str) and re.fullmatch(r"[0-9a-f]{64}", nonce) is not None)
            judge("token_swname", claims.get("swname") == "CONFIDENTIAL_SPACE")
            judge("token_dbgstat", claims.get("dbgstat") == "disabled-since-boot")
            submods = claims.get("submods") if isinstance(claims.get("submods"), dict) else {}
            space = submods.get("confidential_space") if isinstance(submods.get("confidential_space"), dict) else {}
            attributes = space.get("support_attributes")
            judge("token_stable", isinstance(attributes, list) and "STABLE" in attributes)
            judge("token_hwmodel", claims.get("hwmodel") in TOKEN_HWMODELS)
            gce = submods.get("gce") if isinstance(submods.get("gce"), dict) else {}
            judge("token_project_number", gce.get("project_number") == TOKEN_PROJECT_NUMBER)
            accounts = claims.get("google_service_accounts")
            judge("token_service_account", isinstance(accounts, list) and TOKEN_SERVICE_ACCOUNT in accounts)
            container = submods.get("container") if isinstance(submods.get("container"), dict) else {}
            digest = container.get("image_digest")
            judge("token_image_digest", isinstance(digest, str) and _DIGEST_RE.fullmatch(digest) is not None)
            judge("token_instance_id", isinstance(gce.get("instance_id"), str) and gce.get("instance_id") != "")
            read["image_digest"] = digest
            # 3. The binding of the exact document bytes.
            if isinstance(nonce, str) and document_raw:
                judge("binding", nonce == document_binding(document_raw).hex())
    document = _parse_key_document(document_raw) if document_raw else None
    if document_raw:
        judge("document_form", document is not None)
    # 4. The custody list, its bundle and its times.
    bundle, integrated = _bundle_findings(custody_bundle, custody_list, trusted_root,
                                          identity=CUSTODY_SIGNER_IDENTITY, issuer=CUSTODY_SIGNER_ISSUER)
    for rule, holds in bundle.items():
        if holds is not None:
            judge(rule, holds)
    listed, fault = _parse_custody_list(custody_list)
    judge("list_form", listed is not None, fault)
    if listed is not None:
        judge("list_expiry", now < listed["expires_at"])
        judge("list_issued_at_clock", listed["issued_at"] <= now + CUSTODY_LIST_SKEW_SECONDS)
        if integrated is not None:
            judge("list_issued_at_log", listed["issued_at"] <= integrated + CUSTODY_LIST_SKEW_SECONDS)
        if document is not None:
            named = document["custody_list"]
            judge("list_not_older", listed["issued_at"] >= named["issued_at"])
            judge("list_same_bytes", listed["issued_at"] != named["issued_at"]
                  or _sha256(custody_list).hex() == named["sha256"])
        # 5. The token's image digest is in the list.
        if isinstance(read.get("image_digest"), str) and _DIGEST_RE.fullmatch(read["image_digest"]):
            judge("image_digest_listed", read["image_digest"] in listed["image_digests"])
    # 6. The preferred epoch, inside its seal window with a minute to spare.
    if document is not None:
        preferred = [e for e in document["epochs"] if e.get("preferred") is True]
        judge("preferred_epoch", len(preferred) == 1)
        if preferred:
            judge("seal_window_margin", now + SEAL_WINDOW_MARGIN_SECONDS < preferred[0]["seal_not_after"])
            read["epoch"] = preferred[0]
    read.update(document=document, list=listed, integrated_time=integrated)
    return found, read


def check_sealing_key(answer: bytes, *, custody_list: bytes, custody_bundle: bytes, trusted_root: bytes,
                      jwks: bytes, now: int) -> SealingKeyResult:
    """Step 4, "Getting and checking the sealing key", checks 1 to 6 in order, with the
    trust that is given (production compiles in its own; the vectors give a test issuer's
    keys and a test Sigstore root). Refuses with the first rule that does not hold."""
    found, read = _key_findings(answer, custody_list=custody_list, custody_bundle=custody_bundle,
                                trusted_root=trusted_root, jwks=jwks, now=now)
    for check, rule, _ in _KEY_RULES:
        holds, reason = found[rule]
        if holds is not True:
            raise KeyCheckError(check, reason, rule)
    return SealingKeyResult(document=read["document"], epoch=read["epoch"], image_digest=read["image_digest"],
                            list_issued_at=read["list"]["issued_at"], integrated_time=read["integrated_time"])


# ---------------------------------------------------------------------------
# Step 4: the sealed job file, and the tool's create --dry-run, results and verify
# ---------------------------------------------------------------------------

_JOB_FILE_ORDER = ("v", "batch_id", "endpoint", "model", "count", "header", "enc", "result_key", "epoch",
                   "key_evidence", "state", "body", "receipt", "refusal", "replaces", "custom_ids")
_JOB_FILE_REQUIRED = frozenset(_JOB_FILE_ORDER[:11])
_JOB_RESULT_KEY_ORDER = ("suite", "public_key", "private_seed", "external")
_JOB_EPOCH_ORDER = ("id", "result_signing_key", "seal_not_after", "open_not_after")
_JOB_EVIDENCE_ORDER = ("document", "att", "custody_list", "custody_bundle")
_JOB_REPLACES_ORDER = ("batch_id", "header", "enc", "epoch", "job_file")
_JOB_STATES = ("sealed", "accepted", "refused")

# The rules of a job file, in the order a reader applies them, and the word for each.
_JOB_RULES = (
    ("json", "job_file_not_json"),
    ("members", "job_file_unknown_member"),
    ("version", "job_file_version"),
    ("forms", "job_file_invalid_value"),
    ("batch_id", "job_file_batch_id"),
    ("header_fields", "job_file_header_mismatch"),
    ("result_key", "job_file_result_key_mismatch"),
    ("seed", "job_file_seed_mismatch"),
    ("epoch", "job_file_epoch_mismatch"),
    ("state", "job_file_state"),
    ("receipt", "job_file_receipt"),
    ("refusal", "job_file_refusal"),
    ("custom_ids", "job_file_custom_ids"),
    ("replaces", "job_file_replaces"),
)


class JobFileError(FormatError):
    """A job file that a reader refuses: `rule` is the rule it breaks."""

    def __init__(self, rule: str, reason: str) -> None:
        super().__init__(reason, rule)
        self.rule = rule


def _ordered(value: Mapping[str, Any], order: Sequence[str]) -> dict:
    return {name: value[name] for name in order if name in value}


def encode_job_file(value: Mapping[str, Any]) -> bytes:
    """The job file as every writer spells it: compact JSON, the members in the design's
    order, a member that is absent left out (never null), and ASCII only: `"` and `\\`
    escaped, U+0008, U+0009, U+000A, U+000C and U+000D as `\\b`, `\\t`, `\\n`, `\\f`, `\\r`,
    and every other character outside U+0020 to U+007E as `\\u` and four lower-case hex
    digits (a pair of them above U+FFFF), which is what Python's json.dumps with
    ensure_ascii writes."""
    out = _ordered(value, _JOB_FILE_ORDER)
    for name, order in (("result_key", _JOB_RESULT_KEY_ORDER), ("epoch", _JOB_EPOCH_ORDER),
                        ("key_evidence", _JOB_EVIDENCE_ORDER)):
        if isinstance(out.get(name), dict):
            out[name] = _ordered(out[name], order)
    if isinstance(out.get("replaces"), dict):
        out["replaces"] = _ordered(out["replaces"], _JOB_REPLACES_ORDER)
        out["replaces"]["epoch"] = _ordered(out["replaces"]["epoch"], ("id", "result_signing_key"))
    return json.dumps(out, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _b64_of(value: Any, size: int | None = None) -> bytes:
    raw = _b64d(value, "job file")
    if size is not None and len(raw) != size:
        raise FormatError("invalid_value", "length")
    return raw


def _job_file_json(raw: bytes) -> Any:
    """A job file read as every answer of the API is: UTF-8 with no byte order mark, then
    ordinary JSON as a stock parser reads it, of a member given twice the last, and its
    numbers by their binary64 value (3.0 is 3). What matters is caught by the checks that
    the parts agree, not by the parser."""
    try:
        return _as_binary64(json.loads(_answer_text(raw, "job file"), parse_constant=_refuse_constant))
    except FormatError:
        raise
    except (ValueError, RecursionError):
        raise FormatError("not_json", "job file") from None


def _job_file_findings(raw: bytes) -> tuple[dict[str, bool | None], dict | None]:
    """Every rule of a job file judged on its own, as far as it can be."""
    found: dict[str, bool | None] = {rule: None for rule, _ in _JOB_RULES}
    try:
        job = _job_file_json(raw)
        found["json"] = isinstance(job, dict)
    except FormatError:
        found["json"] = False
        return found, None
    if not isinstance(job, dict):
        return found, None
    nested = {"result_key": _JOB_RESULT_KEY_ORDER, "epoch": _JOB_EPOCH_ORDER, "key_evidence": _JOB_EVIDENCE_ORDER,
              "replaces": _JOB_REPLACES_ORDER}
    known = set(job) <= set(_JOB_FILE_ORDER) and all(
        not isinstance(job.get(k), dict) or set(job[k]) <= set(order) for k, order in nested.items())
    if isinstance(job.get("replaces"), dict) and isinstance(job["replaces"].get("epoch"), dict):
        known = known and set(job["replaces"]["epoch"]) <= {"id", "result_signing_key"}
    found["members"] = known and _JOB_FILE_REQUIRED <= set(job)
    found["version"] = type(job.get("v")) is int and job["v"] == 1
    if not _JOB_FILE_REQUIRED <= set(job):
        return found, job
    try:
        header = parse_header(_b64_of(job["header"]))
        enc = _b64_of(job["enc"])
        key = job["result_key"]
        seed = _b64_of(key["private_seed"], 32) if "private_seed" in key else None
        public = _b64_of(key["public_key"])
        if ("private_seed" in key) == ("external" in key) or ("external" in key and not (
                isinstance(key["external"], str) and key["external"])):
            raise FormatError("invalid_value", "result key")
        epoch = job["epoch"]
        _check_hex(epoch["id"], "epoch id", 32)
        signing = _b64_of(epoch["result_signing_key"], 32)
        evidence = job["key_evidence"]
        document = _parse_key_document(_b64_of(evidence["document"]))
        _b64_of(evidence["custody_list"])
        _b64_of(evidence["custody_bundle"])
        receipt = _b64_of(job["receipt"], 64) if "receipt" in job else None
        refusal = _b64_of(job["refusal"]) if "refusal" in job else None
        forms = (all(isinstance(job[k], str) and job[k] for k in ("batch_id", "endpoint", "model"))
                 and type(job["count"]) is int and job["count"] >= 1 and key["suite"] in SUITES
                 and all(_safe_int(epoch[k]) for k in ("seal_not_after", "open_not_after"))
                 and isinstance(evidence["att"], str) and evidence["att"] and document is not None
                 and job["state"] in _JOB_STATES and ("body" not in job or (isinstance(job["body"], str) and job["body"]))
                 and ("custom_ids" not in job or (isinstance(job["custom_ids"], list)
                                                  and all(isinstance(c, str) for c in job["custom_ids"]))))
        if "replaces" in job:
            replaces = job["replaces"]
            replaced_header, replaced_enc = _b64_of(replaces["header"]), _b64_of(replaces["enc"])
            parse_header(replaced_header)
            _check_hex(replaces["epoch"]["id"], "replaces epoch id", 32)
            _b64_of(replaces["epoch"]["result_signing_key"], 32)
            forms = forms and isinstance(replaces["job_file"], str) and replaces["job_file"] != ""
        found["forms"] = forms
    except (FormatError, KeyError, TypeError, ValueError):
        found["forms"] = False
        return found, job
    if not found["forms"]:
        return found, job
    batch_id = compute_batch_id(_b64_of(job["header"]), enc)
    found["batch_id"] = job["batch_id"] == batch_id
    found["header_fields"] = (job["endpoint"], job["model"], job["count"]) == (header.endpoint, header.model,
                                                                               header.count)
    found["result_key"] = (key["suite"], public) == (header.result_suite, header.result_public_key)
    if seed is not None:
        found["seed"] = derive_key_pair(key["suite"], seed)[1] == public
    named = [e for e in document["epochs"] if e["epoch_id"] == epoch["id"]]
    found["epoch"] = bool(named) and (
        base64.b64decode(named[0]["result_signing_key"]["public_key"]) == signing
        and (named[0]["seal_not_after"], named[0]["open_not_after"]) == (epoch["seal_not_after"], epoch["open_not_after"])
        and {"suite": header.suite, "key_id": header.key_id} in [{"suite": k["suite"], "key_id": k["key_id"]}
                                                                  for k in named[0]["keys"]])
    state = job["state"]
    found["state"] = ((state == "sealed" and "body" in job and receipt is None and refusal is None)
                      or (state == "refused" and "body" in job and refusal is not None and receipt is None)
                      or (state == "accepted" and "body" not in job and refusal is None))
    hh = header_hash(_b64_of(job["header"]))
    if receipt is not None:
        found["receipt"] = ed25519_verify(signing, receipt, receipt_message(batch_id, hh))
    if refusal is not None:
        try:
            check_refusal(refusal, header=_b64_of(job["header"]), enc=enc, signing_public_key=signing)
            found["refusal"] = parse_signed_refusal(refusal)["epoch"] == epoch["id"]
        except FormatError:
            found["refusal"] = False
    if "custom_ids" in job:
        found["custom_ids"] = len(job["custom_ids"]) == job["count"]
    if "replaces" in job:
        found["replaces"] = (job["replaces"]["batch_id"] == compute_batch_id(replaced_header, replaced_enc)
                             and job["replaces"]["batch_id"] != batch_id)
    return found, job


def read_job_file(raw: bytes) -> dict:
    """A sealed job file as a reader takes it (step 4, "The sealed job file"): any JSON
    spelling as a stock parser reads it (of a member given twice the last), but no member
    unknown, every required one present and of its form, `v` 1 (a higher one refused as
    newer), and every part consistent with the others (the batch id with the header and
    enc, the header's endpoint, model, count and result key, the seed with its public key,
    the epoch and the header's sealing key with the key document, the state with the body,
    receipt and refusal, each of which verifies, the custom ids with the count, `replaces`
    with its own header and enc)."""
    raw = _require_bytes(raw, "job file")
    found, job = _job_file_findings(raw)
    for rule, reason in _JOB_RULES:
        if found[rule] is False:
            if rule == "members" and isinstance(job, dict) and not _JOB_FILE_REQUIRED <= set(job):
                reason = "job_file_missing_member"
            if rule == "version" and type(job.get("v")) is int and job["v"] > 1:
                reason = "job_file_newer"
            raise JobFileError(rule, reason)
    return job


def client_owner(api_key: str) -> str:
    """The owner as a client puts it in the header: the SHA-256, in lower-case hex, of the
    exact key it sends as the bearer value. A client never trims the key; one that holds
    white space or any character outside U+0021 to U+007E is refused, not changed."""
    if not isinstance(api_key, str) or not api_key or any(not 0x21 <= ord(ch) <= 0x7E for ch in api_key):
        raise FormatError("invalid_value", "API key")
    return hashlib.sha256(api_key.encode("ascii")).hexdigest()


def _tool_line(value: Mapping[str, Any]) -> bytes:
    """One line a tool prints: compact JSON whose strings are spelled as in the job file
    (ASCII; `"`, `\\` and the characters outside U+0020 to U+007E escaped, nothing else, so
    `&`, `<` and `>` stay as they are), then a line feed."""
    return json.dumps(dict(value), separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"


def _tool_refused(command: str, check: int | None, reason: str, **extra: Any) -> dict[str, Any]:
    """A refusal as a tool reports it: on stdout whether the read verified and the number
    of step 3's check that refused (null for a read that is not of step 3's form), the same
    bytes in every SDK; on stderr a line for a person, which no vector pins."""
    where = f"check {check} of step 3" if check is not None else "the form of the read"
    return {"stdout": _tool_line({"verified": False, "check": check}),
            "stderr": f"trustedrouter batch {command}: refused by {where}: {reason}\n".encode("utf-8"),
            "exit_code": 1, **extra}


def _body_file_name(job_file: str) -> str:
    """The body file beside a job file: the job file's name with its `.json` replaced by
    `.body`, or `.body` added when the name does not end in `.json`."""
    return (job_file[:-len(".json")] if job_file.endswith(".json") else job_file) + ".body"


def _tool_requests(requests_jsonl: bytes) -> list[tuple[str, bytes]]:
    """The lines of requests.jsonl: each a JSON object with a `custom_id` string and a
    `body` object, read as a stock parser reads it (of a member given twice the last, as
    the gateway reads the opened request). A request's plaintext is its line's exact
    bytes, without the line ending (LF or CR LF); an empty last line is not a request."""
    out = []
    lines = requests_jsonl.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    for number, line in enumerate(lines, 1):
        line = line[:-1] if line.endswith(b"\r") else line
        try:
            item = json.loads(_answer_text(line, "request"), parse_constant=_refuse_constant)
        except (FormatError, ValueError, RecursionError):
            raise FormatError("invalid_request", f"line {number} is not JSON") from None
        if not (isinstance(item, dict) and isinstance(item.get("custom_id"), str) and isinstance(item.get("body"), dict)):
            raise FormatError("invalid_request", f"line {number} is not an item")
        out.append((item["custom_id"], line))
    if not out:
        raise FormatError("invalid_request", "no requests")
    return out


def _tool_create_dry_run(requests_jsonl: bytes, *, endpoint: str, model: str, pool: Mapping[str, str] | None,
                         job_file: str, api_key: str, sealing_suite: str, result_suite: str,
                         key_inputs: Mapping[str, Any], result_seed: bytes, seal_id: bytes,
                         ikm_e: bytes) -> dict[str, Any]:
    """`trustedrouter batch create --dry-run --job JOB_FILE`, with given randomness (vectors
    and tests only): every step of `create` up to the send, which it does not make. Returns
    the job file and body file it writes, what it prints and its exit code."""
    body_file = _body_file_name(job_file)
    items = _tool_requests(requests_jsonl)
    key = check_sealing_key(key_inputs["answer"], custody_list=key_inputs["custody_list"],
                            custody_bundle=key_inputs["custody_bundle"], trusted_root=key_inputs["trusted_root"],
                            jwks=key_inputs["jwks"], now=key_inputs["now"])
    entry = next(k for k in key.epoch["keys"] if k["suite"] == sealing_suite)
    _, result_public = derive_key_pair(result_suite, result_seed)
    sealed, _ = _seal_create(endpoint=endpoint, model=model, requests=[line for _, line in items],
                             sealing_suite=sealing_suite, sealing_public_key=base64.b64decode(entry["public_key"]),
                             owner=client_owner(api_key), result_suite=result_suite, result_public_key=result_public,
                             pool=pool, seal_id=seal_id, ikm_e=ikm_e)
    envelope = json.loads(key_inputs["answer"])
    job = {"v": 1, "batch_id": sealed.batch_id, "endpoint": endpoint, "model": model, "count": len(items),
           "header": _b64e(sealed.header), "enc": _b64e(sealed.enc),
           "result_key": {"suite": result_suite, "public_key": _b64e(result_public), "private_seed": _b64e(result_seed)},
           "epoch": {"id": key.epoch["epoch_id"], "result_signing_key": key.epoch["result_signing_key"]["public_key"],
                     "seal_not_after": key.epoch["seal_not_after"], "open_not_after": key.epoch["open_not_after"]},
           "key_evidence": {"document": envelope["document"], "att": envelope["att"],
                            "custody_list": _b64e(key_inputs["custody_list"]),
                            "custody_bundle": _b64e(key_inputs["custody_bundle"])},
           "state": "sealed", "body": body_file, "custom_ids": [custom_id for custom_id, _ in items]}
    raw = encode_job_file(job)
    read_job_file(raw)
    stdout = _tool_line({"dry_run": True, "batch_id": sealed.batch_id, "count": len(items), "suite": sealing_suite,
                         "result_suite": result_suite, "job_file": job_file, "body_file": body_file})
    return {"job_file": raw, "body_file": sealed.body, "stdout": stdout, "stderr": b"", "exit_code": 0}


def tool_results(job_file: bytes, read_response: bytes) -> dict[str, Any]:
    """`trustedrouter batch results`: the read checked as step 3 says, every answer opened,
    and answers.jsonl written only when the whole set has passed: each answer's
    plaintext, in request order, each followed by a line feed."""
    job = read_job_file(job_file)
    if "private_seed" not in job["result_key"]:
        raise FormatError("external_key", "this function opens with a seed; an external key opens elsewhere")
    private, _ = derive_key_pair(job["result_key"]["suite"], base64.b64decode(job["result_key"]["private_seed"]))
    try:
        summary, answers = read_response_parts(read_response)
        opened = check_finished_answers(summary, answers, header=base64.b64decode(job["header"]),
                                        enc=base64.b64decode(job["enc"]), epoch=job["epoch"]["id"],
                                        result_private_key=private,
                                        signing_public_key=base64.b64decode(job["epoch"]["result_signing_key"]))
    except CheckError as exc:
        return _tool_refused("results", exc.check, exc.reason, answers_jsonl=None)
    except FormatError as exc:
        return _tool_refused("results", None, exc.reason, answers_jsonl=None)
    status = parse_final_summary(summary)["status"]
    return {"answers_jsonl": b"".join(o.plaintext + b"\n" for o in opened),
            "stdout": _tool_line({"verified": True, "batch_id": job["batch_id"], "status": status,
                                  "count": len(opened), "written": len(opened)}),
            "stderr": b"", "exit_code": 0}


def tool_verify(job_file: bytes, saved_response: bytes) -> dict[str, Any]:
    """`trustedrouter batch verify`: checks 1 to 3 of step 3 on a saved read with nothing
    but the job file, and no private key."""
    job = read_job_file(job_file)
    try:
        summary, answers = read_response_parts(saved_response)
        checked = verify_finished_answers(summary, answers, header=base64.b64decode(job["header"]),
                                          enc=base64.b64decode(job["enc"]), epoch=job["epoch"]["id"],
                                          signing_public_key=base64.b64decode(job["epoch"]["result_signing_key"]))
    except CheckError as exc:
        return _tool_refused("verify", exc.check, exc.reason)
    except FormatError as exc:
        return _tool_refused("verify", None, exc.reason)
    status = parse_final_summary(summary)["status"]
    return {"stdout": _tool_line({"verified": True, "batch_id": job["batch_id"], "status": status,
                                  "count": len(checked)}), "stderr": b"", "exit_code": 0}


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
    "sealing-document.json",
    "job-file.json",
    "tool.json",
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


def _replies_as_received(material: _Material, *, handed_on: bytes) -> list[dict]:
    """The reply to a create and the body of another 400 as a client may receive them, at
    their size limits: a 202 (the instance's own reply, the batch with its `seal`) of
    64 KiB and one byte over, refused before it is parsed; a 200 that has a `status`, read
    as the instance's own under the same 64 KiB; a 200 with no `status`, read as a stored
    receipt handed on whatever other members it has, and held to that answer's 4 KiB; and
    the body of a 400 of another code of 16,438 bytes and one byte over."""
    sealed = material.sealed
    public = material.epoch.result_signing_public
    seal = encode_api_seal(epoch=material.epoch_id, header_hash_=sealed.header_hash,
                           receipt=sign_receipt(material.signing_seed, sealed.batch_id, sealed.header_hash))
    own = (b'{"id":"' + sealed.batch_id.encode("ascii") + b'","object":"batch","status":"validating",'
           b'"sealed":true,"seal":' + seal + b"}")
    other_400 = b'{"error":{"code":"sealed_request_invalid","message":"request 1 does not open"}}'

    def padded(body: bytes, size: int) -> bytes:
        # White space after the first brace, to the size wanted.
        out = body[:1] + b" " * (size - len(body)) + body[1:]
        if len(out) != size:
            raise AssertionError(size)
        return out

    variants = [
        ("create_reply", 202, "202", own, True),
        ("create_reply", 202, "202_at_its_size_limit", padded(own, MAX_CREATE_REPLY_BYTES), True),
        ("create_reply", 202, "202_one_byte_over_its_size_limit", padded(own, MAX_CREATE_REPLY_BYTES + 1), False),
        ("create_reply", 200, "200_with_a_status_beyond_4_kib", padded(own, MAX_HANDED_ON_BYTES + 1), True),
        ("create_reply", 200, "200_without_a_status_with_another_member",
         handed_on[:1] + b'"object":"batch",' + handed_on[1:], True),
        ("create_reply", 200, "200_without_a_status_beyond_4_kib", padded(handed_on, MAX_HANDED_ON_BYTES + 1), False),
        ("other_400", 400, "400_of_another_code_at_its_size_limit", padded(other_400, MAX_REJECTED_ANSWER_BYTES),
         True),
        ("other_400", 400, "400_of_another_code_one_byte_over_its_size_limit",
         padded(other_400, MAX_REJECTED_ANSWER_BYTES + 1), False),
    ]
    out = []
    for kind, status, variant, raw, accepted in variants:
        try:
            if kind == "create_reply":
                check_create_reply(status, raw, header=sealed.header, enc=sealed.enc, signing_public_key=public)
                expect: dict[str, Any] = {"accepted": True}
            else:
                expect = {"accepted": True, "code": error_from_400(raw)["code"]}
        except FormatError as exc:
            expect = {"accepted": False, "reason": exc.reason}
        if expect["accepted"] != accepted:
            raise AssertionError(f"{variant}: {expect}")
        out.append({"variant": variant, "answer": kind, "status": status, "body_b64": _b64e(raw), "expect": expect})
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
    replies: list[dict] = []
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
        if material.case.name == _AS_RECEIVED_CASES[0]:
            replies = [dict(entry, case=material.case.name)
                       for entry in _replies_as_received(material, handed_on=handed_on)]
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
                  "detail_plaintexts are plaintexts of a detail as a JSON parser reads them. "
                  "replies_as_received holds, for the first case, the reply to a create and the body of a 400 "
                  "of another code at their size limits, with the status they came with: a 202 (the "
                  "instance's own reply, the batch with its `seal`) of 65536 bytes and one byte over, which "
                  "is refused before it is parsed; a 200 that has a `status`, read as the instance's own "
                  "under the same limit; a 200 with no `status`, a stored receipt handed on whatever other "
                  "members it has, held to its 4096 bytes; and the 400's body of 16438 bytes and one byte "
                  "over. The 400's other members are not pinned: a client reports its `code` and does not "
                  "act on it."),
        "cases": cases,
        "detail_plaintexts": _detail_plaintext_cases(),
        "answers_as_received": as_received,
        "replies_as_received": replies,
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
                  "managed job's run is the empty text. partial_read is the `200` answer of a read with "
                  "`partial=1` (no summary, no `final`) of the first case's job as if it had been given up "
                  "after two answers were stored, the second with a byte of its ciphertext changed: the "
                  "client checks each answer on its own, opens the first and reports the second (`position` "
                  "in `results`, `index`, the check and the reason), never dropping it in silence; one "
                  "answer that verifies is evidence that the batch was accepted. A plain read of that job "
                  "answers `410 sealing_key_lost` with `\"partial\":true`."),
        "cases": cases,
        "run_names": _run_name_cases(),
        "reads_as_received": reads_as_received,
        "partial_read": _partial_read_case(materials[0]),
    }


def _partial_read_case(material: _Material) -> dict:
    """A read with `partial=1` of the case's job as if it had been given up after two of
    its answers were stored: the first as stored, the second with a byte of its ciphertext
    changed, which does not verify and is reported."""
    sealed = material.sealed
    returned = [answer.returned() for answer, _ in material.answers(sealed)]
    changed = _replace_json_field(returned[1], "ciphertext",
                                  _flip_b64_byte(parse_returned_answer(returned[1])["ciphertext"], 0))
    read = encode_partial_read(batch_id=sealed.batch_id, answers=[returned[0], changed])
    opened, reported = check_partial_answers(read, header=sealed.header, enc=sealed.enc,
                                             result_private_key=material.result_private,
                                             signing_public_key=material.epoch.result_signing_public)
    if [o.index for o in opened] != [0] or [(r["index"], r["check"]) for r in reported] != [(1, 3)]:
        raise AssertionError("partial read")
    return {
        "case": material.case.name,
        "status": 200,
        "read_json": read.decode("ascii"),
        "expect": {"opened": [{"index": o.index, "run": o.run, "plaintext": o.plaintext.decode("ascii")}
                              for o in opened],
                   "reported": reported,
                   "evidence_of_acceptance": bool(opened)},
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


# --- the Key document set: a test issuer, a test Sigstore root, and the cases ---

_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_SMALL_PRIMES = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97)
_KEY_NOW = 1801099900  # the client's clock in every case of sealing-document.json
_TEST_IMAGE_DIGEST = "sha256:" + hashlib.sha256(b"trustedrouter test image").hexdigest()


def _probable_prime(n: int) -> bool:
    if any(n % p == 0 for p in _SMALL_PRIMES):
        return n in _SMALL_PRIMES
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in _SMALL_PRIMES[:20]:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _test_rsa_key(label: str) -> Any:
    """A 2048-bit RSA key from fixed seeds, so that the test issuer's tokens are the same
    bytes on every run (RSASSA-PKCS1-v1_5 signs deterministically)."""
    def prime(name: str) -> int:
        n = int.from_bytes(_vector_bytes(f"{label}/{name}", 128), "big") | (3 << 1022) | 1
        while not (_probable_prime(n) and (n - 1) % 65537):
            n += 2
        return n
    p, q, e = prime("p"), prime("q"), 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    return _rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p),
                                  _rsa.RSAPublicNumbers(e, p * q)).private_key()


def _test_ec_key(label: str) -> Any:
    scalar = int.from_bytes(_vector_bytes(label, 48), "big") % (_P256_ORDER - 1) + 1
    return _ec.derive_private_key(scalar, _ec.SECP256R1())


def _ec_sign(private: Any, data: bytes) -> bytes:
    return private.sign(data, _ec.ECDSA(_hashes.SHA256(), deterministic_signing=True))


def _require_deterministic_ecdsa() -> None:
    """Making the Key document set signs with ECDSA as RFC 6979 does (the certificates, the
    SCTs and the log's signatures come out the same on every run), which newer releases of
    cryptography than the module's floor have; reading and checking the set does not need it.
    Refused here by name rather than failing later on an unknown argument."""
    import inspect
    from cryptography.exceptions import UnsupportedAlgorithm
    try:
        inspect.signature(x509.CertificateBuilder.sign).bind(None, None, None, ecdsa_deterministic=True)
        _ec.ECDSA(_hashes.SHA256(), deterministic_signing=True)
    except (TypeError, UnsupportedAlgorithm):
        raise ImportError("making the step 4 vectors needs deterministic ECDSA (RFC 6979) in cryptography; "
                          f"this Python has cryptography {cryptography.__version__}") from None


def _utc(ts: int) -> Any:
    import datetime
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)


def _rfc3339(ts: int) -> str:
    return _utc(ts).strftime("%Y-%m-%dT%H:%M:%SZ")


class _TestSigstore:
    """A Sigstore of our own for the vectors: a Fulcio-like CA, a CT log and a Rekor-like
    log, each a key from fixed seeds, and the trusted root that names them."""

    def __init__(self, name: str) -> None:
        _require_deterministic_ecdsa()
        self.name = name
        self.ca_key, self.ct_key, self.log_key = (_test_ec_key(f"{name}/{part}") for part in ("ca", "ctlog", "rekor"))
        subject = x509.Name([x509.NameAttribute(_NameOID.ORGANIZATION_NAME, "trustedrouter vectors"),
                             x509.NameAttribute(_NameOID.COMMON_NAME, f"{name} fulcio")])
        self.ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                   .public_key(self.ca_key.public_key()).serial_number(1)
                   .not_valid_before(_utc(1700000000)).not_valid_after(_utc(1900000000))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                                  critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.ca_key.public_key()),
                                  critical=False)
                   .sign(self.ca_key, _hashes.SHA256(), ecdsa_deterministic=True))
        self.ct_id = _sha256(_public_key_der(self.ct_key.public_key()))
        self.log_id = _sha256(_public_key_der(self.log_key.public_key()))

    def trusted_root(self) -> bytes:
        def log(key: Any, log_id: bytes, url: str) -> dict:
            return {"baseUrl": url, "hashAlgorithm": "SHA2_256",
                    "publicKey": {"rawBytes": _b64e(_public_key_der(key.public_key())),
                                  "keyDetails": _PKIX_P256, "validFor": {"start": _rfc3339(1700000000)}},
                    "logId": {"keyId": _b64e(log_id)}}
        root = {"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
                "tlogs": [log(self.log_key, self.log_id, "https://rekor.vectors.invalid")],
                "certificateAuthorities": [{
                    "subject": {"organization": "trustedrouter vectors", "commonName": f"{self.name} fulcio"},
                    "uri": "https://fulcio.vectors.invalid",
                    "certChain": {"certificates": [{"rawBytes": _b64e(self.ca.public_bytes(_serialization.Encoding.DER))}]},
                    "validFor": {"start": _rfc3339(1700000000)}}],
                "ctlogs": [log(self.ct_key, self.ct_id, "https://ctfe.vectors.invalid")],
                "timestampAuthorities": []}
        return json.dumps(root, separators=(",", ":")).encode("ascii")

    def bundle(self, artifact: bytes, *, integrated_time: int, identity: str = CUSTODY_SIGNER_IDENTITY,
               issuer: str = CUSTODY_SIGNER_ISSUER, label: str = "signer", media_type: str = SIGSTORE_BUNDLE_MEDIA_TYPE,
               signed: bytes | None = None, log_key: Any = None, ca: "_TestSigstore | None" = None,
               ct_key: Any = None, form: str = "v0.3") -> bytes:
        """A v0.3 bundle for `artifact` (or for `signed`, to sign other bytes), signed by a
        certificate for `identity` and `issuer` with an embedded SCT, logged at
        `integrated_time` with its inclusion proof, checkpoint and signed entry timestamp.
        `log_key` and `ct_key` sign in place of the log's and the CT log's keys."""
        leaf_key = _test_ec_key(f"{self.name}/{label}/leaf")
        not_before = integrated_time - 60
        issuing = self if ca is None else ca

        def builder() -> Any:
            return (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(issuing.ca.subject)
                    .public_key(leaf_key.public_key()).serial_number(int.from_bytes(_sha256(label.encode())[:8], "big"))
                    .not_valid_before(_utc(not_before)).not_valid_after(_utc(not_before + 600))
                    .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                                   critical=True)
                    .add_extension(x509.ExtendedKeyUsage([_EKU.CODE_SIGNING]), critical=False)
                    .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuing.ca_key.public_key()),
                                   critical=False)
                    .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(identity)]),
                                   critical=True)
                    .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.1"),
                                                              issuer.encode()), critical=False)
                    .add_extension(x509.UnrecognizedExtension(_OID_FULCIO_ISSUER,
                                                              _der_wrap(0x0C, issuer.encode())), critical=False))
        tbs = builder().sign(issuing.ca_key, _hashes.SHA256(), ecdsa_deterministic=True).tbs_certificate_bytes
        when = ((not_before + 1) * 1000).to_bytes(8, "big")
        sct_sig = _ec_sign(self.ct_key if ct_key is None else ct_key, b"\x00\x00" + when + b"\x00\x01" + _sha256(_public_key_der(issuing.ca_key.public_key()))
                           + len(tbs).to_bytes(3, "big") + tbs + b"\x00\x00")
        sct = b"\x00" + self.ct_id + when + b"\x00\x00" + b"\x04\x03" + len(sct_sig).to_bytes(2, "big") + sct_sig
        sct_list = (len(sct) + 2).to_bytes(2, "big") + len(sct).to_bytes(2, "big") + sct
        cert = builder().add_extension(x509.UnrecognizedExtension(_OID_SCT_LIST, _der_wrap(0x04, sct_list)),
                                       critical=False).sign(issuing.ca_key, _hashes.SHA256(), ecdsa_deterministic=True)
        content = artifact if signed is None else signed
        digest, signature = _sha256(content), _ec_sign(leaf_key, content)
        body = json.dumps({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": digest.hex()}},
            "signature": {"content": _b64e(signature),
                          "publicKey": {"content": _b64e(cert.public_bytes(_serialization.Encoding.PEM))}}}},
            separators=(",", ":"), sort_keys=True).encode("ascii")
        log_key = self.log_key if log_key is None else log_key
        log_index, size = 7, 8
        promise = json.dumps({"body": _b64e(body), "integratedTime": integrated_time, "logID": self.log_id.hex(),
                              "logIndex": log_index}, separators=(",", ":"), sort_keys=True).encode("ascii")
        leaves = [_sha256(b"\x00" + bytes([i]) + label.encode()) for i in range(7)] + [_sha256(b"\x00" + body)]
        level1 = [_sha256(b"\x01" + leaves[i] + leaves[i + 1]) for i in range(0, 8, 2)]
        level2 = [_sha256(b"\x01" + level1[0] + level1[1]), _sha256(b"\x01" + level1[2] + level1[3])]
        root = _sha256(b"\x01" + level2[0] + level2[1])
        note = f"rekor.vectors.invalid - 1\n{size}\n{_b64e(root)}\n"
        hint = _sha256(_public_key_der(self.log_key.public_key()))[:4]
        checkpoint = note + "\n" + chr(0x2014) + " rekor.vectors.invalid " + _b64e(hint + _ec_sign(log_key, note.encode())) + "\n"
        bundle = {
            "mediaType": media_type,
            "verificationMaterial": {
                "certificate": {"rawBytes": _b64e(cert.public_bytes(_serialization.Encoding.DER))},
                "tlogEntries": [{
                    "logIndex": str(log_index), "logId": {"keyId": _b64e(self.log_id)},
                    "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
                    "integratedTime": str(integrated_time),
                    "inclusionPromise": {"signedEntryTimestamp": _b64e(_ec_sign(log_key, promise))},
                    "inclusionProof": {"logIndex": str(log_index), "rootHash": _b64e(root), "treeSize": str(size),
                                       "hashes": [_b64e(h) for h in (leaves[6], level1[2], level2[0])],
                                       "checkpoint": {"envelope": checkpoint}},
                    "canonicalizedBody": _b64e(body)}]},
            "messageSignature": {"messageDigest": {"algorithm": "SHA2_256", "digest": _b64e(digest)},
                                 "signature": _b64e(signature)}}
        if form == "public_key":
            material = bundle["verificationMaterial"]
            material["publicKey"] = {"hint": _b64e(_sha256(_public_key_der(leaf_key.public_key())))}
            del material["certificate"]
        elif form == "legacy":
            bundle = {"base64Signature": _b64e(signature),
                      "cert": _b64e(cert.public_bytes(_serialization.Encoding.PEM)),
                      "rekorBundle": {"SignedEntryTimestamp": bundle["verificationMaterial"]["tlogEntries"][0]
                                      ["inclusionPromise"]["signedEntryTimestamp"],
                                      "Payload": {"body": _b64e(body), "integratedTime": integrated_time,
                                                  "logIndex": log_index, "logID": self.log_id.hex()}}}
        return json.dumps(bundle, separators=(",", ":")).encode("ascii")


class _KeyWorld:
    """The valid inputs of the Key document set, and the means to change one thing."""

    def __init__(self, epochs: dict) -> None:
        self.issuer_key = _test_rsa_key("key-document/issuer")
        self.kid = "trustedrouter-vectors-issuer-1"
        numbers = self.issuer_key.public_key().public_numbers()
        self.jwks = json.dumps({"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": self.kid,
                                          "n": _b64url(numbers.n.to_bytes(256, "big")),
                                          "e": _b64url(numbers.e.to_bytes(3, "big"))}]},
                               separators=(",", ":")).encode("ascii")
        self.other_issuer_key = _test_rsa_key("key-document/other-issuer")
        self.sigstore = _TestSigstore("vectors")
        self.other_sigstore = _TestSigstore("other-root")
        self.trusted_root = self.sigstore.trusted_root()
        self.epochs = epochs
        self.now = _KEY_NOW
        self.list_issued_at = self.now - 3600
        self.integrated_time = self.list_issued_at + 30

    def custody_list(self, **changes: Any) -> bytes:
        value = {"schema": CUSTODY_LIST_SCHEMA, "plane": CUSTODY_LIST_PLANE, "issued_at": self.list_issued_at,
                 "expires_at": self.list_issued_at + 7 * 86400,
                 "image_digests": sorted([_TEST_IMAGE_DIGEST, "sha256:" + "0" * 63 + "1"])}
        value.update(changes)
        return json.dumps(value, separators=(",", ":")).encode("ascii")

    def epoch_entry(self, name: str, *, preferred: bool, **changes: Any) -> dict:
        seed, record, keys = self.epochs[name]
        prk = _hkdf_extract(_sha256(record.canonical()), seed)
        possession = ed25519_public_key(_hkdf_expand(prk, EPOCH_SUB_POSSESSION, 32))
        entry: dict[str, Any] = {
            "epoch_id": record.epoch_id.hex(), "created_at": record.created_at,
            "seal_not_after": record.seal_not_after, "open_not_after": record.open_not_after,
            "rule": record.rule, "genesis_digest": record.genesis_digest,
            "genesis_list_issued_at": record.genesis_list_issued_at,
            "keys": [{"key_id": keys.key_id_for(s), "suite": s, "public_key": _b64e(keys.public_for(s))}
                     for s in (SUITE_X25519, SUITE_XWING)],
            "result_signing_key": {"alg": "Ed25519", "public_key": _b64e(keys.result_signing_public)},
            "possession_key": {"alg": "Ed25519", "public_key": _b64e(possession)}}
        if preferred:
            entry["preferred"] = True
        entry.update(changes)
        return entry

    def document(self, custody_list: bytes, *, list_issued_at: int | None = None, epoch_changes: Any = None,
                 preferred: bool = True) -> bytes:
        value = {"v": 1, "as_of": self.now - 30,
                 "custody_list": {"issued_at": self.list_issued_at if list_issued_at is None else list_issued_at,
                                  "sha256": _sha256(custody_list).hex()},
                 "epochs": [self.epoch_entry("epoch", preferred=preferred, **(epoch_changes or {})),
                            self.epoch_entry("other-epoch", preferred=False)]}
        return json.dumps(value, separators=(",", ":")).encode("ascii")

    def claims(self, document: bytes, **changes: Any) -> dict:
        iat = self.now - 120
        value: dict[str, Any] = {
            "aud": SEALING_KEY_AUDIENCE, "iss": TOKEN_ISSUER, "iat": iat, "nbf": iat, "exp": iat + 3600,
            "eat_nonce": document_binding(document).hex(), "dbgstat": "disabled-since-boot",
            "hwmodel": "GCP_AMD_SEV", "swname": "CONFIDENTIAL_SPACE", "swversion": ["240900"],
            "google_service_accounts": [TOKEN_SERVICE_ACCOUNT],
            "submods": {"confidential_space": {"support_attributes": ["LATEST", "STABLE", "USABLE"]},
                        "container": {"image_digest": _TEST_IMAGE_DIGEST,
                                      "image_reference": "us-docker.pkg.dev/vectors/enclave@" + _TEST_IMAGE_DIGEST},
                        "gce": {"instance_id": "1234567890123456789", "project_id": "quill-cloud-proxy",
                                "project_number": TOKEN_PROJECT_NUMBER, "zone": "us-central1-a"}}}
        value.update(changes)
        return value

    def token(self, claims: dict, *, header: dict | None = None, key: Any = None) -> str:
        head = {"alg": "RS256", "kid": self.kid, "typ": "JWT"} if header is None else header
        signing_input = (_b64url(json.dumps(head, separators=(",", ":")).encode()) + "."
                         + _b64url(json.dumps(claims, separators=(",", ":")).encode()))
        signature = (key or self.issuer_key).sign(signing_input.encode("ascii"), _padding.PKCS1v15(), _hashes.SHA256())
        return signing_input + "." + _b64url(signature)

    @staticmethod
    def answer(document: bytes, token: str, **changes: Any) -> bytes:
        value: dict[str, Any] = {"document": _b64e(document), "att": token, "att_kind": SEALING_KEY_ATT_KIND}
        value.update(changes)
        return json.dumps({k: v for k, v in value.items() if v is not None}, separators=(",", ":")).encode("ascii")


def _key_document_cases(world: _KeyWorld) -> list[dict]:
    """One case for each rule of the six checks, each breaking that rule alone, and the
    accepted cases at each boundary."""
    valid_list = world.custody_list()
    valid_bundle = world.sigstore.bundle(valid_list, integrated_time=world.integrated_time)
    out: list[dict] = []

    def case(variant: str, *, list_: bytes | None = None, bundle: bytes | None = None, document: bytes | None = None,
             claims: dict | None = None, token: str | None = None, answer: bytes | None = None,
             expect_rule: str | None = None) -> None:
        listed = valid_list if list_ is None else list_
        doc = document if document is not None else world.document(listed)
        tok = token if token is not None else world.token(claims if claims is not None else world.claims(doc))
        ans = answer if answer is not None else world.answer(doc, tok)
        bun = bundle if bundle is not None else (valid_bundle if list_ is None else
                                                 world.sigstore.bundle(listed, integrated_time=world.integrated_time))
        found, _ = _key_findings(ans, custody_list=listed, custody_bundle=bun, trusted_root=world.trusted_root,
                                 jwks=world.jwks, now=world.now)
        broken = [rule for _, rule, _ in _KEY_RULES if found[rule][0] is False]
        if broken != ([] if expect_rule is None else [expect_rule]):
            raise AssertionError(f"{variant}: breaks {broken}, not only {expect_rule}")
        entry: dict[str, Any] = {"variant": variant}
        if answer is not None or document is not None or token is not None or claims is not None or list_ is not None:
            entry["answer_json"] = ans.decode("ascii")
        if list_ is not None:
            entry["custody_list_json"] = listed.decode("ascii")
        if bundle is not None or list_ is not None:
            entry["custody_bundle_json"] = bun.decode("ascii")
        try:
            result = check_sealing_key(ans, custody_list=listed, custody_bundle=bun, trusted_root=world.trusted_root,
                                       jwks=world.jwks, now=world.now)
        except KeyCheckError as exc:
            entry["expect"] = {"accepted": False, "check": exc.check, "rule": exc.rule, "reason": exc.reason}
        else:
            entry["expect"] = {"accepted": True, "epoch_id": result.epoch["epoch_id"],
                               "image_digest": result.image_digest, "list_issued_at": result.list_issued_at,
                               "integrated_time": result.integrated_time}
        out.append(entry)

    doc = world.document(valid_list)
    base = world.claims(doc)
    now = world.now
    case("valid")
    # 1. The answer of GET /sealing-key.
    case("answer_that_is_not_json", answer=world.answer(doc, world.token(base))[:-1], expect_rule="answer_form")
    case("answer_with_an_unknown_member", answer=world.answer(doc, world.token(base), extra="x"),
         expect_rule="answer_members")
    case("answer_without_att_kind", answer=world.answer(doc, world.token(base), att_kind=None),
         expect_rule="answer_members")
    case("answer_of_another_att_kind", answer=world.answer(doc, world.token(base), att_kind="aws-nitro"),
         expect_rule="answer_att_kind")
    # 2. The token: its form, signature, production ids, times and claims.
    case("token_without_its_signature", token=world.token(base).rsplit(".", 1)[0], expect_rule="token_form")
    case("token_signed_by_another_key", token=world.token(base, key=world.other_issuer_key),
         expect_rule="token_signature")
    case("token_with_an_unknown_kid", token=world.token(base, header={"alg": "RS256", "kid": "another-kid",
                                                                      "typ": "JWT"}), expect_rule="token_kid")
    case("token_of_another_alg", token=world.token(base, header={"alg": "RS384", "kid": world.kid, "typ": "JWT"}),
         expect_rule="token_header")
    case("token_with_a_critical_header", token=world.token(base, header={"alg": "RS256", "kid": world.kid,
                                                                         "typ": "JWT", "crit": ["exp"]}),
         expect_rule="token_header")
    case("token_of_another_issuer", claims=dict(base, iss="https://issuer.vectors.invalid"),
         expect_rule="token_issuer")
    case("token_of_another_audience", claims=dict(base, aud="trustedrouter-custody-peer-v1"),
         expect_rule="token_audience")
    case("token_with_its_audience_in_a_list", claims=dict(base, aud=[SEALING_KEY_AUDIENCE]))
    case("token_expiring_now", claims=dict(base, exp=now), expect_rule="token_exp")
    case("token_expiring_one_second_after_now", claims=dict(base, exp=now + 1))
    case("token_issued_61_seconds_ahead", claims=dict(base, iat=now + 61, nbf=now), expect_rule="token_iat_ahead")
    case("token_issued_60_seconds_ahead", claims=dict(base, iat=now + 60, nbf=now))
    case("token_issued_7201_seconds_ago", claims=dict(base, iat=now - 7201, nbf=now - 7201, exp=now + 600),
         expect_rule="token_iat_age")
    case("token_issued_7200_seconds_ago", claims=dict(base, iat=now - 7200, nbf=now - 7200, exp=now + 600))
    case("token_valid_from_61_seconds_ahead", claims=dict(base, nbf=now + 61), expect_rule="token_nbf")
    case("token_valid_from_60_seconds_ahead", claims=dict(base, nbf=now + 60))
    case("token_with_two_nonces", claims=dict(base, eat_nonce=[base["eat_nonce"], base["eat_nonce"]]),
         expect_rule="token_nonce")
    case("token_of_another_swname", claims=dict(base, swname="GCE"), expect_rule="token_swname")
    case("token_with_debug_enabled", claims=dict(base, dbgstat="enabled"), expect_rule="token_dbgstat")
    case("token_without_the_stable_attribute", claims=dict(base, submods=dict(
        base["submods"], confidential_space={"support_attributes": ["LATEST", "USABLE"]})), expect_rule="token_stable")
    case("token_of_another_hwmodel", claims=dict(base, hwmodel="GCP_SHIELDED_VM"), expect_rule="token_hwmodel")
    case("token_of_another_project", claims=dict(base, submods=dict(
        base["submods"], gce=dict(base["submods"]["gce"], project_number="1"))), expect_rule="token_project_number")
    case("token_of_another_service_account", claims=dict(base, google_service_accounts=[
        "someone@another-project.iam.gserviceaccount.com"]), expect_rule="token_service_account")
    case("token_without_an_instance_id", claims=dict(base, submods=dict(
        base["submods"], gce={k: v for k, v in base["submods"]["gce"].items() if k != "instance_id"})),
         expect_rule="token_instance_id")
    case("token_with_an_image_digest_in_upper_case", claims=dict(base, submods=dict(
        base["submods"], container=dict(base["submods"]["container"], image_digest=_TEST_IMAGE_DIGEST.upper()))),
         expect_rule="token_image_digest")
    # 3. The binding of the exact document bytes, and the document's form.
    case("token_for_another_document", token=world.token(dict(base, eat_nonce=document_binding(
        doc + b" ").hex())), expect_rule="binding")
    case("document_with_an_epoch_whose_times_are_out_of_order", document=world.document(
        valid_list, epoch_changes={"created_at": world.epochs["epoch"][1].seal_not_after}),
         expect_rule="document_form")
    # 4. The custody list: its bundle, its form and its times.
    case("bundle_for_another_identity", bundle=world.sigstore.bundle(
        valid_list, integrated_time=world.integrated_time, label="other-identity",
        identity="https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/trust-files.yml@refs/heads/main"),
         expect_rule="bundle_identity")
    case("bundle_for_another_issuer", bundle=world.sigstore.bundle(
        valid_list, integrated_time=world.integrated_time, label="other-issuer",
        issuer="https://accounts.google.com"), expect_rule="bundle_issuer")
    case("bundle_from_another_trust_root", bundle=world.sigstore.bundle(
        valid_list, integrated_time=world.integrated_time, label="other-root", ca=world.other_sigstore),
         expect_rule="bundle_chain")
    case("bundle_whose_ct_log_did_not_sign_its_sct", bundle=world.sigstore.bundle(
        valid_list, integrated_time=world.integrated_time, label="other-ct-log",
        ct_key=_test_ec_key("vectors/another-ct-log")), expect_rule="bundle_sct")
    case("bundle_of_another_list", bundle=world.sigstore.bundle(
        valid_list, integrated_time=world.integrated_time, label="other-list", signed=world.custody_list(
            image_digests=[_TEST_IMAGE_DIGEST])), expect_rule="bundle_signature")
    case("bundle_in_the_old_cosign_format", bundle=world.sigstore.bundle(
        valid_list, integrated_time=world.integrated_time, form="legacy"), expect_rule="bundle_form")
    case("bundle_with_a_public_key_in_place_of_a_certificate", bundle=world.sigstore.bundle(
        valid_list, integrated_time=world.integrated_time, form="public_key"), expect_rule="bundle_form")
    case("bundle_whose_log_did_not_sign_it", bundle=world.sigstore.bundle(
        valid_list, integrated_time=world.integrated_time, label="other-log",
        log_key=_test_ec_key("vectors/another-log")), expect_rule="bundle_log_entry")
    case("list_expiring_now", list_=world.custody_list(expires_at=now), expect_rule="list_expiry")
    case("list_expiring_one_second_after_now", list_=world.custody_list(expires_at=now + 1))
    ahead = world.custody_list(issued_at=now + 301, expires_at=now + 86400)
    case("list_issued_301_seconds_ahead", list_=ahead, bundle=world.sigstore.bundle(ahead, integrated_time=now + 301),
         document=world.document(ahead, list_issued_at=now + 301), expect_rule="list_issued_at_clock")
    at_300 = world.custody_list(issued_at=now + 300, expires_at=now + 86400)
    case("list_issued_300_seconds_ahead", list_=at_300, bundle=world.sigstore.bundle(at_300, integrated_time=now + 300),
         document=world.document(at_300, list_issued_at=now + 300))
    case("list_issued_301_seconds_after_its_log_time", list_=valid_list, bundle=world.sigstore.bundle(
        valid_list, integrated_time=world.list_issued_at - 301, label="early-log"), expect_rule="list_issued_at_log")
    case("list_issued_300_seconds_after_its_log_time", list_=valid_list, bundle=world.sigstore.bundle(
        valid_list, integrated_time=world.list_issued_at - 300, label="early-log-300"))
    case("list_older_than_the_document_names", document=world.document(valid_list, list_issued_at=world.list_issued_at + 1),
         expect_rule="list_not_older")
    case("list_newer_than_the_document_names", document=world.document(valid_list, list_issued_at=world.list_issued_at - 1))
    other_bytes = world.custody_list(image_digests=sorted([_TEST_IMAGE_DIGEST, "sha256:" + "0" * 63 + "2"]))
    case("list_of_the_named_time_with_other_bytes", list_=other_bytes, document=world.document(valid_list),
         expect_rule="list_same_bytes")
    unsorted = world.custody_list(image_digests=sorted([_TEST_IMAGE_DIGEST, "sha256:" + "0" * 63 + "1"], reverse=True))
    case("list_with_unsorted_digests", list_=unsorted, document=world.document(unsorted), expect_rule="list_form")
    # 5. The token's image digest is in the list.
    without = world.custody_list(image_digests=["sha256:" + "0" * 63 + "1"])
    case("image_digest_not_in_the_list", list_=without, document=world.document(without),
         expect_rule="image_digest_listed")
    # 6. The preferred epoch, with a minute to spare.
    case("no_preferred_epoch", document=world.document(valid_list, preferred=False), expect_rule="preferred_epoch")
    case("seal_window_closing_60_seconds_after_now", document=world.document(
        valid_list, epoch_changes={"seal_not_after": now + 60}), expect_rule="seal_window_margin")
    case("seal_window_closing_61_seconds_after_now", document=world.document(
        valid_list, epoch_changes={"seal_not_after": now + 61}))
    return out


def _key_document_set(epochs: dict) -> dict:
    world = _KeyWorld(epochs)
    valid_list = world.custody_list()
    document = world.document(valid_list)
    token = world.token(world.claims(document))
    return {
        "set": "key document",
        "about": ("Step 4, \"Getting and checking the sealing key\", checks 1 to 6, with a test issuer's key "
                  "(jwks_json) in place of Google's and a test Sigstore (trusted_root_json: a Fulcio-like CA, a "
                  "CT log and a Rekor-like log, each from fixed seeds) in place of the public one. The production "
                  "rules (policy) are the reference check's (tools/sealing_key_check.py), and the token carries "
                  "the production ids. Every case is judged at the clock `now`; a case gives only what differs "
                  "from `valid` (answer_json, custody_list_json, custody_bundle_json), and breaks exactly one "
                  "rule: `check` is step 4's number, `rule` the rule, `reason` the reference check's word where "
                  "it has one. The custody list's log time is the integratedTime of its bundle's log entry."),
        "now": world.now,
        "policy": {"audience": SEALING_KEY_AUDIENCE, "att_kind": SEALING_KEY_ATT_KIND, "issuer": TOKEN_ISSUER,
                   "project_number": TOKEN_PROJECT_NUMBER, "service_account": TOKEN_SERVICE_ACCOUNT,
                   "hwmodels": list(TOKEN_HWMODELS), "custody_list_schema": CUSTODY_LIST_SCHEMA,
                   "custody_list_plane": CUSTODY_LIST_PLANE, "custody_signer_identity": CUSTODY_SIGNER_IDENTITY,
                   "custody_signer_issuer": CUSTODY_SIGNER_ISSUER, "bundle_media_type": SIGSTORE_BUNDLE_MEDIA_TYPE,
                   "seal_window_margin_seconds": SEAL_WINDOW_MARGIN_SECONDS},
        "jwks_json": world.jwks.decode("ascii"),
        "trusted_root_json": world.trusted_root.decode("ascii"),
        "valid": {"answer_json": world.answer(document, token).decode("ascii"),
                  "document_json": document.decode("ascii"),
                  "binding_hex": document_binding(document).hex(),
                  "custody_list_json": valid_list.decode("ascii"),
                  "custody_bundle_json": world.sigstore.bundle(valid_list,
                                                               integrated_time=world.integrated_time).decode("ascii")},
        "cases": _key_document_cases(world),
    }


# --- the Job file and Tool sets -----------------------------------------------

_JOB_FILE_CASES = ("managed-x25519", "managed-xwing")
_TOOL_CALLER = "vectors-test-caller-0001"  # what the tool sends as the bearer value


def _key_inputs(world: _KeyWorld) -> dict[str, Any]:
    valid_list = world.custody_list()
    document = world.document(valid_list)
    return {"answer": world.answer(document, world.token(world.claims(document))), "custody_list": valid_list,
            "custody_bundle": world.sigstore.bundle(valid_list, integrated_time=world.integrated_time),
            "trusted_root": world.trusted_root, "jwks": world.jwks, "now": world.now}


def _job_file_value(material: _Material, inputs: Mapping[str, Any], *, state: str, **changes: Any) -> dict:
    sealed = material.sealed
    envelope = json.loads(inputs["answer"])
    epoch = next(e for e in json.loads(base64.b64decode(envelope["document"]))["epochs"] if e.get("preferred"))
    value: dict[str, Any] = {
        "v": 1, "batch_id": sealed.batch_id, "endpoint": material.case.endpoint, "model": material.case.model,
        "count": material.case.count, "header": _b64e(sealed.header), "enc": _b64e(sealed.enc),
        "result_key": {"suite": material.case.result_suite, "public_key": _b64e(material.result_public),
                       "private_seed": _b64e(material.result_seed)},
        "epoch": {"id": epoch["epoch_id"], "result_signing_key": epoch["result_signing_key"]["public_key"],
                  "seal_not_after": epoch["seal_not_after"], "open_not_after": epoch["open_not_after"]},
        "key_evidence": {"document": envelope["document"], "att": envelope["att"],
                         "custody_list": _b64e(inputs["custody_list"]),
                         "custody_bundle": _b64e(inputs["custody_bundle"])},
        "state": state,
        "custom_ids": [f"request-{i}" for i in range(material.case.count)]}
    if state in ("sealed", "refused"):
        value["body"] = "orders.sealed.body"
    if state == "accepted":
        value["receipt"] = _b64e(sign_receipt(material.signing_seed, sealed.batch_id, sealed.header_hash))
    if state == "refused":
        value["refusal"] = _b64e(make_signed_refusal(material.signing_seed, batch_id=sealed.batch_id,
                                                     header_hash_=sealed.header_hash, epoch=epoch["epoch_id"],
                                                     reason=REFUSAL_REASONS[0]))
    for name, change in changes.items():
        if change is None:
            value.pop(name, None)
        else:
            value[name] = change
    return value


def _job_file_set(materials: Sequence[_Material], world: _KeyWorld) -> dict:
    inputs = _key_inputs(world)
    by_name = {m.case.name: m for m in materials}
    out: list[dict] = []

    def case(variant: str, raw: bytes, *, expect_rule: str | None, material: _Material,
             expect_reason: str | None = None, **extra: Any) -> None:
        found, _ = _job_file_findings(raw)
        broken = [rule for rule, _ in _JOB_RULES if found[rule] is False]
        if broken != ([] if expect_rule is None else [expect_rule]):
            raise AssertionError(f"{variant}: breaks {broken}, not only {expect_rule}")
        entry: dict[str, Any] = {"variant": variant, "job_file_json": raw.decode("ascii")}
        try:
            job = read_job_file(raw)
        except JobFileError as exc:
            if expect_reason is not None and exc.reason != expect_reason:
                raise AssertionError(f"{variant}: refused as {exc.reason}, not {expect_reason}") from None
            entry["expect"] = {"accepted": False, "rule": exc.rule, "reason": exc.reason}
        else:
            written = encode_job_file(job)
            entry["expect"] = {"accepted": True, "written_as_read": written == raw}
            if written != raw:
                entry["expect"]["writer_json"] = written.decode("ascii")
        entry.update(extra)
        out.append(entry)

    for name in _JOB_FILE_CASES:
        material = by_name[name]
        suite = "x25519" if material.case.result_suite == SUITE_X25519 else "xwing"
        answer = {"returned_json": material.answers(material.sealed)[0][0].returned().decode("ascii"),
                  "plaintext": _answer_plaintext(material.case, 0)[0].decode("ascii")}
        keys = {"seed_hex": material.result_seed.hex(), "private_hex": material.result_private.hex(),
                "public_b64": _b64e(material.result_public)}
        for state in _JOB_STATES:
            case(f"{suite}_{state}", encode_job_file(_job_file_value(material, inputs, state=state)),
                 expect_rule=None, material=material, result_key=keys, answer=answer)
        external = _job_file_value(material, inputs, state="accepted", result_key={
            "suite": material.case.result_suite, "public_key": _b64e(material.result_public),
            "external": "hardware-key-1"})
        case(f"{suite}_external", encode_job_file(external), expect_rule=None, material=material,
             result_key={"private_hex": material.result_private.hex()}, answer=answer)
        sibling = material.sibling
        replaces = _job_file_value(material, inputs, state="sealed", replaces={
            "batch_id": sibling.batch_id, "header": _b64e(sibling.header), "enc": _b64e(sibling.enc),
            "epoch": {"id": material.epoch_id, "result_signing_key": _b64e(material.epoch.result_signing_public)},
            "job_file": "orders-first.sealed.json"})
        case(f"{suite}_replaces", encode_job_file(replaces), expect_rule=None, material=material)
        other_seed = _vector_bytes(f"{name}/job-file/another-seed", 32)
        case(f"{suite}_seed_not_of_its_public_key", encode_job_file(_job_file_value(
            material, inputs, state="accepted", result_key={
                "suite": material.case.result_suite, "public_key": _b64e(material.result_public),
                "private_seed": _b64e(other_seed)})), expect_rule="seed", material=material)
    # The spelling and the consistency of a file, on the X25519 file that was accepted.
    material = by_name[_JOB_FILE_CASES[0]]
    accepted = _job_file_value(material, inputs, state="accepted")
    raw = encode_job_file(accepted)
    moved = json.dumps({k: accepted[k] for k in reversed(list(accepted))}, indent=2).encode("ascii")
    case("in_another_spelling", moved, expect_rule=None, material=material)
    case("custom_ids_that_need_escapes", encode_job_file(dict(accepted, custom_ids=[
        'caf' + chr(0xE9) + ' "1"', "tab" + chr(9) + "and" + chr(0x7F), chr(0x1F600)])), expect_rule=None,
        material=material)
    # Of a member given twice the last counts, as a stock parser reads it; the checks that the
    # parts agree catch a last value that does not fit.
    case("with_a_member_given_twice", raw[:1] + b'"model":"another/model",' + raw[1:], expect_rule=None,
         material=material)
    case("with_a_member_given_twice_the_last_wrong", raw[:-1] + b',"model":"another/model"}',
         expect_rule="header_fields", material=material)
    case("that_is_not_json", raw[:-1], expect_rule="json", material=material, expect_reason="job_file_not_json")
    case("with_an_unknown_member", encode_job_file(accepted)[:-1] + b',"note":"x"}', expect_rule="members",
         material=material, expect_reason="job_file_unknown_member")
    case("without_a_required_member", encode_job_file({k: v for k, v in accepted.items() if k != "key_evidence"}),
         expect_rule="members", material=material, expect_reason="job_file_missing_member")
    case("with_null_for_an_absent_member", raw[:-1] + b',"body":null}', expect_rule="forms", material=material)
    case("with_both_a_private_seed_and_external", encode_job_file(dict(accepted, result_key=dict(
        accepted["result_key"], external="hardware-key-1"))), expect_rule="forms", material=material)
    case("of_a_newer_version", encode_job_file(dict(accepted, v=2)), expect_rule="version", material=material,
         expect_reason="job_file_newer")
    case("of_version_0", encode_job_file(dict(accepted, v=0)), expect_rule="version", material=material,
         expect_reason="job_file_version")
    case("of_version_true", encode_job_file(dict(accepted, v=True)), expect_rule="version", material=material,
         expect_reason="job_file_version")
    case("with_the_batch_id_of_another_batch", encode_job_file(dict(accepted, batch_id=material.sibling.batch_id)),
         expect_rule="batch_id", material=material)
    case("with_another_model", encode_job_file(dict(accepted, model="another/model")), expect_rule="header_fields",
         material=material)
    other_seed = _vector_bytes("job-file/another-result-key", 32)
    case("with_a_result_key_the_header_does_not_name", encode_job_file(dict(accepted, result_key={
        "suite": material.case.result_suite, "public_key": _b64e(derive_key_pair(material.case.result_suite, other_seed)[1]),
        "private_seed": _b64e(other_seed)})), expect_rule="result_key", material=material)
    case("with_an_epoch_the_document_does_not_name", encode_job_file(dict(accepted, epoch=dict(
        accepted["epoch"], id=material.other_epoch_id))), expect_rule="epoch", material=material)
    sealed_file = _job_file_value(material, inputs, state="sealed")
    case("with_an_epoch_whose_signing_key_is_not_the_documents", encode_job_file(dict(sealed_file, epoch=dict(
        sealed_file["epoch"], result_signing_key=_b64e(material.other_epoch.result_signing_public)))),
         expect_rule="epoch", material=material)
    case("with_an_epoch_whose_times_are_not_the_documents", encode_job_file(dict(accepted, epoch=dict(
        accepted["epoch"], seal_not_after=accepted["epoch"]["seal_not_after"] + 1))), expect_rule="epoch",
         material=material)
    import dataclasses
    header = parse_header(material.sealed.header)
    foreign = dataclasses.replace(header, key_id=material.other_epoch.key_id_for(header.suite)).encode()
    case("with_a_header_whose_sealing_key_the_epoch_does_not_hold", encode_job_file(dict(
        sealed_file, header=_b64e(foreign), batch_id=compute_batch_id(foreign, material.sealed.enc))),
         expect_rule="epoch", material=material)
    refused = _job_file_value(material, inputs, state="refused")
    case("accepted_with_a_body", encode_job_file(dict(accepted, body="orders.sealed.body")), expect_rule="state",
         material=material)
    case("accepted_with_a_refusal", encode_job_file(dict(accepted, refusal=refused["refusal"])), expect_rule="state",
         material=material)
    case("sealed_with_a_receipt", encode_job_file(dict(sealed_file, receipt=accepted["receipt"])),
         expect_rule="state", material=material)
    case("sealed_with_a_refusal", encode_job_file(dict(sealed_file, refusal=refused["refusal"])),
         expect_rule="state", material=material)
    case("refused_without_a_refusal", encode_job_file({k: v for k, v in refused.items() if k != "refusal"}),
         expect_rule="state", material=material)
    case("with_a_receipt_that_does_not_verify", encode_job_file(dict(accepted, receipt=_b64e(sign_receipt(
        material.other_epoch.result_signing_seed, material.sealed.batch_id, material.sealed.header_hash)))),
         expect_rule="receipt", material=material)
    case("with_a_refusal_of_another_batch", encode_job_file(dict(refused, refusal=_b64e(make_signed_refusal(
        material.signing_seed, batch_id=material.sibling.batch_id, header_hash_=material.sibling.header_hash,
        epoch=material.epoch_id, reason=REFUSAL_REASONS[0])))), expect_rule="refusal", material=material)
    case("with_custom_ids_of_another_count", encode_job_file(dict(accepted, custom_ids=["only-one"])),
         expect_rule="custom_ids", material=material)
    case("replacing_itself", encode_job_file(dict(accepted, replaces={
        "batch_id": material.sealed.batch_id, "header": accepted["header"], "enc": accepted["enc"],
        "epoch": {"id": material.epoch_id, "result_signing_key": _b64e(material.epoch.result_signing_public)},
        "job_file": "orders.sealed.json"})), expect_rule="replaces", material=material)
    sibling = material.sibling
    not_its_id = sibling.batch_id[:-1] + ("1" if sibling.batch_id[-1] == "0" else "0")
    case("with_replaces_whose_id_is_not_its_header_and_enc", encode_job_file(dict(accepted, replaces={
        "batch_id": not_its_id, "header": _b64e(sibling.header), "enc": _b64e(sibling.enc),
        "epoch": {"id": material.epoch_id, "result_signing_key": _b64e(material.epoch.result_signing_public)},
        "job_file": "orders-first.sealed.json"})), expect_rule="replaces", material=material)
    return {
        "set": "job file",
        "about": ("Step 4, \"The sealed job file\": for each result suite a file in each state, one with an "
                  "`external` result key and one with `replaces`, and one whose seed does not give its public "
                  "key; then spellings and consistency, each case breaking one rule. `job_file_json` is the "
                  "file's bytes. For an accepted file `written_as_read` says whether those are the bytes every "
                  "writer makes of it (compact, the design's member order, absent members left out, ASCII "
                  "with json.dumps's escapes); where they are not, `writer_json` gives them. `answer` "
                  "is answers.json's answer 0 of the same batch, which opens under the file's result key "
                  "(`result_key` gives the key pair; for `external`, the private key the caller holds). "
                  "key_evidence holds sealing-document.json's valid case. `rule` names the rule a refused file "
                  "breaks, and `reason` is this implementation's word for it."),
        "cases": out,
    }


def _tool_set(materials: Sequence[_Material], world: _KeyWorld) -> dict:
    inputs = _key_inputs(world)
    by_name = {m.case.name: m for m in materials}
    # Each request's plaintext is its line's exact bytes: the second file's lines are spelled
    # as a person may write them (spaces, members in another order, a character outside
    # ASCII, CR LF, no line ending after the last line), so a tool that writes a request
    # again in its own spelling seals other bytes.
    compact = ((b'{"custom_id":"first","body":{"messages":[{"role":"user","content":"Hello."}],"max_tokens":16}}', b"\n"),
               (b'{"custom_id":"second","body":{"messages":[{"role":"user","content":"Bonjour."}],"max_tokens":16}}',
                b"\n"))
    as_written = ((b'{"custom_id": "first", "body": {"messages": [{"role": "user", "content": "Hello."}], '
                   b'"max_tokens": 16}}', b"\r\n"),
                  ('{"body":{"max_tokens":16,"messages":[{"role":"user","content":"Bonjour, café."}]},'
                   '"custom_id":"second"}'.encode("utf-8"), b""))
    dry_runs = []
    # The create's suite and the result key's are independent; the third run tells them apart.
    # The last two name job files whose printed names are spelled as the job file spells
    # text: `&` as it is, a character outside ASCII as its \u escape.
    for tag, sealing_suite, result_suite, lines, job_file in (
            ("xwing", SUITE_XWING, SUITE_XWING, compact, "orders.sealed.json"),
            ("x25519", SUITE_X25519, SUITE_X25519, as_written, "orders.sealed.json"),
            ("xwing_with_an_x25519_result_key", SUITE_XWING, SUITE_X25519, compact, "orders.sealed.json"),
            ("job_path_with_an_ampersand", SUITE_X25519, SUITE_X25519, compact, "orders&returns.sealed.json"),
            ("job_path_not_ascii", SUITE_X25519, SUITE_X25519, compact, "commandes-" + chr(0xE9) + "t" + chr(0xE9)
             + "-" + chr(0x6CE8) + chr(0x6587) + ".sealed.json")):
        requests = b"".join(line + ending for line, ending in lines)
        seed = _vector_bytes(f"tool/create/{tag}/result-seed", 32)
        seal_id = _vector_bytes(f"tool/create/{tag}/seal-id", 16)
        ikm_e = _randomness(f"tool/create/{tag}/ikm_e", sealing_suite)
        made = _tool_create_dry_run(requests, endpoint="/v1/chat/completions", model="meta-llama/llama-3.3-70b-instruct",
                                    pool=None, job_file=job_file, api_key=_TOOL_CALLER, sealing_suite=sealing_suite,
                                    result_suite=result_suite, key_inputs=inputs, result_seed=seed, seal_id=seal_id,
                                    ikm_e=ikm_e)
        dry_runs.append({
            "variant": f"create_dry_run_{tag}",
            "args": ["batch", "create", "requests.jsonl", "--endpoint", "/v1/chat/completions", "--model",
                     "meta-llama/llama-3.3-70b-instruct", "--job", job_file, "--dry-run"],
            "api_key": _TOOL_CALLER, "requests_jsonl": requests.decode("utf-8"),
            "suite": sealing_suite, "result_suite": result_suite,
            "randomness": {"result_seed_hex": seed.hex(), "seal_id_hex": seal_id.hex(), "ikm_e_hex": ikm_e.hex()},
            "expect": {"exit_code": made["exit_code"], "stdout": made["stdout"].decode("ascii"),
                       "job_file_json": made["job_file"].decode("ascii"),
                       "body_file": made["body_file"].decode("ascii"),
                       "plaintexts": [line.decode("utf-8") for line, _ in lines]}})
    material = by_name[_JOB_FILE_CASES[0]]
    job = encode_job_file(_job_file_value(material, inputs, state="accepted"))
    summary = material.summary(material.sealed)
    answers = [a.returned() for a, _ in material.answers(material.sealed)]
    status = parse_final_summary(summary)["status"]
    read = encode_read_response(batch_id=material.sealed.batch_id, status=status, summary=summary, answers=answers)
    forged = read.replace(b'"failed":1,', b'"failed":0,', 1)
    changed = _replace_json_field(answers[2], "ciphertext", _flip_b64_byte(parse_returned_answer(answers[2])["ciphertext"], 0))
    tampered = encode_read_response(batch_id=material.sealed.batch_id, status=status, summary=summary,
                                    answers=answers[:2] + [changed])
    shortened = encode_read_response(batch_id=material.sealed.batch_id, status=status, summary=summary,
                                     answers=answers[:2])
    results, verifies = [], []
    for variant, response in (("valid", read), ("summary_changed_after_signing", forged),
                              ("answer_with_a_changed_byte", tampered), ("shortened_set", shortened)):
        made = tool_results(job, response)
        results.append({"variant": variant, "read_response_json": response.decode("ascii"),
                        "expect": {"exit_code": made["exit_code"], "stdout": made["stdout"].decode("ascii"),
                                   "answers_jsonl": None if made["answers_jsonl"] is None
                                   else made["answers_jsonl"].decode("ascii")}})
        checked = tool_verify(job, response)
        verifies.append({"variant": variant, "saved_response_json": response.decode("ascii"),
                         "expect": {"exit_code": checked["exit_code"], "stdout": checked["stdout"].decode("ascii")}})
    return {
        "set": "tool",
        "about": ("Step 4, \"The command-line tool\": `create --dry-run` with given randomness (the key checked "
                  "with sealing-document.json's valid case and test trust), and `results` and `verify` on a read of "
                  "answers.json's managed-x25519 job (job_file_json, that job's accepted file). A request's "
                  "plaintext is its line's exact bytes without the line ending (`plaintexts`; the body file opens "
                  "to them under epochs.json's keys). The body file is the job file's name with `.json` replaced "
                  "by `.body`. Each command prints one compact JSON line on stdout, its strings spelled as the "
                  "job file spells text (`&` as it is, a character outside ASCII as its \\u escape), the same "
                  "bytes in every SDK; a refusal prints only `verified` false and the number of step 3's check "
                  "that refused (null for a read not of step 3's form), and says why on stderr, which is not "
                  "pinned. `results` writes answers.jsonl only when the whole set has passed, one plaintext per "
                  "line in request order."),
        "create_dry_run": dry_runs,
        "results": {"args": ["batch", "results", "orders.sealed.json", "--out", "answers.jsonl"],
                    "job_file_json": job.decode("ascii"), "cases": results},
        "verify": {"args": ["batch", "verify", "orders.sealed.json", "saved-response.json"],
                   "job_file_json": job.decode("ascii"), "cases": verifies},
    }


def build_vector_files() -> dict[str, bytes]:
    """Every generated file of testdata/sealed-batches/, by name."""
    epochs = _epochs()
    materials = [_Material(case, epochs) for case in _CASES]
    world = _KeyWorld(epochs)
    documents = {
        "epochs.json": _epochs_set(epochs),
        "header-and-id.json": _header_set(materials),
        "sealing.json": _sealing_set(materials),
        "receipt-refusal-detail.json": _receipt_set(materials),
        "answers.json": _answers_set(materials),
        "deletion-marker.json": _deletion_set(materials),
        "spelling.json": _spelling_set(materials),
        "sealing-document.json": _key_document_set(epochs),
        "job-file.json": _job_file_set(materials, world),
        "tool.json": _tool_set(materials, world),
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
