#!/usr/bin/env python3
"""Reference client-side verification and fleet monitor for GET /sealing-key.

The custody rules come from docs/design/sealed-batches.md. Checks 1 to 6
follow "Getting and checking the sealing key" in
docs/design/sealed-batches-step-4.md. The numbers identify the rules.
The CLI reports reason codes and uses the monitor's seal window.

- canonical document binding (SHA-256 over length-prefixed canonical bytes)
- strict custody-list parsing and freshness/ordering checks
- custody-list Sigstore bundle verification under the dedicated custody-list
  signer identity
  (https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main)
- Confidential Space RS256 attestation token verification (pure Python RSA)
- OpenID configuration / JWKS discovery with host, TLS, redirect and size limits
- GET /sealing-key envelope verification
- read-only fleet monitor (`monitor`) and possession checks (`proof`, which
  also requires cryptography)
"""

from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import dataclass, field
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Protocol
import unicodedata
import urllib.parse


SEALING_KEY_AUDIENCE = "trustedrouter-sealing-key-v1"
PEER_AUDIENCE = "trustedrouter-custody-peer-v1"
DOCUMENT_BINDING_LABEL = b"trustedrouter-sealed-v1/sealing-key-document"

CUSTODY_LIST_SCHEMA = "tr.custody-accepted/1"
CUSTODY_LIST_PLANE = "gcp"
EXPECTED_ATT_KIND = "gcp-cs-jwt"
SIGSTORE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
# This identity signs custody lists and nothing else. Any file signed by another
# workflow of the repository, the trust file signer included, is refused.
CUSTODY_LIST_SIGNER_IDENTITY = (
    "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/"
    "custody-list-gcp.yml@refs/heads/main"
)
CUSTODY_LIST_SIGNER_ISSUER = "https://token.actions.githubusercontent.com"
# Fulcio OID carrying the GitHub workflow commit SHA as plain ASCII bytes.
CUSTODY_LIST_SIGNER_COMMIT_OID = "1.3.6.1.4.1.57264.1.3"
_OPENSSL_TIMEOUT_SECONDS = 30
_COSIGN_TIMEOUT_SECONDS = 120
_MAX_COSIGN_ERROR_CHARS = 200
ALLOWED_HWMODELS = (
    "GCP_AMD_SEV",
    "GCP_AMD_SEV_ES",
    "GCP_INTEL_TDX",
)

MAX_CUSTODY_LIST_BYTES = 16 * 1024
MAX_CUSTODY_BUNDLE_BYTES = 64 * 1024
MAX_CUSTODY_LIST_DIGESTS = 64
MAX_CUSTODY_LIST_LIFETIME_SECONDS = 15 * 86400
MAX_CUSTODY_LIST_SKEW_SECONDS = 300

MAX_TOKEN_BYTES = 64 * 1024
MIN_RSA_KEY_BITS = 2048
MAX_RSA_KEY_BITS = 16384
MAX_TOKEN_FUTURE_SKEW_SECONDS = 60
MAX_TOKEN_AGE_SECONDS = 2 * 3600

MAX_ENVELOPE_BYTES = 1024 * 1024
MAX_OIDC_CONFIG_BYTES = 64 * 1024
MAX_JWKS_BYTES = 256 * 1024
JWKS_CACHE_TTL_SECONDS = 3600
JWKS_UNKNOWN_KID_REFETCH_INTERVAL_SECONDS = 60
HTTP_TIMEOUT_SECONDS = 10
MAX_RESOLVED_ADDRESSES = 16
MAX_OUTSTANDING_NAME_LOOKUPS = 4

MAX_SAFE_INT = 1 << 53

# RFC 8017 Section 9.2 Note 1: DER prefix for SHA-256 DigestInfo.
_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)

_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)
_HEX32_RE = re.compile(r"\A[0-9a-f]{32}\Z", re.ASCII)
_HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z", re.ASCII)
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_B64URL_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z", re.ASCII)
_GOOGLEAPIS_HOST_RE = re.compile(
    r"\A(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*googleapis\.com\Z",
    re.ASCII,
)
_DIGITS_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)


class CheckError(Exception):
    """Refusal with a stable, machine-readable reason code.

    Details never include raw tokens, keys, or secret material.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


@dataclass(frozen=True)
class Policy:
    issuer: str
    project_number: str
    service_account: str


# Values match tools/provision-gcp-batch-resources.sh and the design.
PRODUCTION_POLICY = Policy(
    issuer="https://confidentialcomputing.googleapis.com",
    project_number="44325983244",
    service_account="quill-workload@quill-cloud-proxy.iam.gserviceaccount.com",
)


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int
    kid: str = ""


class KeySource(Protocol):
    def get_key(self, kid: str, *, now: int) -> RSAPublicKey | None:
        ...


class StaticKeySource:
    """In-memory KeySource backed by a kid -> RSAPublicKey mapping."""

    def __init__(self, keys: dict[str, RSAPublicKey]) -> None:
        self._keys = dict(keys)

    def get_key(self, kid: str, *, now: int) -> RSAPublicKey | None:
        del now
        return self._keys.get(kid)


@dataclass(frozen=True)
class Claims:
    image_digest: str
    nonce: bytes
    iat: int
    exp: int
    instance_id: str
    zone: str
    nbf: int | None = None


@dataclass(frozen=True)
class CustodyList:
    schema: str
    plane: str
    issued_at: int
    expires_at: int
    image_digests: tuple[str, ...]
    sha256: bytes

    @property
    def sha256_hex(self) -> str:
        return self.sha256.hex()

    def contains(self, image_digest: str) -> bool:
        return image_digest in self.image_digests


@dataclass(frozen=True)
class CustodyListRef:
    issued_at: int
    sha256: bytes


@dataclass(frozen=True)
class PublicKeyEntry:
    key_id: str
    suite: str
    public_key: bytes


@dataclass(frozen=True)
class SigningKeyEntry:
    alg: str
    public_key: bytes


@dataclass(frozen=True)
class EpochEntry:
    epoch_id: str
    created_at: int
    seal_not_after: int
    open_not_after: int
    rule: str
    genesis_digest: str
    genesis_list_issued_at: int
    keys: tuple[PublicKeyEntry, ...]
    result_signing_key: SigningKeyEntry
    possession_key: SigningKeyEntry
    preferred: bool


@dataclass(frozen=True)
class HeldEpochSummary:
    epoch_id: str
    open_not_after: int
    possession_key: SigningKeyEntry


@dataclass(frozen=True)
class SealingKeyDocument:
    v: int
    as_of: int
    custody_list: CustodyListRef
    epochs: tuple[EpochEntry, ...]
    pending: tuple[HeldEpochSummary, ...]
    open_only: tuple[HeldEpochSummary, ...]


@dataclass(frozen=True)
class Result:
    document: SealingKeyDocument
    claims: Claims
    custody_list: CustodyList
    epoch_sealable: dict[str, bool]


@dataclass(frozen=True)
class FetchResponse:
    status: int
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class InstanceReport:
    ip: str
    outcome: str
    detail: str = ""
    custody_state: str = ""
    custody_error: str = ""
    image_digest: str | None = None
    zone: str | None = None
    instance_id: str | None = None
    custody_list_issued_at: int | None = None
    epochs: tuple[str, ...] = ()
    preferred_epoch: str | None = None
    epoch_sealable: dict[str, bool] = field(default_factory=dict)
    pending: tuple[str, ...] = ()
    open_only: tuple[str, ...] = ()

    @property
    def held_epochs(self) -> frozenset[str]:
        return frozenset(self.epochs) | frozenset(self.pending) | frozenset(self.open_only)


@dataclass(frozen=True)
class MonitorReport:
    host: str
    custody_list_issued_at: int
    custody_list_sha256: str
    instances: tuple[InstanceReport, ...]
    common_epochs: tuple[str, ...]
    missing_epochs: dict[str, tuple[str, ...]]
    all_ok: bool
    epochs_match: bool


# ---------------------------------------------------------------------------
# Strict decoding helpers
# ---------------------------------------------------------------------------


def _default_wall_clock() -> int:
    return int(time.time())


def _read_clock(clock: Callable[[], int]) -> int:
    if not callable(clock):
        raise CheckError("invalid_clock", "clock must be callable")
    value = clock()
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
        or value > MAX_SAFE_INT
    ):
        raise CheckError("invalid_clock", "clock must return a non-negative integer")
    return value


class _NondecreasingClock:
    """Per-call wall-clock wrapper whose readings never go back.

    Keeps the highest reading seen in one verification call and returns
    ``max(highest, new_reading)``. A caller that wants non-decreasing readings
    across separate calls keeps that state itself.
    """

    def __init__(self, clock: Callable[[], int]) -> None:
        if not callable(clock):
            raise CheckError("invalid_clock", "clock must be callable")
        self._clock = clock
        self._highest: int | None = None

    def __call__(self) -> int:
        reading = _read_clock(self._clock)
        if self._highest is None or reading > self._highest:
            self._highest = reading
        return self._highest


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise CheckError("duplicate_json_key", f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(value: str) -> Any:
    raise CheckError("invalid_json", f"non-standard JSON constant {value!r}")


def _loads_strict_object(
    raw: bytes,
    *,
    max_bytes: int,
    too_large_reason: str,
    invalid_reason: str = "invalid_json",
) -> dict[str, Any]:
    if not isinstance(raw, bytes):
        raise CheckError(invalid_reason, "expected bytes")
    if len(raw) > max_bytes:
        raise CheckError(too_large_reason, f"exceeds {max_bytes} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CheckError(invalid_reason, "invalid UTF-8") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except CheckError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CheckError(invalid_reason, "malformed JSON") from exc
    if not isinstance(parsed, dict):
        raise CheckError(invalid_reason, "expected a JSON object")
    return parsed


def _require_safe_int(value: Any, *, field: str, reason: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CheckError(reason, f"{field} must be an integer")
    if value < 0 or value > MAX_SAFE_INT:
        raise CheckError(reason, f"{field} out of range")
    return value


def _require_nonempty_str(value: Any, *, field: str, reason: str) -> str:
    if not isinstance(value, str) or not value:
        raise CheckError(reason, f"{field} must be a non-empty string")
    return value


def _decode_standard_b64(value: Any, *, field: str, reason: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise CheckError(reason, f"{field} must be a non-empty base64 string")
    try:
        raw_ascii = value.encode("ascii")
        decoded = base64.b64decode(raw_ascii, validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise CheckError(reason, f"{field} is not valid standard base64") from exc
    if base64.b64encode(decoded).decode("ascii") != value:
        raise CheckError(reason, f"{field} is not canonical standard base64")
    return decoded


def _decode_b64url(segment: str, *, reason: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise CheckError(reason, "empty base64url segment")
    if _B64URL_RE.fullmatch(segment) is None:
        raise CheckError(reason, "invalid base64url characters")
    rem = len(segment) % 4
    if rem == 1:
        raise CheckError(reason, "invalid base64url length")
    padded = segment + ("=" * ((4 - rem) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise CheckError(reason, "invalid base64url encoding") from exc
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != segment:
        raise CheckError(reason, "non-canonical base64url encoding")
    return decoded


def _validate_digest(value: Any, *, field: str, reason: str) -> str:
    if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
        raise CheckError(reason, f"{field} is not a valid sha256 digest")
    return value


# ---------------------------------------------------------------------------
# Canonical document binding
# ---------------------------------------------------------------------------


def document_binding(document: bytes) -> bytes:
    """SHA-256 over the canonical bytes of the sealing-key document binding.

    Appendix A:
        canonical("trustedrouter-sealed-v1/sealing-key-document", document)
        = ASCII(label) || 0x00 || u32be(len(document)) || document
    """
    if not isinstance(document, bytes):
        raise TypeError("document must be bytes")
    if len(document) > 0xFFFFFFFF:
        raise ValueError("document exceeds u32 length limit")
    hasher = hashlib.sha256()
    hasher.update(DOCUMENT_BINDING_LABEL)
    hasher.update(b"\x00")
    hasher.update(struct.pack(">I", len(document)))
    hasher.update(document)
    return hasher.digest()


# ---------------------------------------------------------------------------
# Custody list parser
# ---------------------------------------------------------------------------


_CUSTODY_LIST_KEYS = frozenset(
    {"schema", "plane", "issued_at", "expires_at", "image_digests"}
)


def parse_custody_list(document: bytes) -> CustodyList:
    """Strictly parse a custody list document per the Step 1 design."""
    obj = _loads_strict_object(
        document,
        max_bytes=MAX_CUSTODY_LIST_BYTES,
        too_large_reason="custody_list_too_large",
        invalid_reason="invalid_custody_list",
    )
    keys = set(obj)
    unknown = keys - _CUSTODY_LIST_KEYS
    if unknown:
        raise CheckError(
            "custody_list_unknown_field",
            f"unknown fields: {', '.join(sorted(unknown))}",
        )
    missing = _CUSTODY_LIST_KEYS - keys
    if missing:
        raise CheckError(
            "custody_list_missing_field",
            f"missing fields: {', '.join(sorted(missing))}",
        )

    schema = obj["schema"]
    if not isinstance(schema, str) or schema != CUSTODY_LIST_SCHEMA:
        raise CheckError("custody_list_invalid_schema", "unexpected custody list schema")

    plane = obj["plane"]
    if not isinstance(plane, str) or plane != CUSTODY_LIST_PLANE:
        raise CheckError("custody_list_invalid_plane", "unexpected custody list plane")

    issued_at = _require_safe_int(
        obj["issued_at"], field="issued_at", reason="invalid_custody_list"
    )
    expires_at = _require_safe_int(
        obj["expires_at"], field="expires_at", reason="invalid_custody_list"
    )
    if expires_at <= issued_at:
        raise CheckError(
            "custody_list_invalid_lifetime", "expires_at must be after issued_at"
        )
    if expires_at - issued_at > MAX_CUSTODY_LIST_LIFETIME_SECONDS:
        raise CheckError(
            "custody_list_lifetime_too_long",
            "expires_at - issued_at exceeds 15 days",
        )

    raw_digests = obj["image_digests"]
    if not isinstance(raw_digests, list):
        raise CheckError("invalid_custody_list", "image_digests must be a list")
    if len(raw_digests) < 1 or len(raw_digests) > MAX_CUSTODY_LIST_DIGESTS:
        raise CheckError(
            "custody_list_digest_count",
            f"image_digests must hold 1 to {MAX_CUSTODY_LIST_DIGESTS} entries",
        )

    digests: list[str] = []
    for entry in raw_digests:
        digests.append(
            _validate_digest(
                entry, field="image_digests[]", reason="custody_list_invalid_digest"
            )
        )
    if len(set(digests)) != len(digests):
        raise CheckError("custody_list_duplicate_digest", "duplicate digest in list")
    if digests != sorted(digests):
        raise CheckError("custody_list_unsorted_digests", "image_digests must be sorted")

    return CustodyList(
        schema=schema,
        plane=plane,
        issued_at=issued_at,
        expires_at=expires_at,
        image_digests=tuple(digests),
        sha256=hashlib.sha256(document).digest(),
    )


# ---------------------------------------------------------------------------
# Pure-Python RS256 (RSASSA-PKCS1-v1_5 with SHA-256)
# ---------------------------------------------------------------------------


def _validate_rsa_key(key: RSAPublicKey) -> int:
    if (
        isinstance(key.n, bool)
        or isinstance(key.e, bool)
        or not isinstance(key.n, int)
        or not isinstance(key.e, int)
    ):
        raise CheckError("invalid_rsa_key", "RSA parameters must be integers")
    if key.n <= 0 or key.n % 2 == 0:
        raise CheckError("invalid_rsa_key", "RSA modulus must be a positive odd integer")
    bits = key.n.bit_length()
    if bits < MIN_RSA_KEY_BITS:
        raise CheckError(
            "rsa_key_too_small", f"RSA key is {bits} bits, minimum is {MIN_RSA_KEY_BITS}"
        )
    if bits > MAX_RSA_KEY_BITS:
        raise CheckError("invalid_rsa_key", f"RSA key exceeds {MAX_RSA_KEY_BITS} bits")
    if key.e < 3 or key.e % 2 == 0 or key.e >= key.n:
        raise CheckError("invalid_rsa_key", "invalid RSA public exponent")
    return (bits + 7) // 8


def verify_rs256(key: RSAPublicKey, message: bytes, signature: bytes) -> bool:
    """Verify an RSASSA-PKCS1-v1_5 SHA-256 signature per RFC 8017 Section 8.2.2."""
    k = _validate_rsa_key(key)
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= key.n:
        return False
    m = pow(s, key.e, key.n)
    em = m.to_bytes(k, "big")

    digest = hashlib.sha256(message).digest()
    digest_info = _SHA256_DIGEST_INFO_PREFIX + digest
    ps_len = k - len(digest_info) - 3
    if ps_len < 8:
        return False
    expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    return hmac.compare_digest(em, expected_em)


def parse_rsa_jwk(jwk: dict[str, Any]) -> RSAPublicKey:
    """Parse and validate a single RS256 JWK entry."""
    if not isinstance(jwk, dict):
        raise CheckError("invalid_jwk", "JWK entry must be a JSON object")
    if jwk.get("kty") != "RSA":
        raise CheckError("invalid_jwk", "JWK kty must be RSA")
    use = jwk.get("use")
    if use is not None and use != "sig":
        raise CheckError("invalid_jwk", "JWK use must be sig")
    alg = jwk.get("alg")
    if alg is not None and alg != "RS256":
        raise CheckError("invalid_jwk", "JWK alg must be RS256")
    kid = _require_nonempty_str(jwk.get("kid"), field="kid", reason="invalid_jwk")
    n_b64 = _require_nonempty_str(jwk.get("n"), field="n", reason="invalid_jwk")
    e_b64 = _require_nonempty_str(jwk.get("e"), field="e", reason="invalid_jwk")
    n_bytes = _decode_b64url(n_b64, reason="invalid_jwk")
    e_bytes = _decode_b64url(e_b64, reason="invalid_jwk")
    key = RSAPublicKey(
        n=int.from_bytes(n_bytes, "big"),
        e=int.from_bytes(e_bytes, "big"),
        kid=kid,
    )
    _validate_rsa_key(key)
    return key


# ---------------------------------------------------------------------------
# GoogleKeys: OpenID configuration + JWKS fetcher
# ---------------------------------------------------------------------------


def _validate_googleapis_url(url: str) -> tuple[str, int, str]:
    if not isinstance(url, str) or not url:
        raise CheckError("invalid_key_url", "URL must be a non-empty string")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in url):
        raise CheckError("invalid_key_url", "URL must contain only printable ASCII")
    if "#" in url:
        raise CheckError("invalid_key_url", "URL must not contain a fragment")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise CheckError("invalid_key_url", "URL scheme must be https")
    if parsed.fragment:
        raise CheckError("invalid_key_url", "URL must not contain a fragment")
    if (
        "@" in parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise CheckError("invalid_key_url", "URL must not carry credentials")
    try:
        port = parsed.port
    except ValueError as exc:
        raise CheckError("invalid_key_url", "URL port is invalid") from exc
    if port is not None and port != 443:
        raise CheckError("invalid_key_url", "URL port must be 443")
    host = (parsed.hostname or "").lower()
    if _GOOGLEAPIS_HOST_RE.fullmatch(host) is None:
        raise CheckError("invalid_key_url", "URL host must be on googleapis.com")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return host, 443, path


class _DeadlineRawIO(io.RawIOBase):
    """Raw readable stream enforcing one monotonic deadline across all reads."""

    def __init__(self, raw: Any, sock: Any, deadline: float) -> None:
        self._raw = raw
        self._sock = sock
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def _prepare_read(self) -> None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP read timed out")
        self._sock.settimeout(remaining)

    def readinto(self, b: Any) -> int:
        self._prepare_read()
        if isinstance(self._raw, io.BufferedIOBase):
            chunk = self._raw.read1(len(b))
            if not chunk:
                if time.monotonic() > self._deadline:
                    raise TimeoutError("HTTP read timed out")
                return 0
            n = len(chunk)
            b[:n] = chunk
            if time.monotonic() > self._deadline:
                raise TimeoutError("HTTP read timed out")
            return n
        n = self._raw.readinto(b)
        if n is None:
            if time.monotonic() > self._deadline:
                raise TimeoutError("HTTP read timed out")
            return 0
        if time.monotonic() > self._deadline:
            raise TimeoutError("HTTP read timed out")
        return n

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            super().close()


class _DeadlineSocket:
    """Socket wrapper enforcing one monotonic deadline on sends and response reads."""

    def __init__(self, sock: Any, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP operation timed out")
        return remaining

    def settimeout(self, value: float | None) -> None:
        remaining = self._remaining()
        effective = remaining if value is None else min(value, remaining)
        self._sock.settimeout(effective)

    def sendall(self, data: Any, flags: int = 0) -> None:
        if hasattr(self._sock, "send"):
            view = memoryview(data).cast("B")
            sent_total = 0
            while sent_total < len(view):
                remaining = self._remaining()
                self._sock.settimeout(remaining)
                chunk = view[sent_total:]
                sent = self._sock.send(chunk, flags) if flags else self._sock.send(chunk)
                if sent <= 0:
                    raise OSError("socket connection closed while sending")
                sent_total += sent
                if time.monotonic() > self._deadline:
                    raise TimeoutError("HTTP send timed out")
            return
        remaining = self._remaining()
        self._sock.settimeout(remaining)
        self._sock.sendall(data)
        if time.monotonic() > self._deadline:
            raise TimeoutError("HTTP send timed out")

    def makefile(
        self,
        mode: str = "r",
        buffering: int | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        if mode == "rb" and not args and not kwargs:
            try:
                raw = self._sock.makefile("rb", buffering=0)
            except TypeError:
                raw = self._sock.makefile("rb")
            wrapped = _DeadlineRawIO(raw, self._sock, self._deadline)
            if buffering == 0:
                return wrapped
            return io.BufferedReader(wrapped)
        return self._sock.makefile(mode, buffering, *args, **kwargs)

    def close(self) -> None:
        self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def _parse_ip_literal(host: str) -> str | None:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def _is_ip_literal(host: str) -> bool:
    return _parse_ip_literal(host) is not None


def _validate_resolved_ips(raw_ips: Any, *, host: str) -> list[str]:
    if not isinstance(raw_ips, list):
        raise OSError("DNS resolver output must be a list of IP addresses")
    addresses: list[str] = []
    seen: set[str] = set()
    for item in raw_ips:
        if not isinstance(item, str):
            raise OSError("DNS resolver entry must be an IP string")
        try:
            parsed_ip = ipaddress.ip_address(item)
        except ValueError as exc:
            raise OSError("DNS resolver returned a non-IP address") from exc
        canonical = str(parsed_ip)
        if canonical not in seen:
            seen.add(canonical)
            if len(addresses) < MAX_RESOLVED_ADDRESSES:
                addresses.append(canonical)
    if not addresses:
        raise OSError(f"DNS resolution returned no addresses for {host!r}")
    return addresses


def _extract_ips_from_addrinfo(infos: Any) -> list[Any]:
    if not isinstance(infos, (list, tuple)):
        raise OSError("DNS resolver output must be a list of IP addresses")
    raw_ips: list[Any] = []
    for entry in infos:
        if not isinstance(entry, tuple) or len(entry) < 5:
            raise OSError("DNS resolver returned a malformed address entry")
        af, _st, _pr, _cn, sa = entry[:5]
        if af not in (socket.AF_INET, socket.AF_INET6):
            continue
        if not isinstance(sa, tuple) or not sa:
            raise OSError("DNS resolver returned a malformed socket address")
        raw_ips.append(sa[0])
    return raw_ips


_NAME_LOOKUP_LOCK = threading.Lock()
# Only the worker thread mutates _active_name_lookups (under _NAME_LOOKUP_LOCK):
# membership in this set is the slot, and at most MAX_OUTSTANDING_NAME_LOOKUPS
# lookups may be active at once.
_active_name_lookups: set[_NameLookupState] = set()


class _NameLookupState:
    """Shared handoff object between one lookup daemon thread and its caller."""

    __slots__ = ("done", "infos", "error", "abandoned")

    def __init__(self) -> None:
        self.done = threading.Event()
        self.infos: Any = None
        self.error: BaseException | None = None
        self.abandoned = False


def _run_name_lookup(host: str, port: int, state: _NameLookupState) -> None:
    try:
        with _NAME_LOOKUP_LOCK:
            if state.abandoned:
                return
            if len(_active_name_lookups) >= MAX_OUTSTANDING_NAME_LOOKUPS:
                state.error = CheckError(
                    "name_lookup_busy",
                    "too many name lookups are still running in the background",
                )
                return
            _active_name_lookups.add(state)
        state.infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    except BaseException as exc:
        state.error = exc
    finally:
        with _NAME_LOOKUP_LOCK:
            _active_name_lookups.discard(state)
        state.done.set()


def _resolve_host_with_deadline(
    host: str,
    port: int,
    deadline: float,
) -> list[str]:
    """Resolve host:port in a daemon thread with a bounded result wait.

    An IP address literal is returned directly without starting a thread.
    Otherwise one daemon thread calls
    ``socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)`` and the caller
    waits on an event for at most the remaining time until ``deadline``.

    What ``deadline`` covers:
    - bounded wait: waiting on the completion event for the lookup's result;
    - checked, not interrupted: a result first seen after ``deadline`` is
      refused with ``TimeoutError``;
    - not bounded by this tool: starting the thread (the runtime waits without
      a time limit for the new thread to report that it has started), the final
      checks of the returned addresses, and scheduler delay before returning.

    A lookup that was given up may still run in the background for as long as
    the system's resolver takes, and its result is dropped when it returns.
    At most four lookups run at a time: the caller checks the active set
    without locking as a shortcut and refuses at once with
    ``CheckError("name_lookup_busy")`` without starting a thread when four are
    running, and each worker enforces the limit under the lock (so two callers
    that both pass the shortcut with three running can briefly have more than
    four lookup threads exist, while the extra worker reports
    ``name_lookup_busy`` without running a system lookup). If the runtime
    cannot start a thread (``RuntimeError``), this function raises ``OSError``.
    Each worker is a daemon thread and never keeps the process from ending.

    Results are validated so every entry parses as an IP address, empty
    results are refused, and at most 16 unique canonical addresses are
    returned.
    """
    if not isinstance(host, str) or not host:
        raise OSError("host must be a non-empty string")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise OSError("port must be an integer between 1 and 65535")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("DNS resolution timed out")

    literal = _parse_ip_literal(host)
    if literal is not None:
        return [literal]

    if len(_active_name_lookups) >= MAX_OUTSTANDING_NAME_LOOKUPS:
        raise CheckError(
            "name_lookup_busy",
            "too many name lookups are still running in the background",
        )

    state = _NameLookupState()
    thread = threading.Thread(
        target=_run_name_lookup,
        args=(host, port, state),
        name="sealing-key-dns",
        daemon=True,
    )
    try:
        try:
            thread.start()
        except RuntimeError as exc:
            raise OSError(f"failed to start DNS lookup thread for {host!r}") from exc

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DNS resolution timed out")
        if not state.done.wait(timeout=remaining):
            raise TimeoutError("DNS resolution timed out")
    finally:
        state.abandoned = True

    if time.monotonic() > deadline:
        raise TimeoutError("DNS resolution timed out")

    if state.error is not None:
        if isinstance(state.error, (CheckError, OSError)):
            raise state.error
        if isinstance(state.error, Exception):
            raise OSError(f"DNS resolution failed for {host!r}") from state.error
        raise state.error

    raw_ips = _extract_ips_from_addrinfo(state.infos)
    return _validate_resolved_ips(raw_ips, host=host)


class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection enforcing one monotonic deadline across a request.

    Bounds the wait for a daemon-thread hostname lookup's result (for non-IP
    hosts; IP literals use AI_NUMERICHOST directly and start no thread) as well
    as TCP connect, TLS handshake, request send, and response read waits.
    Checks (without interrupting) and refuses with ``TimeoutError`` a lookup
    result first seen after the deadline, checks the deadline again before
    connecting, and refuses a connect, TLS handshake, send, or read that
    completes after the deadline. Starting the lookup thread (the runtime waits
    without a time limit for the new thread to report that it has started), the
    final checks of the returned addresses, building results, closing the
    connection, and scheduler delay before returning are not bounded by this
    tool. A name lookup that was given up may still run in the background for
    as long as the system's resolver takes; at most four lookups run at a time
    (further lookups are refused with ``CheckError("name_lookup_busy")``,
    though concurrent callers can briefly have more than four lookup threads
    exist while the extra worker reports busy without running a lookup), and
    because each worker is a daemon thread it never keeps the process from
    ending.
    """

    def __init__(
        self,
        host: str,
        *,
        port: int = 443,
        timeout: float = HTTP_TIMEOUT_SECONDS,
        deadline: float | None = None,
        context: ssl.SSLContext | None = None,
        resolver: Callable[[str, int, float], list[str]] | None = None,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            context=context if context is not None else ssl.create_default_context(),
        )
        self._deadline = (
            deadline if deadline is not None else time.monotonic() + timeout
        )
        self._resolver = resolver

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTPS connection timed out")
        return remaining

    def _connect_addr(
        self, host: str, port: int, *, flags: int = 0
    ) -> socket.socket:
        self._remaining()
        if (flags & socket.AI_NUMERICHOST) or _is_ip_literal(host):
            infos = socket.getaddrinfo(
                host,
                port,
                0,
                socket.SOCK_STREAM,
                flags=flags | socket.AI_NUMERICHOST,
            )
        else:
            resolve_fn = (
                self._resolver
                if self._resolver is not None
                else _resolve_host_with_deadline
            )
            raw_ips = resolve_fn(host, port, self._deadline)
            self._remaining()
            ips = _validate_resolved_ips(raw_ips, host=host)
            infos = []
            for ip in ips:
                infos.extend(
                    socket.getaddrinfo(
                        ip,
                        port,
                        0,
                        socket.SOCK_STREAM,
                        flags=socket.AI_NUMERICHOST,
                    )
                )
        self._remaining()
        if not infos:
            raise OSError("getaddrinfo returned no addresses")
        last_err: OSError | None = None
        for af, socktype, proto, _, sa in infos:
            remaining = self._remaining()
            sock: socket.socket | None = None
            try:
                sock = socket.socket(af, socktype, proto)
                sock.settimeout(remaining)
                sock.connect(sa)
                if time.monotonic() > self._deadline:
                    raise TimeoutError("HTTPS connection timed out")
                return sock
            except OSError as exc:
                last_err = exc
                if sock is not None:
                    sock.close()
                if isinstance(exc, TimeoutError):
                    raise
        if last_err is not None:
            raise last_err
        raise OSError("failed to connect")

    def _wrap_tls_and_install(self, sock: socket.socket) -> None:
        try:
            sock.settimeout(self._remaining())
            tls_sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            sock.close()
            raise
        if time.monotonic() > self._deadline:
            tls_sock.close()
            raise TimeoutError("TLS handshake timed out")
        self.sock = _DeadlineSocket(tls_sock, self._deadline)

    def connect(self) -> None:
        sock = self._connect_addr(self.host, self.port)
        self._wrap_tls_and_install(sock)


def _read_bounded_response(
    resp: http.client.HTTPResponse,
    *,
    max_bytes: int,
    deadline: float,
    too_large_reason: str,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP read timed out")
        to_read = min(65536, max_bytes + 1 - total)
        chunk = resp.read(to_read)
        if time.monotonic() > deadline:
            raise TimeoutError("HTTP read timed out")
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise CheckError(too_large_reason, f"response exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _https_get_no_redirects(
    url: str,
    *,
    max_bytes: int,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    deadline: float | None = None,
    resolver: Callable[[str, int, float], list[str]] | None = None,
) -> FetchResponse:
    """HTTPS GET to a googleapis.com URL without following redirects.

    Uses one monotonic deadline to bound the wait for a daemon-thread name
    lookup's result (when host is a name) as well as TCP connect, TLS
    handshake, request send, response head (including non-200 and 3xx
    statuses), and bounded body read (including EOF) waits. Checks (without
    interrupting) and refuses with ``TimeoutError`` a lookup result first seen
    after the deadline, checks the deadline again before connecting, and
    refuses a connect, TLS handshake, send, response head, or read that
    completes after the deadline. Starting the lookup thread (the runtime waits
    without a time limit for the new thread to report that it has started), the
    final checks of the returned addresses, building the return value, closing
    the response and connection, and scheduler delay before returning are not
    bounded by this tool, and CPU work cannot be pre-empted mid-call. A lookup
    that was given up may still run in the background for as long as the
    system's resolver takes; at most four lookups run at a time (further
    lookups raise ``CheckError("name_lookup_busy")``, though concurrent callers
    can briefly have more than four lookup threads exist while the extra worker
    reports busy without running a lookup), and the daemon thread never keeps
    the process from ending.
    """
    host, port, path = _validate_googleapis_url(url)
    effective_deadline = (
        deadline if deadline is not None else time.monotonic() + timeout
    )
    remaining = effective_deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("HTTP request timed out")
    conn = _DeadlineHTTPSConnection(
        host,
        port=port,
        timeout=remaining,
        deadline=effective_deadline,
        resolver=resolver,
    )
    resp: http.client.HTTPResponse | None = None
    try:
        if conn.sock is not None and not isinstance(conn.sock, _DeadlineSocket):
            conn.sock = _DeadlineSocket(conn.sock, effective_deadline)
        conn.request(
            "GET",
            path,
            headers={
                "Host": host,
                "Accept": "application/json",
                "Connection": "close",
            },
        )
        if effective_deadline - time.monotonic() <= 0:
            raise TimeoutError("HTTP response timed out")
        if conn.sock is not None and not isinstance(conn.sock, _DeadlineSocket):
            conn.sock = _DeadlineSocket(conn.sock, effective_deadline)
        resp = conn.getresponse()
        if time.monotonic() > effective_deadline:
            raise TimeoutError("HTTP response timed out")
        if 300 <= resp.status < 400:
            raise CheckError("redirect_refused", f"redirect HTTP {resp.status} refused")
        if resp.status != 200:
            raise CheckError("key_fetch_failed", f"unexpected HTTP {resp.status}")
        body = _read_bounded_response(
            resp,
            max_bytes=max_bytes,
            deadline=effective_deadline,
            too_large_reason="key_response_too_large",
        )
        return FetchResponse(status=resp.status, body=body)
    finally:
        if resp is not None:
            resp.close()
        conn.close()


class GoogleKeys:
    """Fetches and caches Google Confidential Space JWKS via OpenID discovery.

    Enforces:
    - both OpenID configuration and jwks_uri are https on googleapis.com
    - redirects refused
    - bounded response sizes and, on the built-in HTTPS transport, one shared
      monotonic deadline across both fetches that bounds the wait for a
      daemon-thread name lookup's result as well as TCP connect, TLS handshake,
      request send, response head, and body read (including EOF) waits, checks
      (without interrupting) and refuses a lookup result first seen after the
      deadline, checks the deadline again before connecting, and refuses a
      connect, TLS handshake, send, response head, or read that completes after
      it; a time-out of this transport becomes CheckError with reason
      ``key_fetch_failed``. Starting the lookup thread (the runtime waits
      without a time limit for the new thread to report that it has started),
      the final checks of the returned addresses, building the return value,
      closing the connection, post-read JSON/JWKS parsing, and scheduler delay
      before returning are not bounded by this tool, and a ``fetcher`` passed
      in by the caller is outside this deadline. A name lookup that was given
      up may still run in the background for as long as the system's resolver
      takes; at most four lookups run at a time (further lookups raise
      CheckError with reason ``name_lookup_busy``, though concurrent callers
      can briefly have more than four lookup threads exist while the extra
      worker reports busy without running a lookup), and the daemon thread
      never keeps the process from ending.
    - 1-hour cache lifetime (measured on the monotonic clock)
    - at most one discovery attempt per minute, including after failed attempts
    - RSA keys under 2048 bits refused
    """

    def __init__(
        self,
        issuer: str = PRODUCTION_POLICY.issuer,
        *,
        timeout: float = HTTP_TIMEOUT_SECONDS,
        fetcher: Callable[[str, int], FetchResponse] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        resolver: Callable[[str, int, float], list[str]] | None = None,
    ) -> None:
        self.issuer = issuer
        self.config_url = issuer.rstrip("/") + "/.well-known/openid-configuration"
        _validate_googleapis_url(self.config_url)
        self._timeout = timeout
        self._fetcher = fetcher
        self._monotonic = monotonic
        self._resolver = resolver
        self._keys: dict[str, RSAPublicKey] = {}
        self._weak_kids: set[str] = set()
        self._fetched_at: float | None = None
        self._last_attempt_at: float | None = None

    def _get(
        self, url: str, *, max_bytes: int, deadline: float | None = None
    ) -> bytes:
        _validate_googleapis_url(url)
        if self._fetcher is not None:
            resp = self._fetcher(url, max_bytes)
            if 300 <= resp.status < 400:
                raise CheckError(
                    "redirect_refused", f"redirect HTTP {resp.status} refused"
                )
            if resp.status != 200:
                raise CheckError("key_fetch_failed", f"unexpected HTTP {resp.status}")
            if len(resp.body) > max_bytes:
                raise CheckError(
                    "key_response_too_large", f"response exceeds {max_bytes} bytes"
                )
            return resp.body
        try:
            return _https_get_no_redirects(
                url,
                max_bytes=max_bytes,
                timeout=self._timeout,
                deadline=deadline,
                resolver=self._resolver,
            ).body
        except (OSError, http.client.HTTPException, TimeoutError) as exc:
            raise CheckError("key_fetch_failed", str(exc)) from exc

    def _can_attempt(self, mono_now: float) -> bool:
        if self._last_attempt_at is None:
            return True
        return (mono_now - self._last_attempt_at) >= JWKS_UNKNOWN_KID_REFETCH_INTERVAL_SECONDS

    def _refresh(self, start_mono: float) -> None:
        self._last_attempt_at = start_mono
        deadline = time.monotonic() + self._timeout
        try:
            cfg_bytes = self._get(
                self.config_url, max_bytes=MAX_OIDC_CONFIG_BYTES, deadline=deadline
            )
            cfg = _loads_strict_object(
                cfg_bytes,
                max_bytes=MAX_OIDC_CONFIG_BYTES,
                too_large_reason="key_response_too_large",
                invalid_reason="invalid_oidc_config",
            )
            cfg_issuer = cfg.get("issuer")
            if cfg_issuer != self.issuer:
                raise CheckError(
                    "invalid_oidc_config", "OpenID configuration issuer mismatch"
                )
            jwks_uri = _require_nonempty_str(
                cfg.get("jwks_uri"), field="jwks_uri", reason="invalid_oidc_config"
            )
            _validate_googleapis_url(jwks_uri)

            jwks_bytes = self._get(
                jwks_uri, max_bytes=MAX_JWKS_BYTES, deadline=deadline
            )
            jwks = _loads_strict_object(
                jwks_bytes,
                max_bytes=MAX_JWKS_BYTES,
                too_large_reason="key_response_too_large",
                invalid_reason="invalid_jwks",
            )
            raw_keys = jwks.get("keys")
            if not isinstance(raw_keys, list):
                raise CheckError("invalid_jwks", "JWKS keys must be a list")

            # Every JWKS entry carrying a non-empty string kid counts toward
            # duplicate-kid detection (including non-RSA, non-signing, weak,
            # and malformed entries) so duplicate kids are refused regardless
            # of entry kind or order.
            seen_kids: set[str] = set()
            parsed_keys: dict[str, RSAPublicKey] = {}
            weak_kids: set[str] = set()
            for entry in raw_keys:
                if not isinstance(entry, dict):
                    continue
                kid = entry.get("kid")
                if isinstance(kid, str) and kid:
                    if kid in seen_kids:
                        raise CheckError(
                            "invalid_jwks", f"duplicate kid {kid!r} in JWKS"
                        )
                    seen_kids.add(kid)
                if entry.get("kty") != "RSA":
                    continue
                use = entry.get("use")
                if use is not None and use != "sig":
                    continue
                alg = entry.get("alg")
                if alg is not None and alg != "RS256":
                    continue
                if not isinstance(kid, str) or not kid:
                    continue
                try:
                    key = parse_rsa_jwk(entry)
                except CheckError as exc:
                    if exc.reason == "rsa_key_too_small":
                        weak_kids.add(kid)
                    continue
                parsed_keys[key.kid] = key

            self._keys = parsed_keys
            self._weak_kids = weak_kids
            self._fetched_at = start_mono
        finally:
            self._last_attempt_at = self._monotonic()

    def get_key(self, kid: str, *, now: int) -> RSAPublicKey | None:
        del now
        mono_now = self._monotonic()
        cache_stale = (
            self._fetched_at is None
            or mono_now < self._fetched_at
            or (mono_now - self._fetched_at) >= JWKS_CACHE_TTL_SECONDS
        )
        if cache_stale:
            if not self._can_attempt(mono_now):
                raise CheckError(
                    "key_fetch_failed",
                    "JWKS refresh cooling down after recent attempt",
                )
            self._refresh(mono_now)
            if kid in self._keys:
                return self._keys[kid]
            if kid in self._weak_kids:
                raise CheckError(
                    "rsa_key_too_small", "RSA key is smaller than 2048 bits"
                )
            return None

        if kid in self._keys:
            return self._keys[kid]
        if kid in self._weak_kids:
            raise CheckError("rsa_key_too_small", "RSA key is smaller than 2048 bits")

        if self._can_attempt(mono_now):
            self._refresh(mono_now)
            if kid in self._keys:
                return self._keys[kid]
            if kid in self._weak_kids:
                raise CheckError(
                    "rsa_key_too_small", "RSA key is smaller than 2048 bits"
                )
        return None


# ---------------------------------------------------------------------------
# Confidential Space attestation token verification
# ---------------------------------------------------------------------------


def _check_token_times(
    *, exp: int, iat: int, nbf: int | None, now: int
) -> None:
    if exp <= now:
        raise CheckError("token_expired", "token exp is not in the future")
    if iat > now + MAX_TOKEN_FUTURE_SKEW_SECONDS:
        raise CheckError("token_from_future", "token iat is more than 60s ahead")
    if now - iat > MAX_TOKEN_AGE_SECONDS:
        raise CheckError("token_too_old", "token iat is older than 2 hours")
    if nbf is not None and nbf > now + MAX_TOKEN_FUTURE_SKEW_SECONDS:
        raise CheckError("token_not_yet_valid", "token nbf is more than 60s ahead")


def verify_token(
    token: str,
    *,
    audience: str,
    keys: KeySource,
    clock: Callable[[], int] = _default_wall_clock,
    policy: Policy = PRODUCTION_POLICY,
) -> Claims:
    """Verify a Confidential Space RS256 attestation JWT.

    Checks the signature first, then reads the clock after key lookup and
    validates every claim at its exact documented location in the token.

    Within one call, clock readings never go back: the verifier retains the
    highest reading seen so far and uses ``max(highest, new_reading)``. A caller
    that wants non-decreasing readings across separate calls must keep that
    state itself.
    """
    mono_clock = (
        clock if isinstance(clock, _NondecreasingClock) else _NondecreasingClock(clock)
    )
    if not isinstance(token, str) or not token:
        raise CheckError("invalid_token", "token must be a non-empty string")
    try:
        token_ascii = token.encode("ascii")
    except UnicodeEncodeError as exc:
        raise CheckError("invalid_token", "token must be ASCII") from exc
    if len(token_ascii) > MAX_TOKEN_BYTES:
        raise CheckError("token_too_large", f"token exceeds {MAX_TOKEN_BYTES} bytes")

    parts = token.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        raise CheckError("invalid_token", "compact JWT must have 3 non-empty segments")
    header_b64, payload_b64, sig_b64 = parts

    # Check the token header.
    header_bytes = _decode_b64url(header_b64, reason="invalid_token_header")
    header = _loads_strict_object(
        header_bytes,
        max_bytes=MAX_TOKEN_BYTES,
        too_large_reason="token_too_large",
        invalid_reason="invalid_token_header",
    )
    if "crit" in header:
        raise CheckError("unsupported_critical_header", "critical JWT headers refused")
    alg = header.get("alg")
    if not isinstance(alg, str) or alg != "RS256":
        raise CheckError("invalid_token_alg", "token alg must be RS256")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise CheckError("missing_kid", "token header must name a kid")

    # Verify the signature before decoding or reading any payload claims.
    sig_bytes = _decode_b64url(sig_b64, reason="invalid_signature")
    key = keys.get_key(kid, now=mono_clock())
    if key is None:
        raise CheckError("unknown_kid", f"unknown signing key id {kid!r}")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    if not verify_rs256(key, signing_input, sig_bytes):
        raise CheckError("invalid_signature", "RS256 signature verification failed")

    # Sample the clock after key lookup returned and judge every time claim
    # against this single non-decreasing reading.
    now = mono_clock()

    # Read claims only at their documented locations.
    payload_bytes = _decode_b64url(payload_b64, reason="invalid_token_payload")
    payload = _loads_strict_object(
        payload_bytes,
        max_bytes=MAX_TOKEN_BYTES,
        too_large_reason="token_too_large",
        invalid_reason="invalid_token_payload",
    )

    iss = payload.get("iss")
    if not isinstance(iss, str) or iss != policy.issuer:
        raise CheckError("invalid_issuer", "unexpected token issuer")

    if not isinstance(audience, str) or not audience:
        raise CheckError("invalid_audience", "expected audience must be non-empty")
    aud = payload.get("aud")
    if isinstance(aud, str):
        aud_ok = aud == audience
    elif isinstance(aud, list):
        aud_ok = len(aud) == 1 and isinstance(aud[0], str) and aud[0] == audience
    else:
        aud_ok = False
    if not aud_ok:
        raise CheckError("invalid_audience", "token audience does not match")

    exp = _require_safe_int(payload.get("exp"), field="exp", reason="invalid_token_time")
    iat = _require_safe_int(payload.get("iat"), field="iat", reason="invalid_token_time")
    nbf: int | None = None
    if "nbf" in payload:
        nbf = _require_safe_int(
            payload["nbf"], field="nbf", reason="invalid_token_time"
        )
    _check_token_times(exp=exp, iat=iat, nbf=nbf, now=now)

    raw_nonce = payload.get("eat_nonce")
    if isinstance(raw_nonce, str):
        nonce_hex = raw_nonce
    elif isinstance(raw_nonce, list):
        if len(raw_nonce) != 1 or not isinstance(raw_nonce[0], str):
            raise CheckError(
                "invalid_nonce", "eat_nonce must be a single 64-hex string"
            )
        nonce_hex = raw_nonce[0]
    else:
        raise CheckError("invalid_nonce", "eat_nonce must be a single 64-hex string")
    if _HEX64_RE.fullmatch(nonce_hex) is None:
        raise CheckError("invalid_nonce", "eat_nonce must be 64 lowercase hex digits")
    nonce = bytes.fromhex(nonce_hex)

    swname = payload.get("swname")
    if not isinstance(swname, str) or swname != "CONFIDENTIAL_SPACE":
        raise CheckError("invalid_swname", "swname must be CONFIDENTIAL_SPACE")

    dbgstat = payload.get("dbgstat")
    if not isinstance(dbgstat, str) or dbgstat != "disabled-since-boot":
        raise CheckError("debug_enabled", "dbgstat must be disabled-since-boot")

    submods = payload.get("submods")
    if not isinstance(submods, dict):
        raise CheckError("invalid_submods", "submods must be an object")

    cs_submod = submods.get("confidential_space")
    if not isinstance(cs_submod, dict):
        raise CheckError(
            "missing_stable_attribute",
            "submods.confidential_space must be an object",
        )
    support_attrs = cs_submod.get("support_attributes")
    if (
        not isinstance(support_attrs, list)
        or not all(isinstance(attr, str) for attr in support_attrs)
        or "STABLE" not in support_attrs
    ):
        raise CheckError(
            "missing_stable_attribute",
            "submods.confidential_space.support_attributes must contain STABLE",
        )

    hwmodel = payload.get("hwmodel")
    if not isinstance(hwmodel, str) or hwmodel not in ALLOWED_HWMODELS:
        raise CheckError(
            "invalid_hardware",
            "hwmodel must be one of GCP_AMD_SEV, GCP_AMD_SEV_ES, GCP_INTEL_TDX",
        )

    gce_submod = submods.get("gce")
    if not isinstance(gce_submod, dict):
        raise CheckError("invalid_project_number", "submods.gce must be an object")
    project_number = gce_submod.get("project_number")
    if not isinstance(project_number, str) or project_number != policy.project_number:
        raise CheckError(
            "invalid_project_number", "submods.gce.project_number mismatch"
        )

    service_accounts = payload.get("google_service_accounts")
    if (
        not isinstance(service_accounts, list)
        or not all(isinstance(sa, str) for sa in service_accounts)
        or policy.service_account not in service_accounts
    ):
        raise CheckError(
            "invalid_service_account",
            "google_service_accounts does not contain expected workload account",
        )

    container_submod = submods.get("container")
    if not isinstance(container_submod, dict):
        raise CheckError(
            "invalid_image_digest", "submods.container must be an object"
        )
    image_digest = _validate_digest(
        container_submod.get("image_digest"),
        field="submods.container.image_digest",
        reason="invalid_image_digest",
    )

    instance_id = _require_nonempty_str(
        gce_submod.get("instance_id"),
        field="submods.gce.instance_id",
        reason="missing_vm_identity",
    )
    if "zone" in gce_submod:
        zone = _require_nonempty_str(
            gce_submod["zone"],
            field="submods.gce.zone",
            reason="missing_vm_identity",
        )
    else:
        zone = ""

    return Claims(
        image_digest=image_digest,
        nonce=nonce,
        iat=iat,
        exp=exp,
        instance_id=instance_id,
        zone=zone,
        nbf=nbf,
    )


# ---------------------------------------------------------------------------
# Sealing-key document and envelope checks
# ---------------------------------------------------------------------------


_ENVELOPE_KEYS = frozenset({"document", "att", "att_kind"})


def _parse_signing_key_entry(obj: Any, *, field: str) -> SigningKeyEntry:
    if not isinstance(obj, dict):
        raise CheckError("invalid_document", f"{field} must be an object")
    alg = _require_nonempty_str(
        obj.get("alg"), field=f"{field}.alg", reason="invalid_document"
    )
    pub = _decode_standard_b64(
        obj.get("public_key"), field=f"{field}.public_key", reason="invalid_document"
    )
    if not pub:
        raise CheckError("invalid_document", f"{field}.public_key must be non-empty")
    return SigningKeyEntry(alg=alg, public_key=pub)


def _parse_held_summary(obj: Any, *, field: str) -> HeldEpochSummary:
    if not isinstance(obj, dict):
        raise CheckError("invalid_document", f"{field} entry must be an object")
    epoch_id = obj.get("epoch_id")
    if not isinstance(epoch_id, str) or _HEX32_RE.fullmatch(epoch_id) is None:
        raise CheckError("invalid_document", f"{field}.epoch_id must be 32 lowercase hex")
    open_not_after = _require_safe_int(
        obj.get("open_not_after"),
        field=f"{field}.open_not_after",
        reason="invalid_document",
    )
    possession_key = _parse_signing_key_entry(
        obj.get("possession_key"), field=f"{field}.possession_key"
    )
    return HeldEpochSummary(
        epoch_id=epoch_id,
        open_not_after=open_not_after,
        possession_key=possession_key,
    )


def _parse_epoch_entry(obj: Any) -> EpochEntry:
    if not isinstance(obj, dict):
        raise CheckError("invalid_document", "epochs entry must be an object")
    epoch_id = obj.get("epoch_id")
    if not isinstance(epoch_id, str) or _HEX32_RE.fullmatch(epoch_id) is None:
        raise CheckError("invalid_document", "epoch_id must be 32 lowercase hex")
    created_at = _require_safe_int(
        obj.get("created_at"), field="created_at", reason="invalid_document"
    )
    seal_not_after = _require_safe_int(
        obj.get("seal_not_after"), field="seal_not_after", reason="invalid_document"
    )
    open_not_after = _require_safe_int(
        obj.get("open_not_after"), field="open_not_after", reason="invalid_document"
    )
    if not (created_at < seal_not_after < open_not_after):
        raise CheckError("invalid_document", "epoch timestamps out of order")
    rule = _require_nonempty_str(
        obj.get("rule"), field="rule", reason="invalid_document"
    )
    genesis_digest = _validate_digest(
        obj.get("genesis_digest"), field="genesis_digest", reason="invalid_document"
    )
    genesis_list_issued_at = _require_safe_int(
        obj.get("genesis_list_issued_at"),
        field="genesis_list_issued_at",
        reason="invalid_document",
    )

    raw_keys = obj.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        raise CheckError("invalid_document", "epoch keys must be a non-empty list")
    parsed_keys: list[PublicKeyEntry] = []
    for kobj in raw_keys:
        if not isinstance(kobj, dict):
            raise CheckError("invalid_document", "epoch key entry must be an object")
        key_id = kobj.get("key_id")
        if not isinstance(key_id, str) or _HEX32_RE.fullmatch(key_id) is None:
            raise CheckError("invalid_document", "key_id must be 32 lowercase hex")
        suite = _require_nonempty_str(
            kobj.get("suite"), field="suite", reason="invalid_document"
        )
        pub = _decode_standard_b64(
            kobj.get("public_key"), field="keys[].public_key", reason="invalid_document"
        )
        if not pub:
            raise CheckError("invalid_document", "keys[].public_key must be non-empty")
        parsed_keys.append(PublicKeyEntry(key_id=key_id, suite=suite, public_key=pub))

    result_signing_key = _parse_signing_key_entry(
        obj.get("result_signing_key"), field="result_signing_key"
    )
    possession_key = _parse_signing_key_entry(
        obj.get("possession_key"), field="possession_key"
    )

    preferred_raw = obj.get("preferred", False)
    if not isinstance(preferred_raw, bool):
        raise CheckError("invalid_document", "preferred must be a boolean")

    return EpochEntry(
        epoch_id=epoch_id,
        created_at=created_at,
        seal_not_after=seal_not_after,
        open_not_after=open_not_after,
        rule=rule,
        genesis_digest=genesis_digest,
        genesis_list_issued_at=genesis_list_issued_at,
        keys=tuple(parsed_keys),
        result_signing_key=result_signing_key,
        possession_key=possession_key,
        preferred=preferred_raw,
    )


def parse_sealing_key_document(document: bytes) -> SealingKeyDocument:
    """Parse a published /sealing-key document.

    Unknown fields are ignored per the design, while duplicate keys,
    non-standard JSON constants, and malformed known fields are refused.
    """
    obj = _loads_strict_object(
        document,
        max_bytes=MAX_ENVELOPE_BYTES,
        too_large_reason="document_too_large",
        invalid_reason="invalid_document",
    )
    v = _require_safe_int(obj.get("v"), field="v", reason="invalid_document")
    if v != 1:
        raise CheckError("invalid_document", "document version v must be 1")
    as_of = _require_safe_int(obj.get("as_of"), field="as_of", reason="invalid_document")

    cl_obj = obj.get("custody_list")
    if not isinstance(cl_obj, dict):
        raise CheckError("invalid_document", "custody_list must be an object")
    cl_issued_at = _require_safe_int(
        cl_obj.get("issued_at"),
        field="custody_list.issued_at",
        reason="invalid_document",
    )
    cl_sha_hex = cl_obj.get("sha256")
    if not isinstance(cl_sha_hex, str) or _HEX64_RE.fullmatch(cl_sha_hex) is None:
        raise CheckError(
            "invalid_document", "custody_list.sha256 must be 64 lowercase hex"
        )
    cl_ref = CustodyListRef(
        issued_at=cl_issued_at, sha256=bytes.fromhex(cl_sha_hex)
    )

    raw_epochs = obj.get("epochs")
    if not isinstance(raw_epochs, list):
        raise CheckError("invalid_document", "epochs must be a list")
    epochs = tuple(_parse_epoch_entry(item) for item in raw_epochs)
    if sum(1 for epoch in epochs if epoch.preferred) > 1:
        raise CheckError("invalid_document", "at most one epoch may be preferred")

    pending: tuple[HeldEpochSummary, ...] = ()
    if "pending" in obj:
        raw_pending = obj["pending"]
        if not isinstance(raw_pending, list):
            raise CheckError("invalid_document", "pending must be a list")
        pending = tuple(
            _parse_held_summary(item, field="pending[]") for item in raw_pending
        )

    open_only: tuple[HeldEpochSummary, ...] = ()
    if "open_only" in obj:
        raw_open_only = obj["open_only"]
        if not isinstance(raw_open_only, list):
            raise CheckError("invalid_document", "open_only must be a list")
        open_only = tuple(
            _parse_held_summary(item, field="open_only[]") for item in raw_open_only
        )

    seen_epoch_ids: set[str] = set()
    for eid in (
        *(e.epoch_id for e in epochs),
        *(e.epoch_id for e in pending),
        *(e.epoch_id for e in open_only),
    ):
        if eid in seen_epoch_ids:
            raise CheckError("invalid_document", f"duplicate epoch_id {eid}")
        seen_epoch_ids.add(eid)

    return SealingKeyDocument(
        v=v,
        as_of=as_of,
        custody_list=cl_ref,
        epochs=epochs,
        pending=pending,
        open_only=open_only,
    )


def check_envelope(
    envelope: bytes,
    *,
    custody_list: bytes,
    custody_list_integrated_time: int,
    keys: KeySource,
    clock: Callable[[], int] = _default_wall_clock,
    policy: Policy = PRODUCTION_POLICY,
) -> Result:
    """Check a fetched or saved GET /sealing-key envelope.

    The caller must first verify the custody list and bundle (part of
    check 4). Pass the exact list bytes and the log time from that bundle.
    The CLI uses verify_custody_list_files on supplied files before any
    instance query. The caller obtains the files from the trust hosts.
    A stateful caller must also reject lists older than any it has accepted.

    Check the envelope (1), token (2) and nonce binding (3). Recheck the
    token times, then check list freshness (4) before parsing the bound
    document (3). Compare the list with the document (4), check image
    membership (5) and report each advertised epoch's seal window (6).

    Within one call, clock readings never go back: the verifier retains the
    highest reading seen so far and uses ``max(highest, new_reading)``. A caller
    that wants non-decreasing readings across separate calls must keep that
    state itself.

    Takes its last clock reading after everything that can wait (key discovery
    and signature verification) and judges all time rules against that one
    reading: token ``exp``, ``iat`` (at most 60s ahead and at most 2 hours old),
    and ``nbf``, custody list expiry and issue time, and each epoch's seal
    window.
    """
    mono_clock = _NondecreasingClock(clock)
    # Check 1 validates the envelope (at most 1 MiB, exact fields, no
    # duplicate names), attestation kind and document encoding.
    env_obj = _loads_strict_object(
        envelope,
        max_bytes=MAX_ENVELOPE_BYTES,
        too_large_reason="envelope_too_large",
        invalid_reason="invalid_envelope",
    )
    env_keys = set(env_obj)
    unknown = env_keys - _ENVELOPE_KEYS
    if unknown:
        raise CheckError(
            "envelope_unknown_field",
            f"unknown envelope fields: {', '.join(sorted(unknown))}",
        )
    missing = _ENVELOPE_KEYS - env_keys
    if missing:
        raise CheckError(
            "envelope_missing_field",
            f"missing envelope fields: {', '.join(sorted(missing))}",
        )

    att_kind = env_obj["att_kind"]
    if not isinstance(att_kind, str) or att_kind != EXPECTED_ATT_KIND:
        raise CheckError("invalid_att_kind", "att_kind must be gcp-cs-jwt")

    att_token = _require_nonempty_str(
        env_obj["att"], field="att", reason="invalid_envelope"
    )
    document_bytes = _decode_standard_b64(
        env_obj["document"], field="document", reason="invalid_envelope"
    )
    if not document_bytes:
        raise CheckError("invalid_envelope", "document must be non-empty")

    # Check 2 verifies the attestation token for the sealing-key audience.
    claims = verify_token(
        att_token,
        audience=SEALING_KEY_AUDIENCE,
        keys=keys,
        clock=mono_clock,
        policy=policy,
    )

    # Check 3 binds the single nonce to the exact document bytes.
    expected_binding = document_binding(document_bytes)
    if not hmac.compare_digest(claims.nonce, expected_binding):
        raise CheckError(
            "document_binding_mismatch",
            "token nonce does not match document binding",
        )

    # Final clock reading after everything that can wait; judge all time rules
    # (token times, custody list times, and epoch seal windows) against it.
    now = mono_clock()
    _check_token_times(
        exp=claims.exp, iat=claims.iat, nbf=claims.nbf, now=now
    )

    # Check 4 requires an unexpired list issued no more than 300 seconds
    # ahead of either the client clock or the signature's log time.
    parsed_list = parse_custody_list(custody_list)
    integrated_time = _require_safe_int(
        custody_list_integrated_time,
        field="custody_list_integrated_time",
        reason="invalid_integrated_time",
    )
    if now >= parsed_list.expires_at:
        raise CheckError("custody_list_expired", "custody list has expired")
    if parsed_list.issued_at > now + MAX_CUSTODY_LIST_SKEW_SECONDS:
        raise CheckError(
            "custody_list_future_clock",
            "custody list issued_at is more than 300s ahead of now",
        )
    if parsed_list.issued_at > integrated_time + MAX_CUSTODY_LIST_SKEW_SECONDS:
        raise CheckError(
            "custody_list_future_log_time",
            "custody list issued_at is more than 300s ahead of log integrated time",
        )

    # Finish check 3 by validating the bound document's form.
    doc = parse_sealing_key_document(document_bytes)
    # Finish check 4. The list must be at least as new as the one named in
    # the document, with the same SHA-256 at equal issue times.
    if parsed_list.issued_at < doc.custody_list.issued_at:
        raise CheckError(
            "custody_list_older_than_document",
            "verified custody list is older than the list named in the document",
        )
    if parsed_list.issued_at == doc.custody_list.issued_at:
        if not hmac.compare_digest(parsed_list.sha256, doc.custody_list.sha256):
            raise CheckError(
                "custody_list_hash_mismatch",
                "custody list sha256 differs at the same issued_at",
            )

    # Check 5 requires the token's image digest to be in the custody list.
    if not parsed_list.contains(claims.image_digest):
        raise CheckError(
            "image_digest_not_in_custody_list",
            f"image digest {claims.image_digest} is not in the custody list",
        )

    # Check 6 reports now < seal_not_after for every advertised epoch.
    # The monitor flags expired windows. To seal, an SDK requires
    # now + 60 < seal_not_after for the preferred epoch.
    epoch_sealable = {
        epoch.epoch_id: (now < epoch.seal_not_after) for epoch in doc.epochs
    }

    return Result(
        document=doc,
        claims=claims,
        custody_list=parsed_list,
        epoch_sealable=epoch_sealable,
    )


# ---------------------------------------------------------------------------
# Custody list Sigstore bundle verification (CLI helper)
# ---------------------------------------------------------------------------


def _read_bounded_file(path: Path, *, max_bytes: int, too_large_reason: str) -> bytes:
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise CheckError("custody_list_read_error", str(exc)) from exc
    if len(data) > max_bytes:
        raise CheckError(too_large_reason, f"{path.name} exceeds {max_bytes} bytes")
    return data


def _extract_bundle_integrated_time(bundle_bytes: bytes) -> int:
    bundle = _loads_strict_object(
        bundle_bytes,
        max_bytes=MAX_CUSTODY_BUNDLE_BYTES,
        too_large_reason="custody_bundle_too_large",
        invalid_reason="invalid_custody_bundle",
    )
    if bundle.get("mediaType") != SIGSTORE_BUNDLE_MEDIA_TYPE:
        raise CheckError(
            "invalid_custody_bundle_media_type",
            f"bundle mediaType must be {SIGSTORE_BUNDLE_MEDIA_TYPE}",
        )
    if "dsseEnvelope" in bundle or not isinstance(bundle.get("messageSignature"), dict):
        raise CheckError(
            "invalid_custody_bundle",
            "bundle must hold a messageSignature and no dsseEnvelope",
        )
    material = bundle.get("verificationMaterial")
    if not isinstance(material, dict):
        raise CheckError(
            "invalid_custody_bundle", "bundle missing verificationMaterial"
        )
    tlog_entries = material.get("tlogEntries")
    if not isinstance(tlog_entries, list) or len(tlog_entries) != 1:
        raise CheckError(
            "invalid_custody_bundle",
            "bundle must hold exactly one transparency log entry",
        )
    entry = tlog_entries[0]
    if not isinstance(entry, dict) or "integratedTime" not in entry:
        raise CheckError(
            "invalid_custody_bundle", "tlogEntries[0] missing integratedTime"
        )
    raw_time = entry["integratedTime"]
    if isinstance(raw_time, str):
        if _DIGITS_RE.fullmatch(raw_time) is None:
            raise CheckError(
                "invalid_custody_bundle", "integratedTime must be a whole number"
            )
        if len(raw_time) > 16:
            raise CheckError("invalid_custody_bundle", "integratedTime out of range")
        value = int(raw_time, 10)
    else:
        value = _require_safe_int(
            raw_time, field="integratedTime", reason="invalid_custody_bundle"
        )
    if value <= 0 or value > MAX_SAFE_INT:
        raise CheckError("invalid_custody_bundle", "integratedTime out of range")
    return value


def _extract_bundle_certificate_der(bundle: dict[str, Any]) -> bytes | None:
    """Return the DER of the signing certificate in a new-format Sigstore bundle."""
    material = bundle.get("verificationMaterial")
    if not isinstance(material, dict):
        return None
    if "publicKey" in material:
        return None
    has_cert = "certificate" in material
    has_chain = "x509CertificateChain" in material
    if has_cert and has_chain:
        return None
    if has_cert:
        cert_obj = material["certificate"]
        if not isinstance(cert_obj, dict):
            return None
        raw = cert_obj.get("rawBytes")
    elif has_chain:
        chain = material["x509CertificateChain"]
        if not isinstance(chain, dict):
            return None
        certs = chain.get("certificates")
        if not isinstance(certs, list) or not certs:
            return None
        first = certs[0]
        if not isinstance(first, dict):
            return None
        raw = first.get("rawBytes")
    else:
        return None
    if not isinstance(raw, str) or not raw:
        return None
    try:
        der = base64.b64decode(raw.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return None
    return der or None


def _is_control_char(ch: str) -> bool:
    code = ord(ch)
    if code < 0x20 or 0x7F <= code <= 0x9F:
        return True
    return unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp")


def _sanitize_cosign_stderr_line(stderr: str | bytes | None) -> str:
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    if not stderr:
        return "no output"
    lines = [line.rstrip("\r") for line in stderr.split("\n") if line.strip()]
    if not lines:
        return "no output"
    cleaned = "".join(
        "?" if _is_control_char(ch) else ch for ch in lines[-1]
    ).strip(" ")
    if not cleaned:
        return "no output"
    return cleaned[:_MAX_COSIGN_ERROR_CHARS]


def _parse_bundle_certificate_der(bundle_bytes: bytes) -> bytes:
    if (
        not isinstance(bundle_bytes, bytes)
        or len(bundle_bytes) > MAX_CUSTODY_BUNDLE_BYTES
    ):
        raise CheckError(
            "custody_list_signature_invalid", "bundle bytes are invalid or too large"
        )
    try:
        bundle_text = bundle_bytes.decode("utf-8")
        content = json.loads(
            bundle_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, CheckError, ValueError, RecursionError):
        raise CheckError(
            "custody_list_signature_invalid", "bundle is not valid JSON"
        ) from None

    if not isinstance(content, dict):
        raise CheckError(
            "custody_list_signature_invalid", "bundle must be a JSON object"
        )
    media_type = content.get("mediaType")
    if not isinstance(media_type, str) or not media_type:
        raise CheckError(
            "custody_list_signature_invalid",
            "bundle is not in the new bundle format",
        )
    material = content.get("verificationMaterial")
    if isinstance(material, dict) and "publicKey" in material:
        raise CheckError(
            "custody_list_signature_invalid",
            "bundle must not carry a bare public key",
        )
    der = _extract_bundle_certificate_der(content)
    if der is None:
        raise CheckError(
            "custody_list_signature_invalid",
            "bundle carries no signing certificate",
        )
    return der


def _validate_signer_commit(signer_commit: str | None) -> str | None:
    if signer_commit is None:
        return None
    if (
        not isinstance(signer_commit, str)
        or _HEX40_RE.fullmatch(signer_commit) is None
    ):
        raise CheckError(
            "custody_list_signature_invalid",
            "signer_commit must be 40 lowercase hex characters",
        )
    return signer_commit


def custody_list_signer_commit(bundle_bytes: bytes) -> str:
    """Return the 40-hex workflow commit SHA from a custody bundle certificate."""
    from cryptography import x509

    der = _parse_bundle_certificate_der(bundle_bytes)
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        raise CheckError(
            "custody_list_signature_invalid",
            "bundle signing certificate could not be parsed",
        ) from None
    try:
        ext = cert.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(CUSTODY_LIST_SIGNER_COMMIT_OID)
        )
    except x509.ExtensionNotFound:
        raise CheckError(
            "custody_list_signature_invalid",
            "bundle certificate missing signer commit extension",
        ) from None
    except Exception:
        raise CheckError(
            "custody_list_signature_invalid",
            "bundle certificate extensions could not be read",
        ) from None
    if not isinstance(ext.value, x509.UnrecognizedExtension) or not isinstance(
        ext.value.value, bytes
    ):
        raise CheckError(
            "custody_list_signature_invalid",
            "bundle certificate signer commit extension has invalid shape",
        )
    try:
        commit = ext.value.value.decode("ascii")
    except UnicodeDecodeError:
        raise CheckError(
            "custody_list_signature_invalid",
            "bundle certificate signer commit is not ASCII",
        ) from None
    if _HEX40_RE.fullmatch(commit) is None:
        raise CheckError(
            "custody_list_signature_invalid",
            "bundle certificate signer commit must be 40 lowercase hex characters",
        )
    return commit


def _verify_custody_list_signature(
    bundle_path: Path,
    list_path: Path,
    *,
    bundle_bytes: bytes | None = None,
    signer_commit: str | None = None,
    cosign: str = "cosign",
    openssl: str = "openssl",
) -> None:
    """Verify a custody list signature under the dedicated custody-list signer.

    Accepts only new-format Sigstore bundles signed by
    ``CUSTODY_LIST_SIGNER_IDENTITY`` with OIDC issuer
    ``CUSTODY_LIST_SIGNER_ISSUER`` (both compared as whole strings).
    """
    _validate_signer_commit(signer_commit)
    if bundle_bytes is None:
        try:
            bundle_bytes = bundle_path.read_bytes()
        except OSError as exc:
            raise CheckError(
                "custody_list_signature_invalid", "could not read custody bundle"
            ) from exc

    der = _parse_bundle_certificate_der(bundle_bytes)

    try:
        openssl_result = subprocess.run(
            [openssl, "x509", "-inform", "DER", "-noout"],
            input=der,
            capture_output=True,
            timeout=_OPENSSL_TIMEOUT_SECONDS,
        )
    except FileNotFoundError as exc:
        raise CheckError(
            "custody_list_signature_invalid", "openssl is not installed"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise CheckError(
            "custody_list_signature_invalid",
            "openssl certificate check timed out",
        ) from exc
    except (subprocess.SubprocessError, OSError) as exc:
        raise CheckError(
            "custody_list_signature_invalid",
            "openssl certificate check failed",
        ) from exc
    if openssl_result.returncode != 0:
        raise CheckError(
            "custody_list_signature_invalid",
            "bundle signing certificate could not be parsed by openssl",
        )

    command = [
        cosign,
        "verify-blob",
        "--new-bundle-format",
        "--bundle",
        str(bundle_path),
        "--certificate-identity",
        CUSTODY_LIST_SIGNER_IDENTITY,
        "--certificate-oidc-issuer",
        CUSTODY_LIST_SIGNER_ISSUER,
    ]
    if signer_commit is not None:
        command.extend(["--certificate-github-workflow-sha", signer_commit])
    command.append(str(list_path))
    try:
        cosign_result = subprocess.run(
            command,
            capture_output=True,
            timeout=_COSIGN_TIMEOUT_SECONDS,
        )
    except FileNotFoundError as exc:
        raise CheckError(
            "custody_list_signature_invalid", "cosign is not installed"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise CheckError(
            "custody_list_signature_invalid", "cosign verify-blob timed out"
        ) from exc
    except (subprocess.SubprocessError, OSError) as exc:
        raise CheckError(
            "custody_list_signature_invalid", "cosign verify-blob failed to run"
        ) from exc
    if cosign_result.returncode != 0:
        reason = _sanitize_cosign_stderr_line(cosign_result.stderr)
        raise CheckError(
            "custody_list_signature_invalid",
            f"cosign verify-blob failed: {reason}",
        )


def _write_private_snapshot(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def verify_custody_list_files(
    list_path: Path,
    bundle_path: Path,
    *,
    signer_commit: str | None = None,
    cosign: str = "cosign",
    openssl: str = "openssl",
) -> tuple[bytes, int]:
    """Verify a custody list and its Sigstore bundle under the custody-list signer.

    Accepts only signatures from certificate identity
    ``https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main``
    with OIDC issuer ``https://token.actions.githubusercontent.com`` (both
    compared as whole strings). Reads the list and bundle once, extracts the log
    time from the same bundle bytes, copies those exact bytes into a private
    temporary directory (mode 0700), checks the bundle form and certificate with
    ``openssl``, verifies the signature on those copies with ``cosign``, removes
    the temporary directory, and returns the exact list bytes and log time.
    """
    _validate_signer_commit(signer_commit)
    list_bytes = _read_bounded_file(
        list_path,
        max_bytes=MAX_CUSTODY_LIST_BYTES,
        too_large_reason="custody_list_too_large",
    )
    bundle_bytes = _read_bounded_file(
        bundle_path,
        max_bytes=MAX_CUSTODY_BUNDLE_BYTES,
        too_large_reason="custody_bundle_too_large",
    )
    integrated_time = _extract_bundle_integrated_time(bundle_bytes)

    snapshot_dir = Path(tempfile.mkdtemp(prefix="sealing-key-check-"))
    try:
        os.chmod(snapshot_dir, 0o700)
        snapshot_list = snapshot_dir / "custody-list.json"
        snapshot_bundle = snapshot_dir / "custody-list.json.bundle"
        _write_private_snapshot(snapshot_list, list_bytes)
        _write_private_snapshot(snapshot_bundle, bundle_bytes)

        verify_kwargs: dict[str, Any] = {
            "bundle_bytes": bundle_bytes,
            "cosign": cosign,
            "openssl": openssl,
        }
        if signer_commit is not None:
            verify_kwargs["signer_commit"] = signer_commit
        _verify_custody_list_signature(
            snapshot_bundle,
            snapshot_list,
            **verify_kwargs,
        )
    finally:
        shutil.rmtree(snapshot_dir, ignore_errors=True)

    return list_bytes, integrated_time


# ---------------------------------------------------------------------------
# Direct-to-IP HTTPS fetch and fleet monitor
# ---------------------------------------------------------------------------


class _PinnedHTTPSConnection(_DeadlineHTTPSConnection):
    """Connects to an explicit IP while using host for TLS SNI and verification."""

    def __init__(
        self,
        ip: str,
        host: str,
        *,
        port: int = 443,
        timeout: float = HTTP_TIMEOUT_SECONDS,
        deadline: float | None = None,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            deadline=deadline,
        )
        self._connect_ip = ip

    def connect(self) -> None:
        sock = self._connect_addr(
            self._connect_ip, self.port, flags=socket.AI_NUMERICHOST
        )
        self._wrap_tls_and_install(sock)


def fetch_sealing_key(
    ip: str, host: str, *, timeout: float = HTTP_TIMEOUT_SECONDS
) -> FetchResponse:
    return _fetch_instance_path(ip, host, "/sealing-key", timeout=timeout)


def fetch_possession(ip: str, host: str, nonce: str) -> FetchResponse:
    if not isinstance(nonce, str) or _HEX64_RE.fullmatch(nonce) is None:
        raise CheckError("invalid_nonce")
    return _fetch_instance_path(ip, host, "/sealing-key/proof?nonce=" + nonce)


def _fetch_instance_path(
    ip: str, host: str, path: str, *, timeout: float = HTTP_TIMEOUT_SECONDS
) -> FetchResponse:
    """GET /sealing-key from ip:443 with TLS SNI and HTTP Host set to host.

    Connects directly to the validated numeric IP (no DNS lookup thread runs) and uses
    one monotonic deadline to bound every wait and refuse a TCP connect, TLS
    handshake, request send, response head (including non-200 and 3xx
    statuses), or bounded body read (including EOF) that completes after the
    deadline, raising TimeoutError at those checked points. Building the return
    value, closing the response and connection, and the last instants before
    returning are not covered, and CPU work or OS scheduling pauses cannot be
    pre-empted mid-call.
    """
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise CheckError("invalid_ip", f"invalid IP address {ip!r}") from exc
    if not isinstance(host, str) or not host or any(
        ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in host
    ):
        raise CheckError("invalid_host", "host must be printable ASCII")
    deadline = time.monotonic() + timeout
    if deadline - time.monotonic() <= 0:
        raise TimeoutError("HTTP request timed out")
    conn = _PinnedHTTPSConnection(
        ip, host, port=443, timeout=timeout, deadline=deadline
    )
    resp: http.client.HTTPResponse | None = None
    try:
        if conn.sock is not None and not isinstance(conn.sock, _DeadlineSocket):
            conn.sock = _DeadlineSocket(conn.sock, deadline)
        conn.request(
            "GET",
            path,
            headers={
                "Host": host,
                "Accept": "application/json",
                "Connection": "close",
            },
        )
        if deadline - time.monotonic() <= 0:
            raise TimeoutError("HTTP response timed out")
        if conn.sock is not None and not isinstance(conn.sock, _DeadlineSocket):
            conn.sock = _DeadlineSocket(conn.sock, deadline)
        resp = conn.getresponse()
        if time.monotonic() > deadline:
            raise TimeoutError("HTTP response timed out")
        if 300 <= resp.status < 400:
            return FetchResponse(status=resp.status, body=b"")
        if resp.status == 503:
            return FetchResponse(
                status=resp.status,
                headers={name: resp.getheader(name, "") for name in CUSTODY_HEADERS},
            )
        if resp.status != 200:
            return FetchResponse(status=resp.status, body=b"")
        body = _read_bounded_response(
            resp,
            max_bytes=MAX_ENVELOPE_BYTES,
            deadline=deadline,
            too_large_reason="envelope_too_large",
        )
        return FetchResponse(status=resp.status, body=body)
    finally:
        if resp is not None:
            resp.close()
        conn.close()


CUSTODY_HEADERS = {
    "X-TR-Sealing-Key-State": "custody_state",
    "X-TR-Sealing-Key-Error": "custody_error",
}


def custody_status_headers(headers: dict[str, str]) -> dict[str, str]:
    """Keep only bounded status names; never copy arbitrary header text."""
    names = {name.lower(): field_name for name, field_name in CUSTODY_HEADERS.items()}
    return {
        names[name.lower()]: value
        for name, value in headers.items()
        if name.lower() in names and re.fullmatch(r"[a-z_]{1,48}", value)
    }


def monitor_instances(
    *,
    host: str,
    ips: list[str],
    custody_list: bytes,
    custody_list_integrated_time: int,
    keys: KeySource,
    clock: Callable[[], int] = _default_wall_clock,
    policy: Policy = PRODUCTION_POLICY,
    fetcher: Callable[[str, str], FetchResponse] | None = None,
) -> MonitorReport:
    """Query and verify GET /sealing-key across a list of instance IPs."""
    if not callable(clock):
        raise CheckError("invalid_clock", "clock must be callable")
    parsed_list = parse_custody_list(custody_list)
    fetch_fn = fetcher if fetcher is not None else fetch_sealing_key

    reports: list[InstanceReport] = []
    for ip in ips:
        try:
            resp = fetch_fn(ip, host)
        except ssl.SSLCertVerificationError:
            reports.append(
                InstanceReport(ip=ip, outcome="tls_verification_failed")
            )
            continue
        except CheckError as exc:
            reports.append(
                InstanceReport(ip=ip, outcome=exc.reason, detail=exc.detail)
            )
            continue
        except (OSError, http.client.HTTPException, TimeoutError, ValueError):
            reports.append(InstanceReport(ip=ip, outcome="unavailable"))
            continue

        if resp.status == 503:
            reports.append(InstanceReport(
                ip=ip, outcome="unavailable", **custody_status_headers(resp.headers)
            ))
            continue
        if resp.status == 404:
            reports.append(InstanceReport(ip=ip, outcome="absent"))
            continue
        if 300 <= resp.status < 400:
            reports.append(InstanceReport(ip=ip, outcome="redirect_refused"))
            continue
        if resp.status != 200:
            reports.append(InstanceReport(ip=ip, outcome=f"http_{resp.status}"))
            continue

        try:
            result = check_envelope(
                resp.body,
                custody_list=custody_list,
                custody_list_integrated_time=custody_list_integrated_time,
                keys=keys,
                clock=clock,
                policy=policy,
            )
        except CheckError as exc:
            reports.append(
                InstanceReport(ip=ip, outcome=exc.reason, detail=exc.detail)
            )
            continue

        doc = result.document
        preferred = next((e.epoch_id for e in doc.epochs if e.preferred), None)
        sealable_map = dict(result.epoch_sealable)
        outcome = (
            "ok" if all(sealable_map.values()) else "seal_window_expired"
        )
        reports.append(
            InstanceReport(
                ip=ip,
                outcome=outcome,
                image_digest=result.claims.image_digest,
                zone=result.claims.zone,
                instance_id=result.claims.instance_id,
                custody_list_issued_at=doc.custody_list.issued_at,
                epochs=tuple(e.epoch_id for e in doc.epochs),
                preferred_epoch=preferred,
                epoch_sealable=sealable_map,
                pending=tuple(e.epoch_id for e in doc.pending),
                open_only=tuple(e.epoch_id for e in doc.open_only),
            )
        )

    verified_outcomes = ("ok", "seal_window_expired")
    answering = [r for r in reports if r.outcome in verified_outcomes]
    if answering:
        common_set = set(answering[0].held_epochs)
        union_set = set(answering[0].held_epochs)
        for item in answering[1:]:
            held = item.held_epochs
            common_set &= held
            union_set |= held
        common_epochs = tuple(sorted(common_set))
        missing_epochs: dict[str, tuple[str, ...]] = {}
        for epoch_id in sorted(union_set - common_set):
            missing_ips = tuple(
                item.ip for item in answering if epoch_id not in item.held_epochs
            )
            if missing_ips:
                missing_epochs[epoch_id] = missing_ips
        epochs_match = len(missing_epochs) == 0
    else:
        common_epochs = ()
        missing_epochs = {}
        epochs_match = False

    all_ok = bool(reports) and all(r.outcome == "ok" for r in reports)
    return MonitorReport(
        host=host,
        custody_list_issued_at=parsed_list.issued_at,
        custody_list_sha256=parsed_list.sha256_hex,
        instances=tuple(reports),
        common_epochs=common_epochs,
        missing_epochs=missing_epochs,
        all_ok=all_ok,
        epochs_match=epochs_match,
    )


def _format_epoch_list(
    epochs: tuple[str, ...], *, preferred: str | None = None
) -> str:
    if not epochs:
        return "-"
    parts = [
        f"{eid[:8]}*" if (preferred is not None and eid == preferred) else eid[:8]
        for eid in epochs
    ]
    return ",".join(parts)


def _format_sealable_list(
    epochs: tuple[str, ...], epoch_sealable: dict[str, bool]
) -> str:
    if not epochs:
        return "-"
    parts = [
        f"{eid[:8]}:{'true' if epoch_sealable.get(eid, False) else 'false'}"
        for eid in epochs
    ]
    return ",".join(parts)


def _escape_inline_char(ch: str) -> str:
    if ch == "\\":
        return "\\\\"
    code = ord(ch)
    if ch == " " or ch == "=" or code < 0x20 or code >= 0x7F:
        if code <= 0xFF:
            return f"\\x{code:02x}"
        if code <= 0xFFFF:
            return f"\\u{code:04x}"
        return f"\\U{code:08x}"
    return ch


def _safe_inline_token(value: str | None) -> str:
    if not value:
        return "-"
    return "".join(_escape_inline_char(ch) for ch in value)


def format_monitor_text(report: MonitorReport) -> str:
    lines: list[str] = []
    verified_outcomes = ("ok", "seal_window_expired")
    for item in report.instances:
        ip_text = _safe_inline_token(item.ip)
        outcome_text = _safe_inline_token(item.outcome)
        if item.outcome in verified_outcomes:
            lines.append(
                f"{ip_text} {outcome_text}"
                f" digest={_safe_inline_token(item.image_digest)}"
                f" zone={_safe_inline_token(item.zone)}"
                f" instance={_safe_inline_token(item.instance_id)}"
                f" list_issued_at={item.custody_list_issued_at}"
                f" epochs={_format_epoch_list(item.epochs, preferred=item.preferred_epoch)}"
                f" epoch_sealable={_format_sealable_list(item.epochs, item.epoch_sealable)}"
                f" pending={_format_epoch_list(item.pending)}"
                f" open_only={_format_epoch_list(item.open_only)}"
            )
        else:
            status = "".join(
                f" {name}={value}"
                for name in CUSTODY_HEADERS.values()
                if (value := getattr(item, name))
            )
            lines.append(f"{ip_text} {outcome_text}{status}")

    answering_count = sum(
        1 for item in report.instances if item.outcome in verified_outcomes
    )
    common_str = (
        ",".join(eid[:8] for eid in report.common_epochs)
        if report.common_epochs
        else "none"
    )
    if report.missing_epochs:
        missing_str = "; ".join(
            f"{eid[:8]}:{','.join(_safe_inline_token(ip) for ip in ips)}"
            for eid, ips in report.missing_epochs.items()
        )
    else:
        missing_str = "none"
    lines.append(
        f"summary: answering={answering_count}/{len(report.instances)}"
        f" common_epochs={common_str}"
        f" missing={missing_str}"
    )
    return "\n".join(lines)


def format_monitor_json(report: MonitorReport) -> str:
    payload = {
        "host": report.host,
        "custody_list_issued_at": report.custody_list_issued_at,
        "custody_list_sha256": report.custody_list_sha256,
        "instances": [
            {
                "ip": item.ip,
                "outcome": item.outcome,
                **{
                    name: value for name in CUSTODY_HEADERS.values()
                    if (value := getattr(item, name))
                },
                "image_digest": item.image_digest,
                "zone": item.zone,
                "instance_id": item.instance_id,
                "custody_list_issued_at": item.custody_list_issued_at,
                "epochs": list(item.epochs),
                "epochs_short": [eid[:8] for eid in item.epochs],
                "preferred_epoch": item.preferred_epoch,
                "epoch_sealable": dict(item.epoch_sealable),
                "epoch_sealable_short": {
                    eid[:8]: sealable for eid, sealable in item.epoch_sealable.items()
                },
                "pending": list(item.pending),
                "pending_short": [eid[:8] for eid in item.pending],
                "open_only": list(item.open_only),
                "open_only_short": [eid[:8] for eid in item.open_only],
            }
            for item in report.instances
        ],
        "summary": {
            "total": len(report.instances),
            "ok": sum(1 for item in report.instances if item.outcome == "ok"),
            "all_ok": report.all_ok,
            "epochs_match": report.epochs_match,
            "common_epochs": list(report.common_epochs),
            "common_epochs_short": [eid[:8] for eid in report.common_epochs],
            "missing_epochs": {
                eid: list(ips) for eid, ips in report.missing_epochs.items()
            },
            "missing_epochs_short": {
                eid[:8]: list(ips) for eid, ips in report.missing_epochs.items()
            },
        },
    }
    return json.dumps(payload, indent=2)


# Possession answers use the same token and custody-list policy as the monitor.
MAX_PROOF_BYTES = 1024 * 1024
MAX_PROOFS = 256
XWING_PUBLIC_BYTES = 1216
# Allow one minute of clock difference, matching the peer-token clock policy.
# Request duration is accounted for separately; key fetches and signature work
# must not widen the accepted answer-time interval.
MAX_PROOF_CLOCK_SKEW_SECONDS = 60


def _canonical_fields(label: str, *fields: bytes) -> bytes:
    return label.encode("ascii") + b"\x00" + b"".join(
        struct.pack(">I", len(value)) + value for value in fields
    )


def _proof_shape(value: Any, fields: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise CheckError("invalid_proof_shape")
    return value


def _proof_hex(value: Any, pattern: re.Pattern[str]) -> bytes:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise CheckError("invalid_proof_hex")
    return bytes.fromhex(value)


def _proof_b64(value: Any, size: int) -> bytes:
    raw = _decode_standard_b64(value, field="proof", reason="invalid_proof_base64")
    if len(raw) != size:
        raise CheckError("invalid_proof_key_or_signature_size")
    return raw


def _verify_ed25519(public: bytes, signature: bytes, message: bytes, reason: str) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (ValueError, InvalidSignature) as exc:
        raise CheckError(reason) from exc


def check_possession(
    answer: bytes,
    *,
    nonce: str,
    documents: list[Result],
    custody_list: bytes,
    custody_list_integrated_time: int,
    keys: KeySource,
    clock: Callable[[], int] = _default_wall_clock,
    policy: Policy = PRODUCTION_POLICY,
    request_interval: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Verify Appendix A against already verified sealing-key Results.

    As with check_envelope, the caller must verify the list signature first.
    No unverified document or public key is accepted by the command.
    request_interval contains clock readings just before and after the request.
    Without it, the entry clock reading is used for both bounds. The signed
    time must be within that interval plus 60 seconds on either side, even for
    an empty answer. The token's validity window also contains the signed time.
    """
    mono_clock = _NondecreasingClock(clock)
    received_at = mono_clock()
    request_start, request_end = (received_at, received_at) if request_interval is None else request_interval
    request_start = _require_safe_int(request_start, field="request_start", reason="invalid_proof_interval")
    request_end = _require_safe_int(request_end, field="request_end", reason="invalid_proof_interval")
    if not request_start <= request_end <= received_at:
        raise CheckError("invalid_proof_interval")
    expected_nonce = _proof_hex(nonce, _HEX64_RE)
    obj = _loads_strict_object(answer, max_bytes=MAX_PROOF_BYTES,
                              too_large_reason="proof_too_large")
    _proof_shape(obj, {"v", "nonce", "time", "draining", "card", "proofs", "sig"})
    version = _require_safe_int(obj["v"], field="v", reason="invalid_proof_version")
    if version != 1:
        raise CheckError("invalid_proof_version")
    raw_nonce = _proof_hex(obj["nonce"], _HEX64_RE)
    if raw_nonce != expected_nonce:
        raise CheckError("proof_nonce_mismatch")
    at = _require_safe_int(obj["time"], field="time", reason="invalid_proof_time")
    draining = _require_safe_int(obj["draining"], field="draining", reason="invalid_draining")
    if draining not in (0, 1):
        raise CheckError("invalid_draining")
    card = _proof_shape(obj["card"], {"boot_id", "sign_pub", "kem_pub", "token"})
    boot = _proof_hex(card["boot_id"], _HEX32_RE)
    sign_pub = _proof_b64(card["sign_pub"], 32)
    kem_pub = _proof_b64(card["kem_pub"], XWING_PUBLIC_BYTES)
    # ML-KEM's encoded coefficients must be reduced modulo q.
    for offset in range(0, 1184 - 32, 3):
        a, b, c = kem_pub[offset:offset + 3]
        if (a | ((b & 15) << 8)) >= 3329 or ((b >> 4) | (c << 4)) >= 3329:
            raise CheckError("invalid_proof_kem_key")
    signature = _proof_b64(obj["sig"], 64)
    entries = obj["proofs"]
    if not isinstance(entries, list) or len(entries) > MAX_PROOFS:
        raise CheckError("invalid_proof_count")
    proofs: list[tuple[str, bytes, bytes]] = []
    previous = ""
    for entry in entries:
        _proof_shape(entry, {"epoch_id", "sig"})
        epoch = _proof_hex(entry["epoch_id"], _HEX32_RE)
        if entry["epoch_id"] <= previous:
            raise CheckError("proof_order")
        previous = entry["epoch_id"]
        proofs.append((previous, epoch, _proof_b64(entry["sig"], 64)))

    claims = verify_token(card["token"], audience=PEER_AUDIENCE, keys=keys,
                          clock=mono_clock, policy=policy)
    binding = hashlib.sha256(_canonical_fields(
        "trustedrouter-sealed-v1/peer-card", boot, sign_pub, kem_pub
    )).digest()
    if not hmac.compare_digest(binding, claims.nonce):
        raise CheckError("card_binding_mismatch")
    parsed_list = parse_custody_list(custody_list)
    integrated = _require_safe_int(custody_list_integrated_time,
                                  field="integrated_time", reason="invalid_integrated_time")
    now = mono_clock()
    if now >= parsed_list.expires_at:
        raise CheckError("custody_list_expired")
    if parsed_list.issued_at > now + MAX_CUSTODY_LIST_SKEW_SECONDS:
        raise CheckError("custody_list_future_clock")
    if parsed_list.issued_at > integrated + MAX_CUSTODY_LIST_SKEW_SECONDS:
        raise CheckError("custody_list_future_log_time")
    if not parsed_list.contains(claims.image_digest):
        raise CheckError("image_digest_not_in_custody_list")

    at_bytes = struct.pack(">Q", at)
    signed = _canonical_fields("trustedrouter-sealed-v1/possession-answer",
                               raw_nonce, boot, at_bytes, struct.pack(">Q", draining))
    signed += struct.pack(">I", len(proofs))
    signed += b"".join(struct.pack(">I", 80) + epoch + sig for _, epoch, sig in proofs)
    _verify_ed25519(sign_pub, signature, signed, "proof_identity_signature")

    if at < request_start - MAX_PROOF_CLOCK_SKEW_SECONDS:
        raise CheckError("proof_time_stale")
    if at > request_end + MAX_PROOF_CLOCK_SKEW_SECONDS:
        raise CheckError("proof_time_future")
    if at < claims.iat or (claims.nbf is not None and at < claims.nbf) or at >= claims.exp:
        raise CheckError("proof_token_time")
    _check_token_times(exp=claims.exp, iat=claims.iat, nbf=claims.nbf, now=at)

    known: dict[str, tuple[bytes, int]] = {}
    for result in documents:
        for epoch in (*result.document.epochs, *result.document.pending, *result.document.open_only):
            value = (epoch.possession_key.public_key, epoch.open_not_after)
            if epoch.epoch_id in known and known[epoch.epoch_id] != value:
                raise CheckError("proof_epoch_conflict")
            known[epoch.epoch_id] = value
    for epoch_id, epoch_raw, sig in proofs:
        if epoch_id not in known:
            raise CheckError("proof_epoch_unknown")
        public, expires = known[epoch_id]
        if max(now, at) >= expires:
            raise CheckError("proof_epoch_expired")
        message = _canonical_fields("trustedrouter-sealed-v1/possession",
                                    raw_nonce, boot, epoch_raw, at_bytes)
        _verify_ed25519(public, sig, message, "proof_epoch_signature")
    # Recheck token, list and epoch freshness after signature work.
    now = mono_clock()
    _check_token_times(exp=claims.exp, iat=claims.iat, nbf=claims.nbf, now=now)
    if now >= parsed_list.expires_at:
        raise CheckError("custody_list_expired")
    if any(now >= known[e][1] for e, _, _ in proofs):
        raise CheckError("proof_epoch_expired")
    return {"instance_id": claims.instance_id, "zone": claims.zone,
            "image_digest": claims.image_digest, "draining": draining,
            "epochs": [e for e, _, _ in proofs]}


def _proof_response(response: FetchResponse) -> bytes:
    if response.status == 200:
        return response.body
    if response.status == 503:
        raise CheckError("unavailable")
    if response.status == 404:
        raise CheckError("absent")
    if 300 <= response.status < 400:
        raise CheckError("redirect_refused")
    raise CheckError(f"http_{response.status}")


def _proof_command(args: argparse.Namespace, list_bytes: bytes, integrated: int,
                   keys: KeySource, fetcher: Any, proof_fetcher: Any,
                   clock: Callable[[], int], policy: Policy) -> int:
    nonce = args.nonce if args.nonce is not None else secrets.token_bytes(32).hex()
    if _HEX64_RE.fullmatch(nonce) is None:
        print("error: invalid_nonce", file=sys.stderr)
        return 1
    fetch_doc = fetcher if fetcher is not None else fetch_sealing_key
    fetch_proof = proof_fetcher if proof_fetcher is not None else fetch_possession
    mono_clock = _NondecreasingClock(clock)
    def verify_doc(raw: bytes) -> Result:
        return check_envelope(raw, custody_list=list_bytes,
                              custody_list_integrated_time=integrated, keys=keys,
                              clock=mono_clock, policy=policy)
    saved: list[Result] = []
    try:
        for path in args.sealing_key:
            saved.append(verify_doc(_read_bounded_file(
                path, max_bytes=MAX_ENVELOPE_BYTES, too_large_reason="envelope_too_large")))
    except (CheckError, OSError):
        print("error: invalid_sealing_key_file", file=sys.stderr)
        return 1
    documents = list(saved)
    current_documents: dict[str, Result] = {}
    if not saved:
        for ip in args.ips:
            try:
                current = verify_doc(_proof_response(fetch_doc(ip, args.host)))
            except (CheckError, OSError, http.client.HTTPException, TimeoutError, ValueError):
                # An empty possession answer needs no epoch public keys.
                # Other instances may publish keys this one has just received.
                continue
            current_documents[ip] = current
            documents.append(current)
    reports = []
    for ip in args.ips:
        report: dict[str, Any] = {"ip": ip, "outcome": "ok", "instance_id": None,
                                  "zone": None, "draining": None, "epochs": []}
        response = None
        try:
            current = current_documents.get(ip)
            request_start = mono_clock()
            response = fetch_proof(ip, args.host, nonce)
            request_end = mono_clock()
            result = check_possession(_proof_response(response), nonce=nonce,
                                      documents=documents, custody_list=list_bytes,
                                      custody_list_integrated_time=integrated, keys=keys,
                                      clock=mono_clock, policy=policy,
                                      request_interval=(request_start, request_end))
            if current is not None and (result["instance_id"], result["zone"], result["image_digest"]) != (
                    current.claims.instance_id, current.claims.zone, current.claims.image_digest):
                raise CheckError("proof_vm_mismatch")
            report.update(result)
        except ssl.SSLCertVerificationError:
            report["outcome"] = "tls_verification_failed"
        except CheckError as exc:
            report["outcome"] = exc.reason
        except (OSError, http.client.HTTPException, TimeoutError, ValueError):
            report["outcome"] = "unavailable"
        if response is not None and response.status == 503:
            report.update(custody_status_headers(response.headers))
        reports.append(report)
    all_ok = bool(reports) and all(r["outcome"] == "ok" for r in reports)
    if args.as_json:
        print(json.dumps({"host": args.host, "nonce": nonce, "instances": reports,
                          "summary": {"all_ok": all_ok}}, sort_keys=True))
    else:
        for r in reports:
            print(f"{_safe_inline_token(r['ip'])} {_safe_inline_token(r['outcome'])} "
                  f"instance={_safe_inline_token(r['instance_id'])} "
                  f"zone={_safe_inline_token(r['zone'])} draining={r['draining']} "
                  f"epochs={','.join(r['epochs']) or '-'}" + "".join(
                      f" {name}={_safe_inline_token(r[name])}"
                      for name in ("custody_state", "custody_error") if name in r))
    return 1 if args.strict and not all_ok else 0


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify and monitor GET /sealing-key across gateway instances."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("monitor", "proof"):
        mon = sub.add_parser(command, help="Query and verify instance custody answers.")
        mon.add_argument(
            "--host",
            required=True,
            help="TLS server name and HTTP Host header (e.g. api.trustedrouter.com).",
        )
        mon.add_argument(
            "--ip",
            action="append",
            required=True,
            dest="ips",
            help="Instance IP address to query (repeat for multiple instances).",
        )
        mon.add_argument(
            "--custody-list",
            type=Path,
            required=True,
            help="Path to the custody list JSON file.",
        )
        mon.add_argument(
            "--custody-bundle",
            type=Path,
            required=True,
            help=(
                "Path to the Sigstore bundle for the custody list "
                f"(must verify under {CUSTODY_LIST_SIGNER_IDENTITY} "
                f"with issuer {CUSTODY_LIST_SIGNER_ISSUER})."
            ),
        )
        mon.add_argument(
            "--json",
            action="store_true",
            dest="as_json",
            help="Print one JSON object instead of human-readable lines.",
        )
        mon.add_argument(
            "--strict",
            action="store_true",
            help=("Exit 1 if any possession answer fails." if command == "proof" else
                  "Exit 1 if any instance did not verify or instances disagree on epochs."),
        )
        if command == "proof":
            mon.add_argument("--nonce", help="64 lowercase hex digits; random when omitted.")
            mon.add_argument("--sealing-key", type=Path, action="append", default=[],
                             help="Saved sealing-key envelope (repeat); verified before use.")
    return parser


def main(
    argv: list[str] | None = None,
    *,
    verify_list_fn: Callable[[Path, Path], tuple[bytes, int]] = verify_custody_list_files,
    keys: KeySource | None = None,
    fetcher: Callable[[str, str], FetchResponse] | None = None,
    clock: Callable[[], int] = _default_wall_clock,
    policy: Policy = PRODUCTION_POLICY,
    proof_fetcher: Callable[[str, str, str], FetchResponse] | None = None,
) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    try:
        list_bytes, integrated_time = verify_list_fn(
            args.custody_list, args.custody_bundle
        )
    except CheckError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    key_source = keys if keys is not None else GoogleKeys(policy.issuer)
    if args.command == "proof":
        return _proof_command(args, list_bytes, integrated_time, key_source,
                              fetcher, proof_fetcher, clock, policy)
    try:
        report = monitor_instances(
            host=args.host,
            ips=args.ips,
            custody_list=list_bytes,
            custody_list_integrated_time=integrated_time,
            keys=key_source,
            clock=clock,
            policy=policy,
            fetcher=fetcher,
        )
    except CheckError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(format_monitor_json(report))
    else:
        print(format_monitor_text(report))

    if args.strict and (not report.all_ok or not report.epochs_match):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
