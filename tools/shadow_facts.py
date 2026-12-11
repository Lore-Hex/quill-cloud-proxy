#!/usr/bin/env python3
"""Shadow fact snapshots of sealed batches: a second implementation.

docs/design/sealed-batches.md, "What shadow reports" and Appendix B, "Shadow
fact snapshot", define a signed sample of one boot's 26 exported facts. The
gateway writes snapshots (enclave-go/internal/custody/shadowfacts.go). This
module reads and checks them without the gateway's code, from the design
alone: the signature input, the strict reader and the signature check, the
objects' names, the rules for a sample's minute and a collector's bounds. It
is the reader the shadow fact collector uses.

enclave-go/internal/custody/testdata/shadow_facts_vectors.json holds fixed
vectors that both implementations reproduce byte for byte
(tools/test_shadow_facts.py).

Everything but signing and the signature check uses the standard library
only. Those two use `cryptography`, imported where it is needed.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import struct
from typing import Callable, Optional, Tuple

LABEL = b"trustedrouter-sealed-v1/shadow-facts"
PEER_CARD_LABEL = b"trustedrouter-sealed-v1/peer-card"
VERSION = 1

MAX_SNAPSHOT_BYTES = 96 * 1024
MAX_TOKEN_BYTES = 64 * 1024
MAX_INTEGER = 1 << 53

# The facts word: bits 0-11 seen and 12-23 ok for the cells in this order,
# 24 disqualified, 25 closed, 26-31 reserved.
OPERATIONS = ("create", "read", "claim", "rewrite", "finishing", "recovery")
KINDS = ("managed", "pool")
CELLS = len(OPERATIONS) * len(KINDS)
SEEN_BITS = (1 << CELLS) - 1
OK_BITS = SEEN_BITS << CELLS
DISQUALIFIED = 1 << (2 * CELLS)
CLOSED = 1 << (2 * CELLS + 1)
RESERVED_BITS = 0xFFFFFFFF & ~((1 << (2 * CELLS + 2)) - 1)

OBJECT_PREFIX = "trustedrouter-custody/v1/shadow/"
HOUR_MINUTES = 60
CLOCK_BOUND_SECONDS = 5 * 60
FRESH_BEHIND_SECONDS = 66 * 60
FRESH_AHEAD_SECONDS = 5 * 60
NANOS = 10**9

BOOT_ID_BYTES = 16
SIGN_PUB_BYTES = 32
SIGNATURE_BYTES = 64
# X-Wing: an ML-KEM-768 encapsulation key (three polynomials of 384 bytes and
# a 32-byte seed) and an X25519 public key.
XWING_PUBLIC_KEY_BYTES = 1216
MLKEM768_POLYNOMIALS_BYTES = 3 * 384
MLKEM_Q = 3329

_HEX = frozenset(b"0123456789abcdef")
_COMPACT_ALPHABET = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.")


class SnapshotError(ValueError):
    """A refusal. stage is "size", "parse", "verify" or "name"; reason is a
    fixed code. Nothing read from a snapshot is ever part of either."""

    def __init__(self, stage: str, reason: str) -> None:
        super().__init__(stage + ": " + reason)
        self.stage = stage
        self.reason = reason


@dataclass(frozen=True)
class Snapshot:
    """A snapshot that was read. Its token has not been verified."""

    sample_minute: int
    facts: int
    boot_id: bytes
    sign_pub: bytes
    kem_pub: bytes
    token: bytes
    signature: bytes
    binding: bytes

    @property
    def closed(self) -> bool:
        return bool(self.facts & CLOSED)


def _integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def facts_valid(facts: int) -> bool:
    """No reserved bit is set, and no ok bit without its seen bit."""
    if not _integer(facts) or not 0 <= facts <= 0xFFFFFFFF:
        return False
    ok_without_seen = ((facts & OK_BITS) >> CELLS) & ~facts
    return facts & RESERVED_BITS == 0 and ok_without_seen == 0


def minute_valid(minute: int) -> bool:
    """A sample minute is an integer from 0 to 2^53."""
    return _integer(minute) and 0 <= minute <= MAX_INTEGER


def token_valid(token: bytes) -> bool:
    """A token is 1 to 64 KiB of the base64url alphabet and dots."""
    return 0 < len(token) <= MAX_TOKEN_BYTES and all(c in _COMPACT_ALPHABET for c in token)


def xwing_public_key_valid(key: bytes) -> bool:
    """An X-Wing public key: 1216 bytes whose ML-KEM-768 part encodes every
    coefficient below q (FIPS 203, the modulus check). The seed and the X25519
    key may be any bytes."""
    if len(key) != XWING_PUBLIC_KEY_BYTES:
        return False
    for i in range(0, MLKEM768_POLYNOMIALS_BYTES, 3):
        word = key[i] | key[i + 1] << 8 | key[i + 2] << 16
        if word & 0xFFF >= MLKEM_Q or word >> 12 >= MLKEM_Q:
            return False
    return True


def _field(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _u64(value: int) -> bytes:
    if not _integer(value) or not 0 <= value < 1 << 64:
        raise ValueError("u64")
    return _field(struct.pack(">Q", value))


def card_binding(boot_id: bytes, sign_pub: bytes, kem_pub: bytes) -> bytes:
    """The SHA-256 of the canonical peer card (Appendix A)."""
    canonical = PEER_CARD_LABEL + b"\x00" + _field(boot_id) + _field(sign_pub) + _field(kem_pub)
    return hashlib.sha256(canonical).digest()


def signature_input(binding: bytes, token: bytes, sample_minute: int, facts: int) -> bytes:
    """What the identity key signs, as is: v u64 (1), the card binding as a
    hash, the SHA-256 of the exact token text as a hash, sample_minute u64,
    the facts as 4 raw bytes, big-endian."""
    if len(binding) != 32 or not 0 <= facts <= 0xFFFFFFFF:
        raise ValueError("signature input")
    return (LABEL + b"\x00" + _u64(VERSION) + _field(binding)
            + _field(hashlib.sha256(token).digest()) + _u64(sample_minute)
            + _field(struct.pack(">I", facts)))


def encode_snapshot(sample_minute: int, facts: int, boot_id: bytes, sign_pub: bytes,
                    kem_pub: bytes, token: bytes, signature: bytes) -> bytes:
    """The one spelling of a snapshot with these values. Nothing is checked."""
    return b"".join((
        b'{"v":1,"sample_minute":', str(sample_minute).encode("ascii"),
        b',"facts":"', b"%08x" % facts,
        b'","card":{"boot_id":"', boot_id.hex().encode("ascii"),
        b'","sign_pub":"', base64.b64encode(sign_pub),
        b'","kem_pub":"', base64.b64encode(kem_pub),
        b'","token":"', token,
        b'"},"sig":"', base64.b64encode(signature),
        b'"}',
    ))


def build_snapshot(sign_seed: bytes, boot_id: bytes, kem_pub: bytes, token: bytes,
                   sample_minute: int, facts: int) -> bytes:
    """Sign a sample as the gateway does, with the Ed25519 key of sign_seed.
    It refuses what the gateway refuses to sign."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if len(boot_id) != BOOT_ID_BYTES or not xwing_public_key_valid(kem_pub):
        raise ValueError("card")
    if not facts_valid(facts):
        raise ValueError("facts")
    if not minute_valid(sample_minute):
        raise ValueError("sample minute")
    if not token_valid(token):
        raise ValueError("token")
    key = Ed25519PrivateKey.from_private_bytes(sign_seed)
    sign_pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    message = signature_input(card_binding(boot_id, sign_pub, kem_pub), token, sample_minute, facts)
    snapshot = encode_snapshot(sample_minute, facts, boot_id, sign_pub, kem_pub, token, key.sign(message))
    if len(snapshot) > MAX_SNAPSHOT_BYTES:
        raise ValueError("size")
    return snapshot


class _Reader:
    """Walks bytes against the one spelling, left to right."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = 0

    def literal(self, text: bytes) -> None:
        if not self.data.startswith(text, self.at):
            raise SnapshotError("parse", "spelling")
        self.at += len(text)

    def take(self, count: int) -> bytes:
        if self.at + count > len(self.data):
            raise SnapshotError("parse", "spelling")
        taken = self.data[self.at:self.at + count]
        self.at += count
        return taken

    def integer(self) -> int:
        start = self.at
        while self.at < len(self.data) and 0x30 <= self.data[self.at] <= 0x39:
            self.at += 1
        digits = self.data[start:self.at]
        if not digits or (len(digits) > 1 and digits[0] == 0x30):
            raise SnapshotError("parse", "number")
        if len(digits) > 16 or int(digits) > MAX_INTEGER:
            raise SnapshotError("parse", "sample_minute")
        return int(digits)

    def hex(self, size: int) -> bytes:
        text = self.take(2 * size)
        if not all(c in _HEX for c in text):
            raise SnapshotError("parse", "hex")
        return bytes.fromhex(text.decode("ascii"))

    def base64(self, size: int) -> bytes:
        text = self.take(4 * ((size + 2) // 3))
        try:
            decoded = base64.b64decode(text, validate=True)
        except ValueError:
            raise SnapshotError("parse", "base64") from None
        if len(decoded) != size or base64.b64encode(decoded) != text:
            raise SnapshotError("parse", "base64")
        return decoded

    def token(self) -> bytes:
        end = self.data.find(b'"', self.at)
        if end < 0:
            raise SnapshotError("parse", "spelling")
        token = self.data[self.at:end]
        if not token_valid(token):
            raise SnapshotError("parse", "token")
        self.at = end
        return token

    def end(self) -> None:
        if self.at != len(self.data):
            raise SnapshotError("parse", "trailing")


def parse_snapshot(data: bytes) -> Snapshot:
    """Read a snapshot without checking its signature: the size first, before
    a byte is looked at, then the one spelling, then every inner limit and
    value. Raises SnapshotError at stage "size" or "parse"."""
    data = bytes(data)
    if len(data) > MAX_SNAPSHOT_BYTES:
        raise SnapshotError("size", "too_large")
    reader = _Reader(data)
    reader.literal(b'{"v":1,"sample_minute":')
    sample_minute = reader.integer()
    reader.literal(b',"facts":"')
    facts = int.from_bytes(reader.hex(4), "big")
    reader.literal(b'","card":{"boot_id":"')
    boot_id = reader.hex(BOOT_ID_BYTES)
    reader.literal(b'","sign_pub":"')
    sign_pub = reader.base64(SIGN_PUB_BYTES)
    reader.literal(b'","kem_pub":"')
    kem_pub = reader.base64(XWING_PUBLIC_KEY_BYTES)
    reader.literal(b'","token":"')
    token = reader.token()
    reader.literal(b'"},"sig":"')
    signature = reader.base64(SIGNATURE_BYTES)
    reader.literal(b'"}')
    reader.end()
    if not facts_valid(facts):
        raise SnapshotError("parse", "facts")
    if not xwing_public_key_valid(kem_pub):
        raise SnapshotError("parse", "kem_pub")
    return Snapshot(sample_minute, facts, boot_id, sign_pub, kem_pub, token, signature,
                    card_binding(boot_id, sign_pub, kem_pub))


def verify_snapshot(data: bytes) -> Snapshot:
    """Read a snapshot and check that the card's identity key signed it.
    The token and its nonce are not verified here."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    snapshot = parse_snapshot(data)
    message = signature_input(snapshot.binding, snapshot.token, snapshot.sample_minute, snapshot.facts)
    try:
        Ed25519PublicKey.from_public_bytes(snapshot.sign_pub).verify(snapshot.signature, message)
    except (InvalidSignature, ValueError):
        raise SnapshotError("verify", "signature") from None
    return snapshot


def snapshot_name(boot_id: bytes, sample_minute: int, facts: int) -> Optional[str]:
    """The object name of a snapshot, or None when its fields have none:
    .../<boot id>/hour/<minute>.json for an open one on an hour mark,
    .../<boot id>/closed.json for the closed one."""
    if len(boot_id) != BOOT_ID_BYTES or not facts_valid(facts) or not minute_valid(sample_minute):
        return None
    prefix = OBJECT_PREFIX + boot_id.hex()
    if facts & CLOSED:
        return prefix + "/closed.json"
    if sample_minute % HOUR_MINUTES:
        return None
    return prefix + "/hour/" + str(sample_minute) + ".json"


def check_name(name: str, snapshot: Snapshot) -> None:
    """Refuse every name but the one made from the snapshot's signed boot id,
    minute and closed bit."""
    if snapshot_name(snapshot.boot_id, snapshot.sample_minute, snapshot.facts) != name:
        raise SnapshotError("name", "mismatch")


def minute_of(reading_nanos: int) -> Optional[int]:
    """floor(UTC Unix seconds / 60) of a clock reading in Unix nanoseconds;
    None before 1970 or past the range of a sample minute."""
    if reading_nanos < 0:
        return None
    minute = reading_nanos // (60 * NANOS)
    return minute if minute <= MAX_INTEGER else None


def hour_sample(now: Callable[[], int], mark: int, load: Callable[[], int]) -> Optional[int]:
    """The periodic sample of the hour mark whose first minute is mark: the
    clock is read, the facts loaded once, the clock read again, and both
    readings must be that minute. None when the tick is skipped, which a late
    tick always is, or when the facts are not a periodic sample's."""
    if not minute_valid(mark) or mark % HOUR_MINUTES:
        return None
    if minute_of(now()) != mark:
        return None
    facts = load()
    if minute_of(now()) != mark:
        return None
    if not facts_valid(facts) or facts & CLOSED:
        return None
    return facts


def closed_sample(now: Callable[[], int], load: Callable[[], int]) -> Optional[Tuple[int, int]]:
    """The closed sample: both clock readings around the one load must be the
    same minute, which is the sample's; the facts must have closed set."""
    before = minute_of(now())
    if before is None:
        return None
    facts = load()
    if minute_of(now()) != before:
        return None
    if not facts_valid(facts) or not facts & CLOSED:
        return None
    return before, facts


def sample_bounds(minute: int) -> Optional[Tuple[int, int]]:
    """Where a collector places a sample of this minute, in Unix seconds,
    both included: the minute's start less five minutes to the next minute's
    start plus five minutes."""
    if not minute_valid(minute):
        return None
    return minute * 60 - CLOCK_BOUND_SECONDS, (minute + 1) * 60 + CLOCK_BOUND_SECONDS


def snapshot_fresh(minute: int, receipt_nanos: int) -> bool:
    """Whether an open snapshot of this minute, first received at
    receipt_nanos (Unix nanoseconds), is fresh: the minute starts at most 66
    minutes before receipt and at most five minutes after it."""
    if not minute_valid(minute):
        return False
    start = minute * 60 * NANOS
    return (receipt_nanos - FRESH_BEHIND_SECONDS * NANOS
            <= start <= receipt_nanos + FRESH_AHEAD_SECONDS * NANOS)
