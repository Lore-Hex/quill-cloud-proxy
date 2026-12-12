"""Private, offline shadow archive index v1. No stage decision.

Sign only commitment(index). Keep the index, salt, bundle and files private.
An index is a kind byte (S scan, X refused scan, R run closure), 32 random
bytes, then canonical ASCII JSON. Rebuild every byte from independent pins
and evidence instead of decoding any policy from the signed document.
The previous link covers both the private index and its exact bundle.

The adapter must pin the namespace, full ordered workflow roster from
genesis (including interrupted or refused attempts), and current signed tip
independently. A missing signed record is a gap. Retain incomplete evidence
even when signing fails. Every role needs a nonempty framed file, including
an explicit record of absence or refusal where applicable. Retain competing
records, partial bytes, original first receipts and gaps. Never fabricate an
empty successful scan from a missing file.

This module checks byte coverage only. Independently authenticate source
completeness, record identities, reservations and timing through final
acknowledgement, replay verification, reconcile the ledger and evaluate
the stage rules on those exact immutable generations. Never give the
reducer a VerifiedArchive on the strength of this check alone.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from secrets import token_bytes

from tools import shadow_signature

_DOMAIN = b"TrustedRouter shadow index v1\x00"
_LINK = b"TrustedRouter shadow link v1\x00"
_HOUR = 3600 * 10**9
_MAX_SCANS = 16384
_MAX_PARTS = 32768
_MAX_INDEX = 8 * 1024 * 1024
_MAX_BUNDLE = 128 * 1024
CHUNK_BYTES = 4 * 1024 * 1024

SCAN_ROLES = (
    "opening", "inventory-pages", "object-pages", "prior-checkpoints",
    "reservations", "readings", "raw-snapshots", "first-receipts",
    "clock-proofs", "verification-policy", "issuer-material", "checks",
    "conflicts", "refusals", "summary", "durable-acks",
)
RUN_ROLES = (
    "C1", "C2", "C3", "P1", "L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9",
    "manifest", "boundaries", "release", "production-shadow", "image-launch",
    "step-two-tests", "store-acceptance", "reporting-access", "archive-access",
    "retention-locks", "owner-holds", "signing-policy", "collector-sources",
    "source-config", "source-retention", "lifecycle-events", "delivery-checkpoints",
    "process-restarts", "inventory-reconciliation", "vm-intervals", "boot-intervals",
    "custody-inventory", "clock-evidence", "reservation-history", "scan-completeness",
    "closures", "witnesses", "rehearsals", "harness", "schedule", "job-ledger",
    "attempts", "measurements", "store-receipts", "stub-ledger", "routing",
    "billing-reconciliation", "stop", "forced-cases", "orderly-recovery",
    "cleanup", "residuals", "control-plane", "costs", "decision",
)


class Refused(ValueError):
    """Fixed reason only. Do not expose records or adapter errors."""


class _Private:
    def __repr__(self):
        return f"{type(self).__name__}(<restricted>)"


@dataclass(frozen=True, repr=False)
class Scope(_Private):
    """Independent pins. Archive policy hash, unique run nonce and UTC ns."""
    archive: bytes
    run: bytes
    project: int
    digest: str
    release: str
    start: int
    end: int


@dataclass(frozen=True, repr=False)
class Chunk(_Private):
    """Archive identity is scope, index position, role and zero-based part."""
    role: str
    part: int
    generation: int
    body: bytes


@dataclass(frozen=True, repr=False)
class Signed(_Private):
    index: bytes
    bundle: bytes
    chunks: Iterable[Chunk]  # Consume once, hashing one immutable part at a time.


@dataclass(frozen=True, repr=False)
class Reference(_Private):
    link: bytes
    refused: bool


def _require(ok):
    if not ok:
        raise Refused("archive_index")


def _hash(value):
    return type(value) is bytes and len(value) == 32 and any(value)


def _positive(value):
    return type(value) is int and 0 < value < 1 << 64


def _scope(scope):
    _require(type(scope) is Scope and _hash(scope.archive) and _hash(scope.run))
    _require(_positive(scope.project) and _positive(scope.start) and _positive(scope.end))
    _require(scope.start < scope.end and scope.start % _HOUR == scope.end % _HOUR == 0)
    _require(type(scope.digest) is str and re.fullmatch("sha256:[0-9a-f]{64}", scope.digest))
    _require(type(scope.release) is str and re.fullmatch("[0-9a-f]{40}", scope.release))
    return dict(archive=scope.archive.hex(), run=scope.run.hex(), project=scope.project,
                digest=scope.digest, release=scope.release, start=scope.start, end=scope.end)


def _files(chunks, roles):
    rows = []
    role = -1
    for chunk in chunks:
        _require(len(rows) < _MAX_PARTS and type(chunk) is Chunk)
        _require(type(chunk.part) is int and _positive(chunk.generation))
        _require(type(chunk.body) is bytes and 0 < len(chunk.body) <= CHUNK_BYTES)
        if chunk.part == 0:
            role += 1
        else:
            _require(rows and chunk.part == rows[-1][1] + 1 and rows[-1][3] == CHUNK_BYTES)
        _require(role < len(roles) and type(chunk.role) is str and chunk.role == roles[role])
        rows.append([chunk.role, chunk.part, chunk.generation, len(chunk.body), sha256(chunk.body).hexdigest()])
    _require(role + 1 == len(roles))
    return rows


def _render(scope, expected, prior, kind, salt, chunks):
    _require(_hash(salt))
    _require(0 < len(prior) <= _MAX_SCANS if kind == b"R" else len(prior) < _MAX_SCANS)
    identity = dict(source=expected.source, run=expected.run, attempt=expected.attempt,
                    event=expected.event, repository_id=expected.repository_id,
                    owner_id=expected.owner_id, root_hash=expected.root_hash.hex())
    document = dict(schema=1, scope=_scope(scope), workflow=identity, position=len(prior) + 1,
                    previous=prior[-1].link.hex() if prior else None,
                    files=_files(chunks, RUN_ROLES if kind == b"R" else SCAN_ROLES))
    if kind == b"R":
        document["scans"] = [[ref.link.hex(), ref.refused] for ref in prior]
    index = kind + salt + json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
    _require(len(index) <= _MAX_INDEX)
    return index


def prepare(scope: Scope, expected: shadow_signature.Expected, prior: tuple[Reference, ...],
            chunks: Iterable[Chunk], *, kind: str) -> bytes:
    """Build private bytes for signing. Use the verified prefix as prior."""
    try:
        _require(shadow_signature.validate(expected) is None)
        _require(type(kind) is str and kind in ("scan", "refused", "run"))
        _require(type(prior) is tuple and len(prior) <= _MAX_SCANS)
        for ref in prior:
            _require(type(ref) is Reference and _hash(ref.link) and type(ref.refused) is bool)
        _require(len({ref.link for ref in prior}) == len(prior))
        tag = {"scan": b"S", "refused": b"X", "run": b"R"}[kind]
        return _render(scope, expected, prior, tag, token_bytes(32), chunks)
    except Exception:
        pass
    raise Refused("archive_index")


def commitment(index: bytes) -> bytes:
    """The only message for the collector signature."""
    _require(type(index) is bytes and 33 < len(index) <= _MAX_INDEX and index[:1] in (b"S", b"X", b"R"))
    return _DOMAIN + sha256(index).digest()


def link(index: bytes, bundle: bytes) -> bytes:
    """Hash an envelope for append-only storage. Does not authenticate it."""
    _require(type(bundle) is bytes and 0 < len(bundle) <= _MAX_BUNDLE)
    return sha256(_LINK + commitment(index) + sha256(bundle).digest()).digest()


def _review(scope, roster, records, tip, closing):
    try:
        _require(_hash(tip) and type(roster) is tuple)
        scans = len(roster) - 1 if closing else len(roster)
        _require(0 < scans <= _MAX_SCANS)
        stream = iter(records)
        identities = set()
        salts = set()
        prior = []
        for number, expected in enumerate(roster, 1):
            _require(shadow_signature.validate(expected) is None)
            _require((expected.repository_id, expected.owner_id) == (roster[0].repository_id, roster[0].owner_id))
            identity = (expected.run, expected.attempt)
            _require(identity not in identities)
            identities.add(identity)
            signed = next(stream)
            _require(type(signed) is Signed)
            index, bundle, chunks = signed.index, signed.bundle, signed.chunks
            current = link(index, bundle)
            tag, salt = index[:1], index[1:33]
            final = closing and number == len(roster)
            _require((tag == b"R") == final and salt not in salts)
            salts.add(salt)
            _require(shadow_signature.verify(commitment(index), bundle, expected) is None)
            _require(_render(scope, expected, prior, tag, salt, chunks) == index)
            if not final:
                prior.append(Reference(current, tag == b"X"))
        end = object()
        _require(next(stream, end) is end and current == tip)
        return tuple(prior)
    except Exception:
        pass
    raise Refused("archive_index")


def review_scans(scope: Scope, roster: tuple[shadow_signature.Expected, ...],
                 records: Iterable[Signed], tip: bytes) -> tuple[Reference, ...]:
    """Verify a full scan prefix. Preserve refused references for closure."""
    return _review(scope, roster, records, tip, False)


def review_run(scope: Scope, roster: tuple[shadow_signature.Expected, ...],
               records: Iterable[Signed], tip: bytes) -> None:
    """Include the closing workflow last. A marked refusal bars further use."""
    prior = _review(scope, roster, records, tip, True)
    if any(ref.refused for ref in prior):
        raise Refused("scan_refused")
