"""Offline binary transport for the restricted shadow archive index v1.

Use distinct, immutable, buffered sources at byte zero. Independently
authenticate the retained pins including the complete roster and current
tip. A reader must return exactly the requested bytes or EOF. A writer
must accept the entire block. Discard any partial output on failure.

Big endian, fixed widths in bytes. Both streams begin with their magic,
version 1 and mode S (scan prefix) or R (run including closure).

TRSP carries archive 32, run nonce 32, project 8, image digest 32, release 20,
start and end 8 each, roster count 2, ordered identities, tip 32.
Each identity carries source 20, run 8, attempt 8, event S or D, repository 8,
owner 8, root digest 32. Digests and commit ids are raw bytes.

TRSA carries record count 2, then one signed record per roster entry. Each has
a 4-byte length and exact private index, a 4-byte length and exact bundle,
then role pieces. Each piece starts with a 1-byte role number in v1 index
order (one-based), part 2, generation 8, length 4, then those bytes.
A zero role ends each record. Both streams must end exactly.

There is no acquisition, source completeness proof or qualification here.
Never extract a filename, policy or workflow expectation from a record.
"""

from __future__ import annotations

from collections.abc import Iterable, Sized
from functools import wraps
from struct import Struct
from typing import BinaryIO

from tools import shadow_index as index
from tools import shadow_signature as signature

_PINS = b"TRSP\x01"
_ARCHIVE = b"TRSA\x01"
_SCOPE = Struct(">32s32sQ32s20sQQH")
_IDENTITY = Struct(">20sQQcQQ32s")
_COUNT = Struct(">H")
_LENGTH = Struct(">I")
_PART = Struct(">HQI")
_BLOCK = 64 * 1024


class Refused(ValueError):
    """Only fixed reason codes may leave this boundary."""


def _require(ok):
    if not ok:
        raise Refused("archive_stream")


def _restricted(fn):
    @wraps(fn)
    def checked(*args, **kwargs):
        reason = "archive_stream"
        try:
            return fn(*args, **kwargs)
        except index.Refused as error:
            if len(error.args) == 1 and type(error.args[0]) is str and error.args[0] == "scan_refused":
                reason = "scan_refused"
        except Exception:
            pass
        raise Refused(reason)

    return checked


def _take(stream, n):
    data = stream.read(n)
    _require(type(data) is bytes and len(data) == n)
    return data


def _end(stream):
    tail = stream.read(1)
    _require(type(tail) is bytes and tail == b"")


def _body(stream, size, maximum):
    _require(0 < size <= maximum)
    return b"".join(_take(stream, min(_BLOCK, size - at)) for at in range(0, size, _BLOCK))


def _mode(kind, count):
    _require(type(kind) is str and kind in ("scans", "run"))
    _require(type(count) is int)
    scans = count - 1 if kind == "run" else count
    _require(1 <= scans <= index._MAX_SCANS)
    return b"R" if kind == "run" else b"S"


def _validate(scope, roster, tip):
    index._scope(scope)
    _require(index._hash(tip))
    seen = set()
    for expected in roster:
        _require(signature.validate(expected) is None)
        _require((expected.repository_id, expected.owner_id) == (roster[0].repository_id, roster[0].owner_id))
        identity = (expected.run, expected.attempt)
        _require(identity not in seen)
        seen.add(identity)


@_restricted
def encode_pins(scope: index.Scope, roster: tuple[signature.Expected, ...],
                tip: bytes, *, kind: str) -> bytes:
    """Encode independent pins for private retention. This does not authenticate them."""
    _require(type(roster) is tuple)
    mode = _mode(kind, len(roster))
    _validate(scope, roster, tip)
    out = bytearray(_PINS + mode)
    out.extend(_SCOPE.pack(scope.archive, scope.run, scope.project, bytes.fromhex(scope.digest[7:]),
                           bytes.fromhex(scope.release), scope.start, scope.end, len(roster)))
    for item in roster:
        out.extend(_IDENTITY.pack(bytes.fromhex(item.source), item.run, item.attempt,
                                  b"S" if item.event == "schedule" else b"D",
                                  item.repository_id, item.owner_id, item.root_hash))
    out.extend(tip)
    return bytes(out)


def _pins(stream, kind):
    _require(_take(stream, len(_PINS)) == _PINS)
    mode = _take(stream, 1)
    archive, run, project, digest, release, start, end, count = _SCOPE.unpack(_take(stream, _SCOPE.size))
    _require(mode == _mode(kind, count))
    scope = index.Scope(archive, run, project, "sha256:" + digest.hex(), release.hex(), start, end)
    roster = []
    for _ in range(count):
        source, number, attempt, event, repository, owner, root = _IDENTITY.unpack(_take(stream, _IDENTITY.size))
        _require(event in (b"S", b"D"))
        roster.append(signature.Expected(source.hex(), number, attempt,
                                         "schedule" if event == b"S" else "workflow_dispatch",
                                         repository, owner, root))
    tip = _take(stream, 32)
    _end(stream)
    _validate(scope, roster, tip)
    return scope, tuple(roster), tip


def _chunks(stream, roles):
    count = 0
    while True:
        role = _take(stream, 1)[0]
        if role == 0:
            return
        count += 1
        _require(count <= index._MAX_PARTS and role <= len(roles))
        part, generation, size = _PART.unpack(_take(stream, _PART.size))
        _require(part < index._MAX_PARTS and generation > 0)
        yield index.Chunk(roles[role - 1], part, generation, _body(stream, size, index.CHUNK_BYTES))


def _records(stream, mode, count):
    _require(_take(stream, len(_ARCHIVE) + 1) == _ARCHIVE + mode)
    _require(_COUNT.unpack(_take(stream, _COUNT.size))[0] == count)
    for pos in range(count):
        roles = index.RUN_ROLES if mode == b"R" and pos == count - 1 else index.SCAN_ROLES
        document = _body(stream, _LENGTH.unpack(_take(stream, _LENGTH.size))[0], index._MAX_INDEX)
        bundle = _body(stream, _LENGTH.unpack(_take(stream, _LENGTH.size))[0], index._MAX_BUNDLE)
        # The index verifier authenticates the record before consuming its
        # pieces, then exhausts this iterator once to prove exact EOF.
        yield index.Signed(document, bundle, _chunks(stream, roles))
    _end(stream)


@_restricted
def review_scans(pins: BinaryIO, archive: BinaryIO) -> tuple[index.Reference, ...]:
    """Authenticate every scan in the pinned prefix, including refused scans."""
    _require(pins is not archive)
    scope, roster, tip = _pins(pins, "scans")
    return index.review_scans(scope, roster, _records(archive, b"S", len(roster)), tip)


@_restricted
def review_run(pins: BinaryIO, archive: BinaryIO) -> None:
    """Verify the full indexed history. This cannot establish a passing run."""
    _require(pins is not archive)
    scope, roster, tip = _pins(pins, "run")
    index.review_run(scope, roster, _records(archive, b"R", len(roster)), tip)


def _write(dst, data):
    for at in range(0, len(data), _BLOCK):
        block = data[at:at + _BLOCK]
        n = dst.write(block)
        _require(type(n) is int and n == len(block))


def _emit(dst, chunks, roles):
    for chunk in chunks:
        # Resume only after the index module checks order, identity,
        # generation, immutability, count, part boundaries and byte cap.
        yield chunk
        _write(dst, bytes([roles.index(chunk.role) + 1]))
        _write(dst, _PART.pack(chunk.part, chunk.generation, len(chunk.body)))
        _write(dst, chunk.body)


@_restricted
def write_archive(dst: BinaryIO, records: Iterable[index.Signed], *, kind: str,
                  count: int | None = None) -> None:
    """Frame unverified records. Supply count for a single-pass iterable."""
    if count is None:
        if not isinstance(records, Sized):
            raise Refused("archive_stream")
        count = len(records)
    mode = _mode(kind, count)
    _write(dst, _ARCHIVE + mode + _COUNT.pack(count))
    stream = iter(records)
    for pos in range(count):
        record = next(stream)
        _require(type(record) is index.Signed)
        index.link(record.index, record.bundle)
        closing = mode == b"R" and pos == count - 1
        _require((record.index[:1] == b"R") == closing)
        for data in (record.index, record.bundle):
            _write(dst, _LENGTH.pack(len(data)))
            _write(dst, data)
        roles = index.RUN_ROLES if closing else index.SCAN_ROLES
        index._files(_emit(dst, record.chunks, roles), roles)
        _write(dst, b"\x00")
    end = object()
    _require(next(stream, end) is end)
