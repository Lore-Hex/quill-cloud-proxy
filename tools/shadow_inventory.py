"""Private offline framing for the inventory-pages role of a shadow scan.

TRSI v1 carries a 32-byte scan binding, then up to 100 pages. Each has
big-endian lengths of request and following cursors (two bytes each),
entry count (two), evidence length (four), then those three byte strings.
A zero cursor length means no cursor. The last page has no following
cursor. A failed lookup without a listing has only its request cursor
and zeroes in the three other fields. It can be retained but never used.

The collector must retain malformed or interrupted input separately in
the refusal record. Use the same immutable streams and independently
authenticated pins as shadow_stream. Replaying signed frames cannot
authenticate provider scope, evidence contents, timing or completeness.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from hashlib import sha256
from struct import Struct
from typing import BinaryIO

from tools import shadow_collect as collect
from tools import shadow_decision as decision
from tools import shadow_index as index
from tools import shadow_signature as signature
from tools import shadow_stream as stream

_ROW = Struct(">HHHI")
_ROLE = "inventory-pages"


@dataclass(frozen=True, repr=False)
class Inventory:
    """Private reference into the exact signed scan, never a run verdict."""
    link: bytes
    digest: bytes
    pages: int
    entries: int


def _binding(scope, expected, position, previous):
    stream._require(signature.validate(expected) is None)
    stream._require(type(position) is int and 1 <= position <= index._MAX_SCANS)
    stream._require(previous is None if position == 1 else index._hash(previous))
    slot = {
        "scope": index._scope(scope), "role": _ROLE, "position": position,
        "previous": None if previous is None else previous.hex(),
        "workflow": [expected.source, expected.run, expected.attempt, expected.event,
                     expected.repository_id, expected.owner_id, expected.root_hash.hex()],
    }
    raw = json.dumps(slot, sort_keys=True, separators=(",", ":")).encode("ascii")
    return b"TRSI\x01" + sha256(raw).digest()


class _Chain:
    def __init__(self):
        self.seen = set()
        self.cursor = None
        self.entries = 0

    def accept(self, source):
        stream._require(type(source) is collect.Source and type(source.kind) is str
                        and source.kind == "inventory")
        stream._require(len(self.seen) < collect._PAGES and self.cursor not in self.seen)
        stream._require(type(source.cursor) is type(self.cursor) and source.cursor == self.cursor)
        self.seen.add(self.cursor)
        listing = source.listing
        if listing is None:
            self.cursor = None
            return
        stream._require(collect._page(listing, "inventory", source.cursor, self.seen) is None)
        stream._require(len(listing.evidence) <= index.CHUNK_BYTES)
        self.cursor = listing.page.following
        self.entries += listing.page.entries

    def finish(self):
        stream._require(self.seen and self.cursor is None)


@stream._restricted
def write(dst: BinaryIO, scope: index.Scope, signer: signature.Expected, position: int,
          previous: bytes | None, sources: tuple[collect.Source, ...]) -> None:
    """Frame one provisional role. Discard partial output after any error."""
    stream._require(type(sources) is tuple)
    stream._write(dst, _binding(scope, signer, position, previous))
    chain = _Chain()
    for source in sources:
        chain.accept(source)
        listing = source.listing
        evidence = listing.evidence if listing else b""
        entries = listing.page.entries if listing else 0
        cursor, following = source.cursor or b"", chain.cursor or b""
        stream._write(dst, _ROW.pack(len(cursor), len(following), entries, len(evidence)))
        for data in cursor, following, evidence:
            stream._write(dst, data)
    chain.finish()


def _decode(row, request, following, entries):
    # The size and framing were checked before copying the fields.
    cursor = row[:request] or None
    page = decision.Page(cursor, row[request:request + following] or None, entries)
    listing = collect.Listing(page, row[request + following:])
    return collect.Source("inventory", cursor, listing)


def _checked_chunks(chunks, binding, chain, digest):
    tail = bytearray()
    for chunk in chunks:
        # Resume after the index reader has checked this immutable part.
        yield chunk
        if chunk.role != _ROLE:
            continue
        body = chunk.body
        digest.update(body)
        if chunk.part == 0:
            stream._require(body.startswith(binding))
            body = body[len(binding):]
        tail.extend(body)
        offset = 0
        while len(tail) - offset >= _ROW.size:
            a, b, entries, size = _ROW.unpack_from(tail, offset)
            stream._require(0 < size <= index.CHUNK_BYTES)
            start = offset + _ROW.size
            end = start + a + b + size
            if end > len(tail):
                break
            chain.accept(_decode(bytes(tail[start:end]), a, b, entries))
            offset = end
        del tail[:offset]
    stream._require(not tail)
    chain.finish()


def _inspected(records, scope, roster, results):
    previous = None
    for position, (record, expected) in enumerate(zip(records, roster, strict=True), 1):
        binding = _binding(scope, expected, position, previous)
        chain, digest = _Chain(), sha256()
        chunks = _checked_chunks(record.chunks, binding, chain, digest)
        yield index.Signed(record.index, record.bundle, chunks)
        previous = index.link(record.index, record.bundle)
        results.append(Inventory(previous, digest.digest(), len(chain.seen), chain.entries))


def _match(history, results):
    for ref, result in zip(history, results, strict=True):
        stream._require(not ref.refused and ref.link == result.link)


@stream._restricted
def review_scans(pins: BinaryIO, archive: BinaryIO) -> tuple[Inventory, ...]:
    """Check all inventory frames and their full signed prefix, with exact EOF."""
    stream._require(pins is not archive)
    scope, roster, tip = stream._pins(pins, "scans")
    records = stream._records(archive, b"S", len(roster))
    results = []
    history = index.review_scans(scope, roster, _inspected(records, scope, roster, results), tip)
    _match(history, results)
    return tuple(results)
