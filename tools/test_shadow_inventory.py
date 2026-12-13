"""Private synthetic inventory frames. No signing or substitute issuer."""
import json
import unittest
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from itertools import pairwise

from tools import shadow_collect as c
from tools import shadow_decision as d
from tools import shadow_index as i
from tools import shadow_inventory as inv
from tools import shadow_signature as sig
from tools import shadow_stream as st

_HOUR = 3600 * 10**9
_SCOPE = i.Scope(b"a" * 32, b"n" * 32, 1, "sha256:" + "c" * 64, "d" * 40, _HOUR, 3 * _HOUR)
_ONE = sig.Expected("e" * 40, 7, 1, "schedule", 2, 3, b"p" * 32)
_TWO = replace(_ONE, run=8)
_TAG = b"TRSI\x01"


def _source(cursor=None, following=None, entries=1, evidence=b"private"):
    return c.Source("inventory", cursor, c.Listing(d.Page(cursor, following, entries), evidence))


def _encode(sources, scope=_SCOPE, signer=_ONE, position=1, previous=None):
    dst = BytesIO()
    inv.write(dst, scope, signer, position, previous, sources)
    return dst.getvalue()


def _binding(position=1, previous=None, run=7):
    slot = {
        "scope": {"archive": "61" * 32, "run": "6e" * 32, "project": 1,
                  "start": _HOUR, "end": 3 * _HOUR, "digest": "sha256:" + "c" * 64, "release": "d" * 40},
        "role": "inventory-pages", "position": position,
        "workflow": ["e" * 40, run, 1, "schedule", 2, 3, "70" * 32],
        "previous": previous,
    }
    return _TAG + sha256(json.dumps(slot, sort_keys=True, separators=(",", ":")).encode()).digest()


def _row(cursor=b"", following=b"", entries=1, evidence=b"private"):
    return (len(cursor).to_bytes(2) + len(following).to_bytes(2) + entries.to_bytes(2)
            + len(evidence).to_bytes(4) + cursor + following + evidence)


def _parts(data):
    for part, offset in enumerate(range(0, len(data), i.CHUNK_BYTES)):
        yield i.Chunk("inventory-pages", part, part + 91, data[offset:offset + i.CHUNK_BYTES])


def _record(signer, prior, role):
    parts = []
    for name in i.SCAN_ROLES:
        if name == "inventory-pages":
            parts.extend(_parts(role))
        else:
            parts.append(i.Chunk(name, 0, 1, b"unrelated"))
    # An immutable unsigned fixture can test framing but cannot pass review.
    return i.Signed(i.prepare(_SCOPE, signer, prior, parts, kind="scan"), b"unsigned", tuple(parts))


def _link(record):
    return i.link(record.index, record.bundle)


def _stream(records):
    dst = BytesIO()
    st.write_archive(dst, records, kind="scans")
    return BytesIO(dst.getvalue())


def _inspect(records, roster):
    # Drive the chunk reader and compare the exact unsigned manifests.
    # The actual signature boundary is tested separately for refusal.
    source = st._records(_stream(records), b"S", len(roster))
    rows = []
    for record in inv._inspected(source, _SCOPE, roster, rows):
        files = i._files(record.chunks, i.SCAN_ROLES)
        if files != json.loads(record.index[33:])["files"]:
            raise AssertionError("index changed")
    return rows


def _check(data):
    chain, digest = inv._Chain(), sha256()
    chunks = tuple(_parts(data))
    passed = tuple(inv._checked_chunks(chunks, _binding(), chain, digest))
    return passed == chunks, digest.digest(), len(chain.seen), chain.entries


class InventoryTest(unittest.TestCase):
    def reject(self, fn, *args):
        with self.assertRaisesRegex(st.Refused, "^archive_stream$") as caught:
            fn(*args)
        self.assertIsNone(caught.exception.__context__)

    def test_exact(self):
        items = (_source(None, b"\x00x", 0, b"first"), _source(b"\x00x", None, 1000, b"\xff\x00"))
        data = _encode(items)
        raw = _binding() + _row(b"", b"\x00x", 0, b"first") + _row(b"\x00x", b"", 1000, b"\xff\x00")
        self.assertEqual(data, raw)
        self.assertEqual(inv._decode(b"\x00xfirst", 0, 2, 0), items[0])
        self.assertEqual(inv._decode(b"\x00x\xff\x00", 2, 0, 1000), items[1])
        self.assertEqual(_check(raw), (True, sha256(raw).digest(), 2, 1000))
        for length in range(len(raw)):
            self.reject(_check, raw[:length])
        self.reject(_check, raw + b"x")

    def test_boundary(self):
        token = b"t" * 65535
        items = (_source(None, token, 1, b"x" * i.CHUNK_BYTES), _source(token))
        data = _encode(items)
        self.assertEqual(_check(data), (True, sha256(data).digest(), 2, 2))
        self.reject(_check, data[:i.CHUNK_BYTES])
        # Split the second fixed header after its first three bytes.
        first = _source(None, b"c", evidence=b"E" * (i.CHUNK_BYTES - 37 - 11 - 3))
        data = _encode((first, _source(b"c")))
        self.assertEqual(_check(data), (True, sha256(data).digest(), 2, 2))
        self.reject(_check, data[:i.CHUNK_BYTES])
        self.reject(_encode, (_source(following=token + b"t"), _source(token + b"t")))
        self.reject(_encode, (_source(evidence=b"e" * (i.CHUNK_BYTES + 1)),))
        self.reject(_check, _binding() + _row(evidence=b"e" * (i.CHUNK_BYTES + 1)))

    def test_declared_size(self):
        raw = _binding() + _row(evidence=b"x" * (i.CHUNK_BYTES + 1))
        visited = []

        def parts():
            for chunk in _parts(raw):
                visited.append(chunk.part)
                yield chunk

        self.reject(tuple, inv._checked_chunks(parts(), _binding(), inv._Chain(), sha256()))
        self.assertEqual(visited, [0])

    def test_sources(self):
        item = _source()

        class Other(str):
            pass

        self.reject(_encode, (replace(item, kind=Other("inventory")),))
        self.reject(_encode, [item])
        self.reject(_encode, ())
        self.reject(_encode, (None,))

        class OtherSource(c.Source):
            pass

        self.reject(_encode, (OtherSource(item.kind, item.cursor, item.listing),))
        self.reject(_encode, (replace(item, kind="objects"),))
        self.reject(_encode, (replace(item, cursor=b"x"),))
        self.reject(_encode, (c.Source("inventory", b"x", None),))
        self.reject(_encode, (_source(following=b"x"), c.Source("inventory", b"y", None)))
        self.reject(_encode, (_source(following=b"x"), c.Source("inventory", bytearray(b"x"), None)))
        self.reject(_encode, (_source(b"x"),))
        self.reject(_encode, (_source(following=b"x"),))
        self.reject(_encode, (item, item))
        self.reject(_encode, (_source(evidence=bytearray(b"x")),))
        self.reject(_encode, (_source(evidence=b""),))
        self.reject(_encode, (_source(following=bytearray(b"x")), _source(b"x")))
        self.reject(_encode, (_source(entries=-1),))
        self.reject(_encode, (_source(entries=True),))
        self.reject(_encode, (_source(entries=1001),))
        self.reject(_encode, (_source(following=b""),))
        self.reject(_encode, (_source(following=b""), _source(b"")))
        self.reject(_encode, (replace(item, listing=c.Listing(d.ObjectPage(None, None, 0, ()), b"e")),))
        self.reject(_encode, (_source(following=b"x"), replace(_source(b"x"), cursor=bytearray(b"x"))))
        self.reject(_encode, (_source(following=b"x"), replace(item, cursor=b"x")))
        self.reject(_encode, (_source(following=b"x"), replace(_source(b"y"), cursor=b"x")))
        self.reject(_encode, (_source(following=b"x"), replace(_source(bytearray(b"x")), cursor=b"x")))

    def test_page_limits(self):
        cursors = [None] + [bytes([n]) for n in range(1, 100)] + [None]
        full = tuple(_source(a, b, 1000) for a, b in pairwise(cursors))
        data = _encode(full)
        self.assertEqual(_check(data), (True, sha256(data).digest(), 100, 100000))
        self.reject(_encode, full[:-1] + (_source(b"c", b"d"), _source(b"d")))
        self.reject(_check, data[:-len(_row(b"c", entries=1000))] + _row(b"c", b"d") + _row(b"d"))

    def test_malformed(self):
        for body in (
            _row(b"x"), _row(following=b"x"), _row() * 2, _row(entries=1001),
            _row(following=b"x") + _row(b"y"),
            _row(following=b"x") + _row(b"x", b"x") + _row(b"x"),
            _row(following=b"x") + _row(b"x", b"y") + _row(b"y", b"x") + _row(b"x"),
            _row(entries=0, evidence=b""), _row(entries=1, evidence=b""),
        ):
            self.reject(_check, _binding() + body)
        for header in (b"TRSA\x01", b"TRSI\x02"):
            self.reject(_check, header + _binding()[5:] + _row())

    def test_missing(self):
        absent = c.Source("inventory", b"x", None)
        failed = (_source(following=b"x"), absent)
        data = _encode(failed)
        self.assertEqual(data, _binding() + _row(following=b"x") + _row(b"x", entries=0, evidence=b""))
        self.reject(_check, data)
        self.reject(_encode, failed + (_source(),))

    def test_scope(self):
        items = (_source(),)
        for scope in (replace(_SCOPE, project=2), replace(_SCOPE, archive=b"z" * 32),
                      replace(_SCOPE, run=b"z" * 32), replace(_SCOPE, start=_HOUR * 2),
                      replace(_SCOPE, end=_HOUR * 4), replace(_SCOPE, release="2" * 40),
                      replace(_SCOPE, digest="sha256:" + "2" * 64)):
            self.reject(_check, _encode(items, scope))
        for change in ({"run": 2}, {"attempt": 2}, {"source": "a" * 40}, {"root_hash": b"z" * 32},
                       {"repository_id": 8}, {"owner_id": 9}, {"event": "workflow_dispatch"}):
            self.reject(_check, _encode(items, _SCOPE, replace(_ONE, **change)))
        self.reject(_encode, items, replace(_SCOPE, project=False))
        self.reject(_encode, items, _SCOPE, replace(_ONE, attempt=False))
        for position, previous in ((0, b"z" * 32), (True, None), (16385, b"z" * 32), (1, b"z" * 32),
                                   (2, None), (2, b"x"), (2, bytes(32))):
            self.reject(_encode, items, _SCOPE, _ONE, position, previous)

    def test_replay(self):
        a = _encode((_source(),))
        first = _record(_ONE, (), a)
        prior = (i.Reference(_link(first), False),)
        items = (_source(following=b"x"), _source(b"x", None, 7))
        b = _encode(items, _SCOPE, _TWO, 2, _link(first))
        self.assertEqual(b, _binding(2, _link(first).hex(), 8) + _row(following=b"x") + _row(b"x", entries=7))
        last = _record(_TWO, prior, b)
        rows = _inspect((first, last), (_ONE, _TWO))
        self.assertEqual(rows, [
            inv.Inventory(_link(first), sha256(a).digest(), 1, 1),
            inv.Inventory(_link(last), sha256(b).digest(), 2, 8),
        ])
        self.assertNotIn("digest", repr(rows[0]))
        history = prior + (i.Reference(_link(last), False),)
        inv._match(history, rows)
        self.reject(inv._match, (replace(history[0], refused=True), history[1]), rows)
        self.reject(inv._match, history[::-1], rows)
        with self.assertRaises(ValueError):
            inv._match(history[:1], rows)
        for bad in (a, b[:-1], b + b"x", _encode(items, _SCOPE, _TWO, 2, b"z" * 32),
                    _encode(items, _SCOPE, _TWO, 3, _link(first)),
                    _encode(items, _SCOPE, _ONE, 2, _link(first))):
            self.reject(_inspect, (first, _record(_TWO, prior, bad)), (_ONE, _TWO))

    def test_other_role(self):
        role = _encode((_source(),))
        row = _record(_ONE, (), role)
        changed = list(row.chunks)
        changed[0] = replace(changed[0], body=role)
        changed[1] = replace(changed[1], body=b"unrelated")
        raw = i.prepare(_SCOPE, _ONE, (), changed, kind="scan")
        self.reject(_inspect, (replace(row, index=raw, chunks=tuple(changed)),), (_ONE,))

    def test_wrong_parent(self):
        first = _record(_ONE, (), _encode((_source(),)))
        prior = (i.Reference(_link(first), False),)
        wrong = _encode((_source(),), _SCOPE, _TWO, 2, b"z" * 32)
        self.reject(_inspect, (first, _record(_TWO, prior, wrong)), (_ONE, _TWO))

    def test_signature_required(self):
        record = _record(_ONE, (), _encode((_source(),)))
        pins = st.encode_pins(_SCOPE, (_ONE,), _link(record), kind="scans")
        archive = _stream((record,))
        self.reject(inv.review_scans, BytesIO(pins), archive)
        self.assertLess(archive.tell(), len(archive.getvalue()))
        self.assertGreater(archive.tell(), 8 + len(record.index))
        source = BytesIO(pins)
        self.reject(inv.review_scans, source, source)
        self.assertEqual(source.tell(), 0)
        archive = _stream((record,))
        self.reject(inv.review_scans, BytesIO(pins + b"x"), archive)
        self.assertEqual(archive.tell(), 0)

    def test_sink(self):
        class BadSink:
            def write(self, data):
                raise ValueError("private")

        self.reject(inv.write, BadSink(), _SCOPE, _ONE, 1, None, (_source(),))

        class ShortSink:
            def write(self, data):
                return len(data) - 1

        self.reject(inv.write, ShortSink(), _SCOPE, _ONE, 1, None, (_source(),))
