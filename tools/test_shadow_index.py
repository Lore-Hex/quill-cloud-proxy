"""Synthetic archive-format fixtures. Workflow policy has separate tests."""

from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import itertools
import json
import unittest
from unittest.mock import call, patch

from tools import shadow_index as i
from tools import shadow_signature as signature

_HOUR = 3600 * 10**9
_SCOPE = i.Scope(b"a" * 32, b"r" * 32, 1, "sha256:" + "c" * 64, "d" * 40, _HOUR, 3 * _HOUR)
_ONE = signature.Expected("e" * 40, 1, 1, "schedule", 2, 3, b"p" * 32)
_TWO = replace(_ONE, run=2, source="f" * 40)
_CLOSE = replace(_TWO, run=3, event="workflow_dispatch")
_ROSTER = (_ONE, _TWO, _CLOSE)
_DOMAIN = b"TrustedRouter shadow index v1\x00"


def _chunks(roles):
    return tuple(i.Chunk(role, 0, n + 1, role.encode()) for n, role in enumerate(roles))


_SCAN = _chunks(i.SCAN_ROLES)
_RUN = _chunks(i.RUN_ROLES)


def _bundle(index):
    return b"1" + sha256(_DOMAIN + sha256(index).digest()).digest()


def _verify(message, bundle, expected):
    if bundle[1:] != sha256(message).digest():
        raise ValueError("private example")


def _link(record):
    return i.link(record.index, record.bundle)


def _record(index, chunks):
    return i.Signed(index, _bundle(index), chunks)


def _edit(record, **changes):
    value = json.loads(record.index[33:])
    value.update(changes)
    body = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return _record(record.index[:33] + body, record.chunks)


def _build(roster=_ROSTER, kinds=("scan", "scan", "run")):
    prior = ()
    records = []
    for expected, kind in zip(roster, kinds, strict=True):
        chunks = _RUN if kind == "run" else _SCAN
        index = i.prepare(_SCOPE, expected, prior, iter(chunks), kind=kind)
        record = _record(index, chunks)
        records.append(record)
        prior += (i.Reference(_link(record), kind == "refused"),)
    return tuple(records)


class TestIndex(unittest.TestCase):
    def setUp(self):
        count = itertools.count(1)
        randomness = patch.object(i, "token_bytes", side_effect=lambda n: bytes([next(count)]) * n)
        verify = patch.object(signature, "verify", side_effect=_verify)
        self.random, self.verify = randomness.start(), verify.start()
        self.addCleanup(randomness.stop)
        self.addCleanup(verify.stop)
        self.records = _build()
        self.first, self.second, self.close = self.records
        self.tip = _link(self.close)
        self.refs = tuple(i.Reference(_link(row), False) for row in self.records[:-1])

    def reject(self, fn, *args, **kwargs):
        with self.assertRaisesRegex(i.Refused, "^archive_index$") as error:
            fn(*args, **kwargs)
        self.assertIsNone(error.exception.__context__)

    def bad(self, records, roster=_ROSTER, tip=None):
        self.reject(i.review_run, _SCOPE, roster, iter(records), self.tip if tip is None else tip)

    def test_exact(self):
        # Pin every role and field, order, domain, chunk identity, hash and link.
        self.assertEqual(self.random.call_args_list, [call(32)] * 3)
        self.assertEqual(self.first.index[:33], b"S" + bytes([1]) * 32)
        self.assertEqual(self.close.index[:33], b"R" + bytes([3]) * 32)
        self.assertEqual(self.tip.hex(), "1b7a4d982eb9c3e1a073029e5cf843ba30e715980d1f8013fa85b5cda9527a4f")
        message = _DOMAIN + sha256(self.close.index).digest()
        self.assertEqual(i.commitment(self.close.index), message)
        self.assertEqual(self.tip, sha256(b"TrustedRouter shadow link v1\x00" + message
                                         + sha256(self.close.bundle).digest()).digest())
        self.assertNotIn(_SCOPE.run, message)
        self.assertEqual(json.loads(self.close.index[33:])["scans"], [[r.link.hex(), False] for r in self.refs])
        rows = (replace(row, chunks=iter(row.chunks)) for row in self.records)
        self.assertIsNone(i.review_run(_SCOPE, _ROSTER, rows, self.tip))
        self.assertEqual(self.verify.call_args_list, [
            call(i.commitment(row.index), row.bundle, signer) for row, signer in zip(self.records, _ROSTER)
        ])
        self.assertEqual(i.review_scans(_SCOPE, _ROSTER[:2], self.records[:2], _link(self.second)), self.refs)
        self.assertEqual(_build((_ONE,), ("scan",))[0].index[33:], self.first.index[33:])
        self.assertNotEqual(self.first.index, _build((_ONE,), ("scan",))[0].index)

    def test_refused(self):
        records = _build(kinds=("refused", "scan", "run"))
        one, two, final = records
        refs = i.review_scans(_SCOPE, _ROSTER[:2], records[:2], _link(two))
        self.assertEqual(refs, (i.Reference(_link(one), True), i.Reference(_link(two), False)))
        self.assertEqual(json.loads(final.index[33:])["scans"][0], [_link(one).hex(), True])
        with self.assertRaisesRegex(i.Refused, "^scan_refused$"):
            i.review_run(_SCOPE, _ROSTER, records, _link(final))
        self.assertEqual(self.verify.call_count, 5)
        self.bad((two, final), _ROSTER[1:], _link(final))
        changed = _edit(final, scans=[[_link(row).hex(), False] for row in records[:2]])
        self.bad((one, two, changed), tip=_link(changed))
        self.bad((one, two, replace(final, bundle=b"bad")), tip=_link(replace(final, bundle=b"bad")))

    def test_scope(self):
        for name, value in (
            ("archive", b"b" * 32), ("run", b"s" * 32), ("project", 2), ("digest", "sha256:" + "b" * 64),
            ("release", "a" * 40), ("start", 2 * _HOUR), ("end", 4 * _HOUR),
        ):
            with self.subTest(name=name):
                self.reject(i.review_run, replace(_SCOPE, **{name: value}), _ROSTER, self.records, self.tip)
        for name, value in (
            ("archive", bytes(32)), ("run", b"short"), ("archive", bytearray(b"x" * 32)),
            ("project", True), ("project", 1 << 64), ("project", 0),
            ("start", float(_HOUR)), ("start", _HOUR + 1), ("end", 2 * _HOUR + 1),
            ("end", _HOUR), ("end", 3.0 * _HOUR), ("release", "A" * 40), ("digest", "c" * 64),
        ):
            with self.subTest(name=name):
                self.reject(i.prepare, replace(_SCOPE, **{name: value}), _ONE, (), _SCAN, kind="scan")

    def test_identity(self):
        self.reject(i.prepare, _SCOPE, replace(_ONE, attempt=False), (), _SCAN, kind="scan")
        for name, value in (
            ("source", "a" * 40), ("run", 4), ("attempt", 2), ("event", "workflow_dispatch"),
            ("root_hash", b"q" * 32), ("repository_id", 8), ("owner_id", 9),
        ):
            with self.subTest(name=name):
                self.bad(self.records, (_ONE, replace(_TWO, **{name: value}), _CLOSE))
        for signer in (_ONE, replace(_TWO, owner_id=6), replace(_TWO, repository_id=7)):
            roster = _ONE, signer, _CLOSE
            records = _build(roster)
            self.bad(records, roster, _link(records[-1]))
        later = (_ONE, replace(_ONE, attempt=2), _CLOSE)
        rows = _build(later)
        i.review_run(_SCOPE, later, rows, _link(rows[-1]))
        with patch.object(signature, "validate", return_value=False):
            self.reject(i.prepare, _SCOPE, _ONE, (), _SCAN, kind="scan")
            self.bad(self.records)

    def test_incomplete_history(self):
        a, b, c = self.records
        for records in ((), (a,), (a, b), (a, b, c, c), (b, c), (a, c), (a, a, c), (b, a, c), (c, a, b)):
            self.bad(records)
        self.bad((a, b), tip=_link(b))
        self.bad(self.records, list(_ROSTER))
        self.bad(self.records, tip=bytearray(self.tip))
        self.bad(self.records, tip=_link(b))
        self.reject(i.review_scans, _SCOPE, _ROSTER, self.records, self.tip)
        self.reject(i.review_scans, _SCOPE, (), (), self.tip)
        self.bad((a, b), _ROSTER[:2], _link(b))
        self.bad((c,), (_CLOSE,), self.tip)
        self.reject(i.prepare, _SCOPE, _CLOSE, (), _RUN, kind="run")
        with patch.object(i, "_MAX_SCANS", 1):
            self.verify.reset_mock()
            self.reject(i.review_scans, _SCOPE, _ROSTER[:2], (a, b), _link(b))
            self.bad(self.records)
            self.verify.assert_not_called()
            self.reject(i.prepare, _SCOPE, _TWO, self.refs[:1], _SCAN, kind="scan")
            self.reject(i.prepare, _SCOPE, _CLOSE, self.refs, _RUN, kind="run")

    def test_resigned_edits(self):
        # Alter the document, sign it again, and pin the new tip.
        a, b, c = self.records
        refs = [[row.link.hex(), False] for row in self.refs]
        for changed in (
            _edit(c, position=2), _edit(c, schema=2), _edit(c, previous=None),
            _edit(c, previous=_link(a).hex()), _edit(c, scans=refs[:-1]), _edit(c, scans=refs[::-1]),
            _edit(c, scans=refs[:1] * 2), _edit(c, extra=True), _edit(c, files=[]),
            _record(c.index + b" ", _RUN), _record(b"S" + c.index[1:], _RUN),
            _record(c.index[:-1] + b',"schema":1}', _RUN),
        ):
            self.bad((a, b, changed), tip=_link(changed))
        other = _build((_ONE,), ("scan",))[0]
        self.bad((other, b, c))
        self.bad((a, replace(b, bundle=b"2" + b.bundle[1:]), c))
        self.bad((a, b, replace(c, bundle=b"2" + c.bundle[1:])))
        for row in (_edit(a, previous=self.tip.hex()), _edit(a, position=2)):
            self.reject(i.review_scans, _SCOPE, (_ONE,), (row,), _link(row))

    def test_signatures(self):
        for n, row in enumerate(self.records):
            other = replace(row, bundle=self.records[(n + 1) % 3].bundle)
            rows = self.records[:n] + (other,) + self.records[n + 1:]
            self.bad(rows, tip=_link(rows[-1]))
        self.verify.side_effect = None
        self.verify.return_value = False
        self.bad(self.records)
        for invalid in (b"", b"x" * (128 * 1024 + 1), bytearray(self.first.bundle)):
            self.reject(i.link, self.first.index, invalid)
        for invalid in (b"", b"S" * 33, b"S" * (8 * 1024**2 + 1), b"?" * 34, bytearray(self.first.index)):
            self.reject(i.commitment, invalid)

    def test_salt_and_references(self):
        with patch.object(i, "token_bytes", return_value=b"n" * 32):
            rows = _build()
            self.bad(rows, tip=_link(rows[-1]))
        for salt in (bytes(32), b"x", bytearray(b"x" * 32)):
            with patch.object(i, "token_bytes", return_value=salt):
                self.reject(i.prepare, _SCOPE, _ONE, (), _SCAN, kind="scan")
        for prior in ([self.refs[0]], (None,), (i.Reference(self.tip, 1),),
                      (i.Reference(b"x", True),), self.refs[:1] * 2):
            self.reject(i.prepare, _SCOPE, _TWO, prior, _SCAN, kind="scan")
        self.reject(i.prepare, _SCOPE, _ONE, (), _SCAN, kind="other")

    def test_all_roles(self):
        for kind, chunks in (("scan", _SCAN), ("refused", _SCAN), ("run", _RUN)):
            prior = self.refs if kind == "run" else ()
            for n in range(len(chunks)):
                with self.subTest(role=chunks[n].role):
                    for bad in (chunks[:n] + chunks[n + 1:], chunks[:n + 1] + chunks[n:]):
                        self.reject(i.prepare, _SCOPE, _CLOSE, prior, bad, kind=kind)
            self.reject(i.prepare, _SCOPE, _CLOSE, prior, chunks[::-1], kind=kind)
        for n, row in enumerate(self.records):
            for pos in range(len(row.chunks)):
                part = row.chunks[pos]
                for other in (replace(part, generation=99), replace(part, body=part.body + b"x"),
                              replace(part, body=b"!" + part.body[1:])):
                    chunks = row.chunks[:pos] + (other,) + row.chunks[pos + 1:]
                    bad = replace(row, chunks=chunks)
                    self.bad(self.records[:n] + (bad,) + self.records[n + 1:])

    def test_chunks(self):
        first = _SCAN[0]
        for part in (
            replace(first, part=False), replace(first, part=1), replace(first, generation=True),
            replace(first, generation=0), replace(first, generation=1 << 64), replace(first, body=b""),
            replace(first, body=bytearray(b"x")), replace(first, body=b"x" * (i.CHUNK_BYTES + 1)),
            replace(first, role="unknown"), None,
        ):
            self.reject(i.prepare, _SCOPE, _ONE, (), (part,) + _SCAN[1:], kind="scan")
        with patch.object(i, "_MAX_PARTS", len(_SCAN) - 1):
            self.reject(i.prepare, _SCOPE, _ONE, (), _SCAN, kind="scan")
        with patch.object(i, "_MAX_INDEX", 40):
            self.reject(i.prepare, _SCOPE, _ONE, (), _SCAN, kind="scan")
        with patch.object(i, "CHUNK_BYTES", 32):
            a = replace(first, body=b"a" * 32)
            b = replace(a, body=b"b" * 32, part=1)
            c = replace(first, part=2)
            parts = (a, b, c) + _SCAN[1:]
            record = _record(i.prepare(_SCOPE, _ONE, (), parts, kind="scan"), parts)
            i.review_scans(_SCOPE, (_ONE,), (record,), _link(record))
            for head in ((first, b), (a, c), (a, a), (a, b, b), (a, replace(b, role="unknown"))):
                self.reject(i.prepare, _SCOPE, _ONE, (), head + _SCAN[1:], kind="scan")
            for head in ((a,), (a, b), (replace(a, body=b.body), replace(b, body=a.body), c)):
                bad = replace(record, chunks=head + _SCAN[1:])
                self.reject(i.review_scans, _SCOPE, (_ONE,), (bad,), _link(record))

    def test_private_failures(self):
        def broken():
            yield from _SCAN
            raise OSError("private example")
        for value in (_SCOPE, self.first, self.refs[0], _SCAN[0]):
            self.assertEqual(repr(value), type(value).__name__ + "(<restricted>)")
        self.reject(i.prepare, _SCOPE, _ONE, (), broken(), kind="scan")
        self.bad((replace(self.first, chunks=broken()), self.second, self.close))
        self.bad((SimpleNamespace(**vars(self.first)), self.second, self.close))
        self.reject(i.prepare, SimpleNamespace(**vars(_SCOPE)), _ONE, (), _SCAN, kind="scan")
        self.reject(i.prepare, _SCOPE, _TWO, (SimpleNamespace(**vars(self.refs[0])),), _SCAN, kind="scan")
        self.reject(i.prepare, _SCOPE, _ONE, (), (SimpleNamespace(**vars(_SCAN[0])),) + _SCAN[1:], kind="scan")
        self.bad((replace(self.first, index=bytearray(self.first.index)), self.second, self.close))
