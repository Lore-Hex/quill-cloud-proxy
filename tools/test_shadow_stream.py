"""Synthetic exact wire examples and offline archive transport checks."""

from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

from tools import shadow_index as idx
from tools import shadow_signature as sig
from tools import shadow_stream as stream


_HOUR = 3600 * 10**9
_SCOPE = idx.Scope(b"a" * 32, b"n" * 32, 1, "sha256:" + "c" * 64, "d" * 40, _HOUR, 3 * _HOUR)
_SCAN = sig.Expected("e" * 40, 7, 1, "schedule", 2, 3, b"p" * 32)
_CLOSE = replace(_SCAN, source="f" * 40, run=8, event="workflow_dispatch")
_ROSTER = (_SCAN, _CLOSE)
_MAX = (1 << 64) - 1


def _u(n, size=8):
    return n.to_bytes(size, "big")


def _blob(data):
    return _u(len(data), 4) + data


def _example_pins(mode, tip):
    scope = (b"a" * 32 + b"n" * 32 + _u(1) + b"\xcc" * 32 + b"\xdd" * 20
             + _u(_HOUR) + _u(3 * _HOUR))
    suffix = _u(2) + _u(3) + b"p" * 32
    one = b"\xee" * 20 + _u(7) + _u(1) + b"S" + suffix
    two = b"\xff" * 20 + _u(8) + _u(1) + b"D" + suffix
    rows = _u(1, 2) + one if mode == b"S" else _u(2, 2) + one + two
    return b"TRSP\x01" + mode + scope + rows + tip


def _example_record(record):
    roles = idx.RUN_ROLES if record.index[:1] == b"R" else idx.SCAN_ROLES
    parts = [bytes([roles.index(p.role) + 1]) + _u(p.part, 2) + _u(p.generation)
             + _blob(p.body) for p in record.chunks]
    return _blob(record.index) + _blob(record.bundle) + b"".join(parts) + b"\x00"


def _bundle(data):
    return sha256(idx.commitment(data)).digest()


def _verify(message, bundle, expected):
    if bundle != sha256(message).digest():
        raise ValueError("private example")


def _files(roles):
    return tuple(idx.Chunk(name, 0, _MAX - n, name.encode()) for n, name in enumerate(roles))


def _record(kind, expected, refs, files, salt):
    with patch.object(idx, "token_bytes", return_value=salt):
        data = idx.prepare(_SCOPE, expected, refs, files, kind=kind)
    return idx.Signed(data, _bundle(data), files)


def _link(record):
    return idx.link(record.index, record.bundle)


def _build(*, refused=False, files=None):
    scan = _record("refused" if refused else "scan", _SCAN, (),
                   files or _files(idx.SCAN_ROLES), b"1" * 32)
    close = _record("run", _CLOSE, (idx.Reference(_link(scan), refused),),
                    _files(idx.RUN_ROLES), b"2" * 32)
    return scan, close


def _edit(raw, offset, data):
    return raw[:offset] + data + raw[offset + len(data):]


class _Reader(BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.largest = 0

    def read(self, n):
        self.largest = max(n, self.largest)
        return super().read(n)


class TestStream(unittest.TestCase):
    def setUp(self):
        verify = patch.object(sig, "verify", side_effect=_verify)
        self.verify = verify.start()
        self.addCleanup(verify.stop)
        self.scan, self.close = _build()
        self.tip = _link(self.close)
        self.pins = _example_pins(b"R", self.tip)
        self.part = 8 + 4 + len(self.scan.index) + 4 + len(self.scan.bundle)
        self.record = _example_record(self.scan)
        self.archive = b"TRSA\x01R\x00\x02" + self.record + _example_record(self.close)

    def reject(self, fn, *args, **kwargs):
        with self.assertRaisesRegex(stream.Refused, "^archive_stream$") as error:
            fn(*args, **kwargs)
        self.assertIsNone(error.exception.__context__)

    def bad(self, archive):
        self.reject(stream.review_run, BytesIO(self.pins), BytesIO(archive))

    def bad_pins(self, pins):
        archive = BytesIO(self.archive)
        self.reject(stream.review_run, BytesIO(pins), archive)
        self.assertEqual(archive.tell(), 0)

    def test_exact_run(self):
        encoded = stream.encode_pins(_SCOPE, _ROSTER, self.tip, kind="run")
        self.assertEqual(encoded, self.pins)
        dst = BytesIO()
        stream.write_archive(dst, iter((self.scan, self.close)), kind="run", count=2)
        self.assertEqual(dst.getvalue(), self.archive)
        self.assertEqual(self.verify.call_count, 0)
        self.assertIsNone(stream.review_run(BytesIO(encoded), BytesIO(self.archive)))
        self.assertEqual(self.verify.call_args_list, [
            call(idx.commitment(row.index), row.bundle, signer)
            for row, signer in zip((self.scan, self.close), _ROSTER, strict=True)
        ])

    def test_scans_and_refused_close(self):
        one, last = _build(refused=True)
        pins = stream.encode_pins(_SCOPE, (_SCAN,), _link(one), kind="scans")
        self.assertEqual(pins, _example_pins(b"S", _link(one)))
        dst = BytesIO()
        stream.write_archive(dst, (one,), kind="scans")
        self.assertEqual(dst.getvalue(), b"TRSA\x01S\x00\x01" + _example_record(one))
        self.assertEqual(stream.review_scans(BytesIO(pins), BytesIO(dst.getvalue())),
                         (idx.Reference(_link(one), True),))
        self.reject(stream.review_run, BytesIO(pins), BytesIO(dst.getvalue()))
        self.reject(stream.review_scans, BytesIO(self.pins), BytesIO(self.archive))
        self.reject(stream.review_scans, BytesIO(pins), BytesIO(dst.getvalue() + b"extra"))
        dst = BytesIO()
        stream.write_archive(dst, (one, last), kind="run")
        with self.assertRaisesRegex(stream.Refused, "^scan_refused$"):
            stream.review_run(BytesIO(_example_pins(b"R", _link(last))), BytesIO(dst.getvalue()))
        self.assertEqual(self.verify.call_args_list[-1], call(idx.commitment(last.index), last.bundle, _CLOSE))

    def test_pins(self):
        # Fixed first identity at 148, second at 233.
        for at, change in (
            (0, b"TRSA"), (4, b"\x02"), (5, b"S"), (6, bytes(32)), (38, bytes(32)),
            (70, bytes(8)), (130, _u(_HOUR + 1)), (138, _u(_HOUR)), (146, b"\xff\xff"),
            (146, b"\x00\x01"), (168, bytes(8)), (176, bytes(8)), (184, b"x"),
            (233 + 20, _u(7)), (233 + 37, _u(4)), (233 + 45, _u(5)), (318, bytes(32)),
        ):
            with self.subTest(at=at):
                self.bad_pins(_edit(self.pins, at, change))
        self.bad_pins(self.pins + b"x")
        for count in (1, 16386):
            pins = BytesIO(_edit(self.pins, 146, _u(count, 2)))
            self.reject(stream.review_run, pins, BytesIO(self.archive))
            self.assertEqual(pins.tell(), 148)
        for length in range(len(self.pins)):
            self.bad_pins(self.pins[:length])
        for at in (6, 38, 77, 78, 110, 148, 201, 233, 286, 318):
            changed = _edit(self.pins, at, b"\x03")
            self.reject(stream.review_run, BytesIO(changed), BytesIO(self.archive))
        self.reject(stream.review_run, BytesIO(self.pins[:-32] + _link(self.scan)), BytesIO(self.archive))

    def test_wrong_modes_and_identical_inputs(self):
        for fn, pins, archive in (
            (stream.review_run, self.pins, self.archive),
            (stream.review_scans, _example_pins(b"S", _link(self.scan)), b"TRSA\x01S\x00\x01" + self.record),
        ):
            body = BytesIO(pins + archive)
            self.reject(fn, body, body)
            self.assertEqual(body.tell(), 0)
        for offset, data in ((0, b"TRSP"), (4, b"\x02"), (5, b"S"), (6, b"\xff\xff"), (6, b"\0\1")):
            self.bad(_edit(self.archive, offset, data))

    def test_cuts_and_edits(self):
        start = self.part
        second = len(self.record) + 8
        for length in (*range(12), start - 1, *range(start, start + 17), second - 2,
                       second - 1, second, second + 1, len(self.archive) - 2, len(self.archive) - 1):
            self.bad(self.archive[:length])
        for changed in (self.archive + b"x", self.archive + self.record,
                        self.archive[:second] + self.record, self.archive[:8] + self.archive[second:] + self.record):
            self.bad(changed)
        for at, value in (
            (12, b"X"), (13, b"3"), (start - 1, b"\x00" if self.archive[start - 1] else b"\x01"),
            (start, b"\x00"), (start, b"\xff"), (start, b"\x02"), (start + 1, b"\0\1"),
            (start + 3, _u(1)), (start + 15, b"z"), (second - 1, b"\x01"),
            (second + 5, b"1" * 32),
        ):
            self.bad(_edit(self.archive, at, value))
        first = self.archive[start:start + 15 + len(b"opening")]
        self.bad(self.archive[:start] + first + self.archive[start:])
        self.bad(self.archive[:start] + self.archive[start + len(first):])

    def test_bounds_before_payload(self):
        start = self.part
        for offset, size in (
            (8, 8 * 1024 * 1024 + 1), (12 + len(self.scan.index), 128 * 1024 + 1),
            (start + 11, 4 * 1024 * 1024 + 1),
        ):
            for n in (0, size, 2**32 - 1):
                source = BytesIO(_edit(self.archive, offset, _u(n, 4)))
                self.reject(stream.review_run, BytesIO(self.pins), source)
                self.assertEqual(source.tell(), offset + 4)
        source = BytesIO(_edit(self.archive, start, b"\xff"))
        self.reject(stream.review_run, BytesIO(self.pins), source)
        self.assertEqual(source.tell(), start + 1)
        for offset, value in ((start + 1, _u(32768, 2)), (start + 3, bytes(8))):
            source = BytesIO(_edit(self.archive, offset, value))
            self.reject(stream.review_run, BytesIO(self.pins), source)
            self.assertEqual(source.tell(), start + 15)
        with patch.object(idx, "_MAX_PARTS", 1):
            source = BytesIO(self.archive)
            self.reject(stream.review_run, BytesIO(self.pins), source)
            self.assertEqual(source.tell(), start + 15 + len(b"opening") + 1)
        self.verify.side_effect = OSError("private example")
        source = BytesIO(self.archive)
        self.reject(stream.review_run, BytesIO(self.pins), source)
        self.assertEqual(source.tell(), start)

    def test_multiple_parts_and_bounded_reads(self):
        first, *rest = _files(idx.SCAN_ROLES)
        files = (replace(first, body=b"x" * idx.CHUNK_BYTES), replace(first, part=1), *rest)
        one, last = _build(files=files)
        dst = BytesIO()
        stream.write_archive(dst, (replace(one, chunks=iter(files)), last), kind="run")
        src = _Reader(dst.getvalue())
        stream.review_run(BytesIO(_example_pins(b"R", _link(last))), src)
        self.assertEqual(src.largest, 64 * 1024)
        self.assertEqual(src.tell(), len(dst.getvalue()))

    def test_short_and_long_body_reads(self):
        # Misstated frame size paired with a reader delivering exactly the
        # original bytes must still fail, even with a valid signature.
        for difference in (-1, 1):
            value = _u(len(self.scan.index) + difference, 4)
            src = BytesIO(_edit(self.archive, 8, value))
            source = SimpleNamespace(read=lambda n: src.read(n - difference if src.tell() == 12 else n))
            self.reject(stream.review_run, BytesIO(self.pins), source)
            self.assertEqual(self.verify.call_count, 0)
        src = BytesIO(self.archive)
        source = SimpleNamespace(read=lambda n: bytearray(src.read(n)) if src.tell() == 12 else src.read(n))
        self.reject(stream.review_run, BytesIO(self.pins), source)
        self.assertEqual(self.verify.call_count, 0)

    def test_reader_contract(self):
        for bad in (lambda b: b[:-1], lambda b: b + b"x", bytearray, lambda b: None,
                    lambda b: b"", lambda b: "private example"):
            for pins in (True, False):
                source = BytesIO(self.pins if pins else self.archive)
                wrong = SimpleNamespace(read=lambda n: bad(source.read(n)))
                self.reject(stream.review_run, wrong if pins else BytesIO(self.pins),
                            BytesIO(self.archive) if pins else wrong)
        for pins in (True, False):
            source = BytesIO(self.pins if pins else self.archive)
            wrong = SimpleNamespace(read=lambda n: source.read(n) or bytearray())
            self.reject(stream.review_run, wrong if pins else BytesIO(self.pins),
                        BytesIO(self.archive) if pins else wrong)

        def stop(_):
            raise OSError("private example")
        self.reject(stream.review_run, SimpleNamespace(read=stop), BytesIO(self.archive))
        self.reject(stream.review_run, BytesIO(self.pins), SimpleNamespace(read=stop))

    def test_invalid_outputs(self):
        for roster in ((), (_SCAN,), (_SCAN, _SCAN), (_SCAN, replace(_CLOSE, owner_id=7)), list(_ROSTER)):
            self.reject(stream.encode_pins, _SCOPE, roster, self.tip, kind="run")
        for value in (self.tip[:-1], bytearray(self.tip), bytes(32)):
            self.reject(stream.encode_pins, _SCOPE, _ROSTER, value, kind="run")
        for kind in ("unknown", None):
            self.reject(stream.encode_pins, _SCOPE, _ROSTER, self.tip, kind=kind)
            self.reject(stream.write_archive, BytesIO(), (self.scan,), kind=kind)
        self.reject(stream.encode_pins, replace(_SCOPE, archive=b"x"), _ROSTER, self.tip, kind="run")
        self.reject(stream.encode_pins, _SCOPE, (_SCAN, replace(_CLOSE, source="a")), self.tip, kind="run")
        with patch.object(sig, "validate", return_value=False):
            self.reject(stream.encode_pins, _SCOPE, _ROSTER, self.tip, kind="run")
        for count in (True, 0, 16385, 2):
            self.reject(stream.write_archive, BytesIO(), (self.scan,), kind="scans", count=count)
        self.reject(stream.write_archive, BytesIO(), (self.scan, self.scan), kind="scans", count=1)
        self.reject(stream.write_archive, BytesIO(), iter((self.scan,)), kind="scans")
        dst = BytesIO()
        self.reject(stream.write_archive, dst, (self.close,), kind="scans")
        self.assertEqual(dst.tell(), 8)
        for row in (self.close, SimpleNamespace(**vars(self.scan)), replace(self.scan, bundle=b""),
                    replace(self.scan, chunks=self.scan.chunks[::-1])):
            self.reject(stream.write_archive, BytesIO(), (row,), kind="scans")
        for send in (lambda b: None, lambda b: len(b) - 1, lambda b: len(b) + 1,
                     lambda b: True if len(b) == 1 else len(b)):
            self.reject(stream.write_archive, SimpleNamespace(write=send), (self.scan,), kind="scans")
