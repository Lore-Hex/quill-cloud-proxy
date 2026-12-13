"""Check private descriptors and fixed public results without a command."""
import io
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools import shadow_index as index
from tools import shadow_review as r


class Review(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pins, self.export = root / "first", root / "second"
        for path in self.pins, self.export:
            path.write_bytes(path.name.encode())
            path.chmod(0o600)
        self.a = self.enterContext(self.pins.open("rb"))
        self.b = self.enterContext(self.export.open("rb"))

    def check(self, mode="run", a=None, b=None):
        return r.review([f"verify-{mode}-index"],
                        (a or self.a).fileno(), (b or self.b).fileno())

    def refused(self, *args, **kwargs):
        self.assertEqual(self.check(*args, **kwargs),
                         (2, '{"decision":"incomplete","reason":"index_refused"}'))

    def read(self, a, b):
        self.assertEqual(a.read(), b"first")
        self.assertEqual(b.read(), b"second")

    def test_two_checks(self):
        self.pins.chmod(0o400)
        with patch.object(r.shadow_stream, "review_run", side_effect=self.read) as run:
            self.assertEqual(self.check(), (0, '{"decision":"incomplete","reason":"index_verified_only"}'))
            run.assert_called_once()
        self.a.seek(0)
        self.b.seek(0)
        with patch.object(r.shadow_stream, "review_scans",
                          side_effect=lambda a, b: self.read(a, b) or (index.Reference(b"a" * 32, False),)) as scans:
            self.assertEqual(self.check("scan"), (0, '{"decision":"incomplete","reason":"index_verified_only"}'))
            scans.assert_called_once()
        self.assertFalse(self.a.closed)
        self.assertFalse(self.b.closed)

    def test_mode(self):
        with patch.object(r, "_inputs") as inspect:
            for args in ([], ["unknown"], ["verify-run-index", "private"]):
                self.assertEqual(r.review(args, 3, 4),
                                 (2, '{"decision":"incomplete","reason":"review_mode"}'))
            inspect.assert_not_called()

    def test_descriptors(self):
        with patch.object(r.shadow_stream, "review_run") as run:
            self.refused(b=self.a)
            with self.pins.open("rb") as same:
                self.refused(b=same)
            with self.pins.open("r+b") as writable:
                self.refused(a=writable)
            self.pins.chmod(0o640)
            self.refused()
            self.pins.chmod(0o600)
            with patch.object(r.os, "geteuid", return_value=-1):
                self.refused()
            with open(os.devnull, "rb") as device:
                self.refused(a=device)
            # Match every other stat field to isolate the regular file rule.
            stat = os.fstat(self.a.fileno())
            info = SimpleNamespace(st_mode=r.stat.S_IFIFO | 0o600, st_uid=stat.st_uid,
                                   st_size=stat.st_size, st_nlink=stat.st_nlink, st_dev=stat.st_dev,
                                   st_ino=stat.st_ino, st_ctime_ns=stat.st_ctime_ns, st_mtime_ns=stat.st_mtime_ns)
            original = os.fstat
            with patch.object(r.os, "fstat", side_effect=lambda fd: info if original(fd).st_ino == stat.st_ino
                              else original(fd)):
                self.refused()
            self.b.seek(1)
            self.refused()
            self.b.seek(0)
            os.link(self.pins, self.pins.with_name("another"))
            self.refused()
            self.export.write_bytes(b"")
            self.pins.with_name("another").unlink()
            self.refused()
            run.assert_not_called()

    def test_replaced_at_open(self):
        with (patch.object(r.os, "dup", side_effect=lambda _: os.open(self.export, os.O_RDONLY)),
              patch.object(r.shadow_stream, "review_run") as run):
            self.refused()
            run.assert_not_called()

    def test_recheck(self):
        def change(a, b):
            self.read(a, b)
            self.export.chmod(0o400)

        def partial(a, b):
            a.read()
            b.read(1)

        for fn in (change, partial):
            with self.subTest(case=fn.__name__), patch.object(r.shadow_stream, "review_run", side_effect=fn):
                self.a.seek(0)
                self.b.seek(0)
                self.refused()

    def test_mode_change_in_one_tick(self):
        original = os.fstat
        first = original(self.b.fileno())

        def same_tick(fd):
            current = original(fd)
            if current.st_ino != first.st_ino:
                return current
            return SimpleNamespace(st_mode=current.st_mode, st_uid=first.st_uid,
                                   st_size=first.st_size, st_nlink=first.st_nlink, st_dev=first.st_dev,
                                   st_ino=first.st_ino, st_ctime_ns=first.st_ctime_ns, st_mtime_ns=first.st_mtime_ns)

        def change(a, b):
            self.read(a, b)
            self.export.chmod(0o400)

        with (patch.object(r.os, "fstat", side_effect=same_tick),
              patch.object(r.shadow_stream, "review_run", side_effect=change) as run):
            self.refused()
            run.assert_called_once()

    def test_outputs(self):
        for value in (False, 0, "ok"):
            with self.subTest(value=value), patch.object(
                    r.shadow_stream, "review_run", side_effect=lambda a, b, value=value: self.read(a, b) or value):
                self.a.seek(0)
                self.b.seek(0)
                self.refused()
        good = index.Reference(b"a" * 32, False)
        for rows in ((), [good], (SimpleNamespace(refused=False),),
                     (good, index.Reference(b"b" * 32, True))):
            with self.subTest(count=len(rows)), patch.object(
                    r.shadow_stream, "review_scans", side_effect=lambda a, b, rows=rows: self.read(a, b) or rows):
                self.a.seek(0)
                self.b.seek(0)
                self.refused("scan")

    def test_local_errors(self):
        with (patch.object(r.shadow_stream, "review_run", side_effect=OSError("private")),
              patch("sys.stdout", new_callable=io.StringIO) as out,
              patch("sys.stderr", new_callable=io.StringIO) as err):
            self.refused()
            self.assertEqual(out.getvalue() + err.getvalue(), "")
        self.refused()
        self.assertEqual(r.review(["verify-run-index"], -1, -1),
                         (2, '{"decision":"incomplete","reason":"index_refused"}'))
