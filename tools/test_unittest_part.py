"""The parts of a divided suite, together, are the whole of it."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = '''
import os, unittest

def setUpModule():
    print("module ready", flush=True)

class First(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ready = True

    def test_a(self):
        self.assertTrue(self.ready)
        print("ran First.test_a", flush=True)

    def test_b(self):
        print("ran First.test_b", flush=True)

class Second(unittest.TestCase):
    def test_c(self):
        print("ran Second.test_c", flush=True)
        self.assertNotIn("FAIL", os.environ)
'''


class PartTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / "example_suite.py").write_text(MODULE)

    def run_part(self, *arguments: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(ROOT / "tools/unittest_part.py"), *arguments], capture_output=True, text=True,
            timeout=60, env={**os.environ, "PYTHONPATH": str(self.folder), "PYTHONDONTWRITEBYTECODE": "1", **env})

    def test_the_parts_run_every_test_once(self) -> None:
        for parts in (1, 2, 3):
            ran = []
            for part in range(1, parts + 1):
                done = self.run_part(f"{part}/{parts}", "example_suite")
                self.assertEqual(done.returncode, 0, done.stderr)
                ran += [line for line in done.stdout.splitlines() if line.startswith("ran ")]
            self.assertCountEqual(ran, ["ran First.test_a", "ran First.test_b", "ran Second.test_c"])

    def test_a_failure_fails_the_part_that_holds_it(self) -> None:
        self.assertEqual([self.run_part(f"{part}/3", "example_suite", FAIL="1").returncode for part in (1, 2, 3)],
                         [0, 0, 1])

    def test_a_module_that_cannot_be_imported_fails_a_part(self) -> None:
        self.assertIn(1, [self.run_part(f"{part}/2", "example_suite", "no_such_suite").returncode for part in (1, 2)])

    def test_a_part_without_a_test_and_a_wrong_part_are_errors(self) -> None:
        self.assertEqual(self.run_part("4/4", "example_suite").returncode, 1)
        for wrong in (["0/2", "example_suite"], ["3/2", "example_suite"], ["1", "example_suite"], ["1/2"], []):
            self.assertEqual(self.run_part(*wrong).returncode, 2, wrong)


class GoPartTests(unittest.TestCase):
    SCRIPT = ROOT / "enclave-go/tools/go_test_part.sh"
    TESTS = ["TestA", "TestSealedCustodyOffBuild", "TestB", "ExampleC", "FuzzD",
             "TestAsyncStreamFinalFrameJoinAndPendingMetadata", "TestE"]

    def run_part(self, part: str, tests: list[str], *flags: str, code: int = 0) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as folder:
            go = Path(folder) / "go"
            listing = "".join(f"{name}\n" for name in tests)
            go.write_text(f"#!/bin/sh\necho \"go $*\" >&2\nprintf '%s' '{listing}'\n"
                          f"printf 'ok  \\texample.com/x\\t0.1s\\n'\nexit {code}\n")
            go.chmod(0o755)
            return subprocess.run([str(self.SCRIPT), part, "./x", *flags], capture_output=True, text=True, timeout=60,
                                  env={**os.environ, "PATH": f"{folder}:{os.environ['PATH']}"})

    def test_the_parts_name_every_test_once_and_deal_out_the_longest_first(self) -> None:
        for parts in (1, 2, 3):
            named = []
            for part in range(1, parts + 1):
                done = self.run_part(f"{part}/{parts}", self.TESTS, "-race", "-tags", "a,b")
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn("go test -race -tags a,b -list . ./x\n", done.stderr)
                self.assertRegex(done.stdout, r"\A\^\([A-Za-z|]+\)\$\n\Z")
                own = done.stdout.strip()[2:-2].split("|")
                if parts > 1 and part <= 2:
                    self.assertIn(own[0], (self.TESTS[1], self.TESTS[5]))
                named += own
            self.assertCountEqual(named, self.TESTS)

    def test_no_test_and_a_failed_listing_and_a_wrong_part_are_errors(self) -> None:
        self.assertEqual(self.run_part("3/3", ["TestA", "TestB"]).returncode, 1)
        self.assertEqual(self.run_part("1/1", []).returncode, 1)
        self.assertNotEqual(self.run_part("1/2", self.TESTS, code=1).returncode, 0)
        for wrong in ("0/2", "3/2", "1", "x/y"):
            self.assertEqual(self.run_part(wrong, self.TESTS).returncode, 2, wrong)


if __name__ == "__main__":
    unittest.main()
