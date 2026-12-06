#!/usr/bin/env python3
"""check_every_reader_is_swept sees whether a test runs its reader on what
the reader is swept by; naming the shape makers is not enough (round 8).

Each case maps a reader of a small tree of its own to a test there and
reads what the check says: a test that only names value_shapes and NOTHING,
makes shapes but never feeds them, refuses only answers it made by hand,
never reads a good answer, tries a blank answer but no empty one, sits
outside the reader's gate, fails, or never calls the reader is refused; the
test that does all of it is not. The check also runs on this checkout's own
readers, so CI holds each of them to it.
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

import check_balancer_mutations as checker  # noqa: E402

READER = '''
from cloud_dns_records import identity


def name_of(answer):
    """A reader: an answer's name, by the value rule."""
    return identity(answer["name"])


def marker(values):
    """A reader that refuses by answering None."""
    return values[0] if len(values) == 1 and values[0].strip() else None


def text_of(result):
    """A text reader: what its runner printed, never nothing."""
    if not result.stdout.strip():
        raise ValueError("an empty answer")
    return result.stdout
'''

TESTS = '''
import subprocess
import unittest

import fake_reader as reader
from malformed_answers import NOTHING, value_shapes

GOOD = {"name": "a"}


def printed(text):
    return subprocess.CompletedProcess(["fake"], 0, stdout=text, stderr="")


class StrictReaderTests(unittest.TestCase):
    def test_swept(self):
        for label, answer in value_shapes(GOOD):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.name_of(answer)
        self.assertEqual(reader.name_of(GOOD), "a")

    def test_names_only(self):
        # The makers are named, never fed to the reader.
        assert value_shapes and NOTHING and "" != " \\t"
        self.assertEqual(reader.name_of(GOOD), "a")

    def test_shapes_unused(self):
        for label, _answer in value_shapes(GOOD):
            with self.subTest(answer=label):
                self.assertEqual(reader.name_of(GOOD), "a")

    def test_refusals_by_hand(self):
        for answer in ({"name": ""}, {"name": " "}):
            with self.subTest(answer=repr(answer)), self.assertRaises(ValueError):
                reader.name_of(answer)
        self.assertEqual(reader.name_of(GOOD), "a")

    def test_never_good(self):
        for label, answer in value_shapes(GOOD):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.name_of(answer)

    def test_fails(self):
        for label, answer in value_shapes(GOOD):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.name_of(answer)
        self.assertEqual(reader.name_of(GOOD), "b")

    def test_marker(self):
        for label, values in value_shapes(["m"]):
            with self.subTest(answer=label):
                self.assertIsNone(reader.marker(values))
        self.assertEqual(reader.marker(["m"]), "m")

    def test_text(self):
        for label, answer in NOTHING[:2]:
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.text_of(printed(answer))
        self.assertEqual(reader.text_of(printed("x")), "x")

    def test_text_blank_only(self):
        with self.assertRaises(ValueError):
            reader.text_of(printed(" \\n"))
        self.assertEqual(reader.text_of(printed("x")), "x")


class OtherTests(unittest.TestCase):
    def test_text(self):
        for label, answer in NOTHING[:2]:
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.text_of(printed(answer))
        self.assertEqual(reader.text_of(printed("x")), "x")
'''

GATE = "tools/test_fake.py:StrictReaderTests"
NAME_OF, MARKER, TEXT_OF = "tools/fake_reader.py:name_of", "tools/fake_reader.py:marker", "tools/fake_reader.py:text_of"


class SweptMeansRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(tempfile.mkdtemp(prefix="swept-means-run-"))
        tools = cls.root / "tools"
        tools.mkdir()
        for name in ("malformed_answers.py", "cloud_dns_records.py"):
            shutil.copyfile(TOOLS / name, tools / name)
        (tools / "fake_reader.py").write_text(READER)
        (tools / "test_fake.py").write_text(TESTS)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.root, ignore_errors=True)

    def problems(self, reader: str, kind: str, test: str, *, refusals: dict | None = None,
                 gate: str = GATE) -> list[str]:
        return checker.check_every_reader_is_swept(
            self.root, swept={reader: (kind, f"tools/test_fake.py:{test}")}, gates={reader: gate},
            refusals=refusals or {})

    def assert_refused(self, problems: list[str], why: str) -> None:
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(why, problems[0])

    def test_a_test_that_feeds_its_reader_the_shapes_and_reads_a_good_answer_sweeps_it(self) -> None:
        self.assertEqual(self.problems(NAME_OF, "shapes", "StrictReaderTests.test_swept"), [])
        self.assertEqual(self.problems(MARKER, "shapes", "StrictReaderTests.test_marker",
                                       refusals={MARKER: "None"}), [])
        self.assertEqual(self.problems(TEXT_OF, "text", "StrictReaderTests.test_text"), [])

    def test_naming_the_shape_makers_is_not_feeding_them(self) -> None:
        for test in ("test_names_only", "test_shapes_unused", "test_refusals_by_hand"):
            with self.subTest(test=test):
                self.assert_refused(self.problems(NAME_OF, "shapes", f"StrictReaderTests.{test}"),
                                    "never has it refuse an answer a value shape maker made")

    def test_a_reader_that_refuses_by_its_answer_must_be_declared(self) -> None:
        self.assert_refused(self.problems(MARKER, "shapes", "StrictReaderTests.test_marker"),
                            "never has it refuse an answer a value shape maker made")
        # An answer that is no way to refuse is said, and refuses nothing.
        problems = self.problems(MARKER, "shapes", "StrictReaderTests.test_marker", refusals={MARKER: "nothing"})
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("is not a way to refuse", problems[0])
        self.assertIn("never has it refuse an answer a value shape maker made", problems[1])

    def test_a_test_must_read_a_good_answer_and_pass(self) -> None:
        self.assert_refused(self.problems(NAME_OF, "shapes", "StrictReaderTests.test_never_good"),
                            "never has it read a good answer")
        self.assert_refused(self.problems(NAME_OF, "shapes", "StrictReaderTests.test_fails"), "does not pass")

    def test_a_test_that_never_calls_the_reader_does_not_sweep_it(self) -> None:
        self.assert_refused(self.problems(MARKER, "shapes", "StrictReaderTests.test_swept",
                                          refusals={MARKER: "None"}), "never calls it")

    def test_a_text_reader_must_refuse_an_empty_answer_and_a_blank_one_in_its_gate(self) -> None:
        self.assert_refused(self.problems(TEXT_OF, "text", "StrictReaderTests.test_text_blank_only"),
                            "never has it refuse an empty answer")
        self.assert_refused(self.problems(TEXT_OF, "text", "OtherTests.test_text"), "is not in its gate")
        self.assert_refused(self.problems(TEXT_OF, "text", "StrictReaderTests.test_missing"), "is not a test")

    def test_every_reader_of_this_checkout_is_swept(self) -> None:
        # The same check on the real tree, so that CI holds every reader to
        # it, not only a run of the mutants.
        self.assertEqual(checker.check_every_reader_is_swept(), [])

    def test_what_is_swept_and_what_is_a_reader_must_agree(self) -> None:
        problems = checker.check_every_reader_is_swept(
            self.root, swept={NAME_OF: ("shapes", f"{GATE}.test_swept")}, gates={TEXT_OF: GATE},
            refusals={MARKER: "None"})
        self.assertEqual(sorted(problems), sorted([
            f"{TEXT_OF}: not in malformed_answers.SWEPT",
            f"{NAME_OF}: in malformed_answers.SWEPT, but no reader",
            f"{MARKER}: in malformed_answers.REFUSALS, but not swept",
        ]))


if __name__ == "__main__":
    unittest.main()
