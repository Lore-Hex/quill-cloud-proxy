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

What counts is what reaches the reader (round 9): a shape run under its
label while the reader is handed something else, a listing's labels on
answers made by hand, and the empty or blank output of a command that failed
are refused too, here and on copies of this checkout with one test cut off
from its reader.

And only what reaches the reader itself (round 10): a shape a test's own
fake makes and drops on the way (json.dumps(shape), and then "{}"), a
default or a constant argument that happens to equal a shape's value ("",
[]), and a single shape handed are refused too.

And a shape is one by what it says (round 11): the same shapes made twice
are no more shapes, and a constant that equals every shape's value is no
shape handed even when every shape is text (a blank one and an empty one
alike): the parameter that holds the value on a good call is the one the
reader reads it in.

A mutant is killed only by a test that fails on what it changed (round 11):
one whose code cannot run as written (a name it uses is not defined, a call
that does not fit its function, even where the code catches what that
raises, or a command not found) is build-broken (MutantsThatCannotRun).
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

import check_balancer_mutations as checker  # noqa: E402

READER = '''
import json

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


def name_by(run):
    """A reader of what its runner answers: the answer's name, by the value rule."""
    return identity(json.loads(run(["fake"]))["name"])


def labelled(raw, prefix=""):
    """A reader good for "a" alone, with a prefix that is blank unless given."""
    if raw != "a":
        raise ValueError("not a")
    return prefix + raw


def first_name(answer, extra):
    """A reader of the first of an answer's names, by the value rule, and extras."""
    return [identity(answer["names"][0]), *extra]


def bare(raw):
    """A reader of a name alone, by the value rule."""
    return identity(raw)
'''

TESTS = '''
import json
import subprocess
import unittest

import fake_reader as reader
from malformed_answers import NOTHING, cloud_dns_listings, value_shapes

GOOD = {"name": "a"}
LISTED = {"names": ["a"]}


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

    def test_shapes_not_handed(self):
        # Every shape is made and run under its own label; the reader is
        # handed an answer made by hand.
        for label, _answer in value_shapes(GOOD):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.name_of({"name": None})
        self.assertEqual(reader.name_of(GOOD), "a")

    def test_listing_labels(self):
        # A listing's labels ("null", "an empty answer", "the value rule:
        # ..."), on answers made by hand.
        for label, _answer in cloud_dns_listings("r.", "A", "192.0.2.1"):
            with self.subTest(answer=f"by hand, {label}"), self.assertRaises(ValueError):
                reader.name_of({"name": None})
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

    def test_text_failed(self):
        # An empty answer and a blank one, from a command that failed.
        for text in ("", " \\n"):
            with self.subTest(answer=repr(text)), self.assertRaises(ValueError):
                reader.text_of(subprocess.CompletedProcess(["fake"], 1, stdout=text, stderr=""))
        self.assertEqual(reader.text_of(printed("x")), "x")

    def test_text_blank_only(self):
        with self.assertRaises(ValueError):
            reader.text_of(printed(" \\n"))
        self.assertEqual(reader.text_of(printed("x")), "x")

    def test_runner_hands_the_shapes(self):
        for label, answer in value_shapes(GOOD):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.name_by(lambda command: json.dumps(answer))
        self.assertEqual(reader.name_by(lambda command: json.dumps(GOOD)), "a")

    def test_runner_drops_the_shapes(self):
        # The runner makes each shape's JSON, drops it, and answers "{}".
        for label, answer in value_shapes(GOOD):
            with self.subTest(answer=label), self.assertRaises(KeyError):
                reader.name_by(lambda command: (json.dumps(answer), "{}")[1])
        self.assertEqual(reader.name_by(lambda command: json.dumps(GOOD)), "a")

    def test_default_blank(self):
        # Every shape is made and dropped; the reader is handed an answer by
        # hand, and its prefix, blank unless given, equals a shape's value.
        for label, _answer in value_shapes(GOOD):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.labelled("handcrafted")
        self.assertEqual(reader.labelled("a"), "a")

    def test_constant_blank(self):
        # A blank prefix given in every subtest, and another on the good call.
        for label, _answer in value_shapes(LISTED):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.labelled("handcrafted", "")
        self.assertEqual(reader.labelled("a", "x"), "xa")

    def test_listed_swept(self):
        for label, answer in value_shapes(LISTED):
            if label.startswith("names with an entry twice"):
                continue  # the first name is still "a"
            with self.subTest(answer=label), self.assertRaises((ValueError, IndexError)):
                reader.first_name(answer, [])
        self.assertEqual(reader.first_name(LISTED, []), ["a"])

    def test_constant_empty_list(self):
        # Every shape is made and dropped; the extras, [] in every call,
        # equal one shape's value.
        for label, _answer in value_shapes(LISTED):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.first_name({"names": [" "]}, [])
        self.assertEqual(reader.first_name(LISTED, []), ["a"])

    def test_one_shape(self):
        # One shape handed; every other subtest is handed an answer by hand.
        for label, answer in value_shapes(LISTED):
            with self.subTest(answer=label), self.assertRaises((ValueError, IndexError)):
                reader.first_name(answer if label == "names empty" else {"names": [" "]}, [])
        self.assertEqual(reader.first_name(LISTED, []), ["a"])

    def test_constant_blank_every_shape_text(self):
        # Round 11: test_constant_blank over GOOD, whose shapes are all text:
        # the blank prefix equals the empty shape's value and the blank one's
        # stripped, in every subtest.
        for label, _answer in value_shapes(GOOD):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.labelled("handcrafted", "")
        self.assertEqual(reader.labelled("a", "x"), "xa")

    def test_one_shape_made_twice(self):
        # Round 11: test_one_shape over every shape made twice.
        for label, answer in value_shapes(LISTED) + value_shapes(LISTED):
            with self.subTest(answer=label), self.assertRaises((ValueError, IndexError)):
                reader.first_name(answer if label == "names empty" else {"names": [" "]}, [])
        self.assertEqual(reader.first_name(LISTED, []), ["a"])

    def test_bare_swept(self):
        # The value itself, handed as the reader's one argument: each shape
        # hands it its value, and the good call the good one.
        for label, answer in value_shapes(GOOD):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.bare(answer["name"])
        self.assertEqual(reader.bare("a"), "a")

    def test_bare_swept_twice(self):
        for label, answer in value_shapes(GOOD) + value_shapes(GOOD):
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.bare(answer["name"])
        self.assertEqual(reader.bare("a"), "a")


class OtherTests(unittest.TestCase):
    def test_text(self):
        for label, answer in NOTHING[:2]:
            with self.subTest(answer=label), self.assertRaises(ValueError):
                reader.text_of(printed(answer))
        self.assertEqual(reader.text_of(printed("x")), "x")
'''

GATE = "tools/test_fake.py:StrictReaderTests"
NAME_OF, MARKER, TEXT_OF = "tools/fake_reader.py:name_of", "tools/fake_reader.py:marker", "tools/fake_reader.py:text_of"
NAME_BY, LABELLED, FIRST_NAME = ("tools/fake_reader.py:name_by", "tools/fake_reader.py:labelled",
                                 "tools/fake_reader.py:first_name")
BARE = "tools/fake_reader.py:bare"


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
        for test in ("test_names_only", "test_shapes_unused", "test_refusals_by_hand", "test_shapes_not_handed",
                     "test_listing_labels"):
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

    def test_what_a_fake_makes_and_drops_is_handed_to_no_reader(self) -> None:
        # Round 10: the runner, the test's own, makes each shape's JSON and
        # answers "{}". Before, anything returned anywhere under the reader
        # counted as handed to it.
        self.assertEqual(self.problems(NAME_BY, "shapes", "StrictReaderTests.test_runner_hands_the_shapes"), [])
        self.assert_refused(self.problems(NAME_BY, "shapes", "StrictReaderTests.test_runner_drops_the_shapes"),
                            "never has it refuse an answer a value shape maker made")

    def test_a_default_or_a_constant_that_equals_a_shapes_value_is_no_shape_handed(self) -> None:
        # Round 10: a parameter that holds "" or [] whatever the subtest,
        # its default or a constant, equals the value of a shape; the reader
        # was handed an answer made by hand. Before, that was a shape handed.
        self.assertEqual(self.problems(FIRST_NAME, "shapes", "StrictReaderTests.test_listed_swept"), [])
        for reader, test in ((LABELLED, "test_default_blank"), (LABELLED, "test_constant_blank"),
                             (FIRST_NAME, "test_constant_empty_list")):
            with self.subTest(test=test):
                self.assert_refused(self.problems(reader, "shapes", f"StrictReaderTests.{test}"),
                                    "never has it refuse an answer a value shape maker made")

    def test_one_shape_handed_is_not_a_sweep(self) -> None:
        self.assert_refused(self.problems(FIRST_NAME, "shapes", "StrictReaderTests.test_one_shape"),
                            "two at least (")
        # Round 11: nor is it with every shape made twice. Each copy was a
        # shape of its own before.
        self.assert_refused(self.problems(FIRST_NAME, "shapes", "StrictReaderTests.test_one_shape_made_twice"),
                            "two at least (")

    def test_a_constant_that_equals_every_text_shapes_value_is_no_shape_handed(self) -> None:
        # Round 11: every shape of GOOD is text, so the blank prefix equals a
        # value of each, in every subtest, and no subtest held anything
        # else there. On the good call it holds "x", not the good value "a":
        # the reader does not read the name there.
        self.assert_refused(self.problems(LABELLED, "shapes", "StrictReaderTests.test_constant_blank_every_shape_text"),
                            "never has it refuse an answer a value shape maker made")
        # The value handed where the reader reads it still is a shape handed,
        # once a shape however often it is made.
        self.assertEqual(self.problems(BARE, "shapes", "StrictReaderTests.test_bare_swept"), [])
        self.assertEqual(self.problems(BARE, "shapes", "StrictReaderTests.test_bare_swept_twice"), [])

    def test_a_test_that_never_calls_the_reader_does_not_sweep_it(self) -> None:
        self.assert_refused(self.problems(MARKER, "shapes", "StrictReaderTests.test_swept",
                                          refusals={MARKER: "None"}), "never calls it")

    def test_a_text_reader_must_refuse_an_empty_answer_and_a_blank_one_in_its_gate(self) -> None:
        self.assert_refused(self.problems(TEXT_OF, "text", "StrictReaderTests.test_text_blank_only"),
                            "never has it refuse an empty answer")
        # What a command that failed printed is a failure, which any reader
        # refuses: not an empty answer, nor a blank one.
        problems = self.problems(TEXT_OF, "text", "StrictReaderTests.test_text_failed")
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("never has it refuse an empty answer", problems[0])
        self.assertIn("never has it refuse a blank answer", problems[1])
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


class OneTestCutOffFromItsReader(unittest.TestCase):
    """The check on a copy of this checkout's tools with one edit to one
    test, which still passes: its reader is no longer handed the shapes, or
    no longer reads a good answer (review, round 9)."""

    def copy_with(self, relative: str, old: str, new: str) -> Path:
        root = Path(tempfile.mkdtemp(prefix="swept-copy-"))
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copytree(TOOLS, root / "tools", ignore=shutil.ignore_patterns("__pycache__"))
        path = root / relative
        text = path.read_text()
        self.assertEqual(text.count(old), 1, old)
        path.write_text(text.replace(old, new))
        return root

    @staticmethod
    def problems(root: Path, readers: tuple[str, ...], refusals: dict | None = None) -> list[str]:
        import malformed_answers
        gates = {f"{relative}:{name}": test for relative, test, names in checker.READERS for name in names}
        return checker.check_every_reader_is_swept(
            root, swept={reader: malformed_answers.SWEPT[reader] for reader in readers},
            gates={reader: gates[reader] for reader in readers},
            refusals={reader: malformed_answers.REFUSALS[reader] for reader in readers
                      if reader in malformed_answers.REFUSALS} if refusals is None else refusals)

    def test_a_check_handed_none_in_place_of_each_shape(self) -> None:
        reader = "tools/cloud_dns_records.py:one_of"
        root = self.copy_with("tools/test_reconcile_enclave_dns.py",
                              'one_of(shaped["state"], ("HEALTHY", "UNHEALTHY"))',
                              'one_of(None, ("HEALTHY", "UNHEALTHY"))')
        problems = self.problems(root, (reader,))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(f"{reader}: ", problems[0])
        self.assertIn("never has it refuse an answer a value shape maker made", problems[0])

    def test_the_roll_guard_without_its_value_shapes(self) -> None:
        readers = tuple(f"tools/gcp_gateway_balancer.py:{name}"
                        for name in ("address", "_ipv4", "backend_service", "backends", "preroll"))
        cut = """        served = service({"us-central1": 1.0, "us-east4": 0.0, "europe-west4": 1.0})
        for label, answer in value_shapes(served, keys={"backends": ("group",)},
                                          unread=frozenset({"description", "backends[].balancingMode"})):
            cases.append((f"mixed, the backend service, the value rule: {label}",
                          self.production(state=mixed, backend=json.dumps(answer))))
        for label, answer in value_shapes({"name": balancer.ADDRESS, "address": ADDRESS},
                                          unread=frozenset({"name"})):
            cases.append((f"off, the address, the value rule: {label}",
                          self.production(state=off, address=json.dumps(answer))))
"""
        kept = """        served = service({"us-central1": 1.0, "us-east4": 0.0, "europe-west4": 1.0})
"""
        problems = self.problems(self.copy_with("tools/test_gcp_gateway_balancer.py", cut, kept), readers)
        # The roll guard itself (preroll) is still handed the setting's and
        # the canonical record's listings; what reads the address and the
        # backend service is handed answers made by hand alone.
        self.assertEqual([problem.partition(": ")[0] for problem in problems], sorted(readers[:4]), problems)
        for problem in problems:
            self.assertIn("never has it refuse an answer a value shape maker made", problem)

    def test_the_address_read_whose_runner_drops_each_shape(self) -> None:
        # Round 10 (review): the runner of the address test makes each
        # shape's JSON, drops it, and answers "{}". The test still passes:
        # "{}" names no address either.
        reader = "tools/sync-route53-api-aliases.py:_balancer_address"
        old = "self.assert_unreadable(*self.read(lambda command: json.dumps(answer), SYNC._balancer_address))"
        root = self.copy_with("tools/test_sync_route53_api_aliases.py", old, old.replace(
            "lambda command: json.dumps(answer)", 'lambda command: (json.dumps(answer), "{}")[1]'))
        problems = self.problems(root, (reader,))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(f"{reader}: ", problems[0])
        self.assertIn("never has it refuse an answer a value shape maker made", problems[0])
        # As it is, it is swept.
        self.assertEqual(self.problems(TOOLS.parent, (reader,)), [])

    def test_a_reader_that_refuses_by_false_without_its_positive_controls(self) -> None:
        reader = "tools/gcp_gateway_balancer.py:health_check_requires_readiness"
        cut = """        # Positive controls: the API leaves out a field at its default.
        for check in (health_check(), health_check(portSpecification=None, proxyHeader=None)):
            self.assertIs(self.read(lambda command: json.dumps(check),
                                    lambda: balancer.health_check_requires_readiness(backend))[0], True)
"""
        root = self.copy_with("tools/test_gcp_gateway_balancer.py", cut, "")
        problems = self.problems(root, (reader,))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("never has it read a good answer", problems[0])
        # It refuses by answering False (malformed_answers.REFUSALS): without
        # that, each False would be a good answer read.
        self.assertEqual(self.problems(root, (reader,), refusals={}), [])


MODULE = """
import helper


def total(values):
    try:
        return sum(values)
    except Exception:  # what a total of anything else is
        return None


def parse(text):
    return int(text)


def scaled(values):
    return helper.times(total(values), 2)


def probed():
    try:
        undefined_on_purpose  # noqa: F821 - a NameError its own code catches
    except NameError:
        return True
"""

HELPER = """
def times(value, factor):
    return value * factor
"""

MODULE_TESTS = """
import unittest

import mod


class ModTests(unittest.TestCase):
    def test_total(self):
        self.assertTrue(mod.probed())
        self.assertEqual(mod.total([1, 2]), 3)

    def test_parse(self):
        self.assertEqual(mod.parse("7"), 7)

    def test_scaled(self):
        self.assertEqual(mod.scaled([1, 2]), 6)


if __name__ == "__main__":
    unittest.main()
"""

SCRIPT = """#!/bin/bash
set -euo pipefail
double() { echo $(( $1 * 2 )); }
[ "$(double 3)" = 6 ] || { echo "wrong"; exit 1; }
echo ok
"""


class MutantsThatCannotRun(unittest.TestCase):
    """run_gate and judged on a small tree of their own, with one mutant at a
    time: a kill is a test that fails on what the mutant changed; a mutant
    whose code cannot run as written is build-broken, whatever its test
    says (review, round 11)."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="mutants-that-cannot-run-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.copy = self.root / "repo"
        tools = self.copy / "tools"
        tools.mkdir(parents=True)
        (tools / "mod.py").write_text(MODULE)
        (tools / "helper.py").write_text(HELPER)
        (tools / "test_mod.py").write_text(MODULE_TESTS)
        (tools / "double.sh").write_text(SCRIPT)
        self.scratch = {"TMPDIR": self.root / "tmp", "RUNNER_TEMP": self.root / "runner-temp"}
        for folder in self.scratch.values():
            folder.mkdir()
        # Run as a mutation run's gate, this process has a watch of its own
        # on its path: run_gate must put its own there.
        saved = {key: os.environ.pop(key) for key in ("PYTHONPATH", "BALANCER_MUTANT_WATCH") if key in os.environ}
        self.addCleanup(os.environ.update, saved)

    def verdict(self, test: str, relative: str, old: str, new: str) -> dict:
        path = self.copy / relative
        original = path.read_text()
        baseline = checker.run_gate(self.copy, test, self.scratch, self.root / "watch")
        self.assertEqual(baseline["result"], "survived", baseline)
        self.assertEqual(original.count(old), 1)
        path.write_text(original.replace(old, new))
        try:
            return checker.judged(checker.run_gate(self.copy, test, self.scratch, self.root / "watch"), baseline)
        finally:
            path.write_text(original)

    def test_a_name_that_is_not_defined_is_build_broken_even_where_it_is_caught(self) -> None:
        # The code catches the NameError and answers None, so the test fails
        # on its assertion: before, a kill.
        verdict = self.verdict("tools/test_mod.py:ModTests.test_total", "tools/mod.py",
                               "        return sum(values)\n", "        return sum(valuez)\n")
        self.assertEqual(verdict["result"], "build-broken", verdict)
        self.assertEqual(verdict["unrunnable"], ["NameError: name 'valuez' is not defined"])

    def test_a_call_that_does_not_fit_its_function_is_build_broken(self) -> None:
        verdict = self.verdict("tools/test_mod.py:ModTests.test_scaled", "tools/mod.py",
                               "helper.times(total(values), 2)", "helper.times(total(values))")
        self.assertEqual(verdict["result"], "build-broken", verdict)
        self.assertEqual(len(verdict["unrunnable"]), 1, verdict)
        self.assertIn("TypeError: ", verdict["unrunnable"][0])
        self.assertIn("missing 1 required positional argument", verdict["unrunnable"][0])

    def test_a_kill_on_an_assertion_or_on_an_error_its_change_raises_is_a_kill(self) -> None:
        # And the NameError the code itself catches on every run (probed)
        # is not held against the mutant.
        verdict = self.verdict("tools/test_mod.py:ModTests.test_total", "tools/mod.py",
                               "        return sum(values)\n", "        return sum(values) + 1\n")
        self.assertEqual((verdict["result"], verdict["how"], verdict["unrunnable"]), ("red", "an assertion", []))
        verdict = self.verdict("tools/test_mod.py:ModTests.test_parse", "tools/mod.py",
                               "    return int(text)\n", '    return int(text + "x")\n')
        self.assertEqual((verdict["result"], verdict["how"], verdict["raised"], verdict["unrunnable"]),
                         ("red", "an error", ["ValueError"], []))

    def test_a_command_not_found_is_build_broken(self) -> None:
        verdict = self.verdict("tools/double.sh", "tools/double.sh", '"$(double 3)"', '"$(dbl 3)"')
        self.assertEqual(verdict["result"], "build-broken", verdict)
        self.assertEqual(len(verdict["unrunnable"]), 1, verdict)
        self.assertIn("command not found", verdict["unrunnable"][0])
        verdict = self.verdict("tools/double.sh", "tools/double.sh", "$(( $1 * 2 ))", "$(( $1 * 3 ))")
        self.assertEqual((verdict["result"], verdict["how"], verdict["unrunnable"]), ("red", "its exit status", []))

    def test_every_gate_runs_under_the_watch_in_a_mutation_run(self) -> None:
        # main() judges every mutant through run_gate and judged.
        source = Path(checker.__file__).read_text()
        main = source[source.index("def main(names"):]
        self.assertIn("run_gate(copy, test, scratch, watch)", main)
        self.assertIn("judged(run(test), baselines[test])", main)
        self.assertNotIn("subprocess.run(  # noqa: S603", main)


if __name__ == "__main__":
    unittest.main()
