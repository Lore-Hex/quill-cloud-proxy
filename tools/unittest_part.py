"""Run one part of a test module's tests.

    python3 tools/unittest_part.py K/N tools.test_module [tools.test_other ...]

runs the K-th of every N of their tests, in the order unittest loads them, so
that the N parts together run each test once. For ci.yml, whose jobs run the
parts of its longest suites beside each other.
"""

from __future__ import annotations

import re
import sys
import unittest
from collections.abc import Iterator
from pathlib import Path


def tests_of(suite: unittest.TestSuite) -> Iterator[unittest.TestCase]:
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from tests_of(item)
        else:
            yield item


def part_of(tests: list[unittest.TestCase], part: int, parts: int) -> list[unittest.TestCase]:
    # Every N-th, not a run of neighbours: the slow tests of a suite are
    # mostly those of one class.
    return tests[part - 1::parts]


def main(arguments: list[str]) -> int:
    given = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", arguments[0]) if len(arguments) > 1 else None
    if given is None or int(given[1]) > int(given[2]):
        print(f"usage: {sys.argv[0]} K/N module [module ...], 1 <= K <= N", file=sys.stderr)
        return 2
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    # A module that cannot be imported is a test that fails, in one of the parts.
    tests = list(tests_of(unittest.defaultTestLoader.loadTestsFromNames(arguments[1:])))
    own = part_of(tests, int(given[1]), int(given[2]))
    if not own:
        print(f"no test for part {arguments[0]} of {len(tests)}", file=sys.stderr)
        return 1
    print(f"part {arguments[0]}: {len(own)} of {len(tests)} tests", flush=True)
    return 0 if unittest.TextTestRunner().run(unittest.TestSuite(own)).wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
