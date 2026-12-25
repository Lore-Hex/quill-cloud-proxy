#!/usr/bin/env python3
"""Go tests: a limit that ends a hung test is at least a minute.

A shared runner stops a process for seconds at a time. A test that gives an
answer 1, 5 or 30 seconds to arrive and fails otherwise is then red with
nothing wrong. Such a limit only has to end a hung test, so it is `hang`
(2 minutes) or more. A test about a time runs on the clock of testing/synctest
(cmd/enclave: onTestClock), where a time is exact and passes at once.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNIT = {"Millisecond": 0.001, "Second": 1.0}
AMOUNT = r"(?:(\d+)\s*\*\s*)?time\.(Millisecond|Second)\b"
# A case that waits this long and then fails the test, within three lines. One
# that only waits, to see that nothing happens meanwhile, cannot fail so.
IN_CASE = r"(?!\s*(?:\}|case|default))[^\n]*"
CASE = re.compile(r"case <-time\.After\(" + AMOUNT + r"\):\n(?:" + IN_CASE + r"\n){0,2}?" + IN_CASE + r"\bt\.(?:Fatal|Error)")
# A polling loop's end, and a connection's.
UNTIL = re.compile(r"(?:deadline|limit)\s*:?=\s*time\.(?:Now\(\)\.Add|After)\(" + AMOUNT + r"\)"
                   r"|\.Set(?:Read|Write)?Deadline\(time\.Now\(\)\.Add\(" + AMOUNT + r"\)\)")


FUNC = re.compile(r"^func (?:\([^)\n]*\) )?(\w+)", re.M)
ON_FAKE_CLOCK = re.compile(r"(?:onTestClock\(|synctest\.Test\(t, )(\w+)\)")


def on_fake_clock(source: str, at: int) -> bool:
    """Whether this place runs under synctest: its function is handed to it, or
    calls it with a function literal further up."""
    begun = [match for match in FUNC.finditer(source, 0, at)]
    return bool(begun) and (begun[-1][1] in ON_FAKE_CLOCK.findall(source) or re.search(
        r"(?:onTestClock\(|synctest\.Test\(t, )func\(", source[begun[-1].start():at]) is not None)


def short_limits(source: str) -> list[int]:
    """The lines of the limits under a minute, outside tests on the fake clock."""
    found = []
    for match in [*CASE.finditer(source), *UNTIL.finditer(source)]:
        amount = [group for group in match.groups() if group]
        seconds = UNIT[amount[-1]] * (int(amount[0]) if len(amount) > 1 else 1)
        if seconds < 60 and not on_fake_clock(source, match.start()):
            found.append(source.count("\n", 0, match.start()) + 1)
    return sorted(found)


# What is left, by file. The numbers may only fall.
ALLOWED = {
    # Reads on for a moment to see that nothing more comes.
    "enclave-go/cmd/enclave/messages_system_role_test.go": 1,
}


class GoTestLimits(unittest.TestCase):
    maxDiff = None

    def test_no_new_short_limit(self) -> None:
        found = {}
        for path in sorted(ROOT.rglob("*_test.go")):
            if lines := short_limits(path.read_text(encoding="utf-8")):
                found[path.relative_to(ROOT).as_posix()] = lines
        self.assertEqual({name: len(lines) for name, lines in found.items()}, ALLOWED,
                         f"use `hang` or the fake clock; the limits are at {found}")

    def test_what_counts(self) -> None:
        self.assertEqual(short_limits('select {\ncase <-time.After(5 * time.Second):\n\tt.Fatal("late")\n}'), [2])
        self.assertEqual(short_limits('select {\ncase <-time.After(time.Second):\n\tstop()\n\tt.Errorf("late")\n}'), [2])
        self.assertEqual(short_limits("deadline := time.Now().Add(30 * time.Second)"), [1])
        self.assertEqual(short_limits("_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))"), [1])
        late = "\tdeadline := time.Now().Add(time.Second)\n}\n"
        self.assertEqual(short_limits("func TestA(t *testing.T) {\n\tonTestClock(testA)(t)\n}\nfunc testA() {\n" + late), [])
        self.assertEqual(short_limits("func TestA(t *testing.T) {\n\tsynctest.Test(t, func(t *testing.T) {\n" + late), [])
        self.assertEqual(short_limits("func TestA(t *testing.T) {\n\tonTestClock(testA)(t)\n}\nfunc testB() {\n" + late), [5])
        self.assertEqual(short_limits('case <-time.After(hang):\n\tt.Fatal("late")'), [])
        self.assertEqual(short_limits('case <-time.After(2 * time.Minute):\n\tt.Fatal("late")'), [])
        self.assertEqual(short_limits("case <-time.After(time.Millisecond):\n}\nif late() {\n\tt.Fatal()"), [])


if __name__ == "__main__":
    unittest.main()
