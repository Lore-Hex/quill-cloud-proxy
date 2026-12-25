#!/usr/bin/env python3
"""Go tests: a limit that ends a hung test is at least a minute.

A shared runner stops a process for seconds at a time. A test that gives an
answer 1, 5 or 30 seconds to arrive and fails otherwise is then red with
nothing wrong. Such a limit only has to end a hung test, so it is `hang`
(2 minutes) or more. Nor may a test fail because its own clock shows that more
than a few seconds went by. A test about a time runs on the clock of testing/synctest
(cmd/enclave: onTestClock), where a time is exact and passes at once. A long
limit has its own trap: where the code under test has a limit of its own that
is shorter, the test waits for that one and passes. So say what ended the wait:
the exact time on the fake clock, or context.Canceled and not DeadlineExceeded.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNIT = {"Microsecond": 0.000001, "Millisecond": 0.001, "Second": 1.0}
AMOUNT = r"(?:([\d_]+)\s*\*\s*)?time\.(Microsecond|Millisecond|Second)\b(?:\s*\*\s*([\d_]+))?"
# A case that waits this long and then fails the test, within three lines. One
# that only waits, to see that nothing happens meanwhile, cannot fail so.
IN_CASE = r"(?!\s*(?:\}|case|default))[^\n]*"
CASE = re.compile(r"case <-time\.After\(" + AMOUNT + r"\):\n(?:" + IN_CASE + r"\n){0,2}?" + IN_CASE + r"\bt\.(?:Fatal|Error)")
# A polling loop's end, a connection's, and a test server's patience.
UNTIL = re.compile(r"(?:deadline|limit|until|end)\s*:?=\s*time\.(?:Now\(\)\.Add|After)\(" + AMOUNT + r"\)"
                   r"|\.Set(?:Read|Write)?Deadline\(time\.Now\(\)\.Add\(" + AMOUNT + r"\)\)"
                   r"|\bRead(?:Header)?Timeout:\s*" + AMOUNT)
# A test that fails if more time than this went by. Time the process itself
# computed (cpuTime) is no such time: a stopped runner does not add to it.
SPENT = re.compile(r"\bif (?![^\n]*cpuTime\()[^\n]*(?:elapsed|took|waited|time\.Since\(\w+\)) >=? " + AMOUNT)


FUNC = re.compile(r"^func (?:\([^)\n]*\) )?(\w+)", re.M)
ON_FAKE_CLOCK = re.compile(r"(?:onTestClock\(|synctest\.Test\(t, )(\w+)\)")


def on_fake_clock(source: str, at: int) -> bool:
    """Whether this place runs under synctest: its function is handed to it, or
    calls it with a function literal that it is in."""
    begun = [match for match in FUNC.finditer(source, 0, at)]
    if not begun:
        return False
    if begun[-1][1] in ON_FAKE_CLOCK.findall(source):
        return True
    before = source[begun[-1].start():at]
    for literal in re.finditer(r"^(\t*)[^\n]*(?:onTestClock|inBubble|synctest\.Test)\((?:t, )?func\([^\n]*\n", before, re.M):
        if not re.search(r"^" + literal[1] + r"\}", before[literal.end():], re.M):
            return True
    return False


def short_limits(source: str) -> list[int]:
    """The lines of the limits under a minute, outside tests on the fake clock."""
    found = []
    for match in [*CASE.finditer(source), *UNTIL.finditer(source), *SPENT.finditer(source)]:
        seconds = 1.0
        for amount in filter(None, match.groups()):
            seconds *= UNIT.get(amount) or int(amount)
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
        self.assertEqual(short_limits("if err == nil || time.Since(start) > 500*time.Millisecond {"), [1])
        self.assertEqual(short_limits("if elapsed := time.Since(started); elapsed > 3*time.Second {"), [1])
        self.assertEqual(short_limits("if took := cpuTime(t) - start; took > time.Second {"), [])
        self.assertEqual(short_limits("end := time.Now().Add(time.Second)"), [1])
        self.assertEqual(short_limits("end := time.Now().Add(time.Second * 2)"), [1])
        self.assertEqual(short_limits("end := time.Now().Add(500_000 * time.Microsecond)"), [1])
        self.assertEqual(short_limits("end := time.Now().Add(time.Second * 120)"), [])
        self.assertEqual(short_limits("server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: h}"), [1])
        self.assertEqual(short_limits("server := &http.Server{ReadHeaderTimeout: 2 * time.Minute, Handler: h}"), [])
        self.assertEqual(short_limits('case <-time.After(1_000 * time.Millisecond):\n\tt.Fatal("late")'), [1])
        after = "func TestA(t *testing.T) {\n\tsynctest.Test(t, func(t *testing.T) {\n\t\twait()\n\t})\n\tdeadline := time.Now().Add(time.Second)\n"
        self.assertEqual(short_limits(after), [5])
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
