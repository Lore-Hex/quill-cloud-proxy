"""tools/fake_clock.py: the clock the shell tests of a rollout run on."""
from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fake_clock  # noqa: E402
from fake_clock import FakeClock  # noqa: E402


class FakeClockTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.clock = FakeClock(self.root)
        self.addCleanup(self.clock.close)

    def run_script(self, script: str) -> str:
        done = self.clock.run(["/bin/bash", "-c", script],
                              env={"PATH": f"{self.root}:{os.environ['PATH']}"})
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        return done.stdout

    def test_a_sleep_takes_exactly_its_time(self) -> None:
        self.assertEqual(self.run_script("a=$(date +%s); sleep 3600; echo $(( $(date +%s) - a ))"), "3600\n")
        self.assertEqual(self.clock.now, 3600)

    def test_the_first_to_wake_goes_first(self) -> None:
        script = "(sleep 30; echo late) & (sleep 10; echo early) & wait; echo end"
        self.assertEqual(self.run_script(script), "early\nlate\nend\n")
        self.assertEqual(self.clock.now, 30)

    def test_time_stands_still_while_a_shell_is_stopped_between_two_jobs(self) -> None:
        # The first job sleeps already when the shell stops. It goes on once
        # the clock has looked many times.
        script = ("(sleep 30; echo late) & kill -STOP $$; (sleep 10; echo early) & wait; echo end")
        looks = []
        look = fake_clock._processes

        def processes(session: int) -> dict[int, tuple[int, int, str]]:
            found = look(session)
            if found.get(session, (0, 0, ""))[2] == "T" and len(found) == 3:
                looks.append(self.clock.now)
                if len(looks) == 5:
                    os.kill(session, signal.SIGCONT)
            return found

        with mock.patch.object(fake_clock, "_processes", processes):
            self.assertEqual(self.run_script(script), "early\nlate\nend\n")
        self.assertEqual((looks[:5], self.clock.now), ([0] * 5, 30))

    def test_a_job_that_outlives_the_script_shows(self) -> None:
        for job in ("sleep 40", "sleep 40 >/dev/null 2>&1", "(sleep 15; sleep 25)"):
            with self.subTest(job=job):
                began = self.clock.now
                self.run_script(f"set -m; {job} & set +m; sleep 6")
                self.assertEqual(self.clock.now - began, 40)

    def test_without_its_clock_a_script_does_not_go_on(self) -> None:
        # As when the test is killed: nothing answers the sleepers any more.
        script = subprocess.Popen(["/bin/bash", "-c", "while :; do sleep 1; done"], start_new_session=True,
                                  env={"PATH": f"{self.root}:{os.environ['PATH']}"})
        try:
            give_up = time.monotonic() + fake_clock.HANG
            while not self.clock._sleepers:
                self.assertLess(time.monotonic(), give_up, "no sleep ever asked the clock")
                self.clock._serve(0.01)
            self.clock.close()
            self.assertEqual(script.wait(fake_clock.HANG), -signal.SIGKILL)
        finally:
            for pid in fake_clock._processes(script.pid):
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGKILL)
            script.wait()

    def test_a_sleeper_that_never_answers_ends_the_run(self) -> None:
        with mock.patch.object(fake_clock, "HANG", 1), self.assertRaisesRegex(fake_clock.ScriptHungError, "still runs after 1 real"):
            # It stops itself: a stop sent to a process that just starts can get lost.
            self.run_script("bash -c 'kill -STOP $$; exec sleep 30' & wait")

    def test_a_sleeper_that_stops_while_it_is_asked_ends_the_run(self) -> None:
        ask = self.clock._still_there

        def stop_and_ask(sleeper: fake_clock._Sleeper) -> bool:
            os.kill(sleeper.pid, signal.SIGSTOP)
            return ask(sleeper)

        with (mock.patch.object(fake_clock, "HANG", 1), mock.patch.object(self.clock, "_still_there", stop_and_ask),
              self.assertRaisesRegex(fake_clock.ScriptHungError, "still runs after 1 real")):
            self.run_script("sleep 30")

    def test_an_action_runs_at_its_moment(self) -> None:
        seen = []
        self.clock.after(7, lambda _pid: seen.append(self.clock.now))
        self.run_script("sleep 5; sleep 5")
        self.assertEqual((seen, self.clock.now), ([7], 10))

    def test_other_processes_may_have_any_name(self) -> None:
        # Linux cuts a process's name after 15 bytes, here inside a letter.
        odd = self.root / ("é" * 8)
        odd.symlink_to("/bin/bash")
        self.assertEqual(self.run_script(f"{odd} -c 'sleep 20; echo done; :'"), "done\n")
        self.assertEqual(self.clock.now, 20)


if __name__ == "__main__":
    unittest.main()
