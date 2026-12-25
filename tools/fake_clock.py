"""A clock for shell scripts under test, on which waiting takes no real time.

The scripts of a rollout wait with `sleep` and read the time with `date +%s`.
`FakeClock(bin_dir)` writes both commands into bin_dir, which the test puts
first on the script's PATH, and `run` runs the script. The clock stands still
while any of the script's processes works. When all of them sleep, it moves to
the moment the first one wakes. A test can so check exact times, and a machine
that is slow, or stops for seconds, changes none of them.

A process works unless it is asleep on this clock, or has a child in its own
process group and the system says it sleeps: then it waits for the child. One
that is running, or stopped halfway, still has something to do. A shell that
watches a job in the background therefore counts as working only if the job has
its own group (`set -m`), as the gates' and the rollout's jobs do.

A run ends with the last process of the script. One that outlives the script
goes on to the end of its sleep, and the clock with it, so a job that a script
should have stopped shows in how long it took.

A sleep of less than a second is a poll of another process. Once the script's
own group is all that is left, there is nothing to wait for and it returns at
once, so what a script's polls cost does not depend on when they look.
"""
from __future__ import annotations

import contextlib
import os
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Only ends a test that would never end.
HANG = 240.0

SLEEP = '''#!{python} -IS
import _socket, os, sys
clock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
try:
    clock.connect({address!r})
    clock.send(b"%d %d\\n" % (os.getpid(), round(float(sys.argv[1]) * 1000)))
    while (word := clock.recv(1)) == b"?":  # still there?
        clock.send(b"!")
except OSError:
    word = b""
if word != b".":  # the test is gone, and with it the clock: no loop goes on without them
    os.killpg(0, 9)
'''

DATE = '''#!/bin/bash
case "$*" in
  "+%s" | "-u +%s") read -r now < "{now}"; echo "${{now}}" ;;
  *) echo "the fake clock cannot answer: date $*" >&2; exit 2 ;;
esac
'''


class ScriptHungError(AssertionError):
    """The script did not end. It says nothing about what the test looks for."""


@dataclass(eq=False)
class _Sleeper:
    connection: socket.socket
    pid: int = 0
    milliseconds: int = 0
    wakes: int = 0


@dataclass
class FakeClock:
    bin_dir: Path
    start: int = 1_800_000_000
    now: float = 0.0  # seconds since `start`
    _events: list[tuple[int, Callable[[int], object]]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._now = 0  # in milliseconds
        self._give_up = 0.0
        # Not under TMPDIR: the address of a socket holds about 100 characters.
        self._directory = tempfile.TemporaryDirectory(prefix="fake-clock-", dir="/tmp")  # noqa: S108
        self._sleepers: list[_Sleeper] = []
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        address = f"{self._directory.name}/clock"
        self._listener.bind(address)
        self._listener.listen(64)
        self._waiting = selectors.DefaultSelector()
        self._waiting.register(self._listener, selectors.EVENT_READ)
        self._now_file = Path(self._directory.name) / "now"
        self._move_to(0)
        for name, body in (("sleep", SLEEP.format(python=sys.executable, address=address)),
                           ("date", DATE.format(now=self._now_file))):
            (self.bin_dir / name).write_text(body)
            (self.bin_dir / name).chmod(0o755)

    def close(self) -> None:
        for sleeper in list(self._sleepers):
            self._forget(sleeper)
        self._waiting.close()
        self._listener.close()
        self._directory.cleanup()

    def after(self, seconds: float, action: Callable[[int], object]) -> None:
        """Call `action` with the script's pid once `seconds` more have passed."""
        self._events.append((self._now + round(seconds * 1000), action))
        self._events.sort(key=lambda event: event[0])

    def run(self, argv: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
        """subprocess.run, on this clock, with the output captured."""
        with tempfile.TemporaryFile("w+") as out, tempfile.TemporaryFile("w+") as err:
            script = subprocess.Popen(argv, start_new_session=True, stdin=subprocess.DEVNULL,
                                      stdout=out, stderr=err, **options)
            self._give_up = give_up = time.monotonic() + HANG
            pause = 0.001
            try:
                while script.poll() is None or _processes(script.pid):
                    if time.monotonic() > give_up:
                        raise ScriptHungError(f"{argv[:3]} still runs after {HANG:g} real seconds, "
                                             f"at {self.now:g} s of its own: {_processes(script.pid)}")
                    pause = 0.001 if self._serve(pause) or self._tick(script.pid) else min(2 * pause, 0.02)
            finally:
                for pid in _processes(script.pid):
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(pid, signal.SIGKILL)
                script.wait()
                self._events.clear()
            out.seek(0)
            err.seek(0)
            return subprocess.CompletedProcess(argv, script.returncode, out.read(), err.read())

    def _move_to(self, milliseconds: int) -> None:
        self._now, self.now = milliseconds, milliseconds / 1000
        new = self._now_file.with_suffix(".new")
        new.write_text(f"{self.start + milliseconds // 1000}\n")
        new.replace(self._now_file)

    def _forget(self, sleeper: _Sleeper) -> None:
        self._waiting.unregister(sleeper.connection)
        sleeper.connection.close()
        self._sleepers.remove(sleeper)

    def _wake(self, sleeper: _Sleeper) -> None:
        with contextlib.suppress(OSError):
            sleeper.connection.send(b".")
        self._forget(sleeper)

    def _serve(self, seconds: float) -> bool:
        """Hear from the sleepers for up to `seconds`; true if there was anything."""
        heard = self._waiting.select(seconds)
        for key, _ in heard:
            if key.fileobj is self._listener:
                connection, _ = self._listener.accept()
                sleeper = _Sleeper(connection)
                self._sleepers.append(sleeper)
                self._waiting.register(connection, selectors.EVENT_READ, sleeper)
                continue
            sleeper = key.data
            try:
                words = sleeper.connection.recv(64).split()
            except OSError:
                words = []
            if words:
                sleeper.pid, sleeper.milliseconds = map(int, words)
                sleeper.wakes = self._now + sleeper.milliseconds
            else:  # killed
                self._forget(sleeper)
        return bool(heard)

    def _still_there(self, sleeper: _Sleeper) -> bool:
        """A sleeper answers only after any signal it was sent, so one that was
        killed and has not noticed yet does not count as asleep."""
        try:
            sleeper.connection.settimeout(max(0.001, self._give_up - time.monotonic()))
            sleeper.connection.send(b"?")
            answer = sleeper.connection.recv(1)
            sleeper.connection.settimeout(None)
            return answer == b"!"
        except OSError:
            return False

    def _tick(self, session: int) -> bool:
        """Move on if everything sleeps; true if something woke."""
        if not self._sleepers or not all(sleeper.pid for sleeper in self._sleepers):
            return False
        processes = _processes(session)
        asleep = {sleeper.pid for sleeper in self._sleepers}
        waits = {parent for parent, group, _ in processes.values()
                 if parent in processes and processes[parent][1] == group}
        if not all(state == "S" and (pid in asleep or pid in waits) for pid, (_, _, state) in processes.items()):
            return False
        for sleeper in list(self._sleepers):
            if not self._still_there(sleeper):
                self._forget(sleeper)
                return True
        if _processes(session) != processes:  # not one moment's picture
            return False
        groups = {group for _, group, _ in processes.values()}
        polls = [s for s in self._sleepers if s.milliseconds < 1000 and groups == {processes[s.pid][1]}]
        if polls:
            for sleeper in polls:
                self._wake(sleeper)
            return True
        first = min(sleeper.wakes for sleeper in self._sleepers)
        if self._events and self._events[0][0] <= first:
            moment, action = self._events.pop(0)
            self._move_to(max(moment, self._now))
            action(session)
            return True
        self._move_to(first)
        for sleeper in [s for s in self._sleepers if s.wakes == first]:
            self._wake(sleeper)
        return True


def _processes(session: int) -> dict[int, tuple[int, int, str]]:
    """The session's living processes: {pid: (parent, process group, state)},
    where the state is "S" for one that sleeps until something happens."""
    found = {}
    if os.path.isdir("/proc/self"):
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            try:
                # In bytes: a process may have given itself any name.
                stat = Path(f"/proc/{name}/stat").read_bytes()
            except OSError:  # it has just ended
                continue
            state, parent, group, own = stat.decode(errors="replace").rpartition(")")[2].split()[:4]
            if int(own) == session and state not in "ZX":
                found[int(name)] = (int(parent), int(group), state)
        return found
    listed = subprocess.run(["/bin/ps", "-axo", "pid=,ppid=,pgid=,stat="],
                            capture_output=True, text=True, errors="replace", check=True).stdout
    for line in listed.splitlines():
        pid, parent, group, state = line.split(None, 3)
        with contextlib.suppress(OSError):
            if not state.startswith("Z") and os.getsid(int(pid)) == session:
                # macOS says "I" of a process that has slept for long.
                found[int(pid)] = (int(parent), int(group), state[0].replace("I", "S"))
    return found
