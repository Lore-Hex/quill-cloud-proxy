"""Closing an SSM forward stops the session-manager-plugin, not just the AWS CLI."""

import io
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import aws_gateway_rollout as rollout  # noqa: E402

# Stands in for `aws ssm start-session`. Like AWS CLI v2 it ignores the
# signals a user types (SIGINT, SIGQUIT, SIGTSTP) while the plugin runs, keeps
# SIGTERM's default action, and waits for the plugin in its own process group.
FAKE_CLI = """#!{python}
import json, os, signal, subprocess, sys
for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP):
    signal.signal(s, signal.SIG_IGN)
if os.environ.get("FAKE_CLI_FAILS"):
    sys.exit(255)
args = sys.argv[1:]
port = json.loads(args[args.index("--parameters") + 1])["localPortNumber"][0]
sys.exit(subprocess.call([sys.executable, os.environ["FAKE_PLUGIN"], port]))
"""

# Stands in for session-manager-plugin's port forward. SIGINT is one of its
# control signals: it ends the session (the agent's TerminateSession flag,
# recorded here as a file) and exits. SIGTERM is not one, so it keeps its
# default action. Go's signal.Notify re-enables a SIGINT inherited as ignored;
# the explicit handler does the same here.
FAKE_PLUGIN = """
import os, signal, socket, sys
from pathlib import Path
state = Path(os.environ["FAKE_STATE"])
(state / "plugin.pid.tmp").write_text(str(os.getpid()))
os.replace(state / "plugin.pid.tmp", state / "plugin.pid")
def end_session(signum, frame):
    (state / "session-ended").write_text(str(signum))
    os._exit(0)
signal.signal(signal.SIGINT, signal.SIG_IGN if os.environ.get("FAKE_PLUGIN_IGNORES_INTERRUPT") else end_session)
signal.signal(signal.SIGTERM, signal.SIG_DFL)
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", int(sys.argv[1])))
server.listen()
while True:
    conn, _ = server.accept()
    conn.close()
"""

INSTANCE = "i-0123456789abcdef0"


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def gone(pid: int, timeout: float = 5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not alive(pid):
            return True
        time.sleep(0.05)
    return False


class SsmForwardTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        bin_dir = self.state / "bin"
        bin_dir.mkdir()
        cli = bin_dir / "aws"
        cli.write_text(FAKE_CLI.format(python=sys.executable))
        cli.chmod(cli.stat().st_mode | stat.S_IXUSR)
        plugin = self.state / "plugin.py"
        plugin.write_text(FAKE_PLUGIN)
        env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "FAKE_PLUGIN": str(plugin),
               "FAKE_STATE": str(self.state)}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.kill_leftovers)
        self.started = []
        real_popen = subprocess.Popen

        def popen(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            self.started.append(process)
            return process

        patcher = mock.patch.object(rollout.subprocess, "Popen", side_effect=popen)
        patcher.start()
        self.addCleanup(patcher.stop)

    def kill_leftovers(self):
        pid_file = self.state / "plugin.pid"
        if pid_file.exists() and alive(int(pid_file.read_text())):
            os.kill(int(pid_file.read_text()), signal.SIGKILL)
        for process in self.started:
            if process.poll() is None:
                process.kill()
                process.wait()

    def plugin_pid(self) -> int:
        deadline = time.monotonic() + 10
        pid_file = self.state / "plugin.pid"
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        return int(pid_file.read_text())

    def test_the_fake_reproduces_the_orphan_that_sigterm_left(self):
        # The old close: SIGTERM to the CLI only. The CLI dies, the plugin
        # keeps running with the session open and nothing ended it.
        process = subprocess.Popen(
            ["aws", "ssm", "start-session", "--parameters", '{"localPortNumber": ["0"]}'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pid = self.plugin_pid()
        process.terminate()
        process.wait(timeout=10)
        self.assertEqual(process.returncode, -signal.SIGTERM)
        self.assertFalse(gone(pid, timeout=1), "the plugin should outlive a SIGTERM to the CLI")
        self.assertFalse((self.state / "session-ended").exists())

    def test_closing_a_forward_ends_the_session_and_stops_the_plugin(self):
        with rollout.ssm_forward("eu-west-3", INSTANCE) as port:
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
            pid = self.plugin_pid()
            self.assertTrue(alive(pid))
        self.assertTrue(gone(pid))
        # The plugin ended the session itself on SIGINT, and the CLI then
        # returned normally instead of being killed.
        self.assertEqual((self.state / "session-ended").read_text(), str(int(signal.SIGINT)))
        (process,) = self.started
        self.assertEqual(process.returncode, 0)
        self.assertIs(rollout.subprocess.Popen.call_args.kwargs["start_new_session"], True)

    def test_an_error_inside_the_forward_still_stops_the_plugin(self):
        with self.assertRaisesRegex(RuntimeError, "probe failed"), rollout.ssm_forward("eu-west-1", INSTANCE):
            pid = self.plugin_pid()
            raise RuntimeError("probe failed")
        self.assertTrue(gone(pid))
        self.assertTrue((self.state / "session-ended").exists())

    def test_a_forward_that_dropped_during_the_body_keeps_the_body_error(self):
        # The plugin dies and the CLI exits while the probe runs. Closing must
        # not replace the probe's error with one about an unreaped leader.
        with self.assertRaisesRegex(RuntimeError, "probe failed"), rollout.ssm_forward("eu-west-1", INSTANCE):
            os.kill(self.plugin_pid(), signal.SIGKILL)
            time.sleep(1)
            raise RuntimeError("probe failed")
        self.assertNotEqual(self.started[0].returncode, None)

    def test_a_cli_that_exits_before_the_forward_opens_raises_forward_error(self):
        os.environ["FAKE_CLI_FAILS"] = "1"
        with mock.patch.object(rollout.sys, "stderr", new_callable=io.StringIO) as stderr, \
             self.assertRaisesRegex(rollout.ForwardError, "ended"), rollout.ssm_forward("eu-west-3", INSTANCE):
            self.fail("the forward never opened")
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(self.started[0].returncode, 255)

    def test_a_plugin_that_ignores_the_interrupt_is_killed_after_the_grace_period(self):
        os.environ["FAKE_PLUGIN_IGNORES_INTERRUPT"] = "1"
        with mock.patch.object(rollout, "FORWARD_STOP_SECONDS", 1):
            with rollout.ssm_forward("eu-west-3", INSTANCE):
                pid = self.plugin_pid()
                closed = time.monotonic()
            waited = time.monotonic() - closed
        self.assertTrue(gone(pid))
        self.assertFalse((self.state / "session-ended").exists())
        self.assertGreaterEqual(waited, 1)
        self.assertEqual(self.started[0].returncode, -signal.SIGKILL)


class StopForwardTest(unittest.TestCase):
    def test_interrupts_then_kills_and_reports_a_survivor(self):
        process = mock.Mock(pid=4242)
        process.poll.return_value = None
        sent = []
        with mock.patch.object(rollout.os, "killpg", side_effect=lambda pgid, sig: sent.append((pgid, sig))), \
             mock.patch.object(rollout, "FORWARD_STOP_SECONDS", 0.2):
            self.assertFalse(rollout.stop_forward(process))
        delivered = [sig for _, sig in sent if sig != 0]
        self.assertEqual(delivered, [signal.SIGINT, signal.SIGKILL])
        self.assertEqual({pgid for pgid, _ in sent}, {4242})

    def test_a_group_that_is_already_gone_is_stopped(self):
        process = mock.Mock(pid=4242)
        process.poll.return_value = 0
        with mock.patch.object(rollout.os, "killpg", side_effect=ProcessLookupError):
            self.assertTrue(rollout.stop_forward(process))

    def test_a_group_macos_refuses_to_signal_does_not_raise(self):
        # macOS answers EPERM for a group whose only member is a zombie.
        def killpg(pgid, sig):
            raise ProcessLookupError if sig == 0 else PermissionError

        process = mock.Mock(pid=4242)
        process.poll.return_value = 0
        with mock.patch.object(rollout.os, "killpg", side_effect=killpg):
            self.assertTrue(rollout.stop_forward(process))

    def test_an_interrupt_while_waiting_kills_the_group_and_propagates(self):
        process = mock.Mock(pid=4242)
        process.poll.return_value = None
        sent = []
        with mock.patch.object(rollout.os, "killpg", side_effect=lambda pgid, sig: sent.append(sig)), \
             mock.patch.object(rollout.time, "sleep", side_effect=KeyboardInterrupt), \
             self.assertRaises(KeyboardInterrupt):
            rollout.stop_forward(process)
        self.assertEqual([sig for sig in sent if sig != 0], [signal.SIGINT, signal.SIGKILL])


class SessionNameTest(unittest.TestCase):
    NAME = "rollout-${{ github.run_id }}-${{ github.run_attempt }}-${{ github.job }}"

    def test_every_job_assumes_the_role_under_its_own_session_name(self):
        text = (ROOT / ".github/workflows/rollout-aws-gateway.yml").read_text()
        self.assertNotIn("GitHubActions", text)
        workflow = yaml.safe_load(text)
        steps = [(job, step) for job, spec in workflow["jobs"].items() for step in spec.get("steps", [])
                 if "/aws-credentials@" in step.get("uses", "")]
        self.assertEqual(len(steps), 11)
        for job, step in steps:
            self.assertEqual(step["with"]["role-to-assume"], "${{ env.AWS_ROLLOUT_ROLE_ARN }}", job)
            self.assertEqual(step["with"]["role-session-name"], self.NAME, job)
            # STS: at most 64 characters of [\w+=,.@-]. Assume a 12-digit run
            # id and a two-digit attempt.
            longest = f"rollout-{'9' * 12}-99-{job}"
            self.assertLessEqual(len(longest), 64, job)
            self.assertRegex(longest, r"^[\w+=,.@-]+$", job)


if __name__ == "__main__":
    unittest.main()
