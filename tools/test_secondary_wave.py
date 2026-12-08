#!/usr/bin/env python3
"""Execute tools/roll-secondary-wave.sh with every cloud call stubbed.

The real wave runner, the real tools/roll-secondary-region.sh workers and a
real advisory lock (fcntl, same semantics as util-linux flock) run; gcloud,
uv, curl and the per-step tools are stubs that log and can block, fail or
inject a peer failure at an exact point.
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# A mutation run's watch, as in tools/test_balancer_off_is_today.py.
WATCH = {key: os.environ[key] for key in ("PYTHONPATH", "BALANCER_MUTANT_WATCH", "PYTHONDONTWRITEBYTECODE")
         if key in os.environ and ("BALANCER_MUTANT_WATCH" in os.environ or key == "PYTHONDONTWRITEBYTECODE")}
# CI runs Linux bash 5; macOS /bin/bash is 3.2. TR_TEST_BASH runs the scripts
# under test with another bash (for example Homebrew's) to match CI locally.
TEST_BASH = os.environ.get("TR_TEST_BASH", "/bin/bash")
EU = ["europe-west4", "quill-enclave-mig-eu", "quill-enclave-mig-eu-", "eu",
      "api.quillrouter.com,api-europe-west4.quillrouter.com", "quill-enclave-tpl-eu-100",
      "c3-standard-4", "TDX", "active", "none"]
USE = ["us-east4", "quill-enclave-mig-useast4", "quill-enclave-mig-useast4-", "useast4",
       "api.quillrouter.com,api-us-east4.quillrouter.com", "quill-enclave-tpl-useast4-100",
       "c3-standard-4", "TDX", "active", "none"]

# Wait (bounded) until a file exists; used to force a precise interleaving.
WAIT_FOR = '''wait_for() {
  for _ in $(seq 1 200); do [ -e "$1" ] && return 0; sleep 0.05; done
  echo "timed out waiting for $1" >&2; return 1
}
'''

BASH_STUB = '''#!/bin/bash
echo "bash $* heartbeat=${QUILL_USAGE_HEARTBEAT:-<unset>} terminate=${QUILL_TERMINATE_AT_CAP:-<unset>}" >> "${COMMAND_LOG}"
''' + WAIT_FOR + '''
case "$*" in
  "tools/deploy-gcp-mig.sh "*) touch "${MARKS}/deployed-$2" ;;
  "tools/verify-region-before-dns.sh "*) touch "${MARKS}/verified-$2" ;;
  "tools/recover-gcp-region.sh "*)
    # A real, slow recovery: it must run to completion once started.
    touch "${MARKS}/recovering-$2"
    sleep "${SLOW_RECOVERY:-0}"
    touch "${MARKS}/recovered-$2"
    exit 0 ;;
esac
if [ -n "${SLOW_STEP:-}" ] && [ "$*" = "${SLOW_STEP}" ]; then
  sleep 30
fi
if [ -n "${BLOCK_UNTIL_PEER_DEPLOYED:-}" ]; then
  case "$*" in
    "tools/wait-region-attested.sh quill-enclave-mig-eu- europe-west4") wait_for "${MARKS}/deployed-us-east4" || exit 9 ;;
    "tools/wait-region-attested.sh quill-enclave-mig-useast4- us-east4") wait_for "${MARKS}/deployed-europe-west4" || exit 9 ;;
  esac
fi
if [ -n "${BLOCK_STEP:-}" ] && [ "$*" = "${BLOCK_STEP}" ]; then
  wait_for "${MARKS}/${BLOCK_UNTIL_MARK}" || exit 9
fi
if [ -n "${FAIL_STEP:-}" ] && [ "$*" = "${FAIL_STEP}" ]; then
  echo "stub failing: $*" >&2
  exit 1
fi
if [ -n "${ABORT_AFTER_STEP:-}" ] && [ "$*" = "${ABORT_AFTER_STEP}" ]; then
  # A peer's failure lands the moment this step finishes.
  printf 'europe-west4\n' > "${TR_SECONDARY_WAVE_DIR}/abort"
fi
if [ -n "${BLOCK_UNTIL_ABORT:-}" ] && [ "$*" = "${BLOCK_UNTIL_ABORT}" ]; then
  wait_for "${TR_SECONDARY_WAVE_DIR}/abort" || exit 9
fi
exit 0
'''

PYTHON_STUB = '''#!/bin/bash
echo "python3 $*" >> "${COMMAND_LOG}"
''' + WAIT_FOR + '''
case "$*" in
  "tools/watchdog.py --regions "*) touch "${MARKS}/watchdog-done-$3" ;;
  # The copy to the backup domains fails (COPY_FAILS_WITH, or 1) as often as the
  # file copy-failures says, from when the mark COPY_FAILS_AFTER, if named, is there.
  "tools/sync-route53-api-aliases.py --apply")
    left="$(cat "${MARKS}/copy-failures" 2>/dev/null || echo 0)"
    if [ "${left}" -gt 0 ] && { [ -z "${COPY_FAILS_AFTER:-}" ] || [ -e "${MARKS}/${COPY_FAILS_AFTER}" ]; }; then
      echo "$((left - 1))" > "${MARKS}/copy-failures"
      touch "${MARKS}/copy-failed"
      exit "${COPY_FAILS_WITH:-1}"
    fi ;;
  # tools/gate_hold.py with a still control plane: a pass stands, a failure
  # is the gateway's (tools/test_gate_hold.py covers the classifier itself).
  *"gate_hold.py decide "*"--status 0 "*) echo pass ;;
  *"gate_hold.py decide "*) echo "gateway:stubbed classifier" ;;
esac
exit 0
'''


def flock_stub() -> str:
    # Lock the inherited descriptor and exit, exactly as flock(1) does: the
    # lock belongs to the open file description the calling subshell holds.
    # At the first lock a worker takes after its watchdog passed (its
    # promotion), optionally record a peer failure first.
    return f'''#!{sys.executable}
import fcntl, os, sys
fd = int(sys.argv[-1])
short = os.environ.get("REGION_SHORT", "")
inject = os.environ.get("INJECT_PEER_FAILURE_AT_PROMOTION_OF", "")
marks = os.environ.get("MARKS", "")
wave = os.environ.get("TR_SECONDARY_WAVE_DIR", "")
if inject and inject == short and os.path.exists(os.path.join(marks, "watchdog-done-" + {{"useast4": "us-east4", "eu": "europe-west4"}}.get(short, ""))):
    done = os.path.join(marks, "injected")
    if not os.path.exists(done):
        open(done, "w").close()
        with open(os.path.join(wave, "abort"), "w") as handle:
            handle.write("europe-west4\\n")
# Hold Europe, after it re-entered canonical DNS and before its next lock,
# until a peer has recorded a failure (without holding the lock meanwhile).
if os.environ.get("BLOCK_EU_AFTER_PROMOTION") and short == "eu" \\
        and os.path.exists(os.path.join(marks, "promoted-europe-west4")):
    import time
    for _ in range(200):
        if os.path.exists(os.path.join(wave, "abort")):
            break
        time.sleep(0.05)
fcntl.flock(fd, fcntl.LOCK_EX)
# At the lock a worker's second try at a failed copy takes: the deadline passes
# (DATE_STUB), or a peer's failure is recorded.
event = os.environ.get("AT_THE_SECOND_TRY", "")
if event and os.path.exists(os.path.join(marks, "copy-failed")):
    if event == "deadline":
        open(os.path.join(marks, "past-deadline"), "w").close()
    else:
        with open(os.path.join(wave, "abort"), "w") as handle:
            handle.write("europe-west4\\n")
'''


# --start-drain-region prints the seconds to wait (SETTLE); FAIL_START is its
# status instead, and PEER_FAILS_AT_START records a peer's failure with it.
UV_STUB = '''#!/bin/bash
echo "uv $*" >> "${COMMAND_LOG}"
for a in "$@"; do
  case "${prev:-}" in
    --clear-drain-region) touch "${MARKS}/promoted-$a" ;;
    --set-drain-region) touch "${MARKS}/drained-$a" ;;
    --start-drain-region)
      touch "${MARKS}/out-$a"
      if [ -n "${PEER_FAILS_AT_START:-}" ]; then printf 'europe-west4\n' > "${TR_SECONDARY_WAVE_DIR}/abort"; fi
      if [ -n "${FAIL_START:-}" ]; then exit "${FAIL_START}"; fi
      printf '%s\n' "${SETTLE-0}" ;;
  esac
  prev="$a"
done
'''
# MIG_NEVER_STABLE, or MIG_STABLE_LATE: not stable the first time it is asked.
GCLOUD_STUB = '''#!/bin/bash
echo "gcloud $*" >> "${COMMAND_LOG}"
case "$*" in
  *wait-until*)
    if [ -n "${MIG_NEVER_STABLE:-}" ]; then exit 1; fi
    if [ -n "${MIG_STABLE_LATE:-}" ] && [ ! -e "${MARKS}/unstable" ]; then touch "${MARKS}/unstable"; exit 1; fi ;;
esac
exit 0
'''
# The clock, which is past the deadline once the mark past-deadline is there.
DATE_STUB = '''#!/bin/bash
if [ "$*" = "+%s" ] && [ -e "${MARKS}/past-deadline" ]; then echo "$((TR_SECONDARY_DEADLINE + 1))"; exit 0; fi
exec /bin/date "$@"
'''
# The wait of SETTLE seconds is over once every region is out of the balancer.
SETTLE_STUB = '''#!/bin/bash
''' + WAIT_FOR + '''
if [ "$*" = "${SETTLE}" ]; then
  wait_for "${MARKS}/out-europe-west4" && wait_for "${MARKS}/out-us-east4" || exit 9
  echo "waited ${REGION_SHORT}" >> "${COMMAND_LOG}"
  exit 0
fi
exec /bin/sleep "$@"
'''


class Harness:
    def __init__(self, temp: Path) -> None:
        self.temp = temp
        self.bin = temp / "bin"
        self.bin.mkdir()
        self.marks = temp / "marks"
        self.marks.mkdir()
        self.log = temp / "commands.log"
        stubs = {
            "bash": BASH_STUB,
            "python3": PYTHON_STUB,
            "uv": UV_STUB,
            "gcloud": GCLOUD_STUB,
            "date": DATE_STUB,
            "curl": ("#!/bin/bash\necho '{\"checks\": [{\"target_region\": \"europe-west4\"}, "
                     "{\"target_region\": \"us-east4\"}]}'\n"),
            "flock": flock_stub(),
        }
        for name, body in stubs.items():
            path = self.bin / name
            path.write_text(body)
            path.chmod(0o755)
        jq = shutil.which("jq")
        assert jq, "jq is required by the script under test"
        self.path = f"{self.bin}:{Path(jq).parent}:/usr/bin:/bin"

    def env(self, **extra: str) -> dict[str, str]:
        env = {
            **WATCH, "PATH": self.path, "TMPDIR": str(self.temp), "COMMAND_LOG": str(self.log),
            "MARKS": str(self.marks), "GITHUB_RUN_ID": "33807667585",
            "TR_DEPLOY_MUTEX_OPERATION": "a" * 32, "IMAGE_REF": "registry.example/enclave:new",
            "IMAGE_DIGEST": "sha256:" + "a" * 64,
            "EUROPE_WEST4_QUILL_USAGE_HEARTBEAT": "on", "EUROPE_WEST4_QUILL_TERMINATE_AT_CAP": "on",
            "US_EAST4_QUILL_USAGE_HEARTBEAT": "on", "US_EAST4_QUILL_TERMINATE_AT_CAP": "on",
        }
        env.update(extra)
        return env

    def wave(self, *regions: list[str], **extra: str) -> subprocess.CompletedProcess[str]:
        args: list[str] = []
        for region in regions:
            args += ["--", *region]
        return subprocess.run([TEST_BASH, str(ROOT / "tools/roll-secondary-wave.sh"), *args],
                              cwd=ROOT, env=self.env(**extra), capture_output=True, text=True, timeout=60)

    def commands(self) -> str:
        return self.log.read_text() if self.log.exists() else ""


class WaveTests(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.h = Harness(Path(self._dir.name))

    def tearDown(self) -> None:
        self._dir.cleanup()

    def test_regions_roll_concurrently_and_both_promote(self):
        # Each region blocks until the other has started deploying, which a
        # serial run can never satisfy.
        result = self.h.wave(EU, USE, BLOCK_UNTIL_PEER_DEPLOYED="1")
        log = self.h.commands()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr + log)
        for region in ("europe-west4", "us-east4"):
            self.assertIn(f"--clear-drain-region {region}", log)
            self.assertIn(f"  {region}: promoted", result.stdout)
            self.assertIn(f"[{region}] {region} rollout healthy", result.stdout)
        self.assertNotIn("recover-gcp-region.sh", log)

    def test_failure_rolls_back_only_its_region_and_stops_the_peer_promoting(self):
        result = self.h.wave(
            EU, USE,
            FAIL_STEP="tools/verify-region-before-dns.sh europe-west4 quill-enclave-mig-eu- sha256:" + "a" * 64,
            BLOCK_UNTIL_ABORT="tools/verify-region-before-dns.sh us-east4 quill-enclave-mig-useast4- sha256:" + "a" * 64,
        )
        log = self.h.commands()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr + log)
        # Neither region re-enters canonical DNS with the new image.
        self.assertNotIn("--clear-drain-region europe-west4", log)
        self.assertNotIn("--clear-drain-region us-east4", log)
        # The peer stopped at its next gate: no synthetic wait or watchdog ran.
        self.assertNotIn("wait-region-synthetic-up.sh us-east4", log)
        self.assertNotIn("watchdog.py --regions us-east4", log)
        # Each region restores itself; the failure is attributed to Europe.
        self.assertIn("recover-gcp-region.sh europe-west4 quill-enclave-mig-eu ", log)
        self.assertIn("recover-gcp-region.sh us-east4 quill-enclave-mig-useast4 ", log)
        self.assertIn("  europe-west4: FAILED (exit 1)", result.stdout)
        self.assertIn("  us-east4: not promoted: stopped by a peer, europe-west4 failed first", result.stdout)
        self.assertIn("[us-east4] us-east4: stopping before promotion because europe-west4 failed", result.stdout)
        self.assertIn("[europe-west4] europe-west4: rollout failed; restoring", result.stdout)
        self.assertIn("[us-east4] us-east4: not promoted; restoring", result.stdout)

    def test_peer_failure_recorded_at_the_promotion_lock_still_blocks_promotion(self):
        # The failure lands after the last between-step check, at the lock the
        # promotion takes: only the check made under that lock can see it.
        result = self.h.wave(USE, INJECT_PEER_FAILURE_AT_PROMOTION_OF="useast4")
        log = self.h.commands()
        self.assertTrue((self.h.marks / "injected").exists(), log)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr + log)
        self.assertIn("watchdog.py --regions us-east4", log)
        self.assertNotIn("--clear-drain-region us-east4", log)
        self.assertIn("recover-gcp-region.sh us-east4 quill-enclave-mig-useast4 ", log)
        self.assertIn("  us-east4: not promoted: stopped by a peer, europe-west4 failed first", result.stdout)

    def test_promoted_region_is_not_rolled_back_by_a_later_peer_failure(self):
        # Europe re-enters canonical DNS; only then does US East fail. Like a
        # later region in the serial run, Europe keeps the new image.
        step = "tools/wait-region-synthetic-up.sh us-east4 us-east4"
        result = self.h.wave(EU, USE, BLOCK_STEP=step, BLOCK_UNTIL_MARK="promoted-europe-west4", FAIL_STEP=step,
                             BLOCK_EU_AFTER_PROMOTION="1")
        log = self.h.commands()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr + log)
        self.assertIn("--clear-drain-region europe-west4", log)
        self.assertNotIn("recover-gcp-region.sh europe-west4", log)
        self.assertIn("recover-gcp-region.sh us-east4", log)
        self.assertIn("  europe-west4: promoted", result.stdout)
        self.assertIn("  us-east4: FAILED (exit 1)", result.stdout)

    def test_stage_d_flags_reach_only_their_own_region(self):
        result = self.h.wave(
            EU, USE,
            EUROPE_WEST4_QUILL_USAGE_HEARTBEAT="on", EUROPE_WEST4_QUILL_TERMINATE_AT_CAP="off",
            US_EAST4_QUILL_USAGE_HEARTBEAT="off", US_EAST4_QUILL_TERMINATE_AT_CAP="off",
        )
        log = self.h.commands()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr + log)
        self.assertIn("bash tools/deploy-gcp-mig.sh europe-west4 heartbeat=on terminate=off", log)
        self.assertIn("bash tools/deploy-gcp-mig.sh us-east4 heartbeat=off terminate=off", log)

    def test_wave_wide_or_missing_stage_d_flags_are_refused_before_any_change(self):
        for extra in ({"QUILL_USAGE_HEARTBEAT": "on"}, {"QUILL_TERMINATE_AT_CAP": "off"},
                      {"US_EAST4_QUILL_USAGE_HEARTBEAT": ""}, {"US_EAST4_QUILL_TERMINATE_AT_CAP": "yes"}):
            with self.subTest(extra=extra):
                result = self.h.wave(EU, USE, **extra)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(self.h.commands(), "")

    def test_duplicate_region_and_malformed_arguments_are_refused(self):
        self.assertEqual(self.h.wave(EU, EU).returncode, 2)
        bad = subprocess.run([TEST_BASH, str(ROOT / "tools/roll-secondary-wave.sh"), "--", *EU[:9]],
                             cwd=ROOT, env=self.h.env(), capture_output=True, text=True, timeout=10)
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(self.h.commands(), "")


def wait_for(path: Path, seconds: float = 20) -> None:
    deadline = time.monotonic() + seconds
    while not path.exists():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {path}")
        time.sleep(0.05)


def final_state(path: Path, seconds: float = 20) -> str:
    """The worker's recorded outcome once it is final (it is written after recovery returns)."""
    deadline = time.monotonic() + seconds
    while True:
        value = path.read_text().strip() if path.exists() else ""
        if value in {"promoted", "recovered", "recovery-failed"}:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{path} never reached a final state (last: {value!r})")
        time.sleep(0.02)


class DeadlineAndSignalTests(unittest.TestCase):
    """Recovery really runs and finishes under deadlines, TERM and group signals."""

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.h = Harness(Path(self._dir.name))
        self.state = self.h.temp / "state"

    def tearDown(self) -> None:
        self._dir.cleanup()

    def start(self, *regions, **extra):
        args = []
        for region in regions:
            args += ["--", *region]
        env = self.h.env(TR_ROLLOUT_STATE_DIR=str(self.state), **extra)
        return subprocess.Popen([TEST_BASH, str(ROOT / "tools/roll-secondary-wave.sh"), *args], cwd=ROOT, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)

    def test_deadline_stops_the_mig_wait_and_a_slow_recovery_still_completes(self):
        started = time.monotonic()
        proc = self.start(USE, MIG_NEVER_STABLE="1", TR_SECONDARY_WORKER_TIMEOUT="3", SLOW_RECOVERY="4")
        out, err = proc.communicate(timeout=60)
        elapsed = time.monotonic() - started
        self.assertEqual(proc.returncode, 1, out + err)
        self.assertTrue((self.h.marks / "recovered-us-east4").exists(), out)
        self.assertIn("us-east4: FAILED: its rollout deadline passed before promotion", out)
        self.assertEqual(final_state(self.state / "us-east4"), "recovered")
        # Deadline (3 s) + at most one MIG round + the 4 s recovery, not 120 rounds.
        self.assertLess(elapsed, 30)
        self.assertGreaterEqual(elapsed, 7)

    def test_term_to_the_wave_waits_for_every_recovery(self):
        proc = self.start(EU, USE, MIG_NEVER_STABLE="1", SLOW_RECOVERY="3")
        wait_for(self.h.marks / "deployed-us-east4")
        wait_for(self.h.marks / "deployed-europe-west4")
        os.kill(proc.pid, signal.SIGTERM)  # the wave alone, as an operator would
        out, err = proc.communicate(timeout=60)
        self.assertEqual(proc.returncode, 143, out + err)
        for region in ("europe-west4", "us-east4"):
            self.assertTrue((self.h.marks / f"recovered-{region}").exists(), out + err)
            self.assertEqual(final_state(self.state / region), "recovered")

    def test_group_signal_during_recovery_cannot_cut_it_short(self):
        # A group-wide TERM (what GNU timeout and a cancelling runner send)
        # arrives while recovery runs; the log readers die too.
        proc = self.start(USE, MIG_NEVER_STABLE="1", TR_SECONDARY_WORKER_TIMEOUT="2", SLOW_RECOVERY="4")
        wait_for(self.h.marks / "recovering-us-east4")
        os.killpg(proc.pid, signal.SIGTERM)
        proc.communicate(timeout=60)
        wait_for(self.h.marks / "recovered-us-east4", 15)
        self.assertEqual(final_state(self.state / "us-east4"), "recovered")

    def test_group_signal_before_recovery_still_recovers(self):
        # A group TERM reaches the worker and the wave at once; the wave then
        # forwards a second TERM. That second TERM used to land inside on_exit
        # before its ignore and skip the recovery (5 of 12 runs in review).
        # Here a storm of TERMs to the whole group makes that landing certain.
        for attempt in range(3):
            with self.subTest(attempt=attempt):
                for mark in self.h.marks.iterdir():
                    mark.unlink()
                proc = self.start(USE, MIG_NEVER_STABLE="1", SLOW_RECOVERY="1")
                wait_for(self.h.marks / "deployed-us-east4")
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline and not (self.h.marks / "recovering-us-east4").exists():
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        break
                    time.sleep(0.005)
                proc.communicate(timeout=60)
                wait_for(self.h.marks / "recovered-us-east4", 15)
                self.assertEqual(final_state(self.state / "us-east4"), "recovered")

    def test_a_second_signal_after_the_first_cannot_abort_the_exit_path(self):
        # Deterministic form of the race above: the worker's own TERM/INT
        # handlers (taken verbatim from the script) run while the EXIT path is
        # still before its own ignore, and a second TERM arrives then.
        script = (ROOT / "tools/roll-secondary-region.sh").read_text()
        handlers = [line for line in script.splitlines() if re.match(r"^trap .* (TERM|INT)$", line)]
        self.assertEqual(len(handlers), 2, handlers)
        out = self.h.temp / "exit-path"
        harness = "\n".join([
            f'trap \'sleep 1; echo recovered > "{out}"\' EXIT',
            *handlers,
            "while true; do sleep 0.05; done",
        ])
        for first in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(first=first.name):
                if out.exists():
                    out.unlink()
                proc = subprocess.Popen([TEST_BASH, "-c", harness])
                time.sleep(0.3)
                proc.send_signal(first)
                time.sleep(0.3)
                proc.send_signal(signal.SIGTERM)  # the wave's forwarded TERM
                proc.wait(timeout=10)
                self.assertTrue(out.exists(), "a second signal aborted the exit path")

    def test_the_wave_outlives_a_second_term_until_its_workers_recover(self):
        proc = self.start(USE, MIG_NEVER_STABLE="1", SLOW_RECOVERY="3")
        wait_for(self.h.marks / "deployed-us-east4")
        os.kill(proc.pid, signal.SIGTERM)
        wait_for(self.h.marks / "recovering-us-east4")
        os.kill(proc.pid, signal.SIGTERM)  # a second TERM while the worker recovers
        time.sleep(1)
        self.assertIsNone(proc.poll(), "the wave died before its worker finished recovering")
        out, err = proc.communicate(timeout=60)
        self.assertEqual(proc.returncode, 143, out + err)
        # The worker wrote its outcome before the wave exited.
        self.assertEqual((self.state / "us-east4").read_text().strip(), "recovered")

    def test_peer_failure_cuts_the_mig_wait_short(self):
        started = time.monotonic()
        proc = self.start(EU, USE, MIG_NEVER_STABLE="1",
                          FAIL_STEP="tools/deploy-gcp-mig.sh europe-west4")
        out, err = proc.communicate(timeout=60)
        elapsed = time.monotonic() - started
        self.assertEqual(proc.returncode, 1, out + err)
        self.assertIn("  us-east4: not promoted: stopped by a peer, europe-west4 failed first", out)
        self.assertTrue((self.h.marks / "recovered-us-east4").exists())
        self.assertLess(elapsed, 20)

    def test_peer_failure_cuts_a_long_read_only_wait_short(self):
        started = time.monotonic()
        proc = self.start(EU, USE,
                          FAIL_STEP="tools/wait-region-attested.sh quill-enclave-mig-eu- europe-west4",
                          SLOW_STEP="tools/wait-region-attested.sh quill-enclave-mig-useast4- us-east4")
        out, err = proc.communicate(timeout=60)
        elapsed = time.monotonic() - started
        self.assertEqual(proc.returncode, 1, out + err)
        self.assertIn("  us-east4: not promoted: stopped by a peer", out)
        self.assertLess(elapsed, 20)  # the stubbed wait would take 30 s


    def test_peer_failure_between_steps_stops_before_the_next_step(self):
        # The abort lands as the attested wait returns: the per-instance
        # verify (and the regional DNS promotion after it) must never start.
        proc = self.start(USE, ABORT_AFTER_STEP="tools/wait-region-attested.sh quill-enclave-mig-useast4- us-east4")
        out, err = proc.communicate(timeout=60)
        log = self.h.commands()
        self.assertEqual(proc.returncode, 1, out + err)
        self.assertNotIn("verify-region-before-dns.sh us-east4", log)
        self.assertNotIn("QUILL_ALLOW", log)
        self.assertTrue((self.h.marks / "recovered-us-east4").exists())

    def test_dead_log_readers_cannot_kill_a_worker(self):
        proc = self.start(USE, MIG_NEVER_STABLE="1", TR_SECONDARY_WORKER_TIMEOUT="8", SLOW_RECOVERY="1")
        wait_for(self.h.marks / "deployed-us-east4")
        listing = subprocess.run(["ps", "-A", "-o", "pid=,pgid=,comm="], capture_output=True, text=True).stdout
        readers = [int(parts[0]) for parts in (line.split() for line in listing.splitlines())
                   if len(parts) >= 3 and int(parts[1]) == proc.pid and Path(parts[2]).name in {"tail", "awk"}]
        self.assertTrue(readers, listing)
        for pid in readers:
            os.kill(pid, signal.SIGKILL)
        proc.communicate(timeout=60)
        self.assertTrue((self.h.marks / "recovered-us-east4").exists())
        self.assertEqual(final_state(self.state / "us-east4"), "recovered")


class FinalizerTests(unittest.TestCase):
    """The drain finalizer never re-adds a region that did not finish."""

    def run_cleanup(self, state: str | None, secondaries: str = "europe-west4 us-east4 us-west1",
                    region: str = "us-east4") -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            h = Harness(temp)
            (h.bin / "uv").write_text(
                '#!/bin/bash\necho "uv $*" >> "${COMMAND_LOG}"\n'
                'case "$*" in *--list-drain-regions*) printf "%s\\trollout:33807667585\\n" "${DRAIN_REGION}" ;; esac\n')
            state_dir = temp / "state"
            state_dir.mkdir()
            if state is not None:
                (state_dir / region).write_text(state + "\n")
            env = h.env(TR_ROLLOUT_STATE_DIR=str(state_dir), QUILL_GCP_ENCLAVE_PENDING_INVENTORY=str(temp / "none"),
                        TR_ROLLOUT_SECONDARY_REGIONS=secondaries, DRAIN_REGION=region)
            result = subprocess.run([TEST_BASH, str(ROOT / "tools/cleanup-enclave-rollout-drains.sh")], cwd=ROOT,
                                    env=env, capture_output=True, text=True, timeout=30)
            return result.returncode, h.commands()

    def test_region_left_mid_rollout_keeps_its_drain(self):
        for state in ("started", "recovery-failed"):
            with self.subTest(state=state):
                code, log = self.run_cleanup(state)
                self.assertEqual(code, 1)
                self.assertNotIn("--clear-drain-region us-east4", log)

    def test_finished_region_is_cleared(self):
        for state in ("promoted", "recovered"):
            with self.subTest(state=state):
                code, log = self.run_cleanup(state)
                self.assertIn("--clear-drain-region us-east4", log)

    def test_secondary_without_a_record_keeps_its_drain(self):
        # "Re-run failed jobs" lands on a fresh runner with the same run id:
        # the record of the earlier attempt is gone.
        code, log = self.run_cleanup(None)
        self.assertEqual(code, 1)
        self.assertNotIn("--clear-drain-region us-east4", log)

    def test_primary_without_a_record_is_still_cleared_when_healthy(self):
        # us-central1 is drained and restored by its own workflow steps.
        code, log = self.run_cleanup(None, region="us-central1")
        self.assertIn("--clear-drain-region us-central1", log)

    def test_workflow_names_every_region_the_secondary_script_rolls(self):
        workflow = (ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text()
        step = workflow[workflow.index("      - name: Clear healthy rollout-created canonical drains"):]
        listed = re.search(r'TR_ROLLOUT_SECONDARY_REGIONS: "([a-z0-9 -]+)"', step)
        self.assertIsNotNone(listed)
        rolled = set(re.findall(r"(?:roll-secondary-region\.sh|--) \\\n            ([a-z]+-[a-z]+[0-9]+) \\$",
                                workflow, re.MULTILINE))
        self.assertEqual(set(listed[1].split()), rolled)
        self.assertNotIn("us-central1", listed[1].split())


class WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.h = Harness(Path(self._dir.name))

    def tearDown(self) -> None:
        self._dir.cleanup()

    def run_worker(self, wave_dir: Path | None, **extra: str) -> subprocess.CompletedProcess[str]:
        extra = {"QUILL_USAGE_HEARTBEAT": "on", "QUILL_TERMINATE_AT_CAP": "on", **extra}
        if wave_dir is not None:
            extra["TR_SECONDARY_WAVE_DIR"] = str(wave_dir)
        return subprocess.run([TEST_BASH, str(ROOT / "tools/roll-secondary-region.sh"), *USE],
                              cwd=ROOT, env=self.h.env(**extra), capture_output=True, text=True, timeout=60)

    def fresh(self) -> None:
        self.tearDown()
        self.setUp()

    def wave_dir(self) -> Path:
        wave = self.h.temp / "wave"
        wave.mkdir()
        (wave / "dns-reconcile.lock").touch()
        return wave

    def test_region_is_untouched_when_a_peer_already_failed(self):
        wave = self.h.temp / "wave"
        wave.mkdir()
        (wave / "dns-reconcile.lock").touch()
        (wave / "abort").write_text("europe-west4\n")
        result = self.run_worker(wave)
        log = self.h.commands()
        self.assertEqual(result.returncode, 75, result.stderr)
        self.assertNotIn("--set-drain-region us-east4", log)
        self.assertNotIn("recover-gcp-region.sh", log)
        self.assertTrue(wave.exists(), "a worker must not delete the shared wave directory")

    def test_own_failure_is_recorded_for_peers_before_recovery(self):
        wave = self.h.temp / "wave"
        wave.mkdir()
        (wave / "dns-reconcile.lock").touch()
        env_fail = "tools/wait-region-attested.sh quill-enclave-mig-useast4- us-east4"
        extra = {"QUILL_USAGE_HEARTBEAT": "on", "QUILL_TERMINATE_AT_CAP": "on",
                 "TR_SECONDARY_WAVE_DIR": str(wave), "FAIL_STEP": env_fail}
        result = subprocess.run([TEST_BASH, str(ROOT / "tools/roll-secondary-region.sh"), *USE],
                                cwd=ROOT, env=self.h.env(**extra), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual((wave / "abort").read_text(), "us-east4\n")
        self.assertIn("recover-gcp-region.sh us-east4", self.h.commands())

    def test_standalone_worker_is_unchanged_and_cleans_its_private_lock(self):
        before = set(self.h.temp.iterdir())
        result = self.run_worker(None)
        self.assertEqual(result.returncode, 0, result.stderr + self.h.commands())
        self.assertIn("--clear-drain-region us-east4", self.h.commands())
        # Alone, the drain is one command, as it was: no other region waits.
        self.assertNotIn("--start-drain-region", self.h.commands())
        leftovers = {p for p in set(self.h.temp.iterdir()) - before if p.name.startswith("tr-secondary")}
        self.assertEqual(leftovers, set())


    # The balancer's settle wait ------------------------------------------

    def test_the_regions_of_a_wave_wait_for_the_balancer_at_the_same_time(self):
        # Each is taken out of the balancer and then waits with the lock free:
        # here a wait ends once the other region is out too, which one that
        # waited with the lock could never see.
        stub = self.h.bin / "sleep"
        stub.write_text(SETTLE_STUB)
        stub.chmod(0o755)
        result = self.h.wave(EU, USE, SETTLE="90")
        lines = self.h.commands().splitlines()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for region, short in (("europe-west4", "eu"), ("us-east4", "useast4")):
            # No drain is recorded before its region's wait is over.
            order = [line for line in lines if f"-drain-region {region}" in line or line == f"waited {short}"]
            self.assertEqual([line.split(" ")[-2 if line.startswith("waited") else 4] for line in order],
                             ["--start-drain-region", "waited", "--set-drain-region", "--clear-drain-region"], lines)

    def test_a_region_that_is_not_out_of_the_balancer_is_not_drained_or_rolled(self):
        for extra, status in (({"FAIL_START": "3"}, 3), ({"SETTLE": ""}, 1), ({"SETTLE": "soon"}, 1),
                              ({"SETTLE": "-1"}, 1), ({"SETTLE": "0s"}, 1), ({"SETTLE": "0\n0"}, 1)):
            with self.subTest(extra=extra):
                self.fresh()
                wave = self.wave_dir()
                result = self.run_worker(wave, **extra)
                log = self.h.commands()
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                self.assertIn("--start-drain-region us-east4", log)
                self.assertEqual("did not print the seconds to wait" in result.stderr, status == 1)
                self.assertNotIn("--set-drain-region", log)
                self.assertNotIn("deploy-gcp-mig.sh", log)
                self.assertIn("recover-gcp-region.sh us-east4", log)
                self.assertEqual((wave / "abort").read_text(), "us-east4\n")

    def test_a_peers_failure_ends_the_wait_for_the_balancer(self):
        started = time.monotonic()
        result = self.run_worker(self.wave_dir(), SETTLE="45", PEER_FAILS_AT_START="1")
        self.assertEqual(result.returncode, 75, result.stdout + result.stderr)
        self.assertNotIn("--set-drain-region", self.h.commands())
        self.assertLess(time.monotonic() - started, 30)

    # One more pass and copy after a copy that failed ----------------------

    RECONCILE = "uv run --script tools/reconcile-enclave-dns.py --apply"
    COPY = "python3 tools/sync-route53-api-aliases.py --apply"

    def dns(self) -> list[str]:
        """The passes and copies the worker ran, in order."""
        return [line for line in self.h.commands().splitlines() if line in (self.RECONCILE, self.COPY)]

    def test_a_copy_that_fails_once_does_not_fail_the_roll(self):
        # The drain's copy, the one before the canary, and the one that ends the
        # roll. A roll runs four, the one after the group is stable included.
        for mark in ("drained-us-east4", "verified-us-east4", "promoted-us-east4"):
            with self.subTest(mark=mark):
                self.fresh()
                (self.h.marks / "copy-failures").write_text("1")
                result = self.run_worker(None, COPY_FAILS_AFTER=mark)
                self.assertEqual(result.returncode, 0, result.stderr + self.h.commands())
                self.assertEqual(self.dns(), [self.RECONCILE, self.COPY] * 5)
                self.assertIn("::warning::us-east4: the copy to the backup domains failed (1); "
                              "reconciling and copying once more", result.stderr)
                self.assertNotIn("recover-gcp-region.sh", self.h.commands())

    def test_a_copy_that_fails_twice_fails_the_roll(self):
        (self.h.marks / "copy-failures").write_text("2")
        result = self.run_worker(None)
        log = self.h.commands()
        self.assertEqual(result.returncode, 1, result.stderr + log)
        self.assertEqual(self.dns(), [self.RECONCILE, self.COPY] * 2)
        self.assertNotIn("deploy-gcp-mig.sh", log)
        self.assertIn("recover-gcp-region.sh us-east4", log)

    def test_a_drains_copy_that_twice_had_nothing_to_copy_fails_the_roll(self):
        # Status 5, right after the drain, is a failed copy (the `draining` call).
        (self.h.marks / "copy-failures").write_text("2")
        result = self.run_worker(None, COPY_FAILS_WITH="5")
        self.assertEqual(result.returncode, 5, result.stderr)
        self.assertEqual(self.dns(), [self.RECONCILE, self.COPY] * 2)
        self.assertNotIn("deploy-gcp-mig.sh", self.h.commands())

    def test_a_second_try_is_made_only_if_it_may_start_when_it_has_the_lock(self):
        # What happens while it waits for the lock. Not past the deadline: before
        # promotion that ends the roll, and after it the failed copy does, as it
        # always did. Not once a peer failed, unless the region is promoted.
        for mark, event, status, copies in (("drained-us-east4", "deadline", 76, 1),
                                            ("drained-us-east4", "peer", 75, 1),
                                            ("promoted-us-east4", "deadline", 1, 4),
                                            ("promoted-us-east4", "peer", 0, 5)):
            with self.subTest(mark=mark, event=event):
                self.fresh()
                (self.h.marks / "copy-failures").write_text("1")
                result = self.run_worker(self.wave_dir(), COPY_FAILS_AFTER=mark, AT_THE_SECOND_TRY=event,
                                         TR_SECONDARY_DEADLINE=str(int(time.time()) + 3600))
                self.assertEqual(result.returncode, status, result.stderr + self.h.commands())
                self.assertEqual(self.dns(), [self.RECONCILE, self.COPY] * copies)

    def test_a_copy_that_fails_while_the_group_rolls_waits_for_the_next_round(self):
        (self.h.marks / "copy-failures").write_text("1")
        result = self.run_worker(None, MIG_STABLE_LATE="1", COPY_FAILS_AFTER="unstable")
        lines = self.h.commands().splitlines()
        self.assertEqual(result.returncode, 0, result.stderr)
        rounds = [i for i, line in enumerate(lines) if "wait-until" in line]
        self.assertEqual(len(rounds), 2, lines)
        self.assertEqual(lines[rounds[0] + 1:rounds[1]], [self.RECONCILE, self.COPY])


class RecoveryLockTests(unittest.TestCase):
    """Recoveries inside a wave serialize drain and DNS changes on the wave lock."""

    def test_wave_lock_serializes_concurrent_critical_sections(self):
        recovery = (ROOT / "tools/recover-gcp-region.sh").read_text()
        start = recovery.index("with_wave_dns_lock() {")
        end = recovery.index("\n}\n", start) + 3
        function = recovery[start:end]
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            h = Harness(temp)
            wave = temp / "wave"
            wave.mkdir()
            log = temp / "sections.log"
            script = function + (
                'section() { echo "start $1" >> "$LOG"; sleep 0.3; echo "end $1" >> "$LOG"; }\n'
                'with_wave_dns_lock section "$1"\n')
            env = {**WATCH, "PATH": h.path, "TR_SECONDARY_WAVE_DIR": str(wave), "LOG": str(log)}
            procs = [subprocess.Popen([TEST_BASH, "-c", script, "x", name], env=env) for name in "ab"]
            for proc in procs:
                self.assertEqual(proc.wait(timeout=20), 0)
            events = log.read_text().splitlines()
            self.assertEqual(len(events), 4)
            # No interleaving: each start is immediately followed by its end.
            self.assertEqual(events[0].split()[1], events[1].split()[1])
            self.assertEqual(events[2].split()[1], events[3].split()[1])

    def test_every_recovery_dns_mutation_takes_the_wave_lock(self):
        recovery = (ROOT / "tools/recover-gcp-region.sh").read_text()
        self.assertIn("with_wave_dns_lock update_drain_unlocked", recovery)
        self.assertIn("with_wave_dns_lock reconcile_gcp_dns_unlocked", recovery)
        # A pass and the copy after it hold the lock together (each pass has
        # a handover file of its own, made for it and removed after its
        # copy: new_pass_handover), and so do the pass and the withdrawal on
        # the way out of a failed recovery.
        self.assertIn('with_wave_dns_lock reconcile_gcp_dns_and_sync_backup_dns_unlocked "$@"', recovery)
        self.assertIn("with_wave_dns_lock reconcile_gcp_dns_and_follow_withdrawal_unlocked || true", recovery)
        body = recovery[recovery.index("trap on_exit EXIT"):]
        for unlocked in ("update_drain_unlocked", "reconcile_gcp_dns_unlocked",
                         "reconcile_gcp_dns_and_sync_backup_dns_unlocked",
                         "python3 tools/sync-route53-api-aliases.py"):
            self.assertNotIn(unlocked, body)


if __name__ == "__main__":
    unittest.main()
