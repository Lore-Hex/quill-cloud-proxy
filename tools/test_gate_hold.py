#!/usr/bin/env python3
"""Gateway gates stay attributable while the control plane may move.

Covers every rule of tools/gate_hold.py, the hold loop in
tools/gate-hold-lib.sh (run for real against stubbed lanes, status.json and
gates), the wiring in the workflow and tools/roll-secondary-region.sh, and the
gateway side of quill-router's interleavings table
(docs/design/component-leases-v3.md). tools/check_gate_hold_mutations.py
removes each rule in turn and requires a named test here to fail.
"""
from __future__ import annotations

import datetime as dt
import json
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
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import gate_hold  # noqa: E402

TEST_BASH = os.environ.get("TR_TEST_BASH", "/bin/bash")
MONITORS = ["us-central1", "europe-west4"]
SINCE = 1_800_000_000.0


def iso(epoch: float) -> str:
    return dt.datetime.fromtimestamp(epoch, dt.UTC).isoformat().replace("+00:00", "Z")


def row(probe: str, monitor: str, status: str = "up", *, target: str | None = None,
        at: float = SINCE + 60) -> dict[str, object]:
    return {"probe_type": probe, "monitor_region": monitor, "status": status,
            "target_region": target, "created_at": iso(at)}


def page(*rows: dict[str, object]) -> dict[str, object]:
    return {"data": {"current": {"checks": list(rows)}, "samples": []}}


def healthy_page(region: str = "us-central1", at: float = SINCE + 60) -> dict[str, object]:
    rows = []
    for monitor in MONITORS:
        rows += [row("gateway_authorize", monitor, at=at), row("gateway_settle", monitor, at=at),
                 row("tls_health", monitor, target=region, at=at),
                 row("attestation_nonce", monitor, target=region, at=at),
                 row("openai_sdk_pong", monitor, "down", target=region, at=at)]
    return page(*rows)


def lanes(version: int = 3, *, held: str | None = None, state: str = "active",
          epochs: dict[str, int] | None = None) -> dict[str, object]:
    epochs = epochs or {}
    out = {}
    for lane in ("control-plane", "gateway", "public-surface"):
        out[lane] = {"held": lane == held or lane == "gateway",
                     "state": state if lane == held else ("active" if lane == "gateway" else None),
                     "epoch": (epochs.get(lane, 4) if version == 3 else None)}
    return {"schema_version": version, "cloud": "gcp", "lanes": out,
            "journal_id": ("j" * 32 if version == 3 else None)}


STILL = lanes()


def decide(kind: str, status: int, *, before: object = STILL, after: object = STILL,
           payload: object = None, region: str = "us-central1") -> str:
    return gate_hold.decide(kind, region, status, SINCE, before, after,
                            healthy_page(region) if payload is None else payload, MONITORS)


class PassingGates(unittest.TestCase):
    def test_a_passing_gate_passes_without_reading_the_control_plane(self) -> None:
        for kind in ("pong", "pre-dns", "discovery"):
            self.assertEqual(gate_hold.decide(kind, "us-central1", 0, SINCE, None, None, None, MONITORS), "pass")

    def test_a_canary_pass_stands_when_the_control_plane_was_still(self) -> None:
        self.assertEqual(decide("canary", 0, payload=page()), "pass")

    def test_a_canary_pass_while_the_control_plane_moved_needs_fresh_evidence(self) -> None:
        moving = lanes(held="control-plane")
        self.assertEqual(decide("canary", 0, after=moving), "pass")
        stale = healthy_page(at=SINCE - 10)
        verdict = decide("canary", 0, after=moving, payload=stale)
        self.assertTrue(verdict.startswith("inconclusive:"), verdict)
        one_monitor = page(row("tls_health", "us-central1", target="us-central1"),
                           row("attestation_nonce", "us-central1", target="us-central1"))
        verdict = decide("canary", 0, after=moving, payload=one_monitor)
        self.assertIn("europe-west4", verdict)
        self.assertTrue(verdict.startswith("inconclusive:"), verdict)

    def test_a_blind_canary_pass_over_failing_enclave_rows_is_the_gateways(self) -> None:
        """Review of #772: fresh rows must be up, not merely present."""
        for snapshot in (lanes(held="control-plane"), None):  # moving, or lanes unreadable
            down = page(*[{**r, "status": "down"} if r["probe_type"] in gate_hold.GATEWAY_ONLY_PROBES else r
                          for r in healthy_page()["data"]["current"]["checks"]])
            verdict = decide("canary", 0, after=snapshot, payload=down)
            self.assertTrue(verdict.startswith("gateway:"), verdict)

    def test_a_blind_canary_pass_needs_the_latest_rows_up(self) -> None:
        moving = lanes(held="control-plane")
        degraded = healthy_page()
        degraded["data"]["current"]["checks"].append(
            row("tls_health", "europe-west4", "degraded", target="us-central1", at=SINCE + 90))
        verdict = decide("canary", 0, after=moving, payload=degraded)
        self.assertTrue(verdict.startswith("inconclusive:"), verdict)
        recovered = healthy_page(at=SINCE + 90)
        recovered["data"]["current"]["checks"].append(
            row("tls_health", "europe-west4", "down", target="us-central1", at=SINCE + 30))
        self.assertEqual(decide("canary", 0, after=moving, payload=recovered), "pass")

    def test_a_blind_canary_pass_counts_only_this_regions_rows(self) -> None:
        moving = lanes(held="control-plane")
        other_region = healthy_page(region="europe-west4")
        verdict = decide("canary", 0, after=moving, payload=other_region)
        self.assertTrue(verdict.startswith("inconclusive:") and "no fresh" in verdict, verdict)

    def test_a_canary_pass_with_an_unreadable_page_while_moving_is_inconclusive(self) -> None:
        verdict = decide("canary", 0, after=lanes(held="control-plane"), payload={"oops": 1})
        self.assertTrue(verdict.startswith("inconclusive:"), verdict)


class GatewayFailures(unittest.TestCase):
    def test_a_failed_canary_is_always_the_gateways(self) -> None:
        verdict = decide("canary", 1, after=lanes(held="control-plane"))
        self.assertTrue(verdict.startswith("gateway:"), verdict)

    def test_a_pre_dns_timeout_counts_as_a_request_path_failure(self) -> None:
        moving = lanes(held="control-plane")
        self.assertTrue(decide("pre-dns", gate_hold.TIMEOUT_STATUS, after=moving).startswith("inconclusive:"))
        self.assertTrue(decide("pre-dns", gate_hold.TIMEOUT_STATUS).startswith("gateway:"))

    def test_a_pre_dns_failure_outside_the_request_path_is_the_gateways(self) -> None:
        for status in (1, 2, 22):
            verdict = decide("pre-dns", status, after=lanes(held="control-plane"))
            self.assertTrue(verdict.startswith("gateway:"), verdict)

    def test_the_latest_enclave_only_failure_is_the_gateways_even_while_moving(self) -> None:
        payload = healthy_page()
        payload["data"]["current"]["checks"].append(
            row("attestation_nonce", "europe-west4", "down", target="us-central1", at=SINCE + 90))
        verdict = decide("pong", 1, after=lanes(held="control-plane"), payload=payload)
        self.assertTrue(verdict.startswith("gateway:attestation_nonce"), verdict)

    def test_an_early_enclave_blip_that_recovered_is_not_blamed(self) -> None:
        payload = healthy_page(at=SINCE + 60)
        payload["data"]["current"]["checks"].append(
            row("tls_health", "us-central1", "down", target="us-central1", at=SINCE + 5))
        verdict = decide("pong", 1, after=lanes(held="control-plane"), payload=payload)
        self.assertTrue(verdict.startswith("inconclusive:"), verdict)

    def test_a_stale_enclave_failure_is_not_this_windows(self) -> None:
        # The only tls_health row from us-central1 predates the window.
        payload = page(*[r for r in healthy_page()["data"]["current"]["checks"]
                         if not (r["probe_type"] == "tls_health" and r["monitor_region"] == "us-central1")],
                       row("tls_health", "us-central1", "down", target="us-central1", at=SINCE - 1))
        verdict = decide("pong", 1, after=lanes(held="control-plane"), payload=payload)
        self.assertTrue(verdict.startswith("inconclusive:"), verdict)

    def test_a_failure_with_a_still_healthy_control_plane_is_the_gateways(self) -> None:
        for kind, status in (("pong", 1), ("pre-dns", gate_hold.CP_DEPENDENT_STATUS), ("discovery", 1)):
            verdict = decide(kind, status)
            self.assertTrue(verdict.startswith("gateway:"), (kind, verdict))

    def test_v2_journal_with_only_the_gateways_lease_is_still(self) -> None:
        v2 = lanes(2)
        self.assertIsNone(gate_hold.control_plane_moved(v2, v2))
        self.assertTrue(decide("pong", 1, before=v2, after=v2).startswith("gateway:"))


class InconclusiveFailures(unittest.TestCase):
    def test_a_control_plane_lease_at_either_end_is_inconclusive(self) -> None:
        for lane in ("control-plane", "public-surface"):
            for before, after in ((lanes(held=lane), STILL), (STILL, lanes(held=lane))):
                verdict = decide("pong", 1, before=before, after=after)
                self.assertEqual(verdict.split(":")[0], "inconclusive", (lane, verdict))
                self.assertIn(lane, verdict)

    def test_a_blocked_control_plane_lease_is_inconclusive(self) -> None:
        verdict = decide("pre-dns", 65, after=lanes(held="control-plane", state="blocked"))
        self.assertIn("blocked", verdict)
        self.assertTrue(verdict.startswith("inconclusive:"))

    def test_a_lease_granted_and_released_inside_the_window_is_inconclusive(self) -> None:
        for lane in ("control-plane", "public-surface"):
            after = lanes(epochs={lane: 5})
            verdict = decide("pong", 1, after=after)
            self.assertTrue(verdict.startswith("inconclusive:"), verdict)
            self.assertIn("granted during the window", verdict)

    def test_unreadable_or_changed_lane_state_is_inconclusive(self) -> None:
        bad = [None, {}, {"schema_version": 3, "lanes": {}},
               {"schema_version": 3, "lanes": {"control-plane": {"held": "no", "epoch": 1},
                                                "public-surface": {"held": False, "epoch": 1}}},
               {"schema_version": 3, "lanes": {"control-plane": {"held": False, "epoch": -1},
                                                "public-surface": {"held": False, "epoch": 1}}},
               {"schema_version": 4, "lanes": STILL["lanes"]}]
        for snapshot in bad:
            verdict = decide("pong", 1, before=snapshot)
            self.assertTrue(verdict.startswith("inconclusive:"), (snapshot, verdict))
        verdict = decide("pong", 1, before=lanes(2), after=lanes(3))
        self.assertIn("format changed", verdict)
        missing_id = {**lanes(), "journal_id": None}
        self.assertTrue(decide("pong", 1, before=missing_id).startswith("inconclusive:"))
        both = decide("pong", 1, before=missing_id, after=missing_id)
        self.assertEqual(both, "inconclusive:the control-plane lane state is unreadable")

    def test_a_recreated_journal_is_inconclusive(self) -> None:
        recreated = {**lanes(), "journal_id": "k" * 32}  # same epochs, new journal
        verdict = decide("pong", 1, after=recreated)
        self.assertEqual(verdict, "inconclusive:the journal was re-created during the window")

    def test_an_empty_monitor_set_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            empty = Path(temp) / "x.json"
            empty.write_text("{}")
            done = subprocess.run(
                [sys.executable, str(ROOT / "tools/gate_hold.py"), "decide", "--kind", "pong",
                 "--region", "r", "--status", "1", "--since", "1", "--before", str(empty),
                 "--after", str(empty), "--status-json", str(empty), "--monitors", " , "],
                capture_output=True, text=True, check=False)
            self.assertEqual(done.returncode, 2)
            self.assertEqual(done.stdout, "")
        self.assertEqual(gate_hold.control_plane_unhealthy(healthy_page(), SINCE, []),
                         "no monitor regions are configured")
        self.assertEqual(gate_hold.canary_evidence(healthy_page(), "us-central1", SINCE, [])[0],
                         "inconclusive")

    def test_an_unreadable_status_page_is_inconclusive(self) -> None:
        for payload in ({}, {"data": "x"}, [1, 2]):
            verdict = decide("pre-dns", 65, payload=payload)
            self.assertTrue(verdict.startswith("inconclusive:status.json"), verdict)

    def test_a_fresh_control_plane_probe_down_is_inconclusive(self) -> None:
        for probe in sorted(gate_hold.CONTROL_PLANE_PROBES):
            for status in ("down", "trust_degraded"):
                payload = healthy_page()
                payload["data"]["current"]["checks"].append(row(probe, "europe-west4", status, at=SINCE + 30))
                verdict = decide("pong", 1, payload=payload)
                self.assertTrue(verdict.startswith(f"inconclusive:{probe}"), verdict)

    def test_a_stale_control_plane_probe_down_does_not_count(self) -> None:
        payload = healthy_page()
        payload["data"]["current"]["checks"].append(row("gateway_settle", "europe-west4", "down", at=SINCE - 1))
        self.assertTrue(decide("pong", 1, payload=payload).startswith("gateway:"))

    def test_a_monitor_that_ingested_nothing_is_inconclusive(self) -> None:
        payload = page(*[r for r in healthy_page()["data"]["current"]["checks"]
                         if r["monitor_region"] == "us-central1"])
        verdict = decide("discovery", 1, payload=payload)
        self.assertEqual(verdict, "inconclusive:monitor europe-west4 ingested nothing since the window began")

    def test_samples_are_read_as_well_as_current_checks(self) -> None:
        payload = {"data": {"current": {"checks": []},
                            "samples": healthy_page()["data"]["current"]["checks"]
                            + [row("gateway_authorize", "us-central1", "down", at=SINCE + 1)]}}
        self.assertTrue(decide("pong", 1, payload=payload).startswith("inconclusive:gateway_authorize"))


# The library, run for real ------------------------------------------------------

LANES_STUB = r'''#!/usr/bin/env python3
import os, sys, time
seq = os.environ["LANES_SEQ"]
lines = open(seq).read().splitlines()
with open(os.environ["LANES_LOG"], "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")
if os.environ.get("LANES_SLEEP"):
    time.sleep(int(os.environ["LANES_SLEEP"]))
if not lines:
    sys.exit(1)
print(lines[0])
if len(lines) > 1:
    open(seq, "w").write("\n".join(lines[1:]) + "\n")
'''

# Each token of GATE_CODES is one attempt: an exit status, or sN to sleep N
# seconds and then fail.
GATE_STUB = r'''#!/bin/bash
file="${GATE_CODES}"
if [ -n "${1:-}" ] && [ -f "${GATE_CODES}.$1" ]; then file="${GATE_CODES}.$1"; fi
codes="$(cat "${file}")"
code="${codes%% *}"
rest="${codes#* }"
[ "${rest}" = "${codes}" ] || printf '%s' "${rest}" > "${file}"
echo "gate $* started_at=${WAIT_UP_STARTED_AT:-unset}" >> "${GATE_LOG}"
case "${code}" in
  s*) sleep "${code#s}"; exit 1 ;;
  m*) : > "${GATE_HOLD_NO_RERUN_MARK}"; exit "${code#m}" ;;
  t) trap 'sleep 3; echo cleaned > "${GATE_LOG}.cleaned"; exit 143' TERM
     sleep 60 & wait; exit 1 ;;
esac
exit "${code}"
'''

CURL_STUB = r'''#!/bin/bash
echo "curl $*" >> "${CURL_LOG}"
[ -f "${STATUS_FILE}" ] || exit 7
cat "${STATUS_FILE}"
'''

# A canary that publishes what the monitors reported while it watched. Each
# element of the JSON list in WATCH_PLAN is one attempt (the last repeats):
# {"rows": [[monitor, status, offset], ...], "exit": N}. An attempt adds one
# tls_health and one attestation_nonce row for us-central1 per entry, created
# `offset` seconds from the attempt's own start, and then exits.
WATCH_STUB = r'''#!/usr/bin/env python3
import datetime, json, os, sys
plan_file, status_file = os.environ["WATCH_PLAN"], os.environ["STATUS_FILE"]
plan = json.load(open(plan_file))
if len(plan) > 1:
    json.dump(plan[1:], open(plan_file, "w"))
started = int(os.environ["WAIT_UP_STARTED_AT"])
with open(os.environ["GATE_LOG"], "a") as log:
    log.write("watch started_at=%d\n" % started)
page = json.load(open(status_file))
for monitor, status, offset in plan[0].get("rows", []):
    created = datetime.datetime.fromtimestamp(started + offset, datetime.timezone.utc).isoformat()
    for probe in ("tls_health", "attestation_nonce"):
        page["data"]["current"]["checks"].append(
            {"probe_type": probe, "monitor_region": monitor, "status": status,
             "target_region": "us-central1", "created_at": created})
json.dump(page, open(status_file, "w"))
sys.exit(plan[0].get("exit", 0))
'''

# Stands in for tools/gate_hold.py: records what the loop asked, then decides
# for real.
DECIDE_SHIM = r'''import os, runpy, sys
with open(os.environ["DECIDE_LOG"], "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")
runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "gate_hold_real.py"),
               run_name="__main__")
'''

# gcloud, logged. A monitor trigger can be made to hang (TRIGGER_SLEEP), to
# ignore TERM while it hangs (TRIGGER_DEAF) or to fail (TRIGGER_STATUS); every
# other call succeeds at once.
GCLOUD_STUB = r'''#!/bin/bash
echo "gcloud $*" >> "${COMMAND_LOG:-${GATE_LOG}}"
case "$*" in
  "scheduler jobs run "*)
    [ -z "${TRIGGER_DEAF:-}" ] || trap '' TERM  # its sleep inherits this
    sleep "${TRIGGER_SLEEP:-0}"; exit "${TRIGGER_STATUS:-0}" ;;
esac
'''

MOVING = lanes(held="control-plane")
US_UP, EU_UP = ("us-central1", "up", 0), ("europe-west4", "up", 0)
NO_EU = "no fresh attestation_nonce from europe-west4, tls_health from europe-west4;"
NO_US = "no fresh attestation_nonce from us-central1, tls_health from us-central1;"
NO_ROWS = ("no fresh attestation_nonce from europe-west4, tls_health from europe-west4, "
           "attestation_nonce from us-central1, tls_health from us-central1;")
# What running both monitors looks like in a command log.
TRIGGERS = [f"gcloud scheduler jobs run trusted-router-synthetic-{monitor}-every-three-minutes "
            f"--location={monitor} --project=quill-cloud-proxy" for monitor in MONITORS]


def shape(commands: list[str]) -> list[str]:
    """A command log reduced to the monitor triggers, lane reads and gate runs, in order."""
    names = {TRIGGERS[0]: "us", TRIGGERS[1]: "eu"}
    out = []
    for line in commands:
        if line in names:
            out.append(names[line])
        elif "cloud-rollout.py lanes" in line:
            out.append("lanes")
        elif "tools/watchdog.py" in line or line.startswith("watch "):
            out.append("watch")
        elif "tools/wait-region-synthetic-up.sh" in line:
            out.append("pong")
        elif "tools/verify-region-before-dns.sh" in line:
            out.append("pre-dns")
        elif line.startswith("gate "):
            out.append("gate")
    return out


class Library(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = Path(tempfile.mkdtemp(prefix="gate-hold-test-"))
        self.tools = self.temp / "tools"
        self.tools.mkdir()
        shutil.copy2(ROOT / "tools" / "gate-hold-lib.sh", self.tools / "gate-hold-lib.sh")
        shutil.copy2(ROOT / "tools" / "gate_hold.py", self.tools / "gate_hold.py")
        (self.tools / "cloud-rollout.py").write_text(LANES_STUB)
        self.bin = self.temp / "bin"
        self.bin.mkdir()
        for name, body in (("gate", GATE_STUB), ("curl", CURL_STUB), ("watch", WATCH_STUB),
                           ("gcloud", GCLOUD_STUB)):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        jq = shutil.which("jq")
        self.path = f"{self.bin}:{Path(jq).parent if jq else '/usr/bin'}:/usr/bin:/bin"
        self.hold = self.temp / "hold"
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)

    def run_lib(self, script: str, *, codes: str = "0", lane_lines: list[object] | None = None,
                status: object | None = None, hold_max: int = 3, env: dict[str, str] | None = None,
                errexit: bool = False, timeout: int = 60) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        (self.temp / "codes").write_text(codes)
        (self.temp / "lanes").write_text("".join(json.dumps(x) + "\n" for x in (lane_lines or [STILL])))
        status_file = self.temp / "status.json"
        if status is not None:
            status_file.write_text(json.dumps(status))
        log = self.temp / "gate.log"
        log.unlink(missing_ok=True)
        completed = subprocess.run(
            [TEST_BASH, "-c", f'set -{"e" if errexit else ""}uo pipefail\n'
                              f'source "{self.tools}/gate-hold-lib.sh"\n{script}'],
            env={"PATH": self.path, "TMPDIR": str(self.temp),
                 "GATE_CODES": str(self.temp / "codes"), "GATE_LOG": str(log),
                 "LANES_SEQ": str(self.temp / "lanes"), "LANES_LOG": str(self.temp / "lanes.log"),
                 "CURL_LOG": str(self.temp / "curl.log"),
                 "STATUS_FILE": str(status_file), "TR_CP_HOLD_STATE_DIR": str(self.hold),
                 "TR_CP_HOLD_MAX_SECONDS": str(hold_max), "TR_CP_HOLD_SLEEP_SECONDS": "1",
                 **(env or {})},
            capture_output=True, text=True, timeout=timeout,
        )
        return completed, (log.read_text().splitlines() if log.exists() else [])

    @staticmethod
    def fresh_page(**kw: object) -> dict[str, object]:
        return healthy_page(at=time.time() + 3600, **kw)  # created after any window start

    def run_canary(self, plan: list[dict[str, object]], *, before: list[dict[str, object]] | None = None,
                   lane_lines: list[object] | None = None, hold_max: int = 30,
                   env: dict[str, str] | None = None, monitors: bool = False, timeout: int = 60,
                   ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        """`gate_hold canary us-central1` for real. Each attempt publishes its
        rows of `plan` on the status page, which starts with the rows `before`.
        With `monitors`, it is called as the deploy calls it: every attempt
        first runs both monitors."""
        (self.temp / "plan.json").write_text(json.dumps(plan))
        hook = "GATE_HOLD_BEFORE_ATTEMPT=trigger_synthetic_workers " if monitors else ""
        return self.run_lib(f'{hook}gate_hold canary us-central1 watch; echo "rc=$?"',
                            lane_lines=lane_lines or [MOVING], status=page(*(before or [])),
                            hold_max=hold_max, timeout=timeout,
                            env={"WATCH_PLAN": str(self.temp / "plan.json"), **(env or {})})

    @staticmethod
    def starts(log: list[str]) -> list[int]:
        """The WAIT_UP_STARTED_AT each attempt was given, in order."""
        return [int(re.search(r"started_at=(\d+)", line).group(1)) for line in log]

    @staticmethod
    def inconclusive(stderr: str) -> list[str]:
        return [line for line in stderr.splitlines() if "canary gate inconclusive:" in line]

    def test_a_passing_gate_runs_once_with_its_arguments_unchanged(self) -> None:
        done, log = self.run_lib('gate_hold pong us-central1 gate "a b" c; echo "rc=$?"')
        self.assertIn("rc=0", done.stdout)
        self.assertEqual(len(log), 1)
        self.assertTrue(log[0].startswith("gate a b c started_at="), log)

    def test_the_gate_and_the_classifier_judge_the_same_window(self) -> None:
        done, log = self.run_lib('before=$(date +%s); gate_hold pong r gate; echo "before=$before"')
        started = int(re.search(r"started_at=(\d+)", log[0]).group(1))
        before = int(re.search(r"before=(\d+)", done.stdout).group(1))
        self.assertGreaterEqual(started, before)

    def test_a_gateway_failure_fails_at_once_with_the_gates_status(self) -> None:
        done, log = self.run_lib('gate_hold pong us-central1 gate; echo "rc=$?"', codes="7",
                                 status=self.fresh_page())
        self.assertIn("rc=7", done.stdout)
        self.assertEqual(len(log), 1)
        self.assertIn("attributed to the gateway", done.stderr)

    def test_a_failure_while_the_control_plane_moves_holds_then_passes_only_when_the_gate_does(self) -> None:
        done, log = self.run_lib('gate_hold pong us-central1 gate; echo "rc=$?"', codes="1 1 0",
                                 lane_lines=[MOVING], status=self.fresh_page(), hold_max=30)
        self.assertIn("rc=0", done.stdout)
        self.assertEqual(len(log), 3)
        self.assertEqual(done.stderr.count("::warning::us-central1: pong gate inconclusive"), 2)

    def test_a_failure_while_the_control_plane_keeps_moving_fails_closed_after_the_bound(self) -> None:
        started = time.monotonic()
        done, log = self.run_lib('gate_hold pong us-central1 gate; echo "rc=$?"', codes="9",
                                 lane_lines=[MOVING], status=self.fresh_page(), hold_max=6)
        # The gate's own status, or 124 if the deadline cut the last attempt.
        self.assertRegex(done.stdout, r"rc=(9|124)\b")
        self.assertIn("failing closed", done.stderr)
        self.assertGreaterEqual(len(log), 2)
        self.assertLessEqual(len(log), 8)
        self.assertLess(time.monotonic() - started, 30)

    def test_the_hold_deadline_stops_the_attempt_in_flight(self) -> None:
        """Review of #772: the bound is a hard deadline, not a check between attempts."""
        started = time.monotonic()
        done, log = self.run_lib('gate_hold pong us-central1 gate; echo "rc=$?"', codes="1 s40",
                                 lane_lines=[MOVING], status=self.fresh_page(), hold_max=6)
        elapsed = time.monotonic() - started
        self.assertIn("rc=124", done.stdout)
        self.assertIn("the attempt in flight was stopped", done.stderr)
        self.assertEqual(len(log), 2)
        self.assertLess(elapsed, 25)  # 6 s hold + kill grace, never the 40 s attempt

    def test_an_attempt_over_its_cap_is_stopped_and_judged(self) -> None:
        started = time.monotonic()
        done, log = self.run_lib('gate_hold pong us-central1 gate; echo "rc=$?"', codes="s40",
                                 status=self.fresh_page(), env={"TR_CP_HOLD_ATTEMPT_SECONDS": "2"})
        self.assertIn("rc=124", done.stdout)
        self.assertIn("attributed to the gateway", done.stderr)  # still control plane
        self.assertEqual(len(log), 1)
        self.assertLess(time.monotonic() - started, 20)

    def test_a_canary_that_passed_blind_while_moving_reruns_then_fails_closed(self) -> None:
        stale = healthy_page(at=time.time() - 3600)
        done, log = self.run_lib('gate_hold canary us-central1 gate; echo "rc=$?"', codes="0",
                                 lane_lines=[MOVING], status=stale, hold_max=6)
        self.assertIn("rc=1", done.stdout)
        self.assertIn("failing closed", done.stderr)
        self.assertGreaterEqual(len(log), 2)

    def test_a_blind_canary_pass_with_no_budget_left_fails_closed(self) -> None:
        self.hold.mkdir()
        (self.hold / "held-europe-west4").write_text("100\n")
        stale = healthy_page(at=time.time() - 3600)
        done, log = self.run_lib('gate_hold canary us-central1 gate; echo "rc=$?"', codes="0",
                                 lane_lines=[MOVING], status=stale, hold_max=60,
                                 env={"TR_CP_HOLD_BUDGET_SECONDS": "10"})
        self.assertIn("rc=1", done.stdout)
        self.assertIn("job's (10s", done.stderr)
        self.assertEqual(len(log), 1)

    def test_canary_evidence_counts_from_the_previous_attempt(self) -> None:
        """Production, 2026-11-16: the lease was held throughout, every attempt
        passed and every monitor reported the region up, but never both
        monitors inside one attempt's window. The gate held to its deadline."""
        old = healthy_page(at=time.time() - 3600)["data"]["current"]["checks"]
        # As it happened: neither monitor reported during the first attempt,
        # then they took turns, one per attempt, us-central1 first.
        plan = [{"rows": []}] + [{"rows": [US_UP]}, {"rows": [EU_UP]}] * 10
        done, log = self.run_canary(plan, before=old)
        self.assertIn("rc=0", done.stdout, done.stderr)
        self.assertEqual(len(log), 3, done.stderr)  # passed on the third attempt
        first, second, third = self.starts(log)
        # us-central1's rows are older than the third attempt, not than the second.
        self.assertLess(first, second)
        self.assertLess(second, third)
        held = self.inconclusive(done.stderr)
        self.assertEqual(len(held), 2, done.stderr)  # the incident's first two verdicts
        self.assertIn(NO_ROWS, held[0])
        self.assertIn(NO_EU, held[1])
        self.assertNotIn("failing closed", done.stderr)

    def test_a_row_from_two_canary_attempts_ago_does_not_count(self) -> None:
        """The evidence is at most about two attempts old: an older row must
        not confirm a region that may have broken since it was written."""
        # europe-west4 reports during the first attempt only, us-central1 during
        # the third only. The fourth attempt fails, which ends the run.
        done, log = self.run_canary([{"rows": [EU_UP]}, {"rows": []}, {"rows": [US_UP]},
                                     {"rows": [], "exit": 7}])
        self.assertIn("rc=7", done.stdout, done.stderr)
        self.assertEqual(len(log), 4, done.stderr)
        held = self.inconclusive(done.stderr)
        self.assertEqual(len(held), 3, done.stderr)
        self.assertIn(NO_US, held[0])
        self.assertIn(NO_US, held[1])  # the second attempt still counts europe-west4's row
        self.assertIn(NO_EU, held[2])  # the third does not: the row is two attempts old

    def test_the_evidence_window_belongs_to_one_gate_hold_call(self) -> None:
        """A second canary gate in the same shell begins with its own window:
        the rows that confirmed the first gate cannot confirm it."""
        plan = [{"rows": []}, {"rows": [US_UP, EU_UP]},   # the first gate: held, then confirmed
                {"rows": []}, {"rows": [], "exit": 7}]   # the second: no reports, then it fails
        (self.temp / "plan.json").write_text(json.dumps(plan))
        script = ('gate_hold canary us-central1 watch; echo "first=$?"\n'
                  "sleep 2\n"  # the first gate's rows now predate the second gate
                  'gate_hold canary us-central1 watch; echo "second=$?"')
        done, log = self.run_lib(script, lane_lines=[MOVING], status=page(), hold_max=30,
                                 env={"WATCH_PLAN": str(self.temp / "plan.json")})
        self.assertIn("first=0", done.stdout, done.stderr)
        self.assertIn("second=7", done.stdout, done.stderr)
        self.assertEqual(len(log), 4, done.stderr)
        self.assertEqual(len(self.inconclusive(done.stderr)), 2, done.stderr)

    def test_the_latest_row_decides_across_canary_attempts(self) -> None:
        # us-central1 read up during the first attempt and down during the second.
        done, log = self.run_canary([{"rows": [US_UP]},
                                     {"rows": [("us-central1", "down", 0), EU_UP]}])
        self.assertIn("rc=1", done.stdout, done.stderr)
        self.assertEqual(len(log), 2, done.stderr)
        self.assertIn("attributed to the gateway", done.stderr)
        self.assertIn("from us-central1 read down", done.stderr)

    def test_a_failing_row_published_between_canary_attempts_is_the_gateways(self) -> None:
        # us-central1 read down during the pause, one second before the second
        # attempt began, and published nothing newer. The pause is two seconds,
        # so that row is strictly newer than the first attempt's.
        done, log = self.run_canary([{"rows": [US_UP]},
                                     {"rows": [("us-central1", "down", -1), EU_UP]}],
                                    env={"TR_CP_HOLD_SLEEP_SECONDS": "2"})
        self.assertIn("rc=1", done.stdout, done.stderr)
        self.assertEqual(len(log), 2, done.stderr)
        self.assertIn("attributed to the gateway", done.stderr)
        self.assertIn("from us-central1 read down", done.stderr)

    def test_rows_from_before_the_first_canary_attempt_never_count(self) -> None:
        old = healthy_page(at=time.time() - 3600)["data"]["current"]["checks"]
        # europe-west4 last reported one second before the first attempt began.
        done, log = self.run_canary([{"rows": [US_UP, ("europe-west4", "up", -1)]}, {"rows": [US_UP]}],
                                    before=old, hold_max=10)
        self.assertRegex(done.stdout, r"rc=(1|124)\b")
        self.assertIn("failing closed", done.stderr)
        self.assertGreaterEqual(len(log), 2)
        held = self.inconclusive(done.stderr)
        self.assertGreaterEqual(len(held), 2, done.stderr)
        for line in held:  # on every attempt, not only the first
            self.assertIn(NO_EU, line)

    def test_a_monitor_that_never_reports_still_fails_the_canary_closed(self) -> None:
        """Accumulated rows from one monitor never stand in for the other's."""
        started = time.monotonic()
        done, log = self.run_canary([{"rows": [US_UP]}], hold_max=6)
        self.assertRegex(done.stdout, r"rc=(1|124)\b")
        self.assertIn("failing closed", done.stderr)
        self.assertGreaterEqual(len(log), 2)
        for line in self.inconclusive(done.stderr):
            self.assertIn(NO_EU, line)
        self.assertLess(time.monotonic() - started, 30)
        # The job budget ends it as well, long before the gate's own bound.
        started = time.monotonic()
        done, log = self.run_canary([{"rows": [US_UP]}], hold_max=600,
                                    env={"TR_CP_HOLD_BUDGET_SECONDS": "4"})
        self.assertRegex(done.stdout, r"rc=(1|124)\b")
        self.assertIn("failing closed", done.stderr)
        self.assertLess(time.monotonic() - started, 30)

    def test_a_later_canary_attempt_with_a_still_control_plane_passes_without_evidence(self) -> None:
        # No monitor ever reports. The lease is gone by the second attempt.
        done, log = self.run_canary([{"rows": []}], lane_lines=[MOVING, MOVING, STILL])
        self.assertIn("rc=0", done.stdout, done.stderr)
        self.assertEqual(len(log), 2, done.stderr)
        self.assertEqual(len(self.inconclusive(done.stderr)), 1, done.stderr)

    def test_only_a_canary_pass_is_judged_on_the_previous_attempts_window(self) -> None:
        """Every other verdict, and every attempt's WAIT_UP_STARTED_AT, is the attempt's own."""
        (self.tools / "gate_hold.py").rename(self.tools / "gate_hold_real.py")
        (self.tools / "gate_hold.py").write_text(DECIDE_SHIM)
        asked = self.temp / "decide.log"

        def judged() -> list[int]:
            """The --since of each verdict the loop asked for, in order."""
            lines = asked.read_text().splitlines()
            asked.unlink()
            return [int(re.search(r"--since (\d+)", line).group(1)) for line in lines]

        env = {"DECIDE_LOG": str(asked)}
        for kind, codes in (("pong", "1 1 0"), ("pre-dns", "65 65 0"), ("discovery", "1 1 0")):
            done, log = self.run_lib(f'gate_hold {kind} us-central1 gate; echo "rc=$?"', codes=codes,
                                     lane_lines=[MOVING], status=self.fresh_page(), hold_max=30, env=env)
            self.assertIn("rc=0", done.stdout, (kind, done.stderr))
            starts = self.starts(log)
            self.assertEqual(len(starts), 3, kind)
            self.assertEqual(starts, sorted(set(starts)), kind)  # a new window for every attempt
            self.assertEqual(judged(), starts[:2], kind)  # the pass itself is not judged
        # A canary: three passes, the last with the control plane still.
        done, log = self.run_canary([{"rows": []}], lane_lines=[MOVING] * 4 + [STILL], env=env)
        self.assertIn("rc=0", done.stdout, done.stderr)
        starts = self.starts(log)
        self.assertEqual(len(starts), 3)
        self.assertEqual(starts, sorted(set(starts)))  # each watch is still given its own start
        # The first pass has only its own window; each later one, the attempt before it.
        self.assertEqual(judged(), [starts[0], starts[0], starts[1]])
        # A canary that fails on a re-run is judged at once, on its own window.
        done, log = self.run_canary([{"rows": []}, {"rows": [], "exit": 7}], env=env)
        self.assertIn("rc=7", done.stdout, done.stderr)
        self.assertIn("attributed to the gateway", done.stderr)
        starts = self.starts(log)
        self.assertEqual(len(starts), 2)
        self.assertEqual(judged(), starts)

    def test_the_hook_runs_at_the_start_of_every_attempt_inside_its_window(self) -> None:
        # With a 100 s cap and nothing else due sooner, an attempt's deadline is
        # its own start plus 100: the hook is given this attempt's deadline, so
        # it ran after this attempt's window opened, and before the gate did.
        script = ('note() { echo "hook deadline=$1" >> "${GATE_LOG}"; return 9; }\n'
                  'GATE_HOLD_BEFORE_ATTEMPT=note gate_hold pong r gate; echo "rc=$?"')
        done, log = self.run_lib(script, codes="1 1 0", lane_lines=[MOVING], status=self.fresh_page(),
                                 hold_max=1000, env={"TR_CP_HOLD_ATTEMPT_SECONDS": "100"})
        self.assertIn("rc=0", done.stdout, done.stderr)  # the hook's own failure changes nothing
        self.assertEqual(len(log), 6, log)
        for hook, gate in zip(log[::2], log[1::2]):
            started = int(re.search(r"^gate .*started_at=(\d+)$", gate).group(1))
            self.assertEqual(hook, f"hook deadline={started + 100}")
        # Under errexit, as in Actions, a failing hook does not end the script.
        done, log = self.run_lib('note() { return 9; }\nGATE_HOLD_BEFORE_ATTEMPT=note gate_hold pong r gate\n'
                                 'echo after', errexit=True)
        self.assertEqual((done.returncode, done.stdout.strip(), len(log)), (0, "after", 1), done.stderr)

    def test_no_gate_runs_the_monitors_unless_it_asks(self) -> None:
        """The loop is generic: without the hook, no kind of gate triggers anything."""
        for kind, codes in (("pong", "1 1 0"), ("pre-dns", "65 65 0"), ("discovery", "1 1 0")):
            done, log = self.run_lib(f'gate_hold {kind} us-central1 gate; echo "rc=$?"', codes=codes,
                                     lane_lines=[MOVING], status=self.fresh_page(), hold_max=30)
            self.assertIn("rc=0", done.stdout, (kind, done.stderr))
            self.assertEqual(shape(log), ["gate"] * 3, kind)
            self.assertEqual(len(log), 3, kind)
        done, log = self.run_canary([{"rows": []}], lane_lines=[MOVING, MOVING, STILL])
        self.assertIn("rc=0", done.stdout, done.stderr)
        self.assertEqual((shape(log), len(log)), (["watch"] * 2, 2))

    def test_a_canary_asked_to_runs_both_monitors_before_every_attempt(self) -> None:
        done, log = self.run_canary([{"rows": []}], lane_lines=[MOVING] * 4 + [STILL], monitors=True)
        self.assertIn("rc=0", done.stdout, done.stderr)
        self.assertEqual(shape(log), ["us", "eu", "watch"] * 3)
        self.assertEqual(len(log), 9, log)  # nothing else, and the exact gcloud calls

    def test_a_failing_trigger_does_not_fail_the_canary(self) -> None:
        done, log = self.run_canary([{"rows": [US_UP, EU_UP]}], monitors=True, env={"TRIGGER_STATUS": "1"})
        self.assertIn("rc=0", done.stdout, done.stderr)
        self.assertEqual(shape(log), ["us", "eu", "watch"])  # the second is still tried
        # Called on its own under errexit, as before a PONG gate: still not fatal,
        # and a bad setting falls back to the default bound.
        for env in ({"TRIGGER_STATUS": "1"}, {"GATE_HOLD_TRIGGER_SECONDS": "soon"}):
            done, log = self.run_lib("trigger_synthetic_workers\necho after", errexit=True, env=env)
            self.assertEqual((done.returncode, done.stdout.strip()), (0, "after"), done.stderr)
            self.assertEqual(shape(log), ["us", "eu"])

    def test_a_hanging_trigger_is_cut_off_and_the_canary_still_runs(self) -> None:
        started = time.monotonic()
        done, log = self.run_canary([{"rows": [US_UP, EU_UP]}], monitors=True,
                                    env={"TRIGGER_SLEEP": "10", "GATE_HOLD_TRIGGER_SECONDS": "2"})
        elapsed = time.monotonic() - started
        self.assertIn("rc=0", done.stdout, done.stderr)
        self.assertEqual(shape(log), ["us", "eu", "watch"])
        self.assertEqual(done.stderr.count("the trigger was cut off"), 2, done.stderr)
        # Two seconds, not one: the bound is a whole-second deadline, and with
        # one a second boundary can pass before the stub has started, so the
        # call is cut before it logs (seen under load).
        self.assertLess(elapsed, 15)  # about two seconds each, never the 2 x 10 s they would hang

    def test_a_hanging_trigger_never_outlasts_its_attempt(self) -> None:
        """The attempt's deadline still ends the attempt on time; nothing moves it."""
        started = time.monotonic()
        done, log = self.run_lib('GATE_HOLD_BEFORE_ATTEMPT=trigger_synthetic_workers '
                                 'gate_hold canary us-central1 gate; echo "rc=$?"', codes="s40",
                                 lane_lines=[MOVING], status=self.fresh_page(),
                                 env={"TRIGGER_SLEEP": "12", "GATE_HOLD_TRIGGER_SECONDS": "60",
                                      "TR_CP_HOLD_ATTEMPT_SECONDS": "3"})
        elapsed = time.monotonic() - started
        # The 3 s cap ran out during the first trigger, so the canary was
        # stopped as over its cap, exactly as an attempt without a trigger is.
        self.assertIn("rc=124", done.stdout, done.stderr)
        self.assertIn("attributed to the gateway", done.stderr)
        self.assertEqual(shape(log)[0], "us")
        self.assertLess(elapsed, 20)  # the cap and the kill graces, never the 2 x 12 s of hanging

    def test_a_trigger_deaf_to_term_is_killed_after_a_short_grace(self) -> None:
        """gcloud has nothing to clean up: 5 s after TERM, not an attempt's 30."""
        started = time.monotonic()
        done, log = self.run_canary([{"rows": [US_UP, EU_UP]}], monitors=True, timeout=150,
                                    env={"TRIGGER_SLEEP": "100", "TRIGGER_DEAF": "1",
                                         "GATE_HOLD_TRIGGER_SECONDS": "2"})
        elapsed = time.monotonic() - started
        self.assertIn("rc=0", done.stdout, done.stderr)
        self.assertEqual(shape(log), ["us", "eu", "watch"])
        self.assertEqual(done.stderr.count("the trigger was cut off"), 2, done.stderr)
        self.assertGreater(elapsed, 8)  # each call did get its 5 s after TERM
        self.assertLess(elapsed, 30)  # 2 x (2 s + 5 s), never 2 x (2 s + 30 s)

    def test_a_stop_during_the_trigger_takes_effect_as_the_gate_command_starts(self) -> None:
        stop = self.temp / "stop"
        script = (f'should_stop() {{ [ -e "{stop}" ]; }}\n'
                  'on_stop() { echo hook >&2; exit 75; }\n'
                  "GATE_HOLD_STOP=should_stop GATE_HOLD_ON_STOP=on_stop\n"
                  f'( sleep 2; touch "{stop}" ) &\n'
                  "GATE_HOLD_BEFORE_ATTEMPT=trigger_synthetic_workers gate_hold canary us-central1 gate")
        started = time.monotonic()
        done, log = self.run_lib(script, codes="s40", lane_lines=[MOVING], status=self.fresh_page(),
                                 env={"TRIGGER_SLEEP": "30", "GATE_HOLD_TRIGGER_SECONDS": "10"})
        self.assertEqual(done.returncode, 75, done.stderr)
        self.assertIn("hook", done.stderr)
        self.assertNotIn("the trigger was cut off", done.stderr)  # stopped, not timed out
        self.assertLess(time.monotonic() - started, 15)  # never the 2 x 10 s the calls may take

    def test_overlapping_holds_share_the_budget_as_they_spend_it(self) -> None:
        """Review of #772: a wave's two holds must not each spend the budget."""
        (self.temp / "codes.r1").write_text("1 s60")
        (self.temp / "codes.r2").write_text("1 s60")
        script = ("gate_hold pong r1 gate r1 & a=$!\n"
                  "gate_hold pong r2 gate r2 & b=$!\n"
                  'wait "$a"; echo "r1=$?"; wait "$b"; echo "r2=$?"')
        started = time.monotonic()
        done, log = self.run_lib(script, lane_lines=[MOVING], status=self.fresh_page(), hold_max=60,
                                 env={"TR_CP_HOLD_BUDGET_SECONDS": "10", "GATE_HOLD_KILL_GRACE": "2"})
        elapsed = time.monotonic() - started
        self.assertIn("r1=124", done.stdout)
        self.assertIn("r2=124", done.stdout)
        held = sum(int(v) for f in self.hold.glob("held-*") for v in f.read_text().split())
        self.assertLessEqual(held, 10 + 4, held)  # each would have spent ~7 more alone
        self.assertLess(elapsed, 20)

    def test_a_gate_that_changed_dns_is_never_re_run(self) -> None:
        done, log = self.run_lib('gate_hold pre-dns us-central1 gate; echo "rc=$?"', codes="m65 0",
                                 lane_lines=[MOVING], status=self.fresh_page(), hold_max=30)
        self.assertIn("rc=65", done.stdout)
        self.assertIn("it is never re-run", done.stderr)
        self.assertEqual(len(log), 1)

    def test_a_killed_attempt_gets_its_grace_to_clean_up(self) -> None:
        done, log = self.run_lib('gate_hold pong us-central1 gate; echo "rc=$?"', codes="t",
                                 status=self.fresh_page(),
                                 env={"TR_CP_HOLD_ATTEMPT_SECONDS": "2", "GATE_HOLD_KILL_GRACE": "10"})
        self.assertIn("rc=124", done.stdout)
        self.assertTrue((self.temp / "gate.log.cleaned").exists())

    def test_region_spend_counts_finished_and_open_holds(self) -> None:
        self.hold.mkdir()
        (self.hold / "held-r").write_text("5\n7\n")
        (self.hold / "holding-r").write_text(f"{int(time.time()) - 3}\n")
        (self.hold / "held-other").write_text("100\n")
        done, _ = self.run_lib(f'gate_hold_region_spent "{self.hold}" r')
        self.assertIn(int(done.stdout.strip()), (15, 16))

    def test_an_open_hold_recorded_after_now_takes_nothing_back(self) -> None:
        """An open hold adds the seconds since it started. One whose record
        starts after now has held none, and takes none from what the other
        records say was spent: of the job, or of its own region."""
        self.hold.mkdir()
        (self.hold / "held-r").write_text("1200\n")
        (self.hold / "held-other").write_text("100\n")
        for errexit in (False, True):
            for label, opening, of_region, of_job in (
                ("no open hold", None, 1200, 1300),
                ("an open hold that starts now", 0, 1200, 1300),
                ("an open hold that starts after now", 300, 1200, 1300),
                ("an open hold that starts far after now", 10**12, 1200, 1300),
            ):
                with self.subTest(case=label, errexit=errexit):
                    record = self.hold / "holding-r"
                    record.unlink(missing_ok=True)
                    if opening is not None:
                        record.write_text(f"{int(time.time()) + opening}\n")
                    done, _ = self.run_lib(
                        f'gate_hold_region_spent "{self.hold}" r; gate_hold_spent "{self.hold}"; echo "rc=$?"',
                        errexit=errexit)
                    # A second may pass between the record and the read.
                    region, job, status = done.stdout.split()
                    self.assertIn(int(region) - of_region, (0, 1) if opening == 0 else (0,), done.stdout)
                    self.assertIn(int(job) - of_job, (0, 1) if opening == 0 else (0,), done.stdout)
                    self.assertEqual((status, done.stderr), ("rc=0", ""))
        # One that started before now adds what it held, as it did.
        (self.hold / "holding-r").write_text(f"{int(time.time()) - 40}\n")
        done, _ = self.run_lib(f'gate_hold_region_spent "{self.hold}" r; gate_hold_spent "{self.hold}"')
        region, job = (int(value) for value in done.stdout.split())
        self.assertIn(region, (1240, 1241))
        self.assertIn(job, (1340, 1341))

    def test_hold_records_that_cannot_be_relied_on_spend_the_budget_and_lengthen_nothing(self) -> None:
        """Every record is read whole before any of it is added. Records that
        are not all finished lines of digits make the job's total say that
        all of any budget is spent, and make a region's own spend, which only
        ever lengthens a deadline, say that the region held nothing. Another
        region's records are read as they are."""
        now = int(time.time())
        cases = {
            "a finished hold whose write did not finish": {"held-r": "1200"},
            "a finished hold that would wrap the sum": {"held-r": "1200\n18446744073709550416\n"},
            "a finished hold of ten digits": {"held-r": "1000000000\n"},
            "a finished hold below zero": {"held-r": "-5\n"},
            "an empty line among finished holds": {"held-r": "5\n\n7\n"},
            "a finished hold whose write did not finish, beside an open hold": {
                "held-r": "1200", "holding-r": f"{now - 40}\n"},
            "an open hold whose write did not finish": {"held-r": "5\n", "holding-r": f"{now - 40}"},
            "an open hold of two lines": {"holding-r": f"{now - 40}\n{now - 40}\n"},
            "an open hold of nineteen digits": {"holding-r": "1000000000000000000\n"},
            "an open hold that is empty": {"holding-r": ""},
        }

        def write(files: dict[str, str]) -> None:
            shutil.rmtree(self.hold, ignore_errors=True)
            self.hold.mkdir()
            (self.hold / "held-other").write_text("100\n")
            for name, text in files.items():
                (self.hold / name).write_text(text)

        for errexit in (False, True):
            for label, files in cases.items():
                with self.subTest(case=label, errexit=errexit):
                    write(files)
                    done, _ = self.run_lib(
                        f'gate_hold_region_spent "{self.hold}" r; gate_hold_region_spent "{self.hold}" other; '
                        f'gate_hold_spent "{self.hold}"; echo "rc=$?"', errexit=errexit)
                    self.assertEqual((done.stdout.split(), done.stderr), (["0", "100", "999999999", "rc=0"], ""))
        # Finished lines are read as they always were; a sum is bounded, not
        # wrapped, and a region's sum that no job can have held gives nothing.
        for label, files, of_region, of_job in (
            ("leading zeros", {"held-r": "0012\n08\n"}, 20, 120),
            ("nine digits", {"held-r": "999999999\n"}, 0, 999999999),
            ("nine digits twice", {"held-r": "999999999\n999999999\n"}, 0, 999999999),
            ("an open hold far after now", {"held-r": "1200\n", "holding-r": f"{now + 10**12}\n"}, 1200, 1300),
        ):
            with self.subTest(case=label):
                write(files)
                done, _ = self.run_lib(f'gate_hold_region_spent "{self.hold}" r; gate_hold_spent "{self.hold}"')
                self.assertEqual(done.stdout.split(), [str(of_region), str(of_job)], done.stderr)

    def test_reopening_a_region_keeps_a_hold_that_could_not_be_closed(self) -> None:
        """A gate that passes goes on when its hold cannot be closed, and the
        hold stays open. The region's next hold closes it first, so what it
        held stays counted, for the job and for the region."""
        self.hold.mkdir()
        record = self.hold / "held-r"
        script = (f'gate_hold_open "{self.hold}" r; echo "open=$?"\n'
                  "sleep 2\n"
                  f'mkdir "{record}"\n'  # the finished holds cannot be written
                  f'gate_hold_close "{self.hold}" r 2>/dev/null; echo "close=$?"\n'
                  f'rmdir "{record}"\n'
                  f'gate_hold_open "{self.hold}" r; echo "reopen=$?"\n'
                  f'gate_hold_close "{self.hold}" r; echo "close=$?"\n'
                  f'gate_hold_spent "{self.hold}"; gate_hold_region_spent "{self.hold}" r')
        done, _ = self.run_lib(script)
        lines = done.stdout.split()
        self.assertEqual(lines[:4], ["open=0", "close=1", "reopen=0", "close=0"], done.stderr)
        held = [int(value) for value in record.read_text().split()]
        self.assertEqual(len(held), 2, held)
        self.assertGreaterEqual(held[0], 2)  # the hold that could not be closed
        self.assertGreaterEqual(int(lines[4]), 2)
        self.assertGreaterEqual(int(lines[5]), 2)
        self.assertFalse((self.hold / "holding-r").exists())

    def test_an_open_hold_whose_start_cannot_be_read_is_kept_and_fails_the_next_open(self) -> None:
        """A start that cannot be read is not closed: it stays, and still says
        to the job's total that the budget is spent. The region's next hold
        cannot account for it, so the open fails, and the gate with it. A
        start after now is closed as a hold of nothing."""
        self.hold.mkdir()
        (self.hold / "holding-r").write_text("17650")  # its write did not finish
        done, _ = self.run_lib(f'gate_hold_close "{self.hold}" r; echo "close=$?"; '
                               f'gate_hold_open "{self.hold}" r; echo "open=$?"; gate_hold_spent "{self.hold}"')
        self.assertEqual(done.stdout.split(), ["close=1", "open=1", "999999999"], done.stderr)
        self.assertEqual((self.hold / "holding-r").read_text(), "17650")
        self.assertFalse((self.hold / "held-r").exists())
        (self.hold / "holding-r").write_text(f"{int(time.time()) + 300}\n")
        done, _ = self.run_lib(f'gate_hold_close "{self.hold}" r; echo "close=$?"; gate_hold_spent "{self.hold}"')
        self.assertEqual(done.stdout.split(), ["close=0", "0"], done.stderr)
        self.assertEqual((self.hold / "held-r").read_text(), "0\n")
        self.assertFalse((self.hold / "holding-r").exists())

    def test_the_hold_clock_is_per_gate(self) -> None:
        """An earlier gate's hold does not eat into a later gate's bound."""
        # The pause between the gates outlasts the bound, so a clock shared by
        # the region would leave the second gate no time at all.
        script = ('gate_hold pre-dns us-central1 gate; echo "first=$?"\n'
                  "sleep 8\n"
                  'gate_hold pong us-central1 gate; echo "second=$?"')
        done, log = self.run_lib(script, codes="65 0 1 1 1 1 1 1 1 1 1 1", lane_lines=[MOVING],
                                 status=self.fresh_page(), hold_max=6,
                                 env={"TR_CP_HOLD_BUDGET_SECONDS": "100"})
        self.assertIn("first=0", done.stdout)
        self.assertIn("second=1", done.stdout)
        self.assertGreaterEqual(len(log) - 2, 2)  # the second gate held on its own clock

    def test_the_job_budget_ends_every_hold(self) -> None:
        self.hold.mkdir()
        (self.hold / "held-europe-west4").write_text("50\n")  # another region spent it
        done, log = self.run_lib('gate_hold pong us-central1 gate; echo "rc=$?"', codes="1",
                                 lane_lines=[MOVING], status=self.fresh_page(), hold_max=60,
                                 env={"TR_CP_HOLD_BUDGET_SECONDS": "40"})
        self.assertIn("rc=1", done.stdout)
        self.assertIn("job's (40s", done.stderr)
        self.assertEqual(len(log), 1)

    def test_a_hold_is_recorded_for_the_job_budget(self) -> None:
        self.run_lib("gate_hold pong us-central1 gate", codes="1 0", lane_lines=[MOVING],
                     status=self.fresh_page(), hold_max=30)
        self.assertFalse((self.hold / "holding-us-central1").exists())
        held = (self.hold / "held-us-central1").read_text().split()
        self.assertEqual(len(held), 1)
        self.assertGreaterEqual(int(held[0]), 1)

    def test_an_unwritable_hold_record_fails_closed(self) -> None:
        self.hold.write_text("not a directory")
        done, log = self.run_lib('gate_hold pong us-central1 gate; echo "rc=$?"', codes="1 0",
                                 lane_lines=[MOVING], status=self.fresh_page(), hold_max=30)
        self.assertIn("rc=1", done.stdout)
        self.assertIn("cannot record the control-plane hold", done.stderr)
        self.assertEqual(len(log), 1)

    def test_a_stop_kills_the_attempt_in_flight_and_runs_the_stop_hook(self) -> None:
        stop = self.temp / "stop"
        script = (f'should_stop() {{ [ -e "{stop}" ]; }}\n'
                  'on_stop() { echo hook >&2; exit 75; }\n'
                  "GATE_HOLD_STOP=should_stop GATE_HOLD_ON_STOP=on_stop\n"
                  f'( sleep 2; touch "{stop}" ) &\n'
                  'gate_hold pong us-central1 gate; echo "rc=$?"')
        started = time.monotonic()
        done, log = self.run_lib(script, codes="s40", status=self.fresh_page())
        self.assertEqual(done.returncode, 75)
        self.assertIn("hook", done.stderr)
        self.assertEqual(len(log), 1)
        self.assertLess(time.monotonic() - started, 20)

    def test_a_stop_while_holding_records_the_hold_and_runs_the_hook(self) -> None:
        stop = self.temp / "stop"
        script = (f'should_stop() {{ [ -e "{stop}" ]; }}\n'
                  'on_stop() { echo hook >&2; exit 75; }\n'
                  "GATE_HOLD_STOP=should_stop GATE_HOLD_ON_STOP=on_stop\n"
                  f'( sleep 2; touch "{stop}" ) &\n'
                  "gate_hold pong us-central1 gate")
        started = time.monotonic()
        done, log = self.run_lib(script, codes="1 1 1 1 1 1", lane_lines=[MOVING],
                                 status=self.fresh_page(), hold_max=60,
                                 env={"TR_CP_HOLD_SLEEP_SECONDS": "30"})
        self.assertLess(time.monotonic() - started, 15)  # stopped mid-pause, not after it
        self.assertEqual(done.returncode, 75)
        self.assertEqual(len(log), 1)
        self.assertFalse((self.hold / "holding-us-central1").exists())

    def test_no_decision_leaves_a_failure_and_fails_a_canary_pass_closed(self) -> None:
        (self.tools / "gate_hold.py").write_text("import sys\nsys.exit(3)\n")
        for kind, codes, expected in (("pong", "0", "rc=0"), ("pong", "4", "rc=4"), ("canary", "0", "rc=1")):
            done, log = self.run_lib(f'gate_hold {kind} r gate; echo "rc=$?"', codes=codes,
                                     lane_lines=[MOVING])
            self.assertIn(expected, done.stdout, (kind, codes, done.stderr))
            self.assertEqual(len(log), 1)

    def test_under_errexit_like_actions_the_loop_still_decides(self) -> None:
        # GitHub Actions runs `run:` blocks with bash -eo pipefail.
        done, log = self.run_lib("gate_hold pong r gate\necho after", codes="1 1 0",
                                 lane_lines=[MOVING], status=self.fresh_page(), hold_max=30, errexit=True)
        self.assertEqual((done.returncode, done.stdout.strip(), len(log)), (0, "after", 3))
        done, log = self.run_lib("gate_hold pong r2 gate\necho after", codes="9",
                                 lane_lines=[MOVING], status=self.fresh_page(), hold_max=6, errexit=True)
        self.assertIn(done.returncode, (9, 124))
        self.assertEqual(done.stdout.strip(), "")
        self.assertIn("failing closed", done.stderr)
        self.assertGreaterEqual(len(log), 2)
        done, log = self.run_lib("gate_hold pong r3 gate\necho after", codes="7",
                                 status=self.fresh_page(), errexit=True)
        self.assertEqual((done.returncode, len(log)), (7, 1))

    def test_lanes_are_read_around_every_judged_attempt(self) -> None:
        self.run_lib("gate_hold pong r gate", codes="0")
        self.assertEqual((self.temp / "lanes.log").read_text().splitlines(), ["lanes --cloud gcp"])
        (self.temp / "lanes.log").unlink()
        self.run_lib("gate_hold pong r gate", codes="3", status=self.fresh_page())
        self.assertEqual((self.temp / "lanes.log").read_text().splitlines(),
                         ["lanes --cloud gcp", "lanes --cloud gcp"])

    def test_a_slow_lane_read_is_cut_off(self) -> None:
        started = time.monotonic()
        done, log = self.run_lib('gate_hold pong r gate; echo "rc=$?"', codes="0",
                                 env={"LANES_SLEEP": "40", "GATE_HOLD_READ_SECONDS": "2"})
        self.assertIn("rc=0", done.stdout)
        self.assertLess(time.monotonic() - started, 20)

    def test_status_reads_defeat_caching(self) -> None:
        self.run_lib("gate_hold pong r gate", codes="3", status=self.fresh_page())
        self.run_lib("gate_status_presence r", status={"checks": []})
        reads = (self.temp / "curl.log").read_text().splitlines()
        self.assertEqual(len(reads), 2)
        for line in reads:
            self.assertRegex(line, r"status\.json\?gate_hold=\d+")
            self.assertIn("Cache-Control: no-cache", line)

    def test_settings_must_be_whole_seconds(self) -> None:
        for name, value in (("TR_CP_HOLD_MAX_SECONDS", "abc"), ("TR_CP_HOLD_MAX_SECONDS", "0"),
                            ("TR_CP_HOLD_SLEEP_SECONDS", "1.5"), ("TR_CP_HOLD_BUDGET_SECONDS", "-1"),
                            ("TR_CP_HOLD_ATTEMPT_SECONDS", "x")):
            done, log = self.run_lib('gate_hold pong r gate; echo "rc=$?"', env={name: value})
            self.assertIn("rc=2", done.stdout, name)
            self.assertIn(name, done.stderr)
            self.assertEqual(log, [], name)
        done, log = self.run_lib('gate_hold pong r gate; echo "rc=$?"',
                                 env={"TR_CP_HOLD_ATTEMPT_SECONDS": "0"})
        self.assertIn("rc=0", done.stdout)

    def test_an_empty_monitor_set_is_refused_before_the_gate_runs(self) -> None:
        for monitors in ("", " , "):
            done, log = self.run_lib('gate_hold pong r gate; echo "rc=$?"',
                                     env={"WAIT_UP_MONITOR_REGIONS": monitors})
            self.assertIn("rc=2", done.stdout)
            self.assertEqual(log, [])

    def test_presence_reads_the_page(self) -> None:
        done, _ = self.run_lib("gate_status_presence us-east4",
                               status={"checks": [{"target_region": "us-east4"}]})
        self.assertEqual(done.stdout.strip(), "present")
        done, _ = self.run_lib("gate_status_presence us-west1",
                               status={"checks": [{"target_region": "us-east4"}]})
        self.assertEqual(done.stdout.strip(), "missing")

    def test_presence_holds_on_an_unreadable_page_and_then_reports_it(self) -> None:
        done, _ = self.run_lib("gate_status_presence us-east4", hold_max=2)
        self.assertEqual(done.stdout.strip(), "unreadable")
        self.assertIn("::warning::us-east4: status.json is unreadable", done.stderr)
        self.assertIn("failing closed", done.stderr)
        self.assertTrue((self.hold / "held-us-east4").exists())  # counted in the job budget

    def test_presence_respects_the_job_budget(self) -> None:
        self.hold.mkdir()
        (self.hold / "held-us-central1").write_text("99\n")
        done, _ = self.run_lib("gate_status_presence us-east4", hold_max=30,
                               env={"TR_CP_HOLD_BUDGET_SECONDS": "10"})
        self.assertEqual(done.stdout.strip(), "unreadable")
        self.assertNotIn("::warning::", done.stderr)

    def test_presence_recovers_when_the_page_comes_back(self) -> None:
        status_file = self.temp / "status.json"
        script = (f'( sleep 2; echo \'{{"checks": [{{"target_region": "us-east4"}}]}}\' > "{status_file}" ) &\n'
                  "gate_status_presence us-east4")
        done, _ = self.run_lib(script, hold_max=30)
        self.assertEqual(done.stdout.strip(), "present")

    def test_presence_once_never_holds(self) -> None:
        started = time.monotonic()
        done, _ = self.run_lib("gate_status_presence us-west1 once", hold_max=30)
        self.assertEqual(done.stdout.strip(), "unreadable")
        self.assertLess(time.monotonic() - started, 5)
        self.assertNotIn("::warning::", done.stderr)


# Wiring --------------------------------------------------------------------------

WORKFLOW = (ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text()
SECONDARY = (ROOT / "tools/roll-secondary-region.sh").read_text()
VERIFY = (ROOT / "tools/verify-region-before-dns.sh").read_text()


def step(name: str) -> str:
    start = WORKFLOW.index(f"      - name: {name}\n")
    return WORKFLOW[start: WORKFLOW.index("\n\n", start)]


class Wiring(unittest.TestCase):
    def test_every_control_plane_dependent_gate_is_held_not_failed(self) -> None:
        for name, call in (
            ("Blocking per-instance streaming gate (us-central1)",
             "gate_hold pre-dns us-central1 bash tools/verify-region-before-dns.sh"),
            ("Wait for us-central1 synthetic up",
             "gate_hold pong us-central1 bash tools/wait-region-synthetic-up.sh us-central1 us-central1"),
            ("Canary gate — watch us-central1 only (post-stable)",
             "gate_hold canary us-central1 python3 tools/watchdog.py --regions us-central1"),
            ("Verify image discovery on attested origin", "gate_hold discovery all image_discovery"),
        ):
            body = step(name)
            self.assertIn("source tools/gate-hold-lib.sh", body, name)
            self.assertIn(call, body, name)
            self.assertIn("TR_CP_HOLD_STATE_DIR: ${{ runner.temp }}/tr-cp-hold", body, name)
            self.assertRegex(body, r'TR_CP_HOLD_ATTEMPT_SECONDS: "\d+"', name)
        for call in ('rollout_step gate_hold pre-dns "${region}" bash tools/verify-region-before-dns.sh',
                     'rollout_step gate_hold pong "${region}" bash tools/wait-region-synthetic-up.sh',
                     'gate_hold canary "${region}" python3 tools/watchdog.py',
                     'presence="$(gate_status_presence "${region}" "${presence_mode}")"',
                     "GATE_HOLD_STOP=gate_should_stop", "GATE_HOLD_ON_STOP=check_not_aborted"):
            self.assertIn(call, SECONDARY)
        self.assertNotIn("curl -fsS --max-time 15 https://trustedrouter.com/status.json", SECONDARY)

    def test_a_first_deployment_pre_dns_gate_is_never_re_run(self) -> None:
        start = SECONDARY.index('if [ -z "${previous_template}" ]; then\n  # A first deployment')
        block = SECONDARY[start: SECONDARY.index("\nfi\n", start)]
        first, existing = block.split("\nelse\n")
        self.assertIn("rollout_step bash tools/verify-region-before-dns.sh", first)
        self.assertNotIn("gate_hold", first)
        self.assertIn("gate_hold pre-dns", existing)
        # And the gate itself never offers a run with DNS side effects for a re-run.
        self.assertIn('if [ "${status}" -eq "${CP_DEPENDENT_STATUS}" ] && [ "${cold_bootstrap}" = "1" ]; then\n'
                      '    echo "${REGION}: first-deployment bootstrap failed on the request path; not offered for a re-run" >&2\n'
                      '    status=1\n', VERIFY)
        self.assertIn("if replace_cold_alias_with_bootstrap_ip; then\n  cold_bootstrap=1\n", VERIFY)

    # Outside a hold: the first attempt's two lane reads, status.json and
    # decide. After it: the final status read and decide, the kill grace
    # (GATE_HOLD_KILL_GRACE), and the step's own setup (the PONG step triggers
    # two monitor jobs).
    READS = (60 + 60 + 15 + 5) + (15 + 5 + 30) + 60

    def test_timeouts_cover_each_gates_true_worst_case(self) -> None:
        """Review of #772: a capped attempt, the whole hold, and bounded reads."""
        env = yaml.safe_load(WORKFLOW)["jobs"]["rollout"]["env"]
        hold = min(int(env["TR_CP_HOLD_MAX_SECONDS"]), int(env["TR_CP_HOLD_BUDGET_SECONDS"]))
        budget = int(env["TR_CP_HOLD_BUDGET_SECONDS"])
        for name in ("Blocking per-instance streaming gate (us-central1)",
                     "Wait for us-central1 synthetic up",
                     "Canary gate — watch us-central1 only (post-stable)",
                     "Verify image discovery on attested origin"):
            body = step(name)
            cap = int(re.search(r'TR_CP_HOLD_ATTEMPT_SECONDS: "(\d+)"', body).group(1))
            minutes = int(re.search(r"timeout-minutes: (\d+)", body).group(1))
            self.assertGreater(cap, 0, name)
            self.assertGreaterEqual(minutes * 60, cap + hold + self.READS, name)
        for name in ("Roll Europe and US East GCP MIGs in parallel", "Roll US West GCP MIG"):
            body = step(name)
            forward = int(re.search(r'(?:TR_SECONDARY_WORKER_TIMEOUT|TR_US_WEST_FORWARD_SECONDS): "(\d+)"',
                                    body).group(1))
            minutes = int(re.search(r"timeout-minutes: (\d+)", body).group(1))
            # The forward deadline grows by at most the job budget, and
            # recovery keeps its 45 minutes after that.
            self.assertGreaterEqual(minutes * 60, forward + budget + 45 * 60, name)

    def test_a_regions_forward_deadline_grows_only_by_its_own_holds(self) -> None:
        start = SECONDARY.index("forward_deadline_passed() {")
        body = SECONDARY[start: SECONDARY.index("\n}\n", start)]
        self.assertIn('held="$(gate_hold_region_spent "${TR_CP_HOLD_STATE_DIR}" "${region}")"', body)
        self.assertIn('[ "$(date +%s)" -ge "$((forward_deadline + held))" ]', body)
        self.assertNotIn('date +%s)" -ge "${forward_deadline}"', SECONDARY)
        # The library's functions declare locals named deadline, which a stop
        # hook they call would read instead of a global of that name.
        self.assertNotRegex(SECONDARY, r"(?m)^\s*deadline=")
        self.assertEqual(SECONDARY.count("forward_deadline_passed"), 5)  # definition and four uses

    def test_us_west_has_a_forward_deadline(self) -> None:
        body = step("Roll US West GCP MIG")
        self.assertIn('TR_SECONDARY_DEADLINE="$(( $(date +%s) + TR_US_WEST_FORWARD_SECONDS ))"', body)
        self.assertIn("export TR_SECONDARY_DEADLINE", body)
        self.assertLess(body.index("export TR_SECONDARY_DEADLINE"),
                        body.index("bash tools/roll-secondary-region.sh"))

    # Minutes a promoted region is counted at after its forward deadline.
    TAIL = 4

    def test_the_rollout_job_ends_before_githubs_limit_in_the_worst_case(self) -> None:
        """From enforced limits only: every step's timeout, gate caps, the budget."""
        job = yaml.safe_load(WORKFLOW)["jobs"]["rollout"]
        limit = job["timeout-minutes"]
        self.assertLessEqual(limit, 360)  # GitHub's own limit for hosted runners
        untimed = [s.get("name") or s.get("uses") for s in job["steps"] if "timeout-minutes" not in s]
        self.assertEqual(untimed, [])
        budget = int(job["env"]["TR_CP_HOLD_BUDGET_SECONDS"]) / 60
        gates = {"Blocking per-instance streaming gate (us-central1)", "Wait for us-central1 synthetic up",
                 "Canary gate — watch us-central1 only (post-stable)", "Verify image discovery on attested origin"}
        wave_name, west_name = "Roll Europe and US East GCP MIGs in parallel", "Roll US West GCP MIG"
        primary_recovery = {"Refresh AWS credentials for primary recovery",
                            "Recover us-central1 after any failed rollout step"}
        steps = [(s.get("name") or s.get("uses"), s) for s in job["steps"]]
        names = [n for n, _ in steps]

        def cost(name: str, s: dict) -> float:
            if name in gates:  # the attempt and its reads; its hold is in the budget
                return (int(s["env"]["TR_CP_HOLD_ATTEMPT_SECONDS"]) + self.READS) / 60
            return float(s["timeout-minutes"])

        def forward(s: dict) -> float:
            env = s["env"]
            return int(env.get("TR_SECONDARY_WORKER_TIMEOUT") or env["TR_US_WEST_FORWARD_SECONDS"]) / 60

        always = {"Clear healthy rollout-created canonical drains"}
        runner = 3  # job setup, post steps and the gaps between steps
        # A region that passes just before its forward deadline still re-adds
        # itself and reconciles DNS (with re-attestation and the Route 53 sync)
        # after the last deadline check.
        tail = self.TAIL

        def path(until: str, failing: str | None) -> float:
            """Every step up to `until`; `failing` costs its whole limit, the
            secondaries before it their forward deadlines, plus the budget."""
            total = runner + budget
            for name, s in steps[: names.index(until) + 1]:
                if name in primary_recovery and failing != "primary":
                    continue
                if name in (wave_name, west_name):
                    total += cost(name, s) if name == failing else forward(s) + tail
                else:
                    total += cost(name, s)
            for name in always:
                if names.index(name) > names.index(until):
                    total += cost(name, dict(steps)[name])
            return total

        primary_fails = path("Recover us-central1 after any failed rollout step", "primary")
        wave_fails = path(wave_name, wave_name)
        west_fails = path(west_name, west_name)
        all_pass = path("Smoke test enclave inference (non-blocking)", None)
        worst = max(primary_fails, wave_fails, west_fails, all_pass)
        # Keep a margin for what the model cannot see (runner start-up, the gaps).
        self.assertLessEqual(worst + 5, limit, (primary_fails, wave_fails, west_fails, all_pass))

    def test_the_check_before_the_last_wave_is_inside_what_its_step_is_counted_at(self) -> None:
        """The worst case above has no term for the check before the last wave
        (tools/last-wave-continuity.sh). It needs none: the check runs at the
        end of the wave's step, and ends where the count of a promoted wave
        ends, which is that step's forward deadline, the tail, and what its
        regions held from what the job's budget had left. The worst case has
        the budget once, so no second of it is counted in two places.
        tools/test_continuity_workflow.py runs the script against a clock;
        here its numbers are held to the ones the worst case is counted with."""
        script = (ROOT / "tools/last-wave-continuity.sh").read_text()
        numbers = {name: int(value) for name, value in
                   re.findall(r"(?m)^([A-Z]+_SECONDS)=([0-9]+)$", script)}
        self.assertEqual(numbers["TAIL_SECONDS"], self.TAIL * 60)
        # It keeps some of that for itself, and never runs longer than this.
        self.assertGreaterEqual(numbers["MARGIN_SECONDS"], 30)
        self.assertLessEqual(numbers["MAX_SECONDS"], 600)
        self.assertEqual(
            re.findall(r"(?m)^deadline=.*$", script),
            ['deadline="$(( started + forward + TAIL_SECONDS + held - MARGIN_SECONDS ))"'])
        # The forward deadline is the one the worst case reads from the step.
        self.assertIn('forward="${TR_SECONDARY_WORKER_TIMEOUT:-}"\n', script)
        # What was held is what the step's regions held, read as a region's
        # own deadline reads it, and never more than the job's budget had
        # left when the step started: the mark has what all gates had spent.
        region_script = (ROOT / "tools/roll-secondary-region.sh").read_text()
        self.assertIn('held="$(gate_hold_region_spent "${TR_CP_HOLD_STATE_DIR}" "${region}")"\n', region_script)
        self.assertIn('seconds="$(gate_hold_region_spent "${TR_CP_HOLD_STATE_DIR}" "$region")"\n', script)
        self.assertIn('held="$(held_by "${regions[@]}")"\n', script)
        self.assertIn('spent="$(gate_hold_spent "${TR_CP_HOLD_STATE_DIR}")"\n', script)
        self.assertIn('budget="${TR_CP_HOLD_BUDGET_SECONDS:-1200}"\n', script)
        self.assertIn('unspent="$(( budget - spent_before ))"\n', script)
        self.assertIn('if (( unspent < 0 )); then unspent=0; fi\n', script)
        self.assertIn('if (( held > unspent )); then held="$unspent"; fi\n', script)
        self.assertEqual(len(re.findall(r"\bgate_hold_\w+", script)), 2)
        job = yaml.safe_load(WORKFLOW)["jobs"]["rollout"]
        wave_name = "Roll Europe and US East GCP MIGs in parallel"
        callers = [s.get("name") for s in job["steps"] if "last-wave-continuity.sh" in s.get("run", "")]
        self.assertEqual(callers, [wave_name])
        wave = next(s for s in job["steps"] if s.get("name") == wave_name)
        self.assertIn("TR_SECONDARY_WORKER_TIMEOUT", wave["env"])
        self.assertIn("TR_CP_HOLD_STATE_DIR", wave["env"])
        lines = [line.strip() for line in wave["run"].splitlines()
                 if line.strip() and not line.strip().startswith("#")]
        # The start is noted before the wave, by the script itself, and the
        # check is the step's last command.
        mark = 'last_wave_mark="$(bash tools/last-wave-continuity.sh mark)" || last_wave_mark=""'
        self.assertLess(lines.index(mark), lines.index("bash tools/roll-secondary-wave.sh \\"))
        # The check is told the regions the wave is given, and each of them
        # holds under its own name (tools/roll-secondary-region.sh).
        rolled = [lines[at + 1].removesuffix(" \\") for at, line in enumerate(lines) if line == "-- \\"]
        self.assertEqual(rolled, ["europe-west4", "us-east4"])
        self.assertIn(
            f'LAST_WAVE_MARK="${{last_wave_mark}}" bash tools/last-wave-continuity.sh check {" ".join(rolled)} || ',
            lines[-1])
        self.assertEqual(sum("last-wave-continuity.sh" in line for line in lines), 2)
        self.assertEqual(
            re.findall(r"(?m)^\s*(?:rollout_step )?gate_hold \S+ (\S+)", region_script),
            ['"${region}"'] * 3)
        self.assertIn('\nregion="$1"\n', region_script)
        # Under those names nothing holds before the step: the gates before
        # it are the first region's, and no step before it rolls a region
        # with the script that holds under the region's own name.
        steps = job["steps"]
        before = steps[: [s.get("name") for s in steps].index(wave_name)]
        earlier = [label for s in before
                   for label in re.findall(r"(?m)^\s*gate_hold \S+ (\S+)", s.get("run", ""))]
        self.assertEqual(earlier, ["us-central1"] * 3)
        self.assertFalse(set(earlier) & set(rolled))
        for s in before:
            commands = "\n".join(line for line in s.get("run", "").splitlines()
                                 if not line.lstrip().startswith("#"))
            self.assertNotIn("roll-secondary", commands, s.get("name"))
            self.assertNotIn("gate_hold_open", commands, s.get("name"))

    def test_a_step_that_reconciles_dns_has_time_for_the_largest_fleet(self) -> None:
        """A pass over 32 VMs can take three minutes (#1023). Some steps also
        wait for the balancer's capacity (up to two), its drain and a DNS TTL."""
        floors = {
            "Reconcile enclave DNS": 4,
            "Drain us-central1 from canonical API DNS": 8,
            "Wait for us-central1 MIG to be stable": 36,
            "Reconcile DNS before us-central1 canary": 4,
            "Restore us-central1 canonical drain state": 6,
            "Clear healthy rollout-created canonical drains": 5,
        }
        # A step added later that runs a pass needs a floor too. The rolls and
        # recoveries run theirs inside their own deadlines.
        limits = {s.get("name"): s["timeout-minutes"]
                  for s in yaml.safe_load(WORKFLOW)["jobs"]["rollout"]["steps"] if re.search(
                      r"reconcile_dns_pass|reconcile_and_copy_backup_dns|--apply\b"
                      r"|cleanup-enclave-rollout-drains\.sh", s.get("run", ""))}
        self.assertEqual(set(limits), set(floors))
        for name, minutes in floors.items():
            self.assertGreaterEqual(limits[name], minutes, name)

    def test_request_path_failures_carry_the_control_plane_status(self) -> None:
        start = VERIFY.index("verify_streaming_authorization() {")
        streaming = VERIFY[start: VERIFY.index("\n}\n", start)]
        self.assertNotIn("return 1", streaming)
        self.assertEqual(streaming.count('return "${CP_DEPENDENT_STATUS}"'), 7)
        start = VERIFY.index("verify_instance() {")
        instance = VERIFY[start: VERIFY.index("\n}\n", start)]
        # Attestation is the enclave's alone; inference goes through the control plane.
        self.assertEqual(instance.count("return 1"), 1)
        self.assertLess(instance.index("never passed ${stage} attestation"), instance.index("return 1"))
        self.assertIn('did not succeed" >&2\n    return "${CP_DEPENDENT_STATUS}"', instance)
        self.assertIn(f"CP_DEPENDENT_STATUS={gate_hold.CP_DEPENDENT_STATUS}\n", VERIFY)

    def test_recovery_names_a_control_plane_failure(self) -> None:
        recover = (ROOT / "tools/recover-gcp-region.sh").read_text()
        self.assertIn('if [ "${status}" -eq 65 ]; then', recover)
        self.assertIn('if [ "${recovery_status}" -eq 65 ]; then', SECONDARY)
        self.assertIn("re-run tools/recover-gcp-region.sh", SECONDARY)

    def test_only_the_canary_gates_ask_for_the_monitors_and_one_copy_runs_them(self) -> None:
        steps = yaml.safe_load(WORKFLOW)["jobs"]["rollout"]["steps"]
        asking = [s for s in steps if "GATE_HOLD_BEFORE_ATTEMPT" in s.get("run", "")]
        self.assertEqual([s.get("id") for s in asking], ["canary_us"])
        self.assertEqual(WORKFLOW.count("GATE_HOLD_BEFORE_ATTEMPT"), 1)  # in no other job either
        self.assertIn("GATE_HOLD_BEFORE_ATTEMPT=trigger_synthetic_workers \\\n"
                      "  gate_hold canary us-central1 python3 tools/watchdog.py", asking[0]["run"])
        self.assertEqual(SECONDARY.count("GATE_HOLD_BEFORE_ATTEMPT"), 1)
        self.assertIn("GATE_HOLD_BEFORE_ATTEMPT=trigger_synthetic_workers \\\n"
                      '      gate_hold canary "${region}" python3 tools/watchdog.py', SECONDARY)
        # The gcloud calls live in the library alone, once per monitor.
        library = (ROOT / "tools/gate-hold-lib.sh").read_text()
        for text in (WORKFLOW, SECONDARY):
            self.assertNotIn("gcloud scheduler jobs run", text)
        self.assertEqual(library.count("gcloud scheduler jobs run"), 1)
        for monitor in MONITORS:
            self.assertEqual(
                library.count(f"gate_hold_trigger trusted-router-synthetic-{monitor}-every-three-minutes"), 1)

    def test_new_files_trigger_a_gateway_rollout_and_run_in_ci(self) -> None:
        for path in ("tools/gate-hold-lib.sh", "tools/gate_hold.py"):
            self.assertIn(f'      - "{path}"\n', WORKFLOW)
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("python3 tools/test_gate_hold.py", ci)

    def test_required_ci_waits_for_every_rollout_contract_and_rejects_each_failure(self) -> None:
        ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        steps = ci["jobs"]["trust-page-validation"]["steps"]
        step = next(s for s in steps if s.get("id") == "rollout-contracts")
        self.assertFalse(step.get("continue-on-error", False))
        # Only a pull request of a gateway's published record goes without it.
        self.assertEqual(step["if"], "steps.scope.outputs.record_only != 'true'")
        suites = ["tools/test_gate_hold.py", "tools/test_secondary_wave.py", "tools/test_deploy_azure_aci.py"]
        # Execute the real workflow block, replacing only the suite bodies.
        # The background suite must finish and its failure must reach CI.
        stub = '''
python3() {
  if [[ "$1" == tools/test_gate_hold.py ]]; then
    for _ in {1..100}; do [[ -e "$RUNNER_TEMP/wave-started" ]] && break; sleep 0.02; done
    [[ -e "$RUNNER_TEMP/wave-started" ]] || return 2
  elif [[ "$1" == tools/test_secondary_wave.py ]]; then
    touch "$RUNNER_TEMP/wave-started"
  fi
  echo "$1" >> "$RUNNER_TEMP/ran"
  [[ "$1" != "$FAIL" ]]
}
'''
        for fail in ["", *suites]:
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(
                    [TEST_BASH, "-eo", "pipefail", "-c", stub + step["run"]],
                    env={**os.environ, "RUNNER_TEMP": tmp, "FAIL": fail},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode == 0, not fail, result.stderr)
                self.assertCountEqual((Path(tmp) / "ran").read_text().splitlines(), suites)


# One region, run for real ---------------------------------------------------------

REGION_BASH_STUB = r'''#!/bin/bash
echo "bash $*" >> "${COMMAND_LOG}"
pop() {  # pop the next status for this step from its codes file
  local file="${STEP_CODES}/$1" codes code
  [ -f "${file}" ] || return 0
  codes="$(cat "${file}")"; code="${codes%% *}"
  [ "${codes#* }" = "${codes}" ] || printf '%s' "${codes#* }" > "${file}"
  return "${code}"
}
case "$1" in
  tools/wait-region-attested.sh) sleep "${SLOW_ATTEST:-0}" ;;
  tools/verify-region-before-dns.sh) pop verify ;;
  tools/wait-region-synthetic-up.sh) sleep "${SLOW_PONG:-0}"; pop pong ;;
  tools/recover-gcp-region.sh) pop recover ;;
esac
'''

REGION_PYTHON_STUB = r'''#!/bin/bash
case "$1" in
  */gate_hold.py) exec "${REAL_PYTHON}" "$@" ;;
esac
echo "python3 $*" >> "${COMMAND_LOG}"
case "$*" in
  *"cloud-rollout.py lanes"*) cat "${LANES_FILE}" ;;
  *"tools/watchdog.py"*)
    # One status per canary attempt from the codes file (the last repeats),
    # or WATCHDOG_STATUS every time.
    file="${STEP_CODES}/watchdog"
    [ -f "${file}" ] || exit "${WATCHDOG_STATUS:-0}"
    codes="$(cat "${file}")"; code="${codes%% *}"
    [ "${codes#* }" = "${codes}" ] || printf '%s' "${codes#* }" > "${file}"
    exit "${code}" ;;
esac
exit 0
'''


class OneRegion(unittest.TestCase):
    """tools/roll-secondary-region.sh with the real library and classifier."""

    def roll(self, *, lanes_now: object, pong: str = "0", verify: str = "0", recover: str = "0",
             watchdog: int = 0, status: object | None = None, previous: str = "quill-enclave-tpl-uswest1-1",
             hold_max: int = 3, deadline_in: int | None = None, slow_attest: int = 0,
             budget: int = 100, stuck_hold: bool = False, canary: str | None = None,
             env: dict[str, str] | None = None,
             ) -> tuple[subprocess.CompletedProcess[str], str, str]:
        temp = Path(tempfile.mkdtemp(prefix="one-region-"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        bin_dir, codes, state = temp / "bin", temp / "codes", temp / "state"
        for directory in (bin_dir, codes, state):
            directory.mkdir()
        for name, value in (("pong", pong), ("verify", verify), ("recover", recover)):
            (codes / name).write_text(value)
        if canary is not None:  # one watchdog status per canary attempt
            (codes / "watchdog").write_text(canary)
        (temp / "lanes.json").write_text(json.dumps(lanes_now))
        if stuck_hold:  # a hold record that was never closed (its write failed)
            (temp / "hold").mkdir()
            (temp / "hold" / "holding-us-west1").write_text(f"{int(time.time()) - 100_000}\n")
        (temp / "status.json").write_text(json.dumps(
            status if status is not None else healthy_page("us-west1", at=time.time() + 3600)))
        stubs = {
            "bash": REGION_BASH_STUB,
            "python3": REGION_PYTHON_STUB,
            "gcloud": GCLOUD_STUB,
            "uv": '#!/bin/bash\necho "uv $*" >> "${COMMAND_LOG}"\n',
            "flock": "#!/bin/bash\nexit 0\n",
            "curl": '#!/bin/bash\ncat "${STATUS_FILE}"\n',
        }
        for name, body in stubs.items():
            (bin_dir / name).write_text(body)
            (bin_dir / name).chmod(0o755)
        jq = shutil.which("jq")
        self.assertIsNotNone(jq, "jq is required, as in CI")
        log = temp / "commands.log"
        done = subprocess.run(
            [TEST_BASH, str(ROOT / "tools/roll-secondary-region.sh"), "us-west1",
             "quill-enclave-mig-uswest1", "quill-enclave-mig-uswest1-", "uswest1",
             "api.quillrouter.com,api-us-west1.quillrouter.com", previous, "c3-standard-4", "TDX",
             "active", "none"],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
            env={"PATH": f"{bin_dir}:{Path(jq).parent}:/usr/bin:/bin", "TMPDIR": str(temp),
                 "COMMAND_LOG": str(log), "STEP_CODES": str(codes), "REAL_PYTHON": sys.executable,
                 "LANES_FILE": str(temp / "lanes.json"), "STATUS_FILE": str(temp / "status.json"),
                 "WATCHDOG_STATUS": str(watchdog), "GITHUB_RUN_ID": "33807667585",
                 "TR_DEPLOY_MUTEX_OPERATION": "a" * 32, "IMAGE_REF": "registry.example/enclave:new",
                 "IMAGE_DIGEST": "sha256:" + "a" * 64, "TR_ROLLOUT_STATE_DIR": str(state),
                 "TR_CP_HOLD_STATE_DIR": str(temp / "hold"), "TR_CP_HOLD_MAX_SECONDS": str(hold_max),
                 "TR_CP_HOLD_SLEEP_SECONDS": "1", "TR_CP_HOLD_BUDGET_SECONDS": str(budget),
                 "SLOW_ATTEST": str(slow_attest),
                 **({"TR_SECONDARY_DEADLINE": str(int(time.time()) + deadline_in)} if deadline_in else {}),
                 **(env or {})},
        )
        commands = log.read_text() if log.exists() else ""
        final = (state / "us-west1").read_text().strip() if (state / "us-west1").exists() else ""
        return done, commands, final

    def test_every_canary_attempt_runs_both_monitors_and_no_other_gate_re_runs_them(self) -> None:
        # Every gate holds: two pre-DNS attempts, three PONG attempts, and three
        # canary attempts (two blind passes, then the watchdog fails).
        stale = healthy_page("us-west1", at=time.time() - 3600)
        done, commands, final = self.roll(lanes_now=MOVING, verify="65 0", pong="1 1 0", canary="0 0 7",
                                          status=stale, hold_max=30)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("attributed to the gateway", done.stderr)
        self.assertEqual(final, "recovered")
        ran = [name for name in shape(commands.splitlines()) if name != "lanes"]
        self.assertEqual(ran, ["pre-dns"] * 2               # no monitor run for the pre-DNS gate
                         + ["us", "eu"] + ["pong"] * 3      # once before the PONG gate, as always
                         + ["us", "eu", "watch"] * 3)       # and before every canary attempt
        self.assertEqual(commands.count("gcloud scheduler jobs run "), 8)

    def test_a_failing_monitor_trigger_never_fails_the_region(self) -> None:
        # The script runs under errexit; gcloud fails for both monitors every time.
        done, commands, final = self.roll(lanes_now=MOVING, env={"TRIGGER_STATUS": "1"})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(final, "promoted")
        ran = [name for name in shape(commands.splitlines()) if name != "lanes"]
        self.assertEqual(ran, ["pre-dns", "us", "eu", "pong", "us", "eu", "watch"])

    def test_a_pong_failure_while_the_control_plane_moves_holds_then_promotes(self) -> None:
        done, commands, final = self.roll(lanes_now=MOVING, pong="1 1 0", hold_max=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(commands.count("bash tools/wait-region-synthetic-up.sh us-west1"), 3)
        self.assertIn("--clear-drain-region us-west1", commands)
        self.assertNotIn("recover-gcp-region.sh", commands)
        self.assertEqual(final, "promoted")

    def test_a_pong_failure_that_outlasts_the_hold_fails_closed_and_recovers(self) -> None:
        done, commands, final = self.roll(lanes_now=MOVING, pong=" ".join(["1"] * 20))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("failing closed", done.stderr)
        self.assertNotIn("--clear-drain-region us-west1", commands)
        self.assertIn("bash tools/recover-gcp-region.sh us-west1", commands)
        self.assertEqual(final, "recovered")

    def test_a_pong_failure_with_a_still_control_plane_fails_at_once(self) -> None:
        done, commands, final = self.roll(lanes_now=STILL, pong="1 0")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(commands.count("bash tools/wait-region-synthetic-up.sh us-west1"), 1)
        self.assertNotIn("--clear-drain-region us-west1", commands)
        self.assertEqual(final, "recovered")

    def test_a_blind_canary_pass_over_a_down_enclave_is_never_promoted(self) -> None:
        down = page(*[{**r, "status": "down"} if r["probe_type"] in gate_hold.GATEWAY_ONLY_PROBES else r
                      for r in healthy_page("us-west1", at=time.time() + 3600)["data"]["current"]["checks"]])
        done, commands, final = self.roll(lanes_now=MOVING, pong="0", status=down)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("attributed to the gateway", done.stderr)
        self.assertNotIn("--clear-drain-region us-west1", commands)
        self.assertEqual(final, "recovered")

    def test_a_first_deployment_pre_dns_failure_is_not_re_run(self) -> None:
        done, commands, _ = self.roll(lanes_now=MOVING, verify="65 0 0", previous="")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(commands.count("bash tools/verify-region-before-dns.sh us-west1"), 1)
        self.assertNotIn("--clear-drain-region us-west1", commands)

    def test_an_existing_regions_pre_dns_failure_holds_while_moving(self) -> None:
        done, commands, final = self.roll(lanes_now=MOVING, verify="65 0", hold_max=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(commands.count("bash tools/verify-region-before-dns.sh us-west1"), 2)
        self.assertEqual(final, "promoted")

    def test_holding_extends_the_forward_deadline_by_exactly_the_hold(self) -> None:
        """Review of #772: hold time is the budget's, not the deadline's."""
        done, commands, final = self.roll(lanes_now=MOVING, pong="1 1 1 1 1 1 1 1 0", hold_max=60,
                                          deadline_in=12)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(final, "promoted")
        self.assertEqual(commands.count("bash tools/wait-region-synthetic-up.sh us-west1"), 9)

    def test_work_outside_a_hold_keeps_the_base_deadline(self) -> None:
        started = time.monotonic()
        done, commands, final = self.roll(lanes_now=STILL, deadline_in=3, slow_attest=30)
        self.assertEqual(done.returncode, 76, done.stderr)
        self.assertIn("rollout deadline passed before promotion", done.stderr)
        self.assertEqual(final, "recovered")
        self.assertLess(time.monotonic() - started, 25)

    def test_a_gate_in_flight_stops_when_the_forward_deadline_passes(self) -> None:
        """The stop hook reads the rollout's deadline, not the gate attempt's.

        gate_hold_run calls the hook while its own local "deadline" (the
        attempt's) is in scope; a global of that name was shadowed, so the
        forward deadline never stopped a gate in flight: the PONG gate ran on
        under the script's own attempt cap until the step ended.
        """
        started = time.monotonic()
        done, commands, final = self.roll(lanes_now=STILL, deadline_in=20,  # passes during the 60 s PONG gate
                                          env={"SLOW_PONG": "60"})
        self.assertIn("bash tools/wait-region-synthetic-up.sh us-west1", commands,
                      "the deadline passed before the PONG gate began; the runner is too slow for this test")
        self.assertEqual(done.returncode, 76, done.stderr)
        self.assertIn("rollout deadline passed before promotion", done.stderr)
        self.assertEqual(final, "recovered")
        self.assertLess(time.monotonic() - started, 45)

    def test_a_stuck_hold_record_cannot_extend_the_deadline_forever(self) -> None:
        """Review of #772: the extension is capped at the job's hold budget."""
        started = time.monotonic()
        done, commands, final = self.roll(lanes_now=STILL, deadline_in=3, slow_attest=30, budget=2,
                                          stuck_hold=True)
        self.assertEqual(done.returncode, 76, done.stderr)
        self.assertEqual(final, "recovered")
        self.assertLess(time.monotonic() - started, 25)

    def test_recovery_that_meets_a_bad_control_plane_says_so(self) -> None:
        done, commands, final = self.roll(lanes_now=STILL, pong="1", recover="65")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(final, "recovery-failed")
        self.assertIn("re-run tools/recover-gcp-region.sh for us-west1", done.stderr)
        self.assertNotIn("--clear-drain-region us-west1", commands)


# The primary region's gate steps, run as the workflow writes them ------------------

class PrimarySteps(unittest.TestCase):
    """The us-central1 PONG and canary steps: their own `run:` scripts, under
    `bash -e` as Actions runs them, with the real library and classifier."""

    STEPS = yaml.safe_load(WORKFLOW)["jobs"]["rollout"]["steps"]

    def run_step(self, step: dict[str, Any], *, pong: str = "0", watchdog: str = "0",
                 hold_max: int = 30) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        """Run one step while a control-plane lease is held and the status page is stale."""
        temp = Path(tempfile.mkdtemp(prefix="primary-step-"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        bin_dir, codes = temp / "bin", temp / "codes"
        for directory in (bin_dir, codes):
            directory.mkdir()
        (codes / "pong").write_text(pong)
        (codes / "watchdog").write_text(watchdog)
        (temp / "lanes.json").write_text(json.dumps(MOVING))
        (temp / "status.json").write_text(json.dumps(healthy_page(at=time.time() - 3600)))
        (temp / "step.sh").write_text(step["run"])
        for name, body in (("bash", REGION_BASH_STUB), ("python3", REGION_PYTHON_STUB),
                           ("gcloud", GCLOUD_STUB), ("curl", '#!/bin/bash\ncat "${STATUS_FILE}"\n')):
            (bin_dir / name).write_text(body)
            (bin_dir / name).chmod(0o755)
        jq = shutil.which("jq")
        self.assertIsNotNone(jq, "jq is required, as in CI")
        log = temp / "commands.log"
        # The step's own env, except what only Actions can expand.
        own = {key: str(value) for key, value in step["env"].items() if "${{" not in str(value)}
        done = subprocess.run(
            [TEST_BASH, "-e", str(temp / "step.sh")], cwd=ROOT, capture_output=True, text=True, timeout=120,
            env={"PATH": f"{bin_dir}:{Path(jq).parent}:/usr/bin:/bin", "TMPDIR": str(temp),
                 "COMMAND_LOG": str(log), "STEP_CODES": str(codes), "REAL_PYTHON": sys.executable,
                 "LANES_FILE": str(temp / "lanes.json"), "STATUS_FILE": str(temp / "status.json"),
                 "TR_CP_HOLD_STATE_DIR": str(temp / "hold"), "TR_CP_HOLD_MAX_SECONDS": str(hold_max),
                 "TR_CP_HOLD_SLEEP_SECONDS": "1", "TR_CP_HOLD_BUDGET_SECONDS": "100", **own},
        )
        return done, (log.read_text().splitlines() if log.exists() else [])

    def test_the_canary_step_runs_both_monitors_before_every_attempt(self) -> None:
        step = next(s for s in self.STEPS if s.get("id") == "canary_us")
        # Two blind passes while the lease is held, then the watchdog fails.
        done, commands = self.run_step(step, watchdog="0 0 7")
        self.assertEqual(done.returncode, 7, done.stderr)  # the watchdog's own status
        self.assertIn("attributed to the gateway", done.stderr)
        # Per attempt: both monitors, the lane read, the watch, the lane read.
        self.assertEqual(shape(commands), ["us", "eu", "lanes", "watch", "lanes"] * 3)
        self.assertEqual(len(commands), 15, commands)
        watches = [line for line in commands if "tools/watchdog.py" in line]
        self.assertEqual(set(watches), {"python3 tools/watchdog.py --regions us-central1 --duration-min 3 "
                                        "--rollback-after 3 --skip-baseline --initial-grace-sec 60"})

    def test_the_pong_step_runs_the_monitors_once_however_often_it_re_runs(self) -> None:
        step = next(s for s in self.STEPS if s.get("name") == "Wait for us-central1 synthetic up")
        done, commands = self.run_step(step, pong="1 1 0")
        self.assertEqual(done.returncode, 0, done.stderr)
        # Both monitors once, then three attempts; only a failed one is judged.
        self.assertEqual(shape(commands), ["us", "eu"] + ["lanes", "pong", "lanes"] * 2 + ["lanes", "pong"])
        self.assertEqual(len(commands), 10, commands)


# The real pre-DNS gate, killed mid cold swap -------------------------------------

VERIFY_GCLOUD = r'''#!/bin/bash
echo "gcloud $*" >> "${COMMAND_LOG}"
state="$(cat "${DNS_STATE}")"
case "$*" in
  *"instance-groups managed describe"*) echo "https://example.invalid/instanceTemplates/tpl" ;;
  *"instance-templates describe"*)
    echo '{"properties":{"metadata":{"items":[{"key":"tee-env-QUILL_USAGE_HEARTBEAT","value":"off"}]}}}' ;;
  *"compute instances list"*) printf '10.0.0.1\n10.0.0.2\n' ;;
  *"record-sets list"*"--type=CNAME"*)
    if [ "${state}" = cname ]; then echo '[{"rrdatas":["api.quillrouter.com."],"ttl":0}]'; else echo '[]'; fi ;;
  *"record-sets list"*"--type=A"*)
    if [ "${state}" = a ]; then echo '[{"rrdatas":["10.0.0.1"],"ttl":60}]'; else echo '[]'; fi ;;
  *"record-sets transaction start"*)
    # The restore's first DNS call is slow, so signals can land during it.
    if [ "${state}" = a ]; then echo restoring >> "${COMMAND_LOG}"; sleep "${RESTORE_SLEEP:-0}"; fi ;;
  *"record-sets transaction execute"*)
    if [ "${state}" = cname ]; then echo a > "${DNS_STATE}"; else echo cname > "${DNS_STATE}"; fi ;;
  *"record-sets transaction"*) ;;
  *) echo "unexpected gcloud: $*" >&2; exit 1 ;;
esac
'''

VERIFY_CURL = r'''#!/bin/bash
out=""
while [ "$#" -gt 0 ]; do
  [ "$1" = "--output" ] && out="$2"
  shift
done
[ -n "${out}" ] && echo '{"choices":[{"message":{"role":"assistant","content":"PONG"}}]}' > "${out}"
printf '200'
'''


class VerifyColdSwap(unittest.TestCase):
    """Review of #772: a kill after the cold-CNAME swap must restore it."""

    def start(self, temp: Path, **env: str) -> subprocess.Popen[str]:
        bin_dir = temp / "bin"
        bin_dir.mkdir()
        for name, body in (("gcloud", VERIFY_GCLOUD), ("curl", VERIFY_CURL),
                           ("uv", "#!/bin/bash\nexit 0\n")):
            (bin_dir / name).write_text(body)
            (bin_dir / name).chmod(0o755)
        (temp / "dns").write_text("cname\n")
        jq = shutil.which("jq")
        self.assertIsNotNone(jq)
        return subprocess.Popen(
            [TEST_BASH, str(ROOT / "tools/verify-region-before-dns.sh"), "us-west1",
             "quill-enclave-mig-uswest1-", "sha256:" + "a" * 64],
            cwd=ROOT, start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={"PATH": f"{bin_dir}:{Path(jq).parent}:{Path(sys.executable).parent}:/usr/bin:/bin",
                 "TMPDIR": str(temp), "COMMAND_LOG": str(temp / "commands.log"),
                 "DNS_STATE": str(temp / "dns"), "STAGE_D_PROBE_API_KEY": "probe-key",
                 "TRUSTEDROUTER_INTERNAL_TOKEN": "token", "GATE_HOLD_NO_RERUN_MARK": str(temp / "no-rerun"),
                 **env})

    @staticmethod
    def wait_for(predicate: Any, seconds: float = 30) -> bool:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.1)
        return False

    def test_int_and_term_during_the_restore_cannot_cut_it_short(self) -> None:
        """Review of #772: a step timeout or cancel sends INT, then TERM."""
        temp = Path(tempfile.mkdtemp(prefix="verify-restore-"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        proc = self.start(temp, RESTORE_SLEEP="3")
        self.assertTrue(self.wait_for(lambda: (temp / "dns").read_text().strip() == "a"))
        time.sleep(1)
        os.killpg(proc.pid, signal.SIGTERM)
        log = temp / "commands.log"
        self.assertTrue(self.wait_for(lambda: "restoring" in log.read_text()))
        os.killpg(proc.pid, signal.SIGINT)
        time.sleep(0.3)
        os.killpg(proc.pid, signal.SIGTERM)
        out, err = proc.communicate(timeout=30)
        self.assertEqual(proc.returncode, 143, err)
        self.assertEqual((temp / "dns").read_text().strip(), "cname", err)
        self.assertIn("restored cold CNAME", err)

    def test_term_mid_cold_swap_restores_the_cname_and_marks_no_rerun(self) -> None:
        temp = Path(tempfile.mkdtemp(prefix="verify-cold-"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        bin_dir = temp / "bin"
        bin_dir.mkdir()
        for name, body in (("gcloud", VERIFY_GCLOUD), ("curl", VERIFY_CURL),
                           ("uv", "#!/bin/bash\nexit 0\n")):
            (bin_dir / name).write_text(body)
            (bin_dir / name).chmod(0o755)
        (temp / "dns").write_text("cname\n")
        log, mark = temp / "commands.log", temp / "no-rerun"
        jq = shutil.which("jq")
        self.assertIsNotNone(jq)
        proc = subprocess.Popen(
            [TEST_BASH, str(ROOT / "tools/verify-region-before-dns.sh"), "us-west1",
             "quill-enclave-mig-uswest1-", "sha256:" + "a" * 64],
            cwd=ROOT, start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={"PATH": f"{bin_dir}:{Path(jq).parent}:{Path(sys.executable).parent}:/usr/bin:/bin",
                 "TMPDIR": str(temp), "COMMAND_LOG": str(log), "DNS_STATE": str(temp / "dns"),
                 "STAGE_D_PROBE_API_KEY": "probe-key", "TRUSTEDROUTER_INTERNAL_TOKEN": "token",
                 "GATE_HOLD_NO_RERUN_MARK": str(mark)},
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and (temp / "dns").read_text().strip() != "a":
            time.sleep(0.2)
        self.assertEqual((temp / "dns").read_text().strip(), "a", "the cold swap never happened")
        time.sleep(1)  # inside the propagation wait
        os.killpg(proc.pid, signal.SIGTERM)  # what gate_hold does at a deadline
        out, err = proc.communicate(timeout=30)
        self.assertEqual(proc.returncode, 143, err)
        self.assertTrue(mark.exists(), "a cold swap must mark the attempt as never re-run")
        self.assertEqual((temp / "dns").read_text().strip(), "cname", err)
        self.assertIn("restored cold CNAME", err)
        executes = [line for line in log.read_text().splitlines() if "transaction execute" in line]
        self.assertEqual(len(executes), 2)


# The gateway side of the interleavings table ---------------------------------------

class Interleavings(unittest.TestCase):
    """quill-router docs/design/component-leases-v3.md, read from the gateway."""

    def test_control_plane_migrating_or_warming_changes_no_gateway_verdict(self) -> None:
        moving = lanes(held="control-plane")
        self.assertEqual(decide("pong", 0, after=moving), "pass")
        self.assertEqual(decide("canary", 0, after=moving), "pass")  # fresh evidence present
        self.assertTrue(decide("canary", 1, after=moving).startswith("gateway:"))

    def test_control_plane_canary_or_ramp_during_pong_gates_holds_the_gateway(self) -> None:
        moving = lanes(held="control-plane")
        self.assertTrue(decide("pong", 1, after=moving).startswith("inconclusive:"))
        self.assertTrue(decide("pre-dns", 65, after=moving).startswith("inconclusive:"))
        self.assertTrue(decide("discovery", 1, after=moving).startswith("inconclusive:"))

    def test_a_public_surface_change_is_inconclusive_if_it_ever_overlaps(self) -> None:
        # Admission keeps it exclusive with the gateway lane; this is defense in depth.
        self.assertTrue(decide("pong", 1, after=lanes(held="public-surface")).startswith("inconclusive:"))

    def test_after_the_control_plane_finishes_the_gate_is_as_strict_as_before(self) -> None:
        done = lanes(epochs={"control-plane": 4})
        self.assertTrue(decide("pong", 1, before=done, after=done).startswith("gateway:"))


if __name__ == "__main__":
    unittest.main()
