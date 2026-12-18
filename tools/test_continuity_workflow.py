"""Offline structural and shell-contract tests for release-boundary continuity."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

from tools import release_continuity as continuity
from tools import release_custody as release
from tools import release_possession as gate

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "deploy-enclave-gcp.yml"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
STAGE_D_TOOL = ROOT / "tools" / "write-stage-d-policy.py"
LAST_WAVE_SCRIPT = ROOT / "tools" / "last-wave-continuity.sh"
COSIGN_ACTION = ROOT / ".github" / "actions" / "cosign-install" / "action.yml"

PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
SYNTHETIC_SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
SYNTHETIC_DIGEST_OLD = "sha256:" + "1" * 64
SYNTHETIC_DIGEST_NEW = "sha256:" + "2" * 64
SYNTHETIC_POLICY_SHA256 = "c" * 64
# Stands in for the value of the job's own read-only token in the entry step.
SYNTHETIC_READER = "reader-placeholder"
SYNTHETIC_RUN_ID = "100042"
SYNTHETIC_ATTEMPT = "2"
SYNTHETIC_RUN_NUMBER = "42"
# The most characters of baseline that the two continuity steps pass on.
STEP_BASELINE_CHARS = 65536
# The step after entry's check that prints the note of a rule that does not
# block yet. The check appends that note to a new file of the job's temp
# directory, which the step before it makes and names, as this pattern
# shows; a name that such a file could have had at a fixed place there
# matters to neither step, whatever is at it.
NOTE_STEP = "Show the note of a rule that does not block yet"
NOTE_PATH = re.compile(r"\$RUNNER_TEMP/continuity-note-[A-Za-z0-9]{6}")
FIXED_NOTE_NAME = "continuity-before-note"


def _step_by_name(job: dict, name: str) -> dict:
    matches = [step for step in job["steps"] if step.get("name") == name]
    assert len(matches) == 1, (name, len(matches))
    return matches[0]


def _need_list(job: dict) -> list[str]:
    needs = job.get("needs", [])
    return [needs] if isinstance(needs, str) else list(needs)


def _eval_job_condition(
    expression: str,
    needs_results: dict[str, str],
    *,
    repo_match: bool = True,
) -> bool:
    """Evaluate GitHub Actions job `if` status rules for synthetic result maps."""
    text = expression.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    has_status_fn = any(fn in text for fn in ("always()", "failure()", "cancelled()", "success()"))
    if not has_status_fn and not all(v == "success" for v in needs_results.values()):
        return False
    parts = [part.strip() for part in text.split("&&")]
    for part in parts:
        if part == "always()":
            continue
        if part.startswith("github.repository =="):
            if not repo_match:
                return False
            continue
        match = re.fullmatch(r"needs\.([A-Za-z0-9_-]+)\.result\s*(==|!=)\s*'([a-z]+)'", part)
        if not match:
            raise AssertionError(f"unsupported condition clause: {part!r}")
        job_name, op, expected = match.groups()
        actual = needs_results.get(job_name)
        if op == "==" and actual != expected:
            return False
        if op == "!=" and actual == expected:
            return False
    return True


class ContinuityWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw_workflow = WORKFLOW.read_text(encoding="utf-8")
        cls.workflow = yaml.safe_load(cls.raw_workflow)
        cls.jobs = cls.workflow["jobs"]
        cls.on = cls.workflow.get("on", cls.workflow.get(True))
        cls.ci = yaml.safe_load(CI_WORKFLOW.read_text(encoding="utf-8"))

    def test_parser_boundaries_and_mandatory_job_ordering(self) -> None:
        # continuity-before must precede admit-cloud in YAML so parsers slicing
        # between admit-cloud and rollout keep exact boundaries.
        before_pos = self.raw_workflow.index("\n  continuity-before:\n")
        admit_pos = self.raw_workflow.index("\n  admit-cloud:\n")
        rollout_pos = self.raw_workflow.index("\n  rollout:\n")
        after_pos = self.raw_workflow.index("\n  continuity-after:\n")
        finalize_pos = self.raw_workflow.index("\n  finalize-trust-artifacts:\n")
        self.assertLess(before_pos, admit_pos)
        self.assertLess(admit_pos, rollout_pos)
        self.assertLess(rollout_pos, after_pos)
        self.assertLess(after_pos, finalize_pos)
        admit_slice = self.raw_workflow[admit_pos:rollout_pos]
        self.assertNotIn("\n  continuity-before:\n", admit_slice)
        self.assertNotIn("\n  continuity-after:\n", admit_slice)

        admit_repo_guard = self.jobs["admit-cloud"]["if"]

        self.assertIn("continuity-before", self.jobs)
        before = self.jobs["continuity-before"]
        self.assertEqual(
            _need_list(before),
            ["build-and-release", "grant-batch-image-access", "verify-transition-trust-page", "admit-cloud"],
        )
        self.assertIn(admit_repo_guard, before["if"])
        for req in ("build-and-release", "grant-batch-image-access", "verify-transition-trust-page", "admit-cloud"):
            self.assertIn(f"needs.{req}.result == 'success'", before["if"])
        self.assertNotIn("always()", before["if"])
        self.assertNotIn("continue-on-error", before)

        rollout = self.jobs["rollout"]
        observer = self.jobs["custody-report"]
        expected_rollout_needs = [
            "build-and-release",
            "grant-batch-image-access",
            "verify-transition-trust-page",
            "continuity-before",
            "admit-cloud",
        ]
        self.assertEqual(_need_list(rollout), expected_rollout_needs)
        self.assertEqual(_need_list(observer), expected_rollout_needs)
        self.assertEqual(expected_rollout_needs[-1], "admit-cloud")
        self.assertEqual(observer["if"], rollout["if"])
        for req in ("grant-batch-image-access", "verify-transition-trust-page", "continuity-before"):
            self.assertIn(f"needs.{req}.result == 'success'", rollout["if"])
        self.assertNotIn("always()", rollout["if"])
        self.assertNotIn("custody-report", _need_list(rollout))
        self.assertNotIn("rollout", _need_list(observer))

        self.assertIn("continuity-after", self.jobs)
        after = self.jobs["continuity-after"]
        self.assertEqual(
            _need_list(after),
            [
                "build-and-release",
                "grant-batch-image-access",
                "verify-transition-trust-page",
                "admit-cloud",
                "continuity-before",
                "rollout",
            ],
        )
        self.assertIn(admit_repo_guard, after["if"])
        for req in (
            "build-and-release",
            "grant-batch-image-access",
            "verify-transition-trust-page",
            "admit-cloud",
            "continuity-before",
            "rollout",
        ):
            self.assertIn(f"needs.{req}.result == 'success'", after["if"])
        self.assertNotIn("always()", after["if"])
        self.assertNotIn("continue-on-error", after)
        for advisory in ("custody-report", "custody-final-report", "possession-final"):
            self.assertNotIn(advisory, _need_list(after))
            self.assertNotIn(advisory, json.dumps(after))

        finalize = self.jobs["finalize-trust-artifacts"]
        self.assertEqual(_need_list(finalize), ["build-and-release", "rollout", "continuity-after"])
        for req in ("build-and-release", "rollout", "continuity-after"):
            self.assertIn(f"needs.{req}.result == 'success'", finalize["if"])
        self.assertNotIn("always()", finalize["if"])

        verify_final = self.jobs["verify-final-trust-page"]
        self.assertEqual(_need_list(verify_final), ["build-and-release", "finalize-trust-artifacts"])

        release = self.jobs["finalize-cloud"]
        self.assertEqual(
            _need_list(release),
            [
                "admit-cloud",
                "continuity-before",
                "rollout",
                "continuity-after",
                "finalize-trust-artifacts",
                "verify-final-trust-page",
            ],
        )
        self.assertEqual(release["if"], self.jobs["custody-final-report"]["if"])

        # Prior conditions, advisory jobs, workflow permissions and rescue stay intact.
        self.assertEqual(
            self.workflow["permissions"],
            {"actions": "read", "id-token": "write", "contents": "write", "pages": "write"},
        )
        self.assertEqual(self.on["workflow_dispatch"], {})
        self.assertEqual(self.jobs["admit-cloud"]["env"]["CUSTODY_LIST_BLOCKING"], "false")
        for advisory in ("custody-report", "custody-final-report", "possession-final"):
            self.assertIs(self.jobs[advisory]["continue-on-error"], True)
        self.assertEqual(_need_list(self.jobs["rescue-skipped"]), ["train", "rollout"])
        self.assertNotIn("continuity-", json.dumps(self.jobs["rescue-skipped"]))

    def test_pins_permissions_checkout_cosign_retry_and_no_new_secrets(self) -> None:
        rollout_steps = self.jobs["rollout"]["steps"]
        observer_steps = self.jobs["custody-report"]["steps"]
        expected_checkout = next(s for s in rollout_steps if s.get("uses", "").startswith("actions/checkout@"))
        expected_auth = next(s for s in rollout_steps if "/gcp-auth@" in s.get("uses", ""))
        expected_gcloud = next(s for s in rollout_steps if "/setup-gcloud@" in s.get("uses", ""))
        expected_cosign = next(s for s in observer_steps if "/cosign-install@" in s.get("uses", ""))
        allowed_uses = {
            expected_checkout["uses"],
            expected_auth["uses"],
            expected_gcloud["uses"],
            expected_cosign["uses"],
        }

        for name in ("continuity-before", "continuity-after"):
            with self.subTest(job=name):
                job = self.jobs[name]
                self.assertEqual(job["permissions"], {"contents": "read", "id-token": "write"})
                self.assertNotIn("env", job)
                self.assertNotIn("continue-on-error", job)

                used_steps = [step for step in job["steps"] if "uses" in step]
                self.assertEqual(len(used_steps), 5)
                for step in used_steps:
                    self.assertRegex(step["uses"], PINNED_ACTION_RE)
                    self.assertIn(step["uses"], allowed_uses)

                checkout = job["steps"][0]
                self.assertEqual(checkout["uses"], expected_checkout["uses"])
                self.assertEqual(
                    checkout["with"],
                    {"ref": "${{ github.sha }}", "persist-credentials": False},
                )

                auth = next(s for s in job["steps"] if s.get("uses") == expected_auth["uses"])
                self.assertEqual(auth["with"], expected_auth["with"])

                gcloud = next(s for s in job["steps"] if s.get("uses") == expected_gcloud["uses"])
                self.assertNotIn("with", gcloud)

                cosign_indices = [
                    idx for idx, s in enumerate(job["steps"]) if s.get("uses") == expected_cosign["uses"]
                ]
                self.assertEqual(len(cosign_indices), 2)
                first_idx, retry_idx = cosign_indices
                self.assertEqual(retry_idx, first_idx + 2)
                first_cosign = job["steps"][first_idx]
                pause_step = job["steps"][first_idx + 1]
                retry_cosign = job["steps"][retry_idx]
                self.assertEqual(first_cosign["id"], "cosign-install")
                self.assertIs(first_cosign["continue-on-error"], True)
                self.assertEqual(first_cosign["timeout-minutes"], 1)
                self.assertEqual(first_cosign["with"], expected_cosign["with"])
                self.assertEqual(
                    pause_step,
                    {"if": "steps.cosign-install.outcome == 'failure'", "run": "sleep 30"},
                )
                self.assertEqual(retry_cosign["if"], "steps.cosign-install.outcome == 'failure'")
                self.assertEqual(retry_cosign["timeout-minutes"], 1)
                self.assertNotIn("continue-on-error", retry_cosign)
                self.assertEqual(retry_cosign["with"], expected_cosign["with"])

                # Only the existing coordinator secret may appear, and only on reservation assertions.
                secrets_found = set(re.findall(r"secrets\.([A-Z0-9_]+)", json.dumps(job)))
                self.assertEqual(secrets_found, {"TRUST_PUSH_TOKEN"})

    def test_runtime_prep_reservation_checks_and_exact_cli_binding(self) -> None:
        self.assertEqual(
            self.jobs["continuity-before"]["outputs"],
            {"baseline": "${{ steps.continuity-before.outputs.baseline }}"},
        )
        self.assertNotIn("outputs", self.jobs["continuity-after"])

        expected_assert_env = {
            "GH_TOKEN": "${{ secrets.TRUST_PUSH_TOKEN }}",
            "TR_DEPLOY_MUTEX_OPERATION": "${{ needs.admit-cloud.outputs.operation }}",
            "TR_DEPLOY_MUTEX_CLOUD": "gcp",
        }

        for job_name, phase, verify_name in (
            ("continuity-before", "before", "Verify release continuity before rollout"),
            ("continuity-after", "after", "Verify release continuity after rollout"),
        ):
            steps = self.jobs[job_name]["steps"]
            prep_idx = next(
                (i for i, s in enumerate(steps) if s.get("name") == "Prepare continuity verifier runtime"),
                None,
            )
            verify_idx = next((i for i, s in enumerate(steps) if s.get("name") == verify_name), None)
            self.assertIsNotNone(prep_idx, job_name)
            self.assertIsNotNone(verify_idx, job_name)
            assert prep_idx is not None and verify_idx is not None
            assert_indices = [
                i for i, s in enumerate(steps) if "tools/cloud-rollout.py assert --cloud gcp" in s.get("run", "")
            ]
            self.assertEqual(len(assert_indices), 2, job_name)
            self.assertLess(prep_idx, assert_indices[0], job_name)
            self.assertLess(assert_indices[0], verify_idx, job_name)
            self.assertLess(verify_idx, assert_indices[1], job_name)

            prep = steps[prep_idx]
            self.assertNotIn("continue-on-error", prep, job_name)
            self.assertNotIn("||", prep["run"], job_name)
            self.assertIn('[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]', prep["run"], job_name)
            self.assertIn(
                'timeout -s 9 180s python3 tools/release_possession.py prepare-runtime "${RUNNER_TEMP}/proof-verifier"',
                prep["run"],
                job_name,
            )

            for idx in assert_indices:
                step = steps[idx]
                self.assertNotIn("continue-on-error", step, job_name)
                self.assertEqual(step["env"], expected_assert_env, job_name)
                self.assertRegex(
                    step["run"],
                    r"^timeout -s 9 165s python3 tools/cloud-rollout\.py assert --cloud gcp$",
                )

            verify = steps[verify_idx]
            self.assertNotIn("continue-on-error", verify, job_name)
            # No secret reaches either check. The check before the rollout
            # holds one token, the job's own, which the job's permissions limit
            # to reading this repository; the check after it holds none.
            self.assertNotIn("secrets.", json.dumps(verify), job_name)
            if phase == "before":
                self.assertEqual(verify["env"]["GH_TOKEN"], "${{ github.token }}", job_name)
                self.assertEqual(
                    self.jobs[job_name]["permissions"],
                    {"contents": "read", "id-token": "write"},
                    job_name,
                )
                self.assertEqual(json.dumps(verify).count("github.token"), 1, job_name)
            else:
                self.assertNotIn("GH_TOKEN", verify.get("env", {}), job_name)
                self.assertNotIn("github.token", json.dumps(verify), job_name)
            self.assertNotIn("${{", verify["run"], job_name)
            expected_cli = (
                '"${RUNNER_TEMP}/proof-verifier/bin/python" '
                f"-m tools.release_continuity {phase} "
                '--run "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" '
                '--source "$GITHUB_SHA" --incoming "$INCOMING_DIGEST"'
            )
            if phase == "before":
                # The note file's two arguments, or none: how the step makes
                # that file is run, not read (see the shell tests below).
                expected_cli += ' --policy-sha256 "$POLICY_SHA256" "$@" > "$baseline_file"'
            self.assertIn(expected_cli, verify["run"], job_name)
            if phase == "before":
                # The step that prints the note comes right after the check.
                self.assertEqual(steps[verify_idx + 1].get("name"), NOTE_STEP)
            else:
                self.assertNotIn("--note-file", verify["run"], job_name)
                self.assertNotIn(NOTE_STEP, [s.get("name") for s in steps], job_name)

            if phase == "before":
                self.assertEqual(verify["id"], "continuity-before")
                self.assertEqual(
                    verify["env"],
                    {
                        "INCOMING_DIGEST": "${{ needs.build-and-release.outputs.image_digest }}",
                        "POLICY_SHA256": "${{ needs.build-and-release.outputs.stage_d_policy_sha256 }}",
                        "GH_TOKEN": "${{ github.token }}",
                    },
                )
                self.assertIn("GITHUB_OUTPUT", verify["run"])
            else:
                self.assertEqual(
                    verify["env"],
                    {
                        "INCOMING_DIGEST": "${{ needs.build-and-release.outputs.image_digest }}",
                        "BASELINE": "${{ needs.continuity-before.outputs.baseline }}",
                    },
                )
                self.assertIn("printf '%s\\n' \"$BASELINE\" | timeout -s 9 250s ", verify["run"])
                self.assertNotIn("echo \"$BASELINE\"", verify["run"])
                self.assertNotIn("echo ${BASELINE}", verify["run"])

    def test_budgets_outer_limits_and_lease_headroom(self) -> None:
        self.assertEqual(self.jobs["rollout"]["timeout-minutes"], 360)
        self.assertEqual(self.jobs["custody-report"]["timeout-minutes"], 360)
        self.assertNotIn("release_continuity", json.dumps(self.jobs["rollout"]))

        for job_name, verify_name, inner_seconds, expected_outer, expected_step_min in (
            ("continuity-before", "Verify release continuity before rollout", 25 * 60, 1510, 26),
            ("continuity-after", "Verify release continuity after rollout", 4 * 60, 250, 5),
        ):
            with self.subTest(job=job_name):
                job = self.jobs[job_name]
                pauses = [s for s in job["steps"] if s.get("run", "").startswith("sleep ")]
                self.assertEqual(len(pauses), 1)
                self.assertTrue(all("timeout-minutes" in s for s in job["steps"] if s not in pauses))
                step_budget_seconds = sum(s.get("timeout-minutes", 0) * 60 for s in job["steps"])
                step_budget_seconds += sum(int(s["run"].split()[1]) for s in pauses)
                self.assertLess(step_budget_seconds, job["timeout-minutes"] * 60)

                verify = _step_by_name(job, verify_name)
                self.assertEqual(verify["timeout-minutes"], expected_step_min)
                outer = int(re.search(r"timeout -s 9 (\d+)s", verify["run"]).group(1))
                self.assertEqual(outer, expected_outer)
                self.assertGreater(outer, inner_seconds)
                self.assertLess(outer, verify["timeout-minutes"] * 60)

                prep = _step_by_name(job, "Prepare continuity verifier runtime")
                prep_outer = int(re.search(r"timeout -s 9 (\d+)s", prep["run"]).group(1))
                self.assertGreater(prep_outer, 165)
                self.assertLess(prep_outer, prep["timeout-minutes"] * 60)

        # Total lease-holding path must fit comfortably inside the 12-hour lease.
        admit_step = _step_by_name(self.jobs["admit-cloud"], "Reserve GCP across both repositories")
        lease_seconds = int(admit_step["env"]["TR_DEPLOY_MUTEX_TTL_SECONDS"])
        self.assertEqual(lease_seconds, 12 * 3600)
        serial_minutes = (
            self.jobs["continuity-before"]["timeout-minutes"]
            + max(
                self.jobs["rollout"]["timeout-minutes"]
                + self.jobs["continuity-after"]["timeout-minutes"],
                self.jobs["custody-report"]["timeout-minutes"]
                + self.jobs["possession-final"]["timeout-minutes"],
            )
            + self.jobs["custody-final-report"]["timeout-minutes"]
            + self.jobs["finalize-cloud"]["timeout-minutes"]
        )
        # Leave at least 3 hours of margin for trust finalization/verification and runner queue jitter.
        self.assertLessEqual(serial_minutes * 60 + 3 * 3600, lease_seconds)

    def test_workflow_failure_propagation_fails_closed(self) -> None:
        base_ok = {
            "build-and-release": "success",
            "grant-batch-image-access": "success",
            "verify-transition-trust-page": "success",
            "admit-cloud": "success",
        }
        finalize_cloud_needs = _need_list(self.jobs["finalize-cloud"])
        release_script = self.jobs["finalize-cloud"]["steps"][-1]["run"]
        self.assertIn("jq -e 'all(.[]; .result == \"success\")'", release_script)

        def finalize_outcome(results: dict[str, str]) -> str:
            payload = {name: {"result": results[name]} for name in finalize_cloud_needs}
            expected = "success" if all(v["result"] == "success" for v in payload.values()) else "failure"
            if shutil.which("jq"):
                proc = subprocess.run(
                    ["jq", "-e", 'all(.[]; .result == "success")'],
                    input=json.dumps(payload),
                    text=True,
                    capture_output=True,
                    timeout=5,
                )
                self.assertEqual(proc.returncode == 0, expected == "success")
            return expected

        # Positive control: all mandatory jobs succeed.
        all_ok = {
            **base_ok,
            "continuity-before": "success",
            "rollout": "success",
            "continuity-after": "success",
            "finalize-trust-artifacts": "success",
            "verify-final-trust-page": "success",
        }
        self.assertTrue(_eval_job_condition(self.jobs["continuity-before"]["if"], base_ok))
        self.assertTrue(
            _eval_job_condition(
                self.jobs["rollout"]["if"], {**base_ok, "continuity-before": "success"}
            )
        )
        self.assertTrue(
            _eval_job_condition(
                self.jobs["continuity-after"]["if"],
                {**base_ok, "continuity-before": "success", "rollout": "success"},
            )
        )
        self.assertTrue(
            _eval_job_condition(
                self.jobs["finalize-trust-artifacts"]["if"],
                {
                    "build-and-release": "success",
                    "rollout": "success",
                    "continuity-after": "success",
                },
            )
        )
        self.assertEqual(finalize_outcome(all_ok), "success")

        # Negative cases: missing, skipped, failed, or cancelled proof stops downstream and retains lease.
        for bad in ("failure", "cancelled", "skipped", ""):
            with self.subTest(phase="before", result=bad):
                before_map = {**base_ok, "continuity-before": bad}
                self.assertFalse(_eval_job_condition(self.jobs["rollout"]["if"], before_map))
                self.assertFalse(_eval_job_condition(self.jobs["custody-report"]["if"], before_map))
                self.assertFalse(
                    _eval_job_condition(self.jobs["continuity-after"]["if"], {**before_map, "rollout": "skipped"})
                )
                self.assertEqual(
                    finalize_outcome(
                        {
                            **all_ok,
                            "continuity-before": bad,
                            "rollout": "skipped",
                            "continuity-after": "skipped",
                            "finalize-trust-artifacts": "skipped",
                            "verify-final-trust-page": "skipped",
                        }
                    ),
                    "failure",
                )
            with self.subTest(phase="rollout", result=bad):
                rollout_map = {**base_ok, "continuity-before": "success", "rollout": bad}
                self.assertFalse(_eval_job_condition(self.jobs["continuity-after"]["if"], rollout_map))
                self.assertFalse(
                    _eval_job_condition(
                        self.jobs["finalize-trust-artifacts"]["if"],
                        {"build-and-release": "success", "rollout": bad, "continuity-after": "skipped"},
                    )
                )
                self.assertEqual(
                    finalize_outcome(
                        {
                            **all_ok,
                            "rollout": bad,
                            "continuity-after": "skipped",
                            "finalize-trust-artifacts": "skipped",
                            "verify-final-trust-page": "skipped",
                        }
                    ),
                    "failure",
                )
            with self.subTest(phase="after", result=bad):
                self.assertFalse(
                    _eval_job_condition(
                        self.jobs["finalize-trust-artifacts"]["if"],
                        {"build-and-release": "success", "rollout": "success", "continuity-after": bad},
                    )
                )
                self.assertEqual(
                    finalize_outcome(
                        {
                            **all_ok,
                            "continuity-after": bad,
                            "finalize-trust-artifacts": "skipped",
                            "verify-final-trust-page": "skipped",
                        }
                    ),
                    "failure",
                )

    def _make_runtime_stub(self, root: Path, body: str) -> tuple[Path, Path, Path]:
        venv_bin = root / "proof-verifier" / "bin"
        venv_bin.mkdir(parents=True)
        stub = venv_bin / "python"
        stub.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
        stub.chmod(0o755)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        (bin_dir / "python3").symlink_to(sys.executable)
        timeout_record = root / "timeout-seconds.txt"
        return bin_dir, timeout_record, root / "captured.json"

    def _run_before_step(
        self, stdout_bytes: bytes, *, exit_code: int = 0, note_setup: str | None = None
    ) -> tuple[subprocess.CompletedProcess[str] | None, str, str, dict, dict]:
        """Runs the entry step as the job does, with a stand-in for the check.

        ``note_setup`` prepares the job's temp directory first: None leaves
        it as a runner makes it, "mktemp_fails" makes mktemp fail for the
        note's file alone, "directory", "fifo" or "link" puts that at the
        fixed name a note file could have had, and "no_output" makes the
        job's output file one that nothing can be appended to. Returns the
        process (None when it had not ended in its time), what the step
        handed on (with the temp directory written as ``$RUNNER_TEMP``), the
        time limit it gave the check, what the stand-in recorded at its last
        run, and how often it ran together with what is at the fixed name
        afterwards.
        """
        step = _step_by_name(self.jobs["continuity-before"], "Verify release continuity before rollout")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload_file = root / "payload.bin"
            payload_file.write_bytes(stdout_bytes)
            bin_dir, timeout_record, captured = self._make_runtime_stub(
                root,
                """
import json, os, stat, sys
from pathlib import Path
argv = sys.argv[1:]
with open(os.environ["CALLS"], "a", encoding="utf-8") as calls:
    calls.write("called\\n")
note = Path(argv[argv.index("--note-file") + 1]) if "--note-file" in argv else None
found = None if note is None or not os.path.lexists(note) else note.lstat()
Path(os.environ["CAPTURED"]).write_text(json.dumps({
    "argv": [a.replace(os.environ["RUNNER_TEMP"], "$RUNNER_TEMP") for a in argv],
    "note_file": None if found is None else {
        "regular": stat.S_ISREG(found.st_mode),
        "size": found.st_size,
        "mode": oct(stat.S_IMODE(found.st_mode)),
    },
    "has_gh_token": "GH_TOKEN" in os.environ,
    "gh_token_is_the_jobs": os.environ.get("GH_TOKEN") == os.environ["EXPECTED_READER"],
}), encoding="utf-8")
sys.stdout.buffer.write(Path(os.environ["PAYLOAD_FILE"]).read_bytes())
sys.stdout.buffer.flush()
raise SystemExit(int(os.environ["STUB_EXIT"]))
""",
            )
            gh_output = root / "github-output.txt"
            if note_setup == "no_output":
                gh_output.mkdir()
            else:
                gh_output.touch()
            calls = root / "calls.txt"
            fixed = root / FIXED_NOTE_NAME
            kept = root / "kept.txt"
            kept.write_text("kept\n", encoding="utf-8")
            if note_setup == "directory":
                fixed.mkdir()
            elif note_setup == "fifo":
                os.mkfifo(fixed)
            elif note_setup == "link":
                fixed.symlink_to(kept)
            else:
                self.assertIn(note_setup, (None, "mktemp_fails", "no_output"))
            wrapper = (
                'timeout() {\n'
                '  [ "$1" = "-s" ] && [ "$2" = "9" ] || return 99\n'
                '  printf "%s\\n" "$3" > "$TIMEOUT_RECORD"\n'
                '  shift 3\n'
                '  "$@"\n'
                '}\n'
                'mktemp() {\n'
                '  case "$1" in\n'
                '    "$RUNNER_TEMP"/continuity-note-*)\n'
                '      if [ -n "${NOTE_MKTEMP_FAILS:-}" ]; then\n'
                '        echo "mktemp: no file made" >&2\n'
                '        return 1\n'
                '      fi ;;\n'
                '  esac\n'
                '  command mktemp "$@"\n'
                '}\n'
            )
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "RUNNER_TEMP": str(root),
                "GITHUB_RUN_ID": SYNTHETIC_RUN_ID,
                "GITHUB_RUN_ATTEMPT": SYNTHETIC_ATTEMPT,
                "GITHUB_SHA": SYNTHETIC_SHA,
                "INCOMING_DIGEST": SYNTHETIC_DIGEST_NEW,
                "POLICY_SHA256": SYNTHETIC_POLICY_SHA256,
                "GH_TOKEN": SYNTHETIC_READER,
                # For the stub alone: it compares and records only the outcome.
                "EXPECTED_READER": SYNTHETIC_READER,
                "GITHUB_OUTPUT": str(gh_output),
                "TIMEOUT_RECORD": str(timeout_record),
                "CAPTURED": str(captured),
                "PAYLOAD_FILE": str(payload_file),
                "STUB_EXIT": str(exit_code),
                "CALLS": str(calls),
            }
            if note_setup == "mktemp_fails":
                env["NOTE_MKTEMP_FAILS"] = "1"
            try:
                proc = subprocess.run(
                    ["bash", "-c", wrapper + step["run"]],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
            except subprocess.TimeoutExpired:
                proc = None
            if not os.path.lexists(fixed):
                left = "nothing"
            elif fixed.is_symlink():
                left = "link to " + kept.read_text(encoding="utf-8")
            elif fixed.is_dir():
                left = "directory"
            else:
                left = "fifo" if stat.S_ISFIFO(fixed.lstat().st_mode) else "file"
            return (
                proc,
                "" if gh_output.is_dir() else gh_output.read_text(encoding="utf-8").replace(str(root), "$RUNNER_TEMP"),
                timeout_record.read_text(encoding="utf-8").strip() if timeout_record.exists() else "",
                json.loads(captured.read_text(encoding="utf-8")) if captured.exists() else {},
                {
                    "calls": len(calls.read_text(encoding="utf-8").splitlines()) if calls.exists() else 0,
                    "fixed_name": left,
                },
            )

    def test_continuity_before_shell_validates_baseline_and_never_logs_it(self) -> None:
        max_hex = "ab" * (STEP_BASELINE_CHARS // 2)
        self.assertEqual(len(max_hex), 65536)
        # Whatever the tool can write, the step lets through.
        self.assertLessEqual(continuity.MAX_ENVELOPE_CHARS, STEP_BASELINE_CHARS)
        tool_max = "cd" * (continuity.MAX_ENVELOPE_CHARS // 2)
        for label, payload, expected in (
            ("lowercase_newline", b"0123456789abcdef\n", "0123456789abcdef"),
            ("lowercase_no_newline", b"deadbeef", "deadbeef"),
            ("max_65536", (max_hex + "\n").encode("ascii"), max_hex),
            ("tool_max", (tool_max + "\n").encode("ascii"), tool_max),
        ):
            with self.subTest(case=label):
                proc, gh_out, timeout_arg, info, ran = self._run_before_step(payload)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(ran["calls"], 1)
                # The step hands on the note file it made, and the baseline.
                note = info["argv"][-1]
                self.assertRegex(note, NOTE_PATH)
                self.assertEqual(gh_out, f"note_file={note}\nbaseline={expected}\n")
                self.assertEqual(timeout_arg, "1510s")
                self.assertEqual(proc.stdout, "")
                self.assertNotIn(expected, proc.stdout + proc.stderr)
                # The entry check holds the job's own token, as its step
                # declares: the value the step was given, unchanged. The
                # step prints it nowhere.
                self.assertTrue(info["has_gh_token"])
                self.assertIs(info["gh_token_is_the_jobs"], True)
                self.assertNotIn(SYNTHETIC_READER, proc.stdout + proc.stderr + gh_out)
                self.assertEqual(
                    info["argv"],
                    [
                        "-m",
                        "tools.release_continuity",
                        "before",
                        "--run",
                        SYNTHETIC_RUN_ID,
                        "--attempt",
                        SYNTHETIC_ATTEMPT,
                        "--source",
                        SYNTHETIC_SHA,
                        "--incoming",
                        SYNTHETIC_DIGEST_NEW,
                        "--policy-sha256",
                        SYNTHETIC_POLICY_SHA256,
                        "--note-file",
                        note,
                    ],
                )
                # A new file of the job's alone, empty when the check starts.
                self.assertEqual(info["note_file"], {"regular": True, "size": 0, "mode": "0o600"})

        bad_cases = (
            ("empty", b"", 0),
            ("newline_only", b"\n", 0),
            ("over_65536", ("a" * (STEP_BASELINE_CHARS + 1) + "\n").encode("ascii"), 0),
            ("over_65536_no_newline", ("a" * (STEP_BASELINE_CHARS + 1)).encode("ascii"), 0),
            ("more_after_the_newline_at_the_limit", (max_hex + "\nx").encode("ascii"), 0),
            ("a_second_newline_at_the_limit", (max_hex + "\n\n").encode("ascii"), 0),
            ("two_lines", b"abcd\nef01\n", 0),
            ("extra_blank_line", b"abcd\n\n", 0),
            ("carriage_return", b"abcd\r\n", 0),
            ("non_hex_equals", b"abcd=1234\n", 0),
            ("non_hex_alpha", b"abcG\n", 0),
            ("non_hex_space", b"abcd ef01\n", 0),
            ("non_ascii", b"abcd\xff\n", 0),
            ("nonzero_exit_with_valid_hex", b"deadbeef\n", 1),
        )
        for label, payload, rc in bad_cases:
            with self.subTest(bad=label):
                proc, gh_out, _, info, ran = self._run_before_step(payload, exit_code=rc)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(ran["calls"], 1)
                self.assertNotIn(SYNTHETIC_READER, proc.stdout + proc.stderr + gh_out)
                # No baseline is handed on; the note file is, as before the check.
                self.assertEqual(gh_out, f"note_file={info['argv'][-1]}\n")
                self.assertEqual(proc.stdout, "")
                self.assertNotIn("deadbeef", proc.stdout + proc.stderr)
                self.assertNotIn("ef01", proc.stdout + proc.stderr)

    def test_nothing_about_the_note_file_stops_or_holds_the_check_before_it(self) -> None:
        # The note file is optional: however its making goes, and whatever
        # the job's temp directory holds at a name it could have had, the
        # check runs once and its result is the step's.
        expected_argv = [
            "-m", "tools.release_continuity", "before",
            "--run", SYNTHETIC_RUN_ID, "--attempt", SYNTHETIC_ATTEMPT,
            "--source", SYNTHETIC_SHA, "--incoming", SYNTHETIC_DIGEST_NEW,
            "--policy-sha256", SYNTHETIC_POLICY_SHA256,
        ]
        left_alone = {None: "nothing", "mktemp_fails": "nothing", "directory": "directory",
                      "fifo": "fifo", "link": "link to kept\n"}
        for setup, left in left_alone.items():
            with self.subTest(setup=setup):
                proc, gh_out, timeout_arg, info, ran = self._run_before_step(b"deadbeef\n", note_setup=setup)
                self.assertIsNotNone(proc, "the step had not ended in its time")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual((ran["calls"], timeout_arg), (1, "1510s"))
                self.assertEqual(ran["fixed_name"], left)
                if setup == "mktemp_fails":
                    # The check runs without a note file, and none is handed
                    # on: the step that prints the note is skipped.
                    self.assertEqual(info["argv"], expected_argv)
                    self.assertIsNone(info["note_file"])
                    self.assertEqual(gh_out, "baseline=deadbeef\n")
                else:
                    note = info["argv"][-1]
                    self.assertRegex(note, NOTE_PATH)
                    self.assertEqual(info["argv"], [*expected_argv, "--note-file", note])
                    self.assertEqual(info["note_file"], {"regular": True, "size": 0, "mode": "0o600"})
                    self.assertEqual(gh_out, f"note_file={note}\nbaseline=deadbeef\n")
        # A job output that the note file's name cannot be appended to does
        # not keep the check from running; only the baseline's own hand-on
        # fails the step then.
        proc, gh_out, _, info, ran = self._run_before_step(b"deadbeef\n", note_setup="no_output")
        self.assertIsNotNone(proc, "the step had not ended in its time")
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(ran["calls"], 1)
        self.assertEqual(info["argv"][:-1], [*expected_argv, "--note-file"])
        # A check that fails still fails the step, with or without the file.
        for setup in (None, "mktemp_fails", "fifo"):
            with self.subTest(failing_check=setup):
                proc, gh_out, _, info, ran = self._run_before_step(b"deadbeef\n", exit_code=1, note_setup=setup)
                self.assertIsNotNone(proc, "the step had not ended in its time")
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(ran["calls"], 1)
                self.assertNotIn("baseline=", gh_out)

    def test_the_note_step_prints_only_whole_lines_of_the_notes_form(self) -> None:
        job = self.jobs["continuity-before"]
        step = _step_by_name(job, NOTE_STEP)
        # It runs whenever the check before it ran, failed or not, as long as
        # that step handed on a note file, and it can neither fail the job
        # nor take more than a minute of it. It holds nothing of the job's.
        self.assertEqual(
            {k: v for k, v in step.items() if k != "run"},
            {
                "name": NOTE_STEP,
                "if": "${{ !cancelled() && steps.continuity-before.outputs.note_file != '' }}",
                "continue-on-error": True,
                "timeout-minutes": 1,
                "env": {"NOTE_FILE": "${{ steps.continuity-before.outputs.note_file }}"},
            },
        )
        self.assertNotIn("${{", step["run"])
        self.assertEqual(step["run"].splitlines()[-1], "exit 0")
        # Its pattern is the note's own form, with any reason of the check.
        patterns = re.findall(r"-E '([^']*)'", step["run"])
        self.assertEqual(len(patterns), 1)
        pattern = patterns[0]
        self.assertTrue(continuity.NOTE_OUTPUT.endswith(" ({})"))
        prefix = continuity.NOTE_OUTPUT[: -len("({})")]
        self.assertRegex(prefix, r"\A[a-z: ]+\Z")
        self.assertEqual(pattern, prefix + r"\([a-z]+(_[a-z]+)*\)")
        for reason in continuity.REASONS:
            self.assertRegex(reason, r"\A[a-z]+(_[a-z]+)*\Z")

        def note(reason):
            return continuity.NOTE_OUTPUT.format(reason).encode()

        valid = [note(reason) for reason in ("outside_inventory", "invalid_fleet", "internal_error", "clock_error")]
        not_of_its_form = [
            b"::set-output name=x::y",
            b"::error::release continuity",
            b"::add-mask::x",
            note("Outside_inventory"),
            note("outside inventory"),
            note("outside_inventory) (x"),
            note("_outside"),
            note("outside_"),
            note("outside__inventory"),
            note("outside1"),
            note(""),
            note("outside_inventory") + b" ",
            b" " + note("outside_inventory"),
            note("outside_inventory") + b"\r",
            note("outside_inventory") + b"\x00",
            note("outside_inventory").replace(b"rule", b"rul\xff"),
            note("outside_inventory").replace(b"::warning::", b"::error::"),
            b"x" + note("outside_inventory"),
        ]
        # A line of padding, so that the first note that follows it ends with
        # the file's 4096th byte.
        padding = b"p" * (4096 - len(valid[0]) - 1) + b"\n"
        self.assertEqual(len(padding + valid[0]), 4096)
        cases = {
            "absent": (None, b""),
            "empty": (b"", b""),
            "each_reason": (b"\n".join(valid) + b"\n", b"\n".join(valid) + b"\n"),
            # A last line without its newline may be one that was cut.
            "without_a_last_newline": (valid[0], b""),
            "after_a_whole_line_without_a_last_newline": (valid[1] + b"\n" + valid[0], valid[1] + b"\n"),
            "mixed": (
                b"\n".join([not_of_its_form[0], valid[0], *not_of_its_form[1:], valid[1]]) + b"\n",
                valid[0] + b"\n" + valid[1] + b"\n",
            ),
            "more_than_five": (b"\n".join(valid * 2) + b"\n", b"\n".join((valid * 2)[:5]) + b"\n"),
            # Only the first 4 KiB is read, and the byte after it.
            "past_its_first_4_kib": (b"x" * 4096 + b"\n" + valid[0] + b"\n", b""),
            # A note whose last byte is the 4096th, on a line that goes on.
            "a_line_that_goes_on_past_4_kib": (padding + valid[0] + b" and more\n", b""),
            # The same note whose newline is the byte after them.
            "a_line_whose_newline_follows_4_kib": (
                padding + valid[0] + b"\n" + valid[1] + b"\n",
                valid[0] + b"\n",
            ),
            "a_directory": ("directory", b""),
            # Nothing writes to it: opening it must not wait for that.
            "a_fifo": ("fifo", b""),
            # Only a regular file is read, whatever a pipe holds.
            "a_fifo_that_holds_notes": ("fifo with notes", b""),
            # A link is not followed, wherever it points.
            "a_link_to_notes": ("link", b""),
        }
        shells = (["bash", "-e", "-c"], ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c"])
        for label, (content, printed) in cases.items():
            for shell in shells:
                with self.subTest(case=label, shell=shell[-2]), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bin_dir = root / "bin"
                    bin_dir.mkdir()
                    (bin_dir / "python3").symlink_to(sys.executable)
                    # The read's own time limit, recorded and then left to the
                    # job's timeout command where the system has one.
                    limits = root / "limits.txt"
                    (bin_dir / "timeout").write_text(
                        "#!/bin/sh\n"
                        'printf "%s %s %s\\n" "$1" "$2" "$3" >> "$LIMITS"\n'
                        "shift 3\n"
                        'exec "$@"\n',
                        encoding="utf-8",
                    )
                    (bin_dir / "timeout").chmod(0o755)
                    path = root / "continuity-note-a1B2c3"
                    if content == "directory":
                        path.mkdir()
                    elif content in ("fifo", "fifo with notes"):
                        os.mkfifo(path)
                        if content == "fifo with notes":
                            # A reader is held open here, so that the notes
                            # wait in the pipe; its writer is closed, so that
                            # a read of it ends after them.
                            reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
                            self.addCleanup(os.close, reader)
                            writer = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
                            os.write(writer, b"\n".join(valid) + b"\n")
                            os.close(writer)
                    elif content == "link":
                        target = root / "notes"
                        target.write_bytes(b"\n".join(valid) + b"\n")
                        path.symlink_to(target)
                    elif content is not None:
                        path.write_bytes(content)
                    try:
                        proc = subprocess.run(
                            [*shell, step["run"]],
                            env={"PATH": f"{bin_dir}:/usr/bin:/bin", "NOTE_FILE": str(path), "LIMITS": str(limits)},
                            capture_output=True,
                            timeout=15,
                        )
                    except subprocess.TimeoutExpired:
                        proc = None
                    self.assertIsNotNone(proc, "the step had not ended in its time")
                    self.assertEqual((proc.returncode, proc.stdout), (0, printed))
                    self.assertNotIn(b"::", proc.stderr)
                    self.assertEqual(limits.read_text(encoding="utf-8") if limits.exists() else "", "-s 9 10s\n")

    def _run_after_step(
        self, baseline: str, *, exit_code: int = 0
    ) -> tuple[subprocess.CompletedProcess[str], str, dict]:
        step = _step_by_name(self.jobs["continuity-after"], "Verify release continuity after rollout")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, timeout_record, captured = self._make_runtime_stub(
                root,
                """
import json, os, sys
from pathlib import Path
data = sys.stdin.read()
Path(os.environ["CAPTURED"]).write_text(json.dumps({
    "argv": sys.argv[1:],
    "stdin": data,
    "has_gh_token": "GH_TOKEN" in os.environ,
}), encoding="utf-8")
raise SystemExit(int(os.environ["STUB_EXIT"]))
""",
            )
            wrapper = (
                'timeout() {\n'
                '  [ "$1" = "-s" ] && [ "$2" = "9" ] || return 99\n'
                '  printf "%s\\n" "$3" > "$TIMEOUT_RECORD"\n'
                '  shift 3\n'
                '  "$@"\n'
                '}\n'
            )
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "RUNNER_TEMP": str(root),
                "GITHUB_RUN_ID": SYNTHETIC_RUN_ID,
                "GITHUB_RUN_ATTEMPT": SYNTHETIC_ATTEMPT,
                "GITHUB_SHA": SYNTHETIC_SHA,
                "INCOMING_DIGEST": SYNTHETIC_DIGEST_NEW,
                "BASELINE": baseline,
                "TIMEOUT_RECORD": str(timeout_record),
                "CAPTURED": str(captured),
                "STUB_EXIT": str(exit_code),
            }
            proc = subprocess.run(
                ["bash", "-c", wrapper + step["run"]],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            return (
                proc,
                timeout_record.read_text(encoding="utf-8").strip() if timeout_record.exists() else "",
                json.loads(captured.read_text(encoding="utf-8")) if captured.exists() else {},
            )

    def test_continuity_after_shell_pipes_baseline_without_logging(self) -> None:
        max_hex = "cd" * (STEP_BASELINE_CHARS // 2)
        tool_max = "ab" * (continuity.MAX_ENVELOPE_CHARS // 2)
        for label, value in (
            ("short_hex", "0123456789abcdef"),
            ("max_65536", max_hex),
            ("tool_max", tool_max),
        ):
            with self.subTest(case=label):
                proc, timeout_arg, info = self._run_after_step(value)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(timeout_arg, "250s")
                self.assertEqual(info["stdin"], value + "\n")
                self.assertFalse(info["has_gh_token"])
                self.assertNotIn(value, proc.stdout + proc.stderr)
                self.assertEqual(
                    info["argv"],
                    [
                        "-m",
                        "tools.release_continuity",
                        "after",
                        "--run",
                        SYNTHETIC_RUN_ID,
                        "--attempt",
                        SYNTHETIC_ATTEMPT,
                        "--source",
                        SYNTHETIC_SHA,
                        "--incoming",
                        SYNTHETIC_DIGEST_NEW,
                    ],
                )

        for label, bad in (
            ("empty", ""),
            ("over_65536", "a" * (STEP_BASELINE_CHARS + 1)),
            ("multiline", "abcd\nef01"),
            ("trailing_newline", "abcd\n"),
            ("non_hex_alpha", "abcG"),
            ("non_hex", "abcd;true"),
        ):
            with self.subTest(bad=label):
                proc, _, info = self._run_after_step(bad)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(info, {})
                if bad:
                    self.assertNotIn(bad, proc.stdout + proc.stderr)

        proc, _, info = self._run_after_step("deadbeef", exit_code=1)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(info["stdin"], "deadbeef\n")
        self.assertNotIn("deadbeef", proc.stdout + proc.stderr)

    def _run_finalize_revalidation(
        self,
        *,
        source_sha: str = SYNTHETIC_SHA,
        run_number: str = SYNTHETIC_RUN_NUMBER,
        commit: str | None = None,
        source_commit: str | None = None,
        image_ref: str | None = None,
        env_image_ref: str | None = None,
        release_state: str = "rolling",
        release_digest: str = SYNTHETIC_DIGEST_NEW,
        accepted_digests: list[str] | None = None,
        accepted_refs: list[str] | None = None,
        policy_sequence: object = 84,
        policy_kind: str = "transitional",
        policy_plane: str = "gcp",
        policy_digests: list[str] | None = None,
        expected_policy_sha: str | None = None,
        drift_mirror: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        step = _step_by_name(
            self.jobs["finalize-trust-artifacts"],
            "Publish only the fully rolled-out digest in source artifacts",
        )
        run_script = step["run"]
        pull_marker = "git pull --rebase origin main\n"
        write_marker = "python3 tools/write-trust-artifacts.py"
        pull_idx = run_script.index(pull_marker)
        write_idx = run_script.index(write_marker)
        self.assertLess(pull_idx, write_idx)
        revalidation = "set -euo pipefail\n" + run_script[pull_idx + len(pull_marker) : write_idx]

        short_commit = commit if commit is not None else source_sha[:7]
        ref = image_ref if image_ref is not None else f"registry.example/enclave:gcp-release-{short_commit}"
        rel_payload = {
            "platform": "gcp-confidential-space",
            "commit": short_commit,
            "source_commit": source_commit if source_commit is not None else short_commit,
            "image_reference": ref,
            "accepted_image_references": (
                accepted_refs
                if accepted_refs is not None
                else ["registry.example/enclave:gcp-release-0000000", ref]
            ),
            "image_digest": release_digest,
            "accepted_image_digests": (
                accepted_digests
                if accepted_digests is not None
                else [SYNTHETIC_DIGEST_OLD, SYNTHETIC_DIGEST_NEW]
            ),
            "release_state": release_state,
        }
        policy_payload = {
            "schema": "tr.stage-d-accepted/1",
            "plane": policy_plane,
            "sequence": policy_sequence,
            "kind": policy_kind,
            "issued_at": "2026-12-13T00:00:00Z",
            "image_digests": (
                policy_digests
                if policy_digests is not None
                else sorted([SYNTHETIC_DIGEST_OLD, SYNTHETIC_DIGEST_NEW])
            ),
        }
        policy_bytes = (json.dumps(policy_payload, indent=2) + "\n").encode("utf-8")
        policy_sha = expected_policy_sha or hashlib.sha256(policy_bytes).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            shutil.copyfile(STAGE_D_TOOL, root / "tools" / "write-stage-d-policy.py")
            (root / "trust-page" / "gcp").mkdir(parents=True)
            (root / "trust-page" / "trust" / "gcp").mkdir(parents=True)
            rel_bytes = (json.dumps(rel_payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
            (root / "trust-page" / "gcp-release.json").write_bytes(rel_bytes)
            (root / "trust-page" / "trust" / "gcp-release.json").write_bytes(
                rel_bytes + b" " if drift_mirror == "release" else rel_bytes
            )
            (root / "trust-page" / "gcp" / "stage-d-accepted.json").write_bytes(policy_bytes)
            (root / "trust-page" / "trust" / "gcp" / "stage-d-accepted.json").write_bytes(
                policy_bytes + b" " if drift_mirror == "policy" else policy_bytes
            )
            bin_dir = root / "bin"
            bin_dir.mkdir()
            (bin_dir / "python3").symlink_to(sys.executable)
            return subprocess.run(
                ["bash", "-c", revalidation],
                cwd=root,
                env={
                    "PATH": f"{bin_dir}:/usr/bin:/bin",
                    "GITHUB_SHA": source_sha,
                    "GITHUB_RUN_NUMBER": run_number,
                    "IMAGE_REF": (
                        env_image_ref
                        if env_image_ref is not None
                        else f"registry.example/enclave:gcp-release-{short_commit}"
                    ),
                    "IMAGE_DIGEST": SYNTHETIC_DIGEST_NEW,
                    "EXPECTED_POLICY_SHA256": policy_sha,
                },
                capture_output=True,
                text=True,
                timeout=15,
            )

    def test_finalize_trust_artifacts_revalidates_transition_before_writing(self) -> None:
        step = _step_by_name(
            self.jobs["finalize-trust-artifacts"],
            "Publish only the fully rolled-out digest in source artifacts",
        )
        self.assertEqual(
            step["env"]["EXPECTED_POLICY_SHA256"],
            "${{ needs.build-and-release.outputs.stage_d_policy_sha256 }}",
        )

        # Positive controls: 7-char, 12-char, and full 40-char published prefixes of GITHUB_SHA.
        for length in (7, 12, 40):
            with self.subTest(prefix_length=length):
                proc = self._run_finalize_revalidation(commit=SYNTHETIC_SHA[:length])
                self.assertEqual(proc.returncode, 0, proc.stderr)

        # Negative controls: every drift condition must fail closed before writing artifacts.
        refusals = (
            ("non_prefix_commit", {"commit": "fffffff"}),
            ("short_prefix_under_7", {"commit": SYNTHETIC_SHA[:6]}),
            ("mismatched_source_commit", {"source_commit": "0123456"}),
            ("mismatched_image_ref", {"image_ref": "registry.example/enclave:gcp-release-other"}),
            (
                "mismatched_env_image_ref_tag",
                {
                    "image_ref": "registry.example/enclave:gcp-release-other",
                    "env_image_ref": "registry.example/enclave:gcp-release-other",
                },
            ),
            ("not_rolling", {"release_state": "current"}),
            ("wrong_release_digest", {"release_digest": SYNTHETIC_DIGEST_OLD}),
            ("incoming_not_in_accepted_digests", {"accepted_digests": [SYNTHETIC_DIGEST_OLD]}),
            ("incoming_not_in_accepted_refs", {"accepted_refs": ["registry.example/enclave:gcp-release-0000000"]}),
            ("wrong_stage_d_sequence", {"policy_sequence": 85}),
            ("bool_stage_d_sequence", {"policy_sequence": True}),
            ("stage_d_kind_final", {"policy_kind": "final"}),
            ("stage_d_plane_wrong", {"policy_plane": "aws"}),
            ("stage_d_missing_incoming", {"policy_digests": [SYNTHETIC_DIGEST_OLD]}),
            ("stage_d_sha_mismatch", {"expected_policy_sha": "0" * 64}),
            ("drifted_release_mirror", {"drift_mirror": "release"}),
            ("drifted_policy_mirror", {"drift_mirror": "policy"}),
        )
        for label, kwargs in refusals:
            with self.subTest(refusal=label):
                proc = self._run_finalize_revalidation(**kwargs)
                self.assertNotEqual(proc.returncode, 0)

    # What the rollout job holds and the last-wave checker must not get.
    _JOB_ONLY = (
        "GH_TOKEN",
        "STAGE_D_PROBE_API_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    )

    def _run_last_wave(
        self,
        baseline: str | None,
        *,
        head: str = SYNTHETIC_SHA,
        machine: tuple[str, str] = ("Linux", "x86_64"),
        downloads: tuple[str, ...] = ("ok",),
        checksums: tuple[str, ...] = ("ok",),
        runtimes: tuple[str, ...] = ("ok",),
        exit_code: int = 0,
        without: tuple[str, ...] = (),
        mode: tuple[str, ...] = ("check",),
        mark: str | None = "1000",
        forward: str | None = "3300",
        now: int = 3700,
        costs: dict[str, int] | None = None,
        held: dict[str, str] | None = None,
        budget: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], list[dict], dict]:
        """Run the real script with every program it starts replaced by a
        stand-in that records its call. A plan names the outcome of each call
        in turn; a call past the end of its plan fails. The clock is a file:
        ``date`` reads it, and a stand-in that is given a cost moves it on by
        that many seconds, as ``sleep`` does by its argument. ``held`` is what
        the job's hold bookkeeping holds, by file name, which the script never
        reads."""
        stand_in = f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
log = Path(os.environ["CALLS"])
calls = [json.loads(line) for line in log.read_text().splitlines()]
plan = os.environ.get("PLAN_" + name.upper(), "").split(",")
turn = sum(1 for call in calls if call["name"] == name)
outcome = plan[turn] if turn < len(plan) and plan[turn] else "fail"
entry = {{"name": name, "argv": sys.argv[1:], "outcome": outcome}}
if name == "curl":
    if outcome == "ok":
        Path(sys.argv[sys.argv.index("-o") + 1]).write_bytes(b"cosign stand-in %d" % turn)
elif name == "sha256sum":
    entry["stdin"] = sys.stdin.read()
elif name == "python3":
    if outcome == "ok":
        target = Path(sys.argv[-1]) / "bin"
        target.mkdir(parents=True)
        (target / "python").write_text(Path(os.environ["CHECKER"]).read_text())
        (target / "python").chmod(0o755)
cost = int(json.loads(os.environ["COSTS"]).get(name, 0))
if cost:
    clock = Path(os.environ["CLOCK"])
    clock.write_text(str(int(clock.read_text()) + cost))
with log.open("a") as handle:
    handle.write(json.dumps(entry) + "\\n")
raise SystemExit(0 if outcome == "ok" else 1)
"""
        checker = f"""#!{sys.executable}
import json, os, shutil, sys
from pathlib import Path
cosign = shutil.which("cosign")
Path(os.environ["CAPTURED"]).write_text(json.dumps({{
    "argv": sys.argv[1:],
    "stdin": sys.stdin.read(),
    "cwd": os.getcwd(),
    "held": sorted(k for k in {self._JOB_ONLY + ("BASELINE",)!r} if k in os.environ),
    "cosign": cosign,
    "cosign_bytes": Path(cosign).read_text() if cosign else None,
    "cosign_runs": bool(cosign) and os.access(cosign, os.X_OK),
    "runtime": str(Path(sys.argv[0]).parent.parent),
}}))
raise SystemExit(int(os.environ["STUB_EXIT"]))
"""
        shell_stand_ins = {
            "git": '[ "$*" = "rev-parse HEAD" ] || exit 97\nprintf "%s\\n" "$STUB_HEAD"\n',
            "uname": 'case "$*" in -s) echo "$STUB_SYSTEM";; -m) echo "$STUB_MACHINE";; *) exit 97;; esac\n',
            "sleep": (
                'printf \'{"name": "sleep", "argv": ["%s"]}\\n\' "$1" >> "$CALLS"\n'
                'echo "$(( $(cat "$CLOCK") + $1 ))" > "$CLOCK"\n'
            ),
            "date": '[ "$*" = "+%s" ] || exit 96\ncat "$CLOCK"\n',
            "timeout": (
                '[ "$1" = "-s" ] && [ "$2" = "9" ] || exit 99\n'
                'printf \'{"name": "timeout", "argv": ["%s"]}\\n\' "$3" >> "$CALLS"\n'
                'shift 3\nexec "$@"\n'
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in ("curl", "sha256sum", "python3"):
                (bin_dir / name).write_text(stand_in)
            for name, body in shell_stand_ins.items():
                (bin_dir / name).write_text("#!/bin/bash\n" + body)
            for path in bin_dir.iterdir():
                path.chmod(0o755)
            (root / "checker").write_text(checker)
            calls, captured = root / "calls.jsonl", root / "captured.json"
            calls.touch()
            runner_temp = root / "runner temp"
            runner_temp.mkdir()
            clock = root / "clock"
            clock.write_text(f"{now}\n")
            hold_state = root / "hold state"
            hold_state.mkdir()
            for file_name, content in (held or {}).items():
                (hold_state / file_name).write_text(content)
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "RUNNER_TEMP": str(runner_temp),
                "GITHUB_RUN_ID": SYNTHETIC_RUN_ID,
                "GITHUB_RUN_ATTEMPT": SYNTHETIC_ATTEMPT,
                "GITHUB_SHA": SYNTHETIC_SHA,
                "IMAGE_DIGEST": SYNTHETIC_DIGEST_NEW,
                **{name: "held-by-the-job" for name in self._JOB_ONLY},
                "STUB_HEAD": head,
                "STUB_SYSTEM": machine[0],
                "STUB_MACHINE": machine[1],
                "PLAN_CURL": ",".join(downloads),
                "PLAN_SHA256SUM": ",".join(checksums),
                "PLAN_PYTHON3": ",".join(runtimes),
                "STUB_EXIT": str(exit_code),
                "CALLS": str(calls),
                "CAPTURED": str(captured),
                "CHECKER": str(root / "checker"),
                "CLOCK": str(clock),
                "COSTS": json.dumps(costs or {}),
                "TR_CP_HOLD_STATE_DIR": str(hold_state),
            }
            if baseline is not None:
                env["BASELINE"] = baseline
            if mark is not None:
                env["LAST_WAVE_MARK"] = mark
            if forward is not None:
                env["TR_SECONDARY_WORKER_TIMEOUT"] = forward
            if budget is not None:
                env["TR_CP_HOLD_BUDGET_SECONDS"] = budget
            for name in without:
                del env[name]
            proc = subprocess.run(
                ["bash", str(LAST_WAVE_SCRIPT), *mode],
                env=env,
                cwd=root,
                capture_output=True,
                text=True,
                timeout=30,
            )
            log = [json.loads(line) for line in calls.read_text().splitlines()]
            info = json.loads(captured.read_text()) if captured.exists() else {}
            for entry in log:
                entry["argv"] = [arg.replace(str(runner_temp), "<temp>") for arg in entry["argv"]]
                if "stdin" in entry:
                    entry["stdin"] = entry["stdin"].replace(str(runner_temp), "<temp>")
            for key in ("cosign", "runtime"):
                if info.get(key):
                    info[key] = info[key].replace(str(runner_temp), "<temp>")
            self.assertFalse((runner_temp / "last-wave-continuity" / "cosign.download").exists())
            return proc, log, info

    def _cosign_pin(self) -> tuple[str, str]:
        text = LAST_WAVE_SCRIPT.read_text(encoding="utf-8")
        releases = re.findall(r"(?m)^COSIGN_RELEASE=(\S+)$", text)
        checksums = re.findall(r"(?m)^COSIGN_SHA256=([0-9a-f]{64})$", text)
        self.assertEqual((len(releases), len(checksums)), (1, 1))
        return releases[0], checksums[0]

    def test_last_wave_script_checks_with_the_pinned_tools_and_none_of_the_jobs_own(self) -> None:
        cosign_release, checksum = self._cosign_pin()
        work = "<temp>/last-wave-continuity"
        tool_max = "ab" * (continuity.MAX_ENVELOPE_CHARS // 2)
        for label, value in (
            ("short_hex", "0123456789abcdef"),
            ("upper_hex", "0123456789ABCDEF"),
            ("max_65536", "cd" * (STEP_BASELINE_CHARS // 2)),
            ("tool_max", tool_max),
        ):
            with self.subTest(case=label):
                proc, log, info = self._run_last_wave(value)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn(value, proc.stdout + proc.stderr)
                self.assertEqual(
                    info["argv"],
                    [
                        "-m",
                        "tools.release_continuity",
                        "last-wave",
                        "--run",
                        SYNTHETIC_RUN_ID,
                        "--attempt",
                        SYNTHETIC_ATTEMPT,
                        "--source",
                        SYNTHETIC_SHA,
                        "--incoming",
                        SYNTHETIC_DIGEST_NEW,
                    ],
                )
                self.assertEqual(info["stdin"], value + "\n")
                # It runs from the checkout, with the release's cosign first on
                # its path and nothing of what the job holds.
                self.assertEqual(info["cwd"], str(ROOT))
                self.assertEqual(info["held"], [])
                self.assertEqual(info["cosign"], work + "/cosign")
                self.assertEqual(info["cosign_bytes"], "cosign stand-in 0")
                self.assertIs(info["cosign_runs"], True)
                self.assertEqual(info["runtime"], work + "/proof-verifier-1")
                self.assertEqual(
                    [(entry["name"], entry["argv"]) for entry in log],
                    [
                        ("timeout", ["25s"]),
                        (
                            "curl",
                            [
                                "-fsSL",
                                "--connect-timeout",
                                "10",
                                "-o",
                                work + "/cosign.download",
                                "https://github.com/sigstore/cosign/releases/download/"
                                f"{cosign_release}/cosign-linux-amd64",
                            ],
                        ),
                        ("timeout", ["10s"]),
                        ("sha256sum", ["--check", "--strict", "--quiet", "-"]),
                        ("timeout", ["90s"]),
                        (
                            "python3",
                            ["tools/release_possession.py", "prepare-runtime", work + "/proof-verifier-1"],
                        ),
                        ("timeout", ["320s"]),
                    ],
                )
                # The file that was fetched is checked against the pin, and
                # nothing else is.
                self.assertEqual(log[3]["name"], "sha256sum")
                self.assertEqual(log[3]["stdin"], f"{checksum}  {work}/cosign.download\n")

    def test_last_wave_script_pins_the_cosign_that_the_release_installs(self) -> None:
        cosign_release, checksum = self._cosign_pin()
        table = dict(
            re.findall(
                r"(?m)^\s+(v[0-9.]+/[a-z0-9]+)\) sha256=([0-9a-f]{64}) ;;$",
                COSIGN_ACTION.read_text(encoding="utf-8"),
            )
        )
        self.assertEqual(table[cosign_release + "/amd64"], checksum)
        asked = {
            str((step.get("with") or {}).get("cosign-release"))
            for job in self.jobs.values()
            for step in job.get("steps", [])
            if "/cosign-install@" in str(step.get("uses", ""))
        }
        self.assertEqual(asked, {cosign_release})
        # The time its waits may take is the tool's budget and a margin.
        self.assertEqual(continuity.LAST_WAVE_SECONDS + 20, 320)

    def test_last_wave_script_refuses_before_it_fetches_anything(self) -> None:
        good = "deadbeef"
        refusals = {
            "no baseline": dict(baseline=None),
            "an empty baseline": dict(baseline=""),
            "a baseline over the limit": dict(baseline="a" * (STEP_BASELINE_CHARS + 1)),
            "a baseline of two lines": dict(baseline="abcd\nef01"),
            "a baseline with a newline": dict(baseline="abcd\n"),
            "a baseline that is not hex": dict(baseline="abcG"),
            "a baseline with a command": dict(baseline="abcd;true"),
            "another commit checked out": dict(baseline=good, head="b" * 40),
            "another architecture": dict(baseline=good, machine=("Linux", "aarch64")),
            "another system": dict(baseline=good, machine=("Darwin", "x86_64")),
            "no image": dict(baseline=good, without=("IMAGE_DIGEST",)),
            "no run": dict(baseline=good, without=("GITHUB_RUN_ID",)),
            "no attempt": dict(baseline=good, without=("GITHUB_RUN_ATTEMPT",)),
            "no commit": dict(baseline=good, without=("GITHUB_SHA",)),
            "no place to work": dict(baseline=good, without=("RUNNER_TEMP",)),
        }
        for label, arguments in refusals.items():
            with self.subTest(case=label):
                baseline = arguments.pop("baseline")
                proc, log, info = self._run_last_wave(baseline, **arguments)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(log, [])
                self.assertEqual(info, {})
                if baseline:
                    self.assertNotIn(baseline, proc.stdout + proc.stderr)

        # Nor without knowing where its step started and how long that step is
        # counted, nor when asked for anything but the check.
        no_start = "last-wave check: the start of its step is not known\n"
        no_forward = "last-wave check: the forward deadline of its step is not known\n"
        no_time = "last-wave check: its step left it no time\n"
        usage = f"usage: {LAST_WAVE_SCRIPT} mark | check\n"
        said = {
            "no mark": (dict(mark=None), 1, no_start),
            "an empty mark": (dict(mark=""), 1, no_start),
            # The mark of an earlier version of this script, with what the
            # job's gates had spent: the check reads no such number.
            "a mark of two numbers": (dict(mark="1000 0"), 1, no_start),
            "a mark with a sign": (dict(mark="-1000"), 1, no_start),
            "a mark with a space before it": (dict(mark=" 1000"), 1, no_start),
            "a mark with a space after it": (dict(mark="1000 "), 1, no_start),
            "a mark with a newline": (dict(mark="1000\n"), 1, no_start),
            "a mark with a command": (dict(mark="1000;true"), 1, no_start),
            "a mark that is too long": (dict(mark="1" * 13), 1, no_start),
            "no forward deadline": (dict(forward=None), 1, no_forward),
            "an empty forward deadline": (dict(forward=""), 1, no_forward),
            "a forward deadline that is no number": (dict(forward="55m"), 1, no_forward),
            "a forward deadline with a sign": (dict(forward="-3300"), 1, no_forward),
            "a forward deadline that is too long": (dict(forward="1" * 7), 1, no_forward),
            "no time left": (dict(now=1000 + 3300 + 240 - 30), 1, no_time),
            "long after its time": (dict(now=1000 + 86400), 1, no_time),
            "no mode": (dict(mode=()), 2, usage),
            "another mode": (dict(mode=("run",)), 2, usage),
            # Neither mode takes anything after it: the check is told no
            # regions, since it reads nothing of theirs.
            "a check told regions": (dict(mode=("check", "europe-west4", "us-east4")), 2, usage),
            "a check told something": (dict(mode=("check", "")), 2, usage),
            "a mark with something after it": (dict(mode=("mark", "us-east4")), 2, usage),
        }
        for label, (arguments, code, stderr) in said.items():
            with self.subTest(case=label):
                proc, log, info = self._run_last_wave(good, **arguments)
                self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (code, "", stderr))
                self.assertEqual((log, info), ([], {}))

    def test_last_wave_script_retries_its_fetches_within_bounds(self) -> None:
        def names(log):
            return [entry["name"] for entry in log if entry["name"] not in ("timeout", "sleep")]

        def waits(log):
            return [entry["argv"][0] for entry in log if entry["name"] in ("timeout", "sleep")]

        # A download that fails, then one whose bytes are not the pinned ones,
        # then the right one: the third is installed.
        proc, log, info = self._run_last_wave(
            "deadbeef", downloads=("fail", "ok", "ok"), checksums=("bad", "ok")
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(names(log), ["curl", "curl", "sha256sum", "curl", "sha256sum", "python3"])
        self.assertEqual(
            waits(log), ["25s", "2", "25s", "10s", "2", "25s", "10s", "90s", "320s"]
        )
        self.assertEqual(info["cosign_bytes"], "cosign stand-in 2")

        # Three tries and no more. Nothing unchecked is left to run, and the
        # checker never starts. A wait comes before another try, so none
        # follows the last one.
        for label, plan, each_try in (
            ("never fetched", dict(downloads=("fail",) * 4), ["25s"]),
            (
                "never the pinned bytes",
                dict(downloads=("ok",) * 4, checksums=("bad",) * 4),
                ["25s", "10s"],
            ),
        ):
            with self.subTest(case=label):
                proc, log, info = self._run_last_wave("deadbeef", **plan)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(names(log).count("curl"), 3)
                self.assertNotIn("python3", names(log))
                self.assertEqual(info, {})
                # The script ends there, by its own word. Nothing after the
                # third try runs, not even to fail.
                self.assertEqual(waits(log), each_try + ["2"] + each_try + ["2"] + each_try)
                self.assertEqual(
                    proc.stderr, "last-wave check: no cosign with the pinned checksum\n"
                )

        # The runtime gets a second try, in a directory of its own.
        proc, log, info = self._run_last_wave("deadbeef", runtimes=("fail", "ok"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(names(log), ["curl", "sha256sum", "python3", "python3"])
        self.assertEqual(waits(log), ["25s", "10s", "90s", "2", "90s", "320s"])
        self.assertEqual(info["runtime"], "<temp>/last-wave-continuity/proof-verifier-2")
        self.assertEqual(
            [entry["argv"][-1] for entry in log if entry["name"] == "python3"],
            ["<temp>/last-wave-continuity/proof-verifier-1", "<temp>/last-wave-continuity/proof-verifier-2"],
        )

        # Two tries and no more. A runtime that was not prepared whole is not
        # used: the checker is never started.
        proc, log, info = self._run_last_wave("deadbeef", runtimes=("fail",) * 3)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(names(log).count("python3"), 2)
        self.assertEqual(info, {})
        self.assertEqual(waits(log), ["25s", "10s", "90s", "2", "90s"])
        self.assertEqual(
            proc.stderr, "last-wave check: the verifier's runtime could not be prepared\n"
        )

    def test_last_wave_script_fails_when_the_check_refuses(self) -> None:
        for code in (1, 2, 137):
            with self.subTest(exit_code=code):
                proc, _, info = self._run_last_wave("deadbeef", exit_code=code)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(info["stdin"], "deadbeef\n")
                self.assertNotIn("deadbeef", proc.stdout + proc.stderr)
                self.assertEqual(proc.stderr, "last-wave check: did not pass\n")
                # What a refusal costs is the step's to say, not the script's.
                self.assertNotIn("::", proc.stdout + proc.stderr)

    def test_last_wave_script_ends_where_the_count_of_its_step_ends(self) -> None:
        def limits(log):
            return [entry["argv"][0] for entry in log if entry["name"] == "timeout"]

        # A step that started at 1000 with a forward deadline of 3300 seconds
        # is counted until 1000 + 3300 + 240 (tools/test_gate_hold.py). The
        # script keeps thirty seconds of that for its own lines.
        end = 1000 + 3300 + 240 - 30
        whole = ["25s", "10s", "90s", "320s"]
        passing = {
            "a wave that was done early": (dict(now=end - 2000), whole),
            # However early: ten minutes and no more. After 300 seconds of
            # them the checker gets the other 300, not its own 320.
            "ten minutes at most": (
                dict(now=end - 2000, costs={"curl": 150, "python3": 150}),
                ["25s", "10s", "90s", "300s"],
            ),
            "exactly ten minutes left": (
                dict(now=end - 600, costs={"curl": 150, "python3": 150}),
                ["25s", "10s", "90s", "300s"],
            ),
            "a hundred seconds left": (dict(now=end - 100), ["25s", "10s", "90s", "100s"]),
            "each part gets what is left when it starts": (
                dict(now=end - 100, costs={"curl": 20, "python3": 30}),
                ["25s", "10s", "80s", "50s"],
            ),
            "one second left": (dict(now=end - 1), ["1s", "1s", "1s", "1s"]),
            # Whatever the job's hold records say, and however they say it:
            # the check reads none of them, nor the hold budget.
            "a wave that held, with its records": (
                dict(now=end - 100, held={"held-europe-west4": "200\n100\n", "holding-us-east4": f"{end - 170}\n"}),
                ["25s", "10s", "90s", "100s"],
            ),
            "records that cannot be read": (
                dict(
                    now=end - 100,
                    held={"held-europe-west4": "1200\n18446744073709551000\n", "holding-us-east4": "176"},
                ),
                ["25s", "10s", "90s", "100s"],
            ),
            "records that say all of the budget is spent": (
                dict(now=end - 100, held={"held-us-central1": "999999999\n"}, budget="0"),
                ["25s", "10s", "90s", "100s"],
            ),
        }
        for label, (arguments, expected) in passing.items():
            with self.subTest(case=label):
                proc, log, info = self._run_last_wave("deadbeef", **arguments)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(limits(log), expected)
                self.assertEqual(info["stdin"], "deadbeef\n")

        # What the step's regions held gives the check no time: a step that
        # ran past its forward deadline into its hold time leaves it less, or
        # none, whatever the records say.
        refused = {
            "a wave that held past its forward deadline": dict(
                now=end + 250, held={"held-europe-west4": "200\n100\n"}
            ),
            "a wave holding now, past its forward deadline": dict(
                now=end + 20, held={"holding-us-east4": f"{end + 20 - 70}\n"}
            ),
            "at its end, with all of the budget unspent": dict(now=end, budget="1200"),
        }
        for label, arguments in refused.items():
            with self.subTest(case=label):
                proc, log, info = self._run_last_wave("deadbeef", **arguments)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual((log, info), ([], {}))
                self.assertEqual(proc.stderr, "last-wave check: its step left it no time\n")

        # Time that runs out on the way ends the script where it stands. No
        # part is started without a second to run in, nothing is waited for,
        # and the reason is the time, whichever part was next.
        def names(log):
            return [entry["name"] for entry in log]

        ends = {
            "during the download": (dict(costs={"curl": 10}), ["timeout", "curl"]),
            "during the runtime": (
                dict(costs={"python3": 10}),
                ["timeout", "curl", "timeout", "sha256sum", "timeout", "python3"],
            ),
            "during a failed download": (
                dict(costs={"curl": 10}, downloads=("fail", "ok")),
                ["timeout", "curl"],
            ),
            "during a failed runtime": (
                dict(costs={"python3": 10}, runtimes=("fail", "ok")),
                ["timeout", "curl", "timeout", "sha256sum", "timeout", "python3"],
            ),
        }
        for label, (arguments, expected) in ends.items():
            with self.subTest(case=label):
                proc, log, info = self._run_last_wave("deadbeef", now=end - 10, **arguments)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(names(log), expected)
                self.assertEqual(info, {})
                self.assertEqual(proc.stderr, "last-wave check: its step left it no time\n")

        # The wait before another try is cut to what is left as well, and a
        # try with no second to run in is not started.
        def waits(log):
            return [entry["argv"][0] for entry in log if entry["name"] in ("timeout", "sleep")]

        cut = {
            "a failed download with one second left": (
                dict(now=end - 1, downloads=("fail", "ok")),
                ["timeout", "curl", "sleep"],
                ["1s", "1"],
            ),
            "a failed runtime with one second left": (
                dict(now=end - 1, runtimes=("fail", "ok")),
                ["timeout", "curl", "timeout", "sha256sum", "timeout", "python3", "sleep"],
                ["1s", "1s", "1s", "1"],
            ),
            "one second after a failed download": (
                dict(now=end - 11, costs={"curl": 10}, downloads=("fail", "ok")),
                ["timeout", "curl", "sleep"],
                ["11s", "1"],
            ),
            "two seconds after a failed download": (
                dict(now=end - 12, costs={"curl": 10}, downloads=("fail", "ok")),
                ["timeout", "curl", "sleep"],
                ["12s", "2"],
            ),
            "three seconds after a failed download": (
                dict(now=end - 13, costs={"curl": 10}, downloads=("fail", "ok")),
                ["timeout", "curl", "sleep", "timeout", "curl"],
                ["13s", "2", "1s"],
            ),
            "one second after a download of other bytes": (
                dict(now=end - 11, costs={"sha256sum": 10}, checksums=("bad", "ok")),
                ["timeout", "curl", "timeout", "sha256sum", "sleep"],
                ["11s", "10s", "1"],
            ),
            "one second after a failed runtime": (
                dict(now=end - 11, costs={"python3": 10}, runtimes=("fail", "ok")),
                ["timeout", "curl", "timeout", "sha256sum", "timeout", "python3", "sleep"],
                ["11s", "10s", "11s", "1"],
            ),
        }
        for label, (arguments, called, waited) in cut.items():
            with self.subTest(case=label):
                proc, log, info = self._run_last_wave("deadbeef", **arguments)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual((names(log), waits(log)), (called, waited))
                self.assertEqual(info, {})
                self.assertEqual(proc.stderr, "last-wave check: its step left it no time\n")

        # The numbers are the ones the job's worst case is counted with.
        text = LAST_WAVE_SCRIPT.read_text(encoding="utf-8")
        constants = dict(re.findall(r"(?m)^([A-Z]+_SECONDS)=([0-9]+)$", text))
        self.assertEqual(
            constants, {"TAIL_SECONDS": "240", "MARGIN_SECONDS": "30", "MAX_SECONDS": "600"}
        )
        # One place starts a program under a limit, and every program that
        # reaches out or waits is started there.
        self.assertEqual(re.findall(r"(?m)^\s*timeout\b.*$", text), ['  timeout -s 9 "${limit}s" "$@"'])
        # And one place waits.
        self.assertEqual(re.findall(r"(?m)^.*\bsleep\b.*$", text), ['  sleep "$seconds"'])
        for program in ("curl", "sha256sum", "python3", "env"):
            starts = re.findall(rf"(?m)^.*\b{program} -.*$|^.*\b{program} tools/.*$", text)
            self.assertEqual(len(starts), 1, program)
            self.assertRegex(starts[0], rf"\bbounded [0-9]+ {program}\b", program)

    def test_last_wave_script_marks_where_its_step_starts(self) -> None:
        nothing_else = dict(
            baseline=None,
            mark=None,
            forward=None,
            without=("RUNNER_TEMP", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "IMAGE_DIGEST"),
        )
        # The mark is the time and nothing else, whatever the job's hold
        # records say, and whether there are any.
        marks = {
            "nothing held": (dict(now=12345), "12345\n"),
            "finished holds and an open one": (
                dict(now=12345, held={"held-europe-west4": "7\n30\n", "holding-us-east4": "12340\n"}),
                "12345\n",
            ),
            "no bookkeeping": (dict(now=5, without=nothing_else["without"] + ("TR_CP_HOLD_STATE_DIR",)), "5\n"),
            "records that cannot be read": (
                dict(now=12345, held={"held-us-central1": "1200", "holding-us-central1": "176\n"}),
                "12345\n",
            ),
        }
        for label, (arguments, expected) in marks.items():
            with self.subTest(case=label):
                proc, log, info = self._run_last_wave(mode=("mark",), **{**nothing_else, **arguments})
                self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, expected, ""))
                self.assertEqual((log, info), ([], {}))
                # What it prints is what the check takes.
                proc, log, info = self._run_last_wave(
                    "deadbeef", mark=expected[:-1], now=int(expected[:-1]) + 60
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
        # A clock that cannot be read gives a mark the check does not take.
        proc, log, info = self._run_last_wave(mode=("mark",), **{**nothing_else, "now": "soon"})
        self.assertEqual((proc.returncode, proc.stdout, log), (0, "soon\n", []))
        proc, log, info = self._run_last_wave("deadbeef", mark=proc.stdout[:-1])
        self.assertEqual((proc.returncode, proc.stderr), (1, "last-wave check: the start of its step is not known\n"))
        self.assertEqual((log, info), ([], {}))
        proc, log, info = self._run_last_wave(mode=("mark", "again"), **nothing_else)
        self.assertEqual((proc.returncode, proc.stdout, log), (2, "", []))

    def test_last_wave_check_runs_after_the_wave_before_it_and_before_the_last_regions_step(self) -> None:
        rollout = self.jobs["rollout"]
        names = [s.get("name") for s in rollout["steps"]]
        _, wave_name, last = release.ROLLOUT_STEPS
        wave = _step_by_name(rollout, wave_name)
        # The last wave is the one the tool calls so: one region, rolled by
        # the last of the rollout's steps. The step before it rolls the others.
        self.assertEqual(continuity.LAST_WAVE_REGIONS, frozenset(gate.ACTIONS[last]))
        (region,) = continuity.LAST_WAVE_REGIONS
        self.assertNotIn(region, gate.ACTIONS[wave_name])

        def commands_of(step):
            return [
                line.strip()
                for line in step["run"].splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]

        commands = commands_of(wave)
        self.assertEqual(
            commands[:4],
            [
                'baseline="${BASELINE}"',
                "unset BASELINE",
                'last_wave_mark="$(bash tools/last-wave-continuity.sh mark)" || last_wave_mark=""',
                "bash tools/roll-secondary-wave.sh \\",
            ],
        )
        # The wave is given the regions of its step in the table of the
        # release's actions.
        rolled = tuple(
            commands[at + 1].removesuffix(" \\") for at, line in enumerate(commands) if line == "-- \\"
        )
        self.assertEqual(rolled, gate.ACTIONS[wave_name])
        # In its first release the check reports: a refusal is a warning and
        # the release goes on. The change after that one ends the step instead.
        self.assertEqual(
            commands[-1],
            'BASELINE="${baseline}" LAST_WAVE_MARK="${last_wave_mark}" '
            "bash tools/last-wave-continuity.sh check || echo "
            '"::warning::The check before the last wave did not pass. It does not block yet."',
        )
        # Between the mark and the check is one command, the wave: every line
        # of it continues but its last, and it is the only thing that rolls.
        self.assertTrue(all(line.endswith(" \\") for line in commands[3:-2]))
        self.assertEqual(commands[-2], '"${US_EAST4_PREV_DRAIN_ORIGIN}"')
        self.assertEqual(sum("last-wave-continuity.sh" in line for line in commands), 2)
        self.assertEqual(sum("BASELINE" in line for line in commands), 3)
        self.assertNotIn(region, wave["run"])
        # The step runs under the default shell, which ends it at the first
        # command that fails: a wave that failed is not followed by the check.
        self.assertNotIn("shell", wave)
        self.assertNotIn("shell", (rollout.get("defaults") or {}).get("run") or {})
        self.assertNotIn("set +e", wave["run"])
        self.assertNotIn("continue-on-error", wave)
        self.assertNotIn("if", wave)
        self.assertEqual(wave["env"]["BASELINE"], "${{ needs.continuity-before.outputs.baseline }}")
        self.assertEqual(
            wave["env"]["IMAGE_DIGEST"], "${{ needs.build-and-release.outputs.image_digest }}"
        )
        # What the script counts with is this step's.
        self.assertEqual(wave["env"]["TR_SECONDARY_WORKER_TIMEOUT"], "3300")
        self.assertIn("continuity-before", _need_list(rollout))
        self.assertIn("needs.continuity-before.result == 'success'", rollout["if"])
        # The job checks out the release's commit: the script and the checker
        # it starts are that commit's.
        checkout = rollout["steps"][0]
        self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")

        # Between the check and the last region's step, the job only renews
        # the other cloud's credentials: they are as new for that step as
        # they were without the check.
        at = names.index(wave_name)
        self.assertEqual(names[at + 2], last)
        renewal = rollout["steps"][at + 1]
        self.assertIn("/.github/actions/aws-credentials@", renewal["uses"])
        self.assertNotIn("run", renewal)
        # The last region's step holds no baseline and starts no check. Its
        # forward deadline runs from its own start.
        west = _step_by_name(rollout, last)
        self.assertNotIn("BASELINE", west["env"])
        self.assertNotIn("last-wave", west["run"])
        self.assertEqual(
            commands_of(west)[:4],
            [
                'TR_SECONDARY_DEADLINE="$(( $(date +%s) + TR_US_WEST_FORWARD_SECONDS ))"',
                "export TR_SECONDARY_DEADLINE",
                "bash tools/roll-secondary-region.sh \\",
                region + " \\",
            ],
        )

        # Nothing else in the release starts the script or is handed the
        # baseline, but the exit check.
        holders, callers = [], []
        for job_name, job in self.jobs.items():
            for other in job.get("steps", []):
                if "BASELINE" in (other.get("env") or {}):
                    holders.append((job_name, other.get("name")))
                if "last-wave-continuity.sh" in str(other.get("run", "")):
                    callers.append((job_name, other.get("name")))
            self.assertNotIn("BASELINE", job.get("env") or {})
        self.assertEqual(callers, [("rollout", wave_name)])
        self.assertEqual(
            holders,
            [("rollout", wave_name), ("continuity-after", "Verify release continuity after rollout")],
        )
        # No step after the last region's replaces anything of another region.
        for later in rollout["steps"][names.index(last) + 1:]:
            body = str(later.get("run", ""))
            self.assertNotIn("roll-secondary-region.sh", body)
            self.assertNotIn("roll-secondary-wave.sh", body)
            self.assertNotIn("rolling-action", body)
            self.assertNotIn("set-instance-template", body)


    def test_push_paths_and_ci_rehearsal_wiring(self) -> None:
        paths = self.on["push"]["paths"]
        for expected in (
            "tools/release_continuity.py",
            "tools/last-wave-continuity.sh",
            "tools/deployment_interlock.py",
            "tools/release_possession.py",
            "tools/release_custody.py",
            "tools/sealing_key_check.py",
            "tools/verify-attestation.py.lock",
            "tools/test_release_continuity.py",
            "tools/test_deployment_interlock.py",
            "tools/test_continuity_workflow.py",
        ):
            self.assertIn(expected, paths)
        self.assertFalse(any(path.startswith("trust-page") for path in paths))

        steps = self.ci["jobs"]["trust-page-validation"]["steps"]
        rehearsal = next(s for s in steps if s.get("name") == "Rehearse replacement decisions offline")
        for line in (
            "python3 -m unittest tools.test_replacement_proof",
            "python3 -m unittest tools.test_replacement_metadata tools.test_replacement_final",
            "python3 -m unittest tools.test_replacement_journal",
            "python3 -m unittest tools.test_replacement_admission",
            "python3 -m unittest tools.test_replacement_action",
            "python3 -m unittest tools.test_deployment_interlock tools.test_release_continuity tools.test_continuity_workflow",
        ):
            self.assertIn(line, rehearsal["run"])

    def test_replacement_hold_and_authority_paths_and_ci_coverage(self) -> None:
        paths = self.on["push"]["paths"]
        for expected in (
            "tools/replacement_action.py",
            "tools/replacement_admission.py",
            "tools/replacement_drain.py",
            "tools/replacement_final.py",
            "tools/replacement_journal.py",
            "tools/replacement_metadata.py",
            "tools/replacement_proof.py",
            "tools/replacement_hold.py",
            "tools/replacement_authority.py",
            "tools/replacement_issuer.py",
            "tools/replacement_dispatch.py",
            "tools/replacement_host.py",
            "tools/test_replacement_hold.py",
            "tools/test_replacement_authority.py",
            "tools/test_replacement_issuer.py",
            "tools/test_replacement_reconciliation.py",
            "tools/test_replacement_dispatch.py",
            "tools/test_replacement_host.py",
            "tools/test_replacement_host_boundary.py",
        ):
            self.assertIn(expected, paths)
        self.assertFalse(
            any(("*" in path or "?" in path) and "replacement_" in path for path in paths)
        )

        steps = self.ci["jobs"]["trust-page-validation"]["steps"]
        rehearsal = next(s for s in steps if s.get("name") == "Rehearse replacement decisions offline")
        run_lines = [line.strip() for line in rehearsal["run"].splitlines() if line.strip()]
        self.assertIn(
            "python3 -m unittest tools.test_replacement_hold tools.test_replacement_authority",
            run_lines,
        )
        self.assertIn(
            "python3 -m unittest tools.test_replacement_issuer",
            run_lines,
        )
        self.assertEqual(
            run_lines.count(
                "python3 -m unittest tools.test_replacement_reconciliation tools.test_replacement_dispatch"
            ),
            1,
        )
        self.assertEqual(
            run_lines.count(
                "python3 -m unittest tools.test_replacement_host tools.test_replacement_host_boundary"
            ),
            1,
        )

    def test_stripping_core_continuity_steps_or_gates_breaks_contract(self) -> None:
        def mutate_jobs(mutator):
            mutated = copy.deepcopy(self.jobs)
            mutator(mutated)
            return mutated

        ordering_mutations = (
            ("strip_before_job", lambda j: j.pop("continuity-before")),
            ("strip_after_job", lambda j: j.pop("continuity-after")),
            ("drop_before_from_rollout", lambda j: j["rollout"]["needs"].remove("continuity-before")),
            ("drop_after_from_finalize", lambda j: j["finalize-trust-artifacts"]["needs"].remove("continuity-after")),
            ("drop_before_from_release", lambda j: j["finalize-cloud"]["needs"].remove("continuity-before")),
            ("drop_after_from_release", lambda j: j["finalize-cloud"]["needs"].remove("continuity-after")),
            ("advisory_before", lambda j: j["continuity-before"].__setitem__("continue-on-error", True)),
            ("advisory_after", lambda j: j["continuity-after"].__setitem__("continue-on-error", True)),
        )
        for label, mutator in ordering_mutations:
            with self.subTest(mutation=label), patch.object(self, "jobs", mutate_jobs(mutator)):
                with self.assertRaises(AssertionError):
                    self.test_parser_boundaries_and_mandatory_job_ordering()

        def drop_step(job: dict, needle: str) -> None:
            job["steps"] = [s for s in job["steps"] if needle not in (s.get("name", "") + "\n" + s.get("run", ""))]

        def replace_in_step(job: dict, name: str, old: str, new: str) -> None:
            step = _step_by_name(job, name)
            self.assertIn(old, step["run"])
            step["run"] = step["run"].replace(old, new, 1)

        step_mutations = (
            ("strip_before_runtime", lambda j: drop_step(j["continuity-before"], "Prepare continuity verifier runtime")),
            ("strip_after_runtime", lambda j: drop_step(j["continuity-after"], "Prepare continuity verifier runtime")),
            ("strip_before_asserts", lambda j: drop_step(j["continuity-before"], "tools/cloud-rollout.py assert --cloud gcp")),
            ("strip_after_asserts", lambda j: drop_step(j["continuity-after"], "tools/cloud-rollout.py assert --cloud gcp")),
            ("strip_before_proof", lambda j: drop_step(j["continuity-before"], "Verify release continuity before rollout")),
            ("strip_after_proof", lambda j: drop_step(j["continuity-after"], "Verify release continuity after rollout")),
            (
                "fallback_before_runtime",
                lambda j: replace_in_step(
                    j["continuity-before"],
                    "Prepare continuity verifier runtime",
                    'prepare-runtime "${RUNNER_TEMP}/proof-verifier"',
                    'prepare-runtime "${RUNNER_TEMP}/proof-verifier" || true',
                ),
            ),
            (
                "no_note_file_before_proof",
                lambda j: replace_in_step(
                    j["continuity-before"],
                    "Verify release continuity before rollout",
                    ' "$@" > "$baseline_file"',
                    ' > "$baseline_file"',
                ),
            ),
            ("strip_note_step", lambda j: drop_step(j["continuity-before"], NOTE_STEP)),
            (
                "system_python_before_proof",
                lambda j: replace_in_step(
                    j["continuity-before"],
                    "Verify release continuity before rollout",
                    '"${RUNNER_TEMP}/proof-verifier/bin/python"',
                    "python3",
                ),
            ),
            (
                "system_python_after_proof",
                lambda j: replace_in_step(
                    j["continuity-after"],
                    "Verify release continuity after rollout",
                    '"${RUNNER_TEMP}/proof-verifier/bin/python"',
                    "python3",
                ),
            ),
        )
        for label, mutator in step_mutations:
            with self.subTest(mutation=label), patch.object(self, "jobs", mutate_jobs(mutator)):
                with self.assertRaises(AssertionError):
                    self.test_runtime_prep_reservation_checks_and_exact_cli_binding()


if __name__ == "__main__":
    unittest.main()
