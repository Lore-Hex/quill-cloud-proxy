#!/usr/bin/env python3
"""Workflow, publisher, and untouched-file invariants for the GCP custody list.

Does not read origin/main or any Git metadata of the repository that holds the
code, so it passes identically in a detached copy without a .git directory and
after merge to main.

Run: python3 tools/test_custody_list_workflows.py
"""

from __future__ import annotations

import hashlib
from collections import Counter
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
TOOLS = ROOT / "tools"

# Release observations have an exact line allowance below; other files remain unchanged.
UNTOUCHED_FILES = (
    ".github/workflows/publish-trust-gcp.yml",
    ".github/workflows/verify-trust-freshness.yml",
    "tools/wait-stage-d-policy.sh",
    "tools/check-trust-signatures.py",
    "tools/check-trust-copies.py",
)

# Every custody, possession, sealing or proof mention in the release must be
# one reviewed line, including comments, trigger paths, step names and warning
# text. Exact counts also reject a duplicated allowance.
RELEASE_KEYWORDS = ("custody", "possession", "sealing", "proof")
RELEASE_CUSTODY_LINES = (
    '- "tools/sealing_key_check.py"',
    '- "tools/release_custody.py"',
    '- "tools/release_possession.py"',
    '- "tools/replacement_proof.py"',
    '- "tools/test_release_custody.py"',
    '- name: Test release custody observations (offline)',
    'python3 -m unittest tools.test_release_custody',
    '# Eleven more minutes cover custody setup, reporting and evidence upload.',
    'CUSTODY_LIST_BLOCKING: "false"',
    '# Check custody before taking the reservation. The shared deploy',
    '- name: Install custody list verifier before rollout',
    "continue-on-error: ${{ env.CUSTODY_LIST_BLOCKING != 'true' }}",
    '- name: Retry custody list verifier before rollout',
    '- name: Report custody and wait for both custody lists before rollout',
    "continue-on-error: ${{ env.CUSTODY_LIST_BLOCKING != 'true' }}",
    'if timeout -s 9 310s python3 tools/release_custody.py wait \\',
    '--incoming "$INCOMING_DIGEST" --blocking "$CUSTODY_LIST_BLOCKING" \\',
    "echo '::warning::Custody list check did not complete; verified lists naming the incoming image and all attested donors are still required.'",
    '[ "$CUSTODY_LIST_BLOCKING" != true ]',
    'custody-report:',
    '- name: Install custody list verifier for regional reports',
    '- name: Follow rollout custody boundaries',
    "# Without the proof checker's runtime the boundaries are still",
    'if timeout -s 9 180s python3 tools/release_possession.py prepare-runtime "${{ runner.temp }}/proof-verifier"; then',
    '"${{ runner.temp }}/proof-verifier/bin/python" tools/release_custody.py follow \\',
    '--possession --summary "$GITHUB_STEP_SUMMARY" \\',
    "echo '::warning::Custody boundary reporting did not complete.'",
    "echo '::warning::Proof verifier setup did not complete; custody boundaries are reported without possession gates.'",
    'python3 tools/release_custody.py follow \\',
    "echo '::warning::Custody boundary reporting did not complete.'",
    'custody-final-report:',
    '- name: Install custody list verifier for final report',
    '- name: Report final rollout custody',
    'timeout -s 9 40s python3 tools/release_custody.py final-report \\',
    "echo '::warning::Custody final reporting did not complete.'",
    '# carries a sealing drain and clear those whose replacement is over. A job',
    '# group; tools/test_release_possession.py pins them.',
    'possession-final:',
    'needs: [rollout, custody-report]',
    "if: ${{ always() && github.repository == 'Lore-Hex/quill-cloud-proxy' && needs.custody-report.result != 'skipped' }}",
    "- name: Read the observer's possession evidence",
    'path: ${{ runner.temp }}/possession-evidence',
    '- name: Audit possession gates after the rollout',
    "printf '%s' \"$GH_TOKEN\" | timeout -s 9 50s python3 tools/release_custody.py gate-audit \\",
    '--summary "$GITHUB_STEP_SUMMARY" --prior-evidence-dir "${{ runner.temp }}/possession-evidence" \\',
    "echo '::warning::Possession gate audit did not complete; unaudited results are void.'",
    '- name: Report and clear sealing drains after the rollout and its observer stop',
    'timeout -s 9 110s python3 tools/release_custody.py drain-cleanup \\',
    '--prior-evidence-dir "${{ runner.temp }}/possession-evidence" \\',
    "echo '::warning::Sealing drain cleanup did not complete; inspect gateway sealing drains.'",
    '- name: Save public possession evidence',
    'name: release-evidence-possession-${{ github.run_attempt }}',
    'timeout -s 9 180s python3 tools/release_possession.py prepare-runtime "${RUNNER_TEMP}/proof-verifier"',
    'timeout -s 9 1510s "${RUNNER_TEMP}/proof-verifier/bin/python" -m tools.release_continuity before --run "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --source "$GITHUB_SHA" --incoming "$INCOMING_DIGEST" --policy-sha256 "$POLICY_SHA256" > "$baseline_file"',
    'if ! timeout -s 9 110s "${RUNNER_TEMP}/proof-verifier/bin/python" -B -m tools.release_continuity outside --run "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --source "$GITHUB_SHA" --incoming "$INCOMING_DIGEST"; then',
    'timeout -s 9 180s python3 tools/release_possession.py prepare-runtime "${RUNNER_TEMP}/proof-verifier"',
    r'''printf '%s\n' "$BASELINE" | timeout -s 9 250s "${RUNNER_TEMP}/proof-verifier/bin/python" -m tools.release_continuity after --run "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --source "$GITHUB_SHA" --incoming "$INCOMING_DIGEST"''',
)


def assert_release_custody_policy(case, raw):
    actual = [line.strip() for line in raw.splitlines()
              if any(word in line.lower() for word in RELEASE_KEYWORDS)]
    case.assertEqual(Counter(actual), Counter(RELEASE_CUSTODY_LINES))
    lowered = raw.lower()
    for forbidden in ("custody-list-step.sh", "custody-list-gcp", "custody-accepted.json",
                      "actions/workflows/", "gh workflow run "):
        case.assertNotIn(forbidden, lowered)


DELETED_FILES = (
    ".github/workflows/reissue-custody-list.yml",
    ".github/workflows/prune-custody-list.yml",
    "tools/testdata/custody-accepted.json",
)

SIGNER_IDENTITY = (
    "https://github.com/Lore-Hex/quill-cloud-proxy/"
    ".github/workflows/custody-list-gcp.yml@refs/heads/main"
)
OIDC_ISSUER = "https://token.actions.githubusercontent.com"

CERTIFICATE_PEM = b"""-----BEGIN CERTIFICATE-----
MIIBozCCAUmgAwIBAgIUeaC2wIdrZLC1as9lQoRi1gixThYwCgYIKoZIzj0EAwIw
JjEkMCIGA1UEAwwbY2hlY2stdHJ1c3Qtc2lnbmF0dXJlcyB0ZXN0MCAXDTI2MDky
NzExMjUxMVoYDzIxMjYwOTAzMTEyNTExWjAmMSQwIgYDVQQDDBtjaGVjay10cnVz
dC1zaWduYXR1cmVzIHRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT4qWXg
VybmAlFzzPg2fEt+/R8L+Z4KOr7I7SmAGrB08K8GDzM9K5oLLWtGzRFfTx1ZwyIe
PUguoLA5UN8fyZ32o1MwUTAdBgNVHQ4EFgQUQHbn1kAAIO+HK0P/61YnET6qLQww
HwYDVR0jBBgwFoAUQHbn1kAAIO+HK0P/61YnET6qLQwwDwYDVR0TAQH/BAUwAwEB
/zAKBggqhkjOPQQDAgNIADBFAiA/wn+FfBskIgkGF+aP/0ltO0NK+93ZOczXOcmv
yKYEBgIhANdT2V/lJuuVRe3qR1WPqbqZCX9r0vSLI2nqQm9++i6j
-----END CERTIFICATE-----
"""
CERTIFICATE_DER_B64 = "".join(CERTIFICATE_PEM.decode("ascii").splitlines()[1:-1])


def _load_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class CustodyWorkflowContractTests(unittest.TestCase):
    def test_workflow_triggers_permissions_concurrency_jobs_and_pins(self) -> None:
        wf_path = WORKFLOWS / "custody-list-gcp.yml"
        raw = wf_path.read_text(encoding="utf-8")
        doc = _load_yaml(wf_path)

        self.assertEqual(doc["name"], "Publish custody list (gcp)")
        self.assertNotIn("secrets.", raw)
        self.assertNotIn("sign-blob", raw)

        # Exact triggers: push on stage-d-accepted.json, daily schedule, workflow_dispatch without inputs.
        triggers = doc.get("on", doc.get(True))
        self.assertEqual(set(triggers.keys()), {"push", "schedule", "workflow_dispatch"})
        self.assertEqual(triggers["push"], {"branches": ["main"], "paths": ["trust-page/gcp/stage-d-accepted.json"]})
        self.assertEqual(len(triggers["schedule"]), 1)
        cron_fields = triggers["schedule"][0]["cron"].split()
        self.assertEqual(len(cron_fields), 5)
        self.assertEqual(cron_fields[2:], ["*", "*", "*"])  # once a day
        self.assertRegex(cron_fields[0], r"^[0-5]?[0-9]$")
        self.assertRegex(cron_fields[1], r"^(?:[01]?[0-9]|2[0-3])$")
        self.assertIn(triggers["workflow_dispatch"], ({}, None))

        # Top-level permissions empty; single workflow concurrency group.
        self.assertEqual(doc["permissions"], {})
        self.assertEqual(doc["concurrency"], {"group": "custody-list-gcp", "cancel-in-progress": False})

        jobs = doc["jobs"]
        self.assertEqual(set(jobs.keys()), {"issue", "confirm", "report"})

        # No job defines its own concurrency group.
        for name, job in jobs.items():
            with self.subTest(job=name):
                self.assertNotIn("concurrency", job)
                self.assertIn("timeout-minutes", job)
                cond = str(job.get("if", ""))
                self.assertIn("github.ref == 'refs/heads/main'", cond)
                self.assertIn("github.repository == 'Lore-Hex/quill-cloud-proxy'", cond)

        # Exact per-job permissions and id-token: write on issue only.
        self.assertEqual(jobs["issue"]["permissions"], {"contents": "write", "id-token": "write", "actions": "read"})
        self.assertEqual(jobs["confirm"]["permissions"], {"contents": "read", "actions": "write"})
        self.assertEqual(jobs["report"]["permissions"], {"issues": "write", "contents": "read"})
        for name in ("confirm", "report"):
            self.assertNotIn("id-token", jobs[name]["permissions"])

        # Timeouts, dependencies, outputs and conditions.
        self.assertEqual(jobs["issue"]["timeout-minutes"], 15)
        self.assertEqual(jobs["confirm"]["timeout-minutes"], 51)
        self.assertEqual(jobs["report"]["timeout-minutes"], 5)
        # The runner's limit for `confirm` is the tool's own worst case and the 146 seconds
        # that the design leaves for the job's setup: the two numbers move together.
        spec = importlib.util.spec_from_file_location("write_custody_list_limits", TOOLS / "write-custody-list.py")
        assert spec is not None and spec.loader is not None
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        worst = (
            tool.CONFIRM_PHASE1_SECONDS
            + tool.CONFIRM_DISPATCH_MAX_SECONDS
            + tool.STOP_OVERHEAD_SECONDS
            + tool.CONFIRM_PHASE2_SECONDS
        )
        self.assertEqual(jobs["confirm"]["timeout-minutes"] * 60 - worst, 146.0)
        self.assertEqual(set(jobs["issue"]["outputs"].keys()), {"list_sha256", "degraded", "unhealthy"})
        self.assertEqual(jobs["confirm"]["needs"], "issue")
        self.assertEqual(jobs["report"]["needs"], ["issue", "confirm"])
        report_if = str(jobs["report"]["if"])
        for token in (
            "always()",
            "needs.issue.result != 'success'",
            "needs.confirm.result != 'success'",
            "needs.issue.outputs.degraded == 'true'",
            "needs.issue.outputs.unhealthy == 'true'",
        ):
            self.assertIn(token, report_if)

        # issue checks out with full history (fetch-depth: 0).
        checkout_steps = [s for s in jobs["issue"]["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")]
        self.assertEqual(len(checkout_steps), 1)
        self.assertEqual(checkout_steps[0].get("with", {}).get("fetch-depth"), 0)

        # issue and confirm both use the install-pause-install cosign pattern.
        for name in ("issue", "confirm"):
            steps = jobs[name]["steps"]
            install_idx = next(i for i, s in enumerate(steps) if s.get("id") == "cosign-install")
            self.assertIs(steps[install_idx].get("continue-on-error"), True)
            self.assertIn("cosign-install@", str(steps[install_idx].get("uses", "")))
            self.assertEqual(steps[install_idx + 1].get("if"), "steps.cosign-install.outcome == 'failure'")
            self.assertEqual(str(steps[install_idx + 1].get("run", "")).strip(), "sleep 30")
            self.assertEqual(steps[install_idx + 2].get("if"), "steps.cosign-install.outcome == 'failure'")
            self.assertIn("cosign-install@", str(steps[install_idx + 2].get("uses", "")))
            self.assertNotIn("continue-on-error", steps[install_idx + 2])

        # Verify expected script commands in each job.
        issue_runs = "\n".join(str(s.get("run", "")) for s in jobs["issue"]["steps"])
        self.assertIn("bash tools/custody-list-step.sh health", issue_runs)
        self.assertIn("unhealthy=true", issue_runs)
        self.assertIn("bash tools/custody-list-step.sh issue", issue_runs)
        confirm_runs = "\n".join(str(s.get("run", "")) for s in jobs["confirm"]["steps"])
        self.assertIn("bash tools/custody-list-step.sh confirm", confirm_runs)
        report_runs = "\n".join(str(s.get("run", "")) for s in jobs["report"]["steps"])
        self.assertIn("bash tools/custody-list-step.sh report", report_runs)

        # All actions pinned by 40-hex commit SHA.
        for name, job in jobs.items():
            for step in job["steps"]:
                uses = step.get("uses")
                if uses:
                    self.assertRegex(
                        uses,
                        r"^(?:actions/[A-Za-z0-9._-]+|Lore-Hex/quill-cloud-proxy/\.github/actions/[a-z0-9-]+)@[0-9a-f]{40}$",
                        f"unpinned action in {name}: {uses}",
                    )

    def test_sign_blob_occurs_exactly_once_in_the_custody_change_inside_issue(self) -> None:
        checked_files = (
            WORKFLOWS / "custody-list-gcp.yml",
            WORKFLOWS / "publish-trust-page.yml",
            TOOLS / "publish-trust-s3.sh",
            TOOLS / "write-custody-list.py",
            TOOLS / "custody-list-step.sh",
        )
        occurrences: list[tuple[str, int, str]] = []
        for path in checked_files:
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if "sign-blob" in line:
                    occurrences.append((path.relative_to(ROOT).as_posix(), lineno, line.strip()))
        self.assertEqual(len(occurrences), 1, occurrences)
        rel_path, lineno, line = occurrences[0]
        self.assertEqual(rel_path, "tools/custody-list-step.sh")
        self.assertIn('cosign-sign-blob-retry.sh" --new-bundle-format', line)

        # Confirm that line sits inside the issue() function body.
        script_lines = (TOOLS / "custody-list-step.sh").read_text(encoding="utf-8").splitlines()
        issue_start = next(i for i, l in enumerate(script_lines, start=1) if l.startswith("issue()"))
        next_fn = next(
            i for i, l in enumerate(script_lines[issue_start:], start=issue_start + 1)
            if l.startswith("stage()")
        )
        self.assertTrue(issue_start < lineno < next_fn, f"sign-blob at line {lineno} outside issue()")

    def test_script_and_tool_read_only_allowed_custody_env_vars(self) -> None:
        allowed_custody = {"CUSTODY_DEGRADED", "CUSTODY_UNHEALTHY", "CUSTODY_LIST_SHA256"}
        allowed_shell_env = {
            "BASH_SOURCE",
            "RUNNER_TEMP",
            "TMPDIR",
            "GITHUB_OUTPUT",
            "GITHUB_RUN_ID",
            "GITHUB_SERVER_URL",
            "ISSUE_RESULT",
            "CONFIRM_RESULT",
            *allowed_custody,
        }

        script_text = (TOOLS / "custody-list-step.sh").read_text(encoding="utf-8")
        tool_text = (TOOLS / "write-custody-list.py").read_text(encoding="utf-8")

        # 1. Exact CUSTODY_* names across both files.
        script_custody = set(re.findall(r"\bCUSTODY_[A-Z0-9_]*\b", script_text))
        tool_custody = set(re.findall(r"\bCUSTODY_[A-Z0-9_]*\b", tool_text))
        self.assertEqual(script_custody, allowed_custody)
        self.assertEqual(tool_custody, set())

        # 2. The Python tool reads nothing from the environment.
        self.assertIsNone(re.search(r"\bos\.(?:environ|getenv)\b", tool_text))

        # 3. Every CUSTODY_* reference in custody-list-step.sh sits inside report().
        lines = script_text.splitlines()
        report_start = next(i for i, l in enumerate(lines, start=1) if l.startswith("report()"))
        report_end = next(
            i for i, l in enumerate(lines[report_start:], start=report_start + 1)
            if l.startswith("main()")
        )
        for lineno, line in enumerate(lines, start=1):
            if re.search(r"\bCUSTODY_[A-Z0-9_]*\b", line):
                self.assertTrue(
                    report_start < lineno < report_end,
                    f"CUSTODY_* reference at line {lineno} outside report(): {line.strip()}",
                )

        # 4. Every uppercase shell variable read without being assigned in the script
        #    must belong to the fixed runner/report allowlist.
        assigned = set(re.findall(r"(?m)^[ \t]*(?:local\s+)?([A-Z][A-Z0-9_]*)=", script_text))
        referenced = set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)\b|\$([A-Z][A-Z0-9_]*)\b", script_text))
        read_names = {a or b for a, b in referenced} - assigned
        self.assertLessEqual(read_names, allowed_shell_env, f"unexpected env vars read: {sorted(read_names - allowed_shell_env)}")

    def test_ci_workflow_runs_custody_tests_in_dedicated_10m_step(self) -> None:
        ci_doc = _load_yaml(WORKFLOWS / "ci.yml")
        custody_files = (
            "tools/test_custody_list.py",
            "tools/test_custody_list_step.py",
            "tools/test_custody_list_workflows.py",
        )
        # The one test of them that copies the repository's own trust page also
        # runs, by name, among the checks of the published record.
        of_the_record = (
            "python3 tools/test_custody_list_step.py StageTests."
            "test_real_mandatory_checks_plus_stage_never_publish_lone_main_custody_file"
        )
        matching_steps: list[dict] = []
        for job in ci_doc["jobs"].values():
            for step in job.get("steps", []):
                lines = [line.strip() for line in str(step.get("run", "")).splitlines()]
                if step.get("name") == "Check the published record":
                    self.assertEqual(lines.count(of_the_record), 1)
                    lines.remove(of_the_record)
                if any(f in line for f in custody_files for line in lines):
                    matching_steps.append(step)
        self.assertEqual(len(matching_steps), 1, f"expected one dedicated custody test step in ci.yml, found {len(matching_steps)}")
        step = matching_steps[0]
        self.assertEqual(step.get("timeout-minutes"), 10)
        lines = [line.strip() for line in str(step.get("run", "")).splitlines() if line.strip()]
        self.assertEqual(
            lines,
            [f"python3 {f}" for f in custody_files] + ["python3 -m unittest tools.test_release_custody tools.test_release_possession"],
        )

    def test_no_workflow_sets_unexpected_custody_env_var(self) -> None:
        allowed_custody = {"CUSTODY_DEGRADED", "CUSTODY_UNHEALTHY", "CUSTODY_LIST_SHA256"}

        def collect_env_custody_keys(node: object, path: str = "") -> list[tuple[str, str]]:
            found: list[tuple[str, str]] = []
            if isinstance(node, dict):
                env = node.get("env")
                if isinstance(env, dict):
                    for key in env:
                        if isinstance(key, str) and key.startswith("CUSTODY_"):
                            found.append((path or "root", key))
                for k, v in node.items():
                    if k != "env":
                        child = f"{path}.{k}" if path else str(k)
                        found.extend(collect_env_custody_keys(v, child))
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    found.extend(collect_env_custody_keys(item, f"{path}[{idx}]"))
            return found

        wf_files = sorted(
            p for p in WORKFLOWS.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml")
        )
        self.assertTrue(wf_files)
        for wf_path in wf_files:
            with self.subTest(workflow=wf_path.name):
                raw = wf_path.read_text(encoding="utf-8")
                raw_vars = set(re.findall(r"\bCUSTODY_[A-Z0-9_]*\b", raw))
                doc = _load_yaml(wf_path)
                env_entries = collect_env_custody_keys(doc)
                if wf_path.name == "deploy-enclave-gcp.yml":
                    self.assertEqual(raw_vars, {"CUSTODY_LIST_BLOCKING"})
                    self.assertEqual(env_entries, [("jobs.admit-cloud", "CUSTODY_LIST_BLOCKING")])
                    self.assertEqual(doc["jobs"]["admit-cloud"]["env"]["CUSTODY_LIST_BLOCKING"], "false")
                elif wf_path.name != "custody-list-gcp.yml":
                    self.assertEqual(raw_vars, set(), f"{wf_path.name} mentions unexpected CUSTODY_* vars: {sorted(raw_vars)}")
                    self.assertEqual(env_entries, [], f"{wf_path.name} sets unexpected CUSTODY_* env vars: {env_entries}")
                else:
                    self.assertEqual(raw_vars, allowed_custody)
                    self.assertEqual({k for _, k in env_entries}, allowed_custody)
                    for loc, key in env_entries:
                        self.assertTrue(
                            loc.startswith("jobs.report."),
                            f"{key} set outside jobs.report ({loc})",
                        )


class PublisherIntegrationTests(unittest.TestCase):
    def test_publish_trust_page_has_mandatory_custody_guard_steps_around_stage(self) -> None:
        wf_path = WORKFLOWS / "publish-trust-page.yml"
        doc = _load_yaml(wf_path)
        triggers = doc.get("on", doc.get(True))
        self.assertNotIn("custody", json.dumps(triggers).lower())

        steps = doc["jobs"]["publish"]["steps"]
        verify_idx = next(i for i, s in enumerate(steps) if s.get("name") == "Verify each bundle signs its document")
        configure_idx = next(i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/configure-pages@"))
        self.assertEqual(configure_idx, verify_idx + 4, "expected pre-clear, stage, and post-verify steps between verify and configure-pages")

        pre_step = steps[verify_idx + 1]
        stage_step = steps[verify_idx + 2]
        post_step = steps[verify_idx + 3]

        self.assertNotIn("continue-on-error", pre_step)
        self.assertNotIn("continue-on-error", post_step)
        self.assertIs(stage_step["continue-on-error"], True)
        self.assertEqual(stage_step["timeout-minutes"], 2)
        self.assertEqual(stage_step["name"], "Stage the custody list")
        self.assertEqual(
            stage_step["run"].strip(),
            "bash tools/custody-list-step.sh stage trust-page https://trust.trustedrouter.com",
        )

        # The two mandatory steps call nothing but rm, test/[ and shell builtins.
        allowed_cmds = {"set", "rm", "test", "[", "if", "then", "fi", "else", "elif", "for", "in", "do", "done", "!", "{", "}"}
        for label, step in (("pre", pre_step), ("post", post_step)):
            run_script = str(step.get("run", ""))
            self.assertTrue(run_script.strip(), f"{label} step has empty run script")
            self.assertNotIn("custody-list-step", run_script)
            # Split into command segments on shell control operators and inspect every command word.
            for raw_line in run_script.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                for seg in re.split(r"(?:&&|\|\||;)", line):
                    tokens = [t for t in seg.strip().split() if t]
                    while tokens and tokens[0] in {"if", "then", "else", "elif", "fi", "!", "{", "}"}:
                        tokens = tokens[1:]
                    if tokens:
                        cmd_word = tokens[0].rstrip(";")
                        self.assertIn(cmd_word, allowed_cmds, f"{label} step uses disallowed command {cmd_word!r} in {line!r}")

        # Neither mandatory step uses a pattern, and every path in them is one of
        # three literals: the two custody files and the private staging directory.
        # So nothing a commit puts on main under other names can stand in the way
        # of these steps, however many such names there are.
        literal_paths = {
            "trust-page/gcp/custody-accepted.json",
            "trust-page/gcp/custody-accepted.json.bundle",
            "trust-page/gcp/.custody-stage",
        }
        for label, step in (("pre", pre_step), ("post", post_step)):
            run_script = str(step.get("run", ""))
            for pattern_char in ("*", "?", "["):
                self.assertNotIn(pattern_char, run_script, f"{label} step uses a pattern character {pattern_char!r}")
            paths = {token.rstrip(";") for token in run_script.split() if token.startswith("trust-page")}
            self.assertEqual(paths, literal_paths, f"{label} step names other paths")
            self.assertNotIn("$", run_script, f"{label} step expands a variable")

        # No other step (including live checks) mentions custody.
        for i, step in enumerate(steps):
            if i in (verify_idx + 1, verify_idx + 2, verify_idx + 3):
                continue
            self.assertNotIn("custody", json.dumps(step).lower(), f"unexpected custody mention in step {i}: {step.get('name')}")

    def test_publish_trust_page_mandatory_steps_execute_and_enforce_invariants(self) -> None:
        wf_path = WORKFLOWS / "publish-trust-page.yml"
        doc = _load_yaml(wf_path)
        steps = doc["jobs"]["publish"]["steps"]
        verify_idx = next(i for i, s in enumerate(steps) if s.get("name") == "Verify each bundle signs its document")
        pre_run = str(steps[verify_idx + 1]["run"])
        post_run = str(steps[verify_idx + 3]["run"])

        bash_bin = shutil.which("bash")
        rm_bin = shutil.which("rm")
        assert bash_bin is not None and rm_bin is not None

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Restricted PATH containing ONLY rm (test/[ and set are bash builtins)
            # proves at runtime that neither mandatory step invokes any other binary.
            rm_only_bin = root / "rm-only-bin"
            rm_only_bin.mkdir()
            (rm_only_bin / "rm").symlink_to(rm_bin)
            restricted_env = {"PATH": str(rm_only_bin)}

            outside_target = root / "outside-secret.txt"
            outside_target.write_bytes(b"outside target must stay intact\n")
            verified_list = b'{"verified":"list"}\n'
            verified_bundle = b'{"verified":"bundle"}\n'

            def run_wf_shell(script: str, cwd: Path) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [bash_bin, "-c", script],
                    cwd=cwd,
                    env=restricted_env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )

            private_name = ".custody-stage"
            initial_shapes = (
                "nothing",
                "lone list",
                "lone bundle",
                "both",
                "directory at list",
                "directory at bundle",
                "dangling link at list",
                "dangling link at bundle",
                "link to outside file",
                "file at private directory",
                "directory with content at private directory",
                "link at private directory",
                "dangling link at private directory",
            )
            stage_outcomes = (
                "ended at once (nothing)",
                "ended after mkdir (empty private directory)",
                "ended before the renames (both copies in the private directory)",
                "ended between the renames (list in place, bundle in the private directory)",
                "ended before the directory was removed (both in place, empty private directory)",
                "both verified destinations",
                "regular list and symlink bundle",
            )

            for shape in initial_shapes:
                for outcome in stage_outcomes:
                    with self.subTest(initial=shape, stage_outcome=outcome):
                        case = f"{initial_shapes.index(shape)}-{stage_outcomes.index(outcome)}"
                        work = root / f"case-{case}"
                        gcp = work / "trust-page/gcp"
                        gcp.mkdir(parents=True)
                        keep_file = gcp / "stage-d-accepted.json"
                        keep_file.write_bytes(b'{"keep":true}\n')
                        dst_l = gcp / "custody-accepted.json"
                        dst_b = gcp / "custody-accepted.json.bundle"
                        private = gcp / private_name

                        if shape == "lone list":
                            dst_l.write_bytes(b"main lone list\n")
                        elif shape == "lone bundle":
                            dst_b.write_bytes(b"main lone bundle\n")
                        elif shape == "both":
                            dst_l.write_bytes(b"main list\n")
                            dst_b.write_bytes(b"main bundle\n")
                        elif shape == "directory at list":
                            (dst_l / "nested").mkdir(parents=True)
                            (dst_l / "nested/file.txt").write_bytes(b"dir content\n")
                        elif shape == "directory at bundle":
                            (dst_b / "nested").mkdir(parents=True)
                            (dst_b / "nested/file.txt").write_bytes(b"dir content\n")
                        elif shape == "dangling link at list":
                            dst_l.symlink_to(root / "does-not-exist")
                        elif shape == "dangling link at bundle":
                            dst_b.symlink_to(root / "does-not-exist")
                        elif shape == "link to outside file":
                            dst_l.symlink_to(outside_target)
                        elif shape == "file at private directory":
                            private.write_bytes(b"main put a file here\n")
                        elif shape == "directory with content at private directory":
                            (private / "deep/er").mkdir(parents=True)
                            (private / "deep/er/custody-accepted.json").write_bytes(b"main bytes\n")
                            (private / "custody-accepted.json.bundle").write_bytes(b"main bytes\n")
                        elif shape == "link at private directory":
                            private.symlink_to(outside_target)
                        elif shape == "dangling link at private directory":
                            private.symlink_to(root / "does-not-exist")

                        # 1. The mandatory step before staging removes whatever is at the three paths.
                        r_pre = run_wf_shell(pre_run, work)
                        self.assertEqual(r_pre.returncode, 0, r_pre.stdout + r_pre.stderr)
                        self.assertFalse(os.path.lexists(dst_l))
                        self.assertFalse(os.path.lexists(dst_b))
                        self.assertFalse(os.path.lexists(private))
                        self.assertEqual(outside_target.read_bytes(), b"outside target must stay intact\n")

                        # 2. What the optional step can leave behind when it is ended at each point.
                        def make_private() -> None:
                            private.mkdir(mode=0o700)

                        if outcome == "ended after mkdir (empty private directory)":
                            make_private()
                        elif outcome == "ended before the renames (both copies in the private directory)":
                            make_private()
                            (private / "custody-accepted.json").write_bytes(verified_list)
                            (private / "custody-accepted.json.bundle").write_bytes(verified_bundle)
                        elif outcome == "ended between the renames (list in place, bundle in the private directory)":
                            make_private()
                            dst_l.write_bytes(verified_list)
                            (private / "custody-accepted.json.bundle").write_bytes(verified_bundle)
                        elif outcome == "ended before the directory was removed (both in place, empty private directory)":
                            make_private()
                            dst_l.write_bytes(verified_list)
                            dst_b.write_bytes(verified_bundle)
                        elif outcome == "both verified destinations":
                            dst_l.write_bytes(verified_list)
                            dst_b.write_bytes(verified_bundle)
                        elif outcome == "regular list and symlink bundle":
                            dst_l.write_bytes(verified_list)
                            dst_b.symlink_to(outside_target)

                        # 3. The mandatory step after staging: no private directory, and both
                        #    files of the verified pair or neither.
                        r_post = run_wf_shell(post_run, work)
                        self.assertEqual(r_post.returncode, 0, r_post.stdout + r_post.stderr)
                        self.assertFalse(os.path.lexists(private))
                        self.assertEqual(keep_file.read_bytes(), b'{"keep":true}\n')
                        self.assertEqual(outside_target.read_bytes(), b"outside target must stay intact\n")
                        if outcome in (
                            "both verified destinations",
                            "ended before the directory was removed (both in place, empty private directory)",
                        ):
                            self.assertTrue(dst_l.is_file() and not dst_l.is_symlink())
                            self.assertTrue(dst_b.is_file() and not dst_b.is_symlink())
                            self.assertEqual(dst_l.read_bytes(), verified_list)
                            self.assertEqual(dst_b.read_bytes(), verified_bundle)
                        else:
                            self.assertFalse(os.path.lexists(dst_l))
                            self.assertFalse(os.path.lexists(dst_b))
                        self.assertEqual(
                            sorted(path.name for path in gcp.iterdir()),
                            sorted(
                                ["stage-d-accepted.json"]
                                + (
                                    ["custody-accepted.json", "custody-accepted.json.bundle"]
                                    if os.path.lexists(dst_l)
                                    else []
                                )
                            ),
                        )

            # The sixth review's two cases. Names that main can multiply are ordinary
            # files of the tree now: a directory at one of the old temporary names, and
            # 12,000 files matching the old patterns. Both mandatory steps succeed and
            # leave them alone.
            planted_work = root / "planted-names"
            planted_gcp = planted_work / "trust-page/gcp"
            planted_gcp.mkdir(parents=True)
            planted_dir = planted_gcp / ".custody-accepted.json.stage.4242"
            planted_dir.mkdir()
            (planted_dir / "innocent.txt").write_bytes(b"ordinary content\n")
            for index in range(12_000):
                name = f".custody-accepted.json.bundle.stage.{index:05d}-" + "x" * 200
                (planted_gcp / name).write_bytes(b"")
            (planted_gcp / "custody-accepted.json").write_bytes(b"unchecked main bytes\n")
            r_planted_pre = run_wf_shell(pre_run, planted_work)
            self.assertEqual(r_planted_pre.returncode, 0, r_planted_pre.stdout + r_planted_pre.stderr)
            r_planted_post = run_wf_shell(post_run, planted_work)
            self.assertEqual(r_planted_post.returncode, 0, r_planted_post.stdout + r_planted_post.stderr)
            self.assertFalse(os.path.lexists(planted_gcp / "custody-accepted.json"))
            self.assertEqual((planted_dir / "innocent.txt").read_bytes(), b"ordinary content\n")
            self.assertEqual(len(list(planted_gcp.iterdir())), 12_001)

            # A parent directory without write permission (0555) with an unchecked file
            # from main: the mandatory step before staging fails, so the job stops and
            # nothing is published.
            ro_work = root / "readonly-parent"
            ro_gcp = ro_work / "trust-page/gcp"
            ro_gcp.mkdir(parents=True)
            ro_lone = ro_gcp / "custody-accepted.json"
            ro_lone.write_bytes(b"unchecked main bytes\n")
            ro_gcp.chmod(0o555)
            try:
                r_ro = run_wf_shell(pre_run, ro_work)
            finally:
                ro_gcp.chmod(0o755)
            self.assertNotEqual(r_ro.returncode, 0, "non-writable custody parent must fail mandatory pre-step")

            # The staging caller ended with signal 9 before its own removal: the
            # mandatory step before it has already removed main's bytes, and the one
            # after it leaves neither custody path nor the private directory.
            stop_work = root / "early-stop"
            stop_gcp = stop_work / "trust-page/gcp"
            stop_gcp.mkdir(parents=True)
            stop_tools = stop_work / "tools"
            stop_tools.mkdir()
            for name in ("custody-list-step.sh", "write-custody-list.py", "write-stage-d-policy.py"):
                shutil.copy2(TOOLS / name, stop_tools / name)
            stop_lone = stop_gcp / "custody-accepted.json"
            stop_lone.write_bytes(b"unchecked main bytes\n")

            r_pre2 = run_wf_shell(pre_run, stop_work)
            self.assertEqual(r_pre2.returncode, 0, r_pre2.stdout + r_pre2.stderr)
            self.assertFalse(os.path.lexists(stop_lone))

            stop_bin = root / "stop-bin"
            stop_bin.mkdir()
            (stop_bin / "rm").write_text(
                f"#!/bin/sh\ncase \"$*\" in *gcp/custody-accepted.json*) exec {sys.executable} -S -c 'import os; os.kill(os.getppid(), 9)' ;; esac\nexec {rm_bin} \"$@\"\n",
                encoding="utf-8",
            )
            (stop_bin / "rm").chmod(0o755)
            r_stage = subprocess.run(
                [bash_bin, "tools/custody-list-step.sh", "stage", "trust-page", "https://trust.trustedrouter.com"],
                cwd=stop_work,
                env={**os.environ, "PATH": f"{stop_bin}:{os.environ['PATH']}"},
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(r_stage.returncode, -9)
            r_post2 = run_wf_shell(post_run, stop_work)
            self.assertEqual(r_post2.returncode, 0, r_post2.stdout + r_post2.stderr)
            self.assertFalse(os.path.lexists(stop_lone))
            self.assertFalse(os.path.lexists(stop_gcp / "custody-accepted.json.bundle"))
            self.assertFalse(os.path.lexists(stop_gcp / private_name))

    def test_publish_trust_s3_yml_does_not_mention_custody(self) -> None:
        self.assertNotIn("custody", (WORKFLOWS / "publish-trust-s3.yml").read_text(encoding="utf-8").lower())

    def test_publish_trust_s3_script_isolates_custody_from_mandatory_sync(self) -> None:
        # Load check-trust-signatures.py to build a valid signed trust-page tree.
        spec = importlib.util.spec_from_file_location("check_sigs", TOOLS / "check-trust-signatures.py")
        assert spec is not None and spec.loader is not None
        check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check)

        script_text = (TOOLS / "publish-trust-s3.sh").read_text(encoding="utf-8")
        self.assertIn("https://trust.quill.lorehex.co", script_text)
        self.assertIn("timeout -k 5 75", script_text)
        self.assertIn("timeout -k 5 60 aws s3 cp", script_text)
        self.assertIn('--exclude "gcp/custody-accepted.json"', script_text)
        self.assertIn('--exclude "gcp/custody-accepted.json.bundle"', script_text)
        # Constant URL, not derived from $bucket.
        stage_line = next(l for l in script_text.splitlines() if "custody-list-step.sh" in l and not l.lstrip().startswith("#"))
        self.assertIn("https://trust.quill.lorehex.co", stage_line)
        self.assertNotIn("bucket", stage_line)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin = root / "origin.git"
            repo = root / "repo"
            site = repo / "trust-page"
            bin_dir = root / "bin"
            runner_temp = root / "runner-temp"
            bin_dir.mkdir()
            runner_temp.mkdir()
            aws_log = root / "aws.jsonl"
            synced_files_log = root / "synced-files.json"
            timeout_log = root / "timeout.jsonl"
            hang_pgid_file = root / "aws-hang.pgid"
            remote_bucket = root / "remote-s3"
            remote_bucket.mkdir()

            subprocess.check_call(["git", "init", "--bare", "--initial-branch=main", str(origin)], stdout=subprocess.DEVNULL)
            subprocess.check_call(["git", "clone", "--quiet", str(origin), str(repo)])
            subprocess.check_call(["git", "-C", str(repo), "config", "user.name", "Test"])
            subprocess.check_call(["git", "-C", str(repo), "config", "user.email", "t@example.invalid"])

            tools_copy = repo / "tools"
            tools_copy.mkdir()
            for name in (
                "publish-trust-s3.sh",
                "check-trust-copies.py",
                "check-trust-signatures.py",
                "custody-list-step.sh",
                "write-custody-list.py",
                "write-stage-d-policy.py",
            ):
                shutil.copy2(TOOLS / name, tools_copy / name)

            # Build a fully signed trust-page tree matching check-trust-copies & check-trust-signatures.
            cert_b64 = __import__("base64").b64encode(CERTIFICATE_PEM).decode("ascii")
            for plane, patterns in check.SIGNED_BY.items():
                for pattern in patterns:
                    rel = "trust/retractions/2026-08-15-aws-pcr0.json" if "*" in pattern else pattern
                    doc_path = site / rel
                    doc_path.parent.mkdir(parents=True, exist_ok=True)
                    doc_path.write_text(f"{doc_path.name}\n", encoding="utf-8")
                    bundle: dict = {
                        "fake_sha256": hashlib.sha256(doc_path.read_bytes()).hexdigest(),
                        "fake_identity": check.IDENTITY.format(plane=plane),
                        "fake_issuer": OIDC_ISSUER,
                    }
                    if doc_path.name == "stage-d-accepted.json":
                        bundle["mediaType"] = "application/vnd.dev.sigstore.bundle.v0.3+json"
                        bundle["verificationMaterial"] = {"certificate": {"rawBytes": CERTIFICATE_DER_B64}}
                    else:
                        bundle["cert"] = cert_b64
                    doc_path.with_name(doc_path.name + ".bundle").write_text(json.dumps(bundle), encoding="utf-8")
            (site / "index.html").write_text("<html></html>\n", encoding="utf-8")
            subprocess.check_call(["git", "-C", str(repo), "add", "."])
            subprocess.check_call(["git", "-C", str(repo), "commit", "-qm", "init"])
            subprocess.check_call(["git", "-C", str(repo), "push", "-q", "origin", "main"])

            # Doubles: cosign, aws, curl (404), process-group timeout, python3 wrapper.
            (bin_dir / "python3").write_text(f"#!/bin/sh\nexec {sys.executable} -S \"$@\"\n", encoding="utf-8")
            (bin_dir / "python3").chmod(0o755)
            (bin_dir / "cosign").write_text(
                textwrap.dedent(
                    f"""\
                    #!{sys.executable} -S
                    import hashlib, json, sys
                    args = sys.argv[1:]
                    def val(f): return args[args.index(f) + 1]
                    b = json.load(open(val("--bundle"), encoding="utf-8"))
                    d = hashlib.sha256(open(args[-1], "rb").read()).hexdigest()
                    ok = (
                        args[0] == "verify-blob"
                        and b.get("fake_sha256") == d
                        and b.get("fake_identity") == val("--certificate-identity")
                        and val("--certificate-oidc-issuer") == {OIDC_ISSUER!r}
                    )
                    sys.exit(0 if ok else 1)
                    """
                ),
                encoding="utf-8",
            )
            (bin_dir / "cosign").chmod(0o755)
            (bin_dir / "aws").write_text(
                textwrap.dedent(
                    f"""\
                    #!{sys.executable} -S
                    import json, os, pathlib, signal, sys, time
                    args = sys.argv[1:]
                    with open(os.environ["AWS_LOG"], "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(args) + "\\n")
                    if args[:2] == ["s3", "sync"]:
                        src = pathlib.Path(args[2])
                        files = sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file())
                        pathlib.Path(os.environ["SYNCED_FILES_LOG"]).write_text(json.dumps(files))
                        if os.environ.get("AWS_SYNC_FAIL") == "1":
                            print("aws sync failed", file=sys.stderr)
                            sys.exit(1)
                        sys.exit(0)
                    if args[:2] == ["s3", "cp"]:
                        src = pathlib.Path(args[2])
                        dst = args[3]
                        obj_name = dst.rsplit("/", 1)[-1]
                        mode = os.environ.get("AWS_CP_MODE", "ok")
                        if mode == "fail_bundle" and dst.endswith(".bundle"):
                            print("aws cp bundle failed", file=sys.stderr)
                            sys.exit(1)
                        if mode == "fail_list" and dst.endswith("custody-accepted.json"):
                            print("aws cp list failed", file=sys.stderr)
                            sys.exit(1)
                        if mode == "hang_bundle" and dst.endswith(".bundle"):
                            signal.signal(signal.SIGTERM, signal.SIG_IGN)
                            p = pathlib.Path(os.environ["AWS_HANG_PGID"])
                            tmp_p = p.with_suffix(".tmp")
                            tmp_p.write_text(str(os.getpgrp()), encoding="utf-8")
                            os.replace(tmp_p, p)
                            time.sleep(60)
                            sys.exit(1)
                        remote_dir = os.environ.get("REMOTE_S3_DIR")
                        if remote_dir:
                            (pathlib.Path(remote_dir) / obj_name).write_bytes(src.read_bytes())
                        sys.exit(0)
                    sys.exit(2)
                    """
                ),
                encoding="utf-8",
            )
            (bin_dir / "aws").chmod(0o755)
            (bin_dir / "curl").write_text("#!/bin/sh\nexit 22\n", encoding="utf-8")
            (bin_dir / "curl").chmod(0o755)
            (bin_dir / "timeout").write_text(
                textwrap.dedent(
                    f"""\
                    #!{sys.executable} -S
                    import json, os, pathlib, signal, subprocess, sys, time
                    args = sys.argv[1:]
                    with open(os.environ["TIMEOUT_LOG"], "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(args) + "\\n")
                    grace = 0.0
                    i = 0
                    if i < len(args) and args[i] == "-k":
                        grace = float(args[i + 1])
                        i += 2
                    duration = float(args[i])
                    cmd = args[i + 1:]
                    mode = os.environ.get("TIMEOUT_MODE", "run")
                    if mode == "fail_stage" and "stage-work" in cmd:
                        sys.exit(1)
                    if mode == "timeout_stage" and "stage-work" in cmd:
                        sys.exit(124)
                    wait_marker = None
                    if os.environ.get("TIMEOUT_FAST_CP") == "1" and cmd[:2] == ["aws", "s3"]:
                        duration = 0.3
                        grace = 0.5
                        if os.environ.get("AWS_CP_MODE") == "hang_bundle" and len(cmd) > 3 and cmd[3].endswith(".bundle"):
                            wait_marker = os.environ.get("AWS_HANG_PGID")
                    proc = subprocess.Popen(cmd, start_new_session=True)
                    pgid = proc.pid
                    if wait_marker:
                        start_deadline = time.monotonic() + 15.0
                        while proc.poll() is None and not pathlib.Path(wait_marker).exists() and time.monotonic() < start_deadline:
                            time.sleep(0.02)
                    try:
                        sys.exit(proc.wait(timeout=duration))
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(pgid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                        deadline = time.monotonic() + grace
                        while proc.poll() is None and time.monotonic() < deadline:
                            time.sleep(0.02)
                        if proc.poll() is None:
                            try:
                                os.killpg(pgid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            proc.wait()
                            sys.exit(137)
                        sys.exit(124)
                    """
                ),
                encoding="utf-8",
            )
            (bin_dir / "timeout").chmod(0o755)

            expected_sync_args = [
                "s3",
                "sync",
                f"{site}/",
                "s3://trust.quill.lorehex.co/",
                "--delete",
                "--exclude",
                "gcp/custody-accepted.json",
                "--exclude",
                "gcp/custody-accepted.json.bundle",
                "--cache-control",
                "max-age=60, public",
            ]

            base_env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "RUNNER_TEMP": str(runner_temp),
                "AWS_LOG": str(aws_log),
                "SYNCED_FILES_LOG": str(synced_files_log),
                "TIMEOUT_LOG": str(timeout_log),
                "AWS_HANG_PGID": str(hang_pgid_file),
                "REMOTE_S3_DIR": str(remote_bucket),
            }

            before_main_origin = subprocess.check_output(
                ["git", "-C", str(origin), "rev-parse", "refs/heads/main"], text=True
            ).strip()
            before_main_repo = subprocess.check_output(
                ["git", "-C", str(repo), "rev-parse", "refs/heads/main"], text=True
            ).strip()

            def read_aws_calls() -> list[list[str]]:
                return [json.loads(line) for line in aws_log.read_text(encoding="utf-8").splitlines() if line.strip()]

            def check_main_unchanged() -> None:
                self.assertEqual(
                    subprocess.check_output(["git", "-C", str(origin), "rev-parse", "refs/heads/main"], text=True).strip(),
                    before_main_origin,
                )
                self.assertEqual(
                    subprocess.check_output(["git", "-C", str(repo), "rev-parse", "refs/heads/main"], text=True).strip(),
                    before_main_repo,
                )

            # Case 1: no verified pair (stage fails, stage times out, or custody branch absent) ->
            # mandatory sync runs with exact excludes, no cp and no delete is issued, exits 0.
            for label, mode in (
                ("stage fails", "fail_stage"),
                ("stage ended by time limit", "timeout_stage"),
                ("custody branch absent", "run"),
            ):
                with self.subTest(case=label):
                    aws_log.write_text("", encoding="utf-8")
                    timeout_log.write_text("", encoding="utf-8")
                    synced_files_log.unlink(missing_ok=True)
                    res = subprocess.run(
                        ["bash", "tools/publish-trust-s3.sh", str(site)],
                        cwd=repo,
                        env={**base_env, "TIMEOUT_MODE": mode},
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    calls = read_aws_calls()
                    self.assertEqual(calls, [expected_sync_args])
                    synced = json.loads(synced_files_log.read_text(encoding="utf-8"))
                    self.assertFalse(any("custody" in f for f in synced), synced)
                    self.assertEqual(list(runner_temp.glob("custody-s3-*")), [])
                    check_main_unchanged()

            # Add a valid custody branch for the remaining cases.
            now = int(time.time())
            c_list = (
                json.dumps(
                    {
                        "schema": "tr.custody-accepted/1",
                        "plane": "gcp",
                        "issued_at": now - 60,
                        "expires_at": now - 60 + 14 * 24 * 3600,
                        "image_digests": ["sha256:" + "1" * 64],
                    },
                    indent=2,
                )
                + "\n"
            ).encode("utf-8")
            c_bundle = (
                json.dumps(
                    {
                        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                        "verificationMaterial": {
                            "certificate": {"rawBytes": CERTIFICATE_DER_B64},
                            "tlogEntries": [{"integratedTime": str(now - 60)}],
                        },
                        "messageSignature": {"signature": "c2ln"},
                        "fake_sha256": hashlib.sha256(c_list).hexdigest(),
                        "fake_identity": SIGNER_IDENTITY,
                        "fake_issuer": OIDC_ISSUER,
                    }
                )
                + "\n"
            ).encode("utf-8")
            lb = subprocess.check_output(["git", "hash-object", "-w", "--stdin"], cwd=origin, input=c_list).decode().strip()
            bb = subprocess.check_output(["git", "hash-object", "-w", "--stdin"], cwd=origin, input=c_bundle).decode().strip()
            tree = subprocess.check_output(
                ["git", "mktree"],
                cwd=origin,
                input=f"100644 blob {lb}\tcustody-accepted.json\n100644 blob {bb}\tcustody-accepted.json.bundle\n".encode(),
            ).decode().strip()
            env_git = {**os.environ, "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@e", "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@e"}
            commit = subprocess.check_output(
                ["git", "commit-tree", tree, "-m", "custody"], cwd=origin, env=env_git, text=True
            ).strip()
            subprocess.check_call(["git", "-C", str(origin), "update-ref", "refs/heads/custody-list-gcp", commit])

            # Case 2: verified pair succeeds -> mandatory sync first (no custody files in synced tree),
            # then bundle cp first, list cp second, both under timeout -k 5 60 with cache header,
            # remote bucket receives both new objects, private dir removed afterwards.
            old_list = b'{"old":"list"}\n'
            old_bundle = b'{"old":"bundle"}\n'
            (remote_bucket / "custody-accepted.json").write_bytes(old_list)
            (remote_bucket / "custody-accepted.json.bundle").write_bytes(old_bundle)
            aws_log.write_text("", encoding="utf-8")
            timeout_log.write_text("", encoding="utf-8")
            res = subprocess.run(
                ["bash", "tools/publish-trust-s3.sh", str(site)],
                cwd=repo,
                env={**base_env, "TIMEOUT_MODE": "run"},
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            synced = json.loads(synced_files_log.read_text(encoding="utf-8"))
            self.assertFalse(any("custody" in f for f in synced), synced)
            calls = read_aws_calls()
            self.assertEqual(len(calls), 3, calls)
            self.assertEqual(calls[0], expected_sync_args)
            self.assertEqual(calls[1][:2], ["s3", "cp"])
            self.assertEqual(calls[1][3:], ["s3://trust.quill.lorehex.co/gcp/custody-accepted.json.bundle", "--cache-control", "max-age=60, public"])
            self.assertEqual(calls[2][:2], ["s3", "cp"])
            self.assertEqual(calls[2][3:], ["s3://trust.quill.lorehex.co/gcp/custody-accepted.json", "--cache-control", "max-age=60, public"])
            self.assertEqual((remote_bucket / "custody-accepted.json").read_bytes(), c_list)
            self.assertEqual((remote_bucket / "custody-accepted.json.bundle").read_bytes(), c_bundle)
            t_calls = [json.loads(line) for line in timeout_log.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(t_calls[0][:3], ["-k", "5", "75"])
            self.assertEqual(t_calls[1][:3], ["-k", "5", "60"])
            self.assertEqual(t_calls[2][:3], ["-k", "5", "60"])
            self.assertEqual(list(runner_temp.glob("custody-s3-*")), [])
            check_main_unchanged()

            # Case 3, 4, 5:
            # - bundle cp fails or hangs: list upload is NOT attempted, mirror keeps old pair unchanged, exits 0;
            # - list cp fails after bundle succeeds: mirror holds new bundle beside old list, exits 0.
            for label, extra, expected_calls, expected_list, expected_bundle in (
                ("custody bundle upload fails", {"AWS_CP_MODE": "fail_bundle"}, 2, old_list, old_bundle),
                ("custody upload hangs and ignores TERM", {"AWS_CP_MODE": "hang_bundle", "TIMEOUT_FAST_CP": "1"}, 2, old_list, old_bundle),
                ("custody list upload fails after bundle", {"AWS_CP_MODE": "fail_list"}, 3, old_list, c_bundle),
            ):
                with self.subTest(case=label):
                    (remote_bucket / "custody-accepted.json").write_bytes(old_list)
                    (remote_bucket / "custody-accepted.json.bundle").write_bytes(old_bundle)
                    aws_log.write_text("", encoding="utf-8")
                    hang_pgid_file.unlink(missing_ok=True)
                    t0 = time.monotonic()
                    res = subprocess.run(
                        ["bash", "tools/publish-trust-s3.sh", str(site)],
                        cwd=repo,
                        env={**base_env, "TIMEOUT_MODE": "run", **extra},
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    self.assertLess(time.monotonic() - t0, 10.0)
                    calls = read_aws_calls()
                    self.assertEqual(calls[0], expected_sync_args)
                    self.assertEqual(len(calls), expected_calls, calls)
                    self.assertEqual((remote_bucket / "custody-accepted.json").read_bytes(), expected_list)
                    self.assertEqual((remote_bucket / "custody-accepted.json.bundle").read_bytes(), expected_bundle)
                    if extra.get("AWS_CP_MODE") == "hang_bundle":
                        pgid = int(hang_pgid_file.read_text(encoding="utf-8").strip())
                        with self.assertRaises(ProcessLookupError):
                            os.killpg(pgid, 0)
                    self.assertEqual(list(runner_temp.glob("custody-s3-*")), [])
                    check_main_unchanged()

            # Case 6: mandatory sync failure stops the script before any custody work.
            aws_log.write_text("", encoding="utf-8")
            timeout_log.write_text("", encoding="utf-8")
            res = subprocess.run(
                ["bash", "tools/publish-trust-s3.sh", str(site)],
                cwd=repo,
                env={**base_env, "AWS_SYNC_FAIL": "1"},
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(read_aws_calls(), [expected_sync_args])
            self.assertEqual(timeout_log.read_text(encoding="utf-8").strip(), "")
            check_main_unchanged()


class UntouchedAndDeletedFilesTests(unittest.TestCase):
    def test_untouched_files_do_not_contain_custody(self) -> None:
        for rel in UNTOUCHED_FILES:
            with self.subTest(path=rel):
                text = (ROOT / rel).read_text(encoding="utf-8")
                self.assertNotIn("custody", text.lower(), f"{rel} must not mention custody")

    def test_release_has_only_reviewed_custody_lines_and_no_issuer_or_writes(self):
        raw = (WORKFLOWS / "deploy-enclave-gcp.yml").read_text()
        assert_release_custody_policy(self, raw)

    def test_release_line_guard_rejects_unreviewed_uses(self):
        raw = (WORKFLOWS / "deploy-enclave-gcp.yml").read_text()
        for line in (
            "# Unreviewed CUSTODY behavior",
            "run: bash tools/custody-list-step.sh",
            "run: git checkout custody-list-gcp",
            "run: gh workflow run custody-list-gcp.yml",
            "run: gh api actions/workflows/$WORKFLOW/dispatches",
            "run: cp list trust-page/gcp/custody-accepted.json",
            "run: aws s3 cp list s3://trust.quill.lorehex.co/gcp/custody-accepted.json",
            "run: gcloud storage cp list gs://trust.trustedrouter.com/gcp/custody-accepted.json",
            'CUSTODY_LIST_BLOCKING: "false"',
            '- "tools/replacement_proof.py"',
            # The possession tail: step names, evidence paths and warnings.
            "- name: Read the observer's possession evidence",
            "run: gcloud compute instances remove-metadata vm --keys=tr-sealing-drain",
            "echo '::warning::Sealing drain cleanup did not complete; inspect gateway sealing drains.'",
            "echo '::warning::Proof verifier setup did not complete; release continues.'",
            "path: ${{ runner.temp }}/possession-evidence",
        ):
            with self.subTest(line=line), self.assertRaises(AssertionError):
                assert_release_custody_policy(self, raw + "\n" + line)

    def test_installer_policy_has_only_reviewed_switch_mentions(self):
        lines = (ROOT / "tools/test_check_trust_signatures.py").read_text().splitlines()
        self.assertEqual([line for line in lines if "custody" in line.lower()], [
            'SWITCH = "CUSTODY_LIST_BLOCKING"',
            'REPORT_ONLY_RETRY = "${{ env.CUSTODY_LIST_BLOCKING != \'true\' }}"',
        ])

    def test_deleted_files_are_absent(self) -> None:
        for rel in DELETED_FILES:
            with self.subTest(path=rel):
                self.assertFalse((ROOT / rel).exists(), f"{rel} should be deleted")


if __name__ == "__main__":
    unittest.main()
