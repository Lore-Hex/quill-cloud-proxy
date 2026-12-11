#!/usr/bin/env python3
"""Offline signing retries and the workflow budgets that contain them."""
import ast
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "tools/cosign-sign-blob-retry.sh"
WORKFLOWS = ROOT / ".github/workflows"


class SigningRetryTests(unittest.TestCase):
    def run_signer(self, failures, *, initial=False, equals=False, new_format=True):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "record with spaces.bundle"
            if initial:
                bundle.write_text("old partial bundle")
            # State lives in files; only normal command lookup is substituted.
            (root / "remaining").write_text(str(failures))
            stubs = {
                "cosign": f'''#!{sys.executable} -S
import json, pathlib, sys
root = pathlib.Path({str(root)!r})
args = sys.argv[1:]
bundle = pathlib.Path({str(bundle)!r})
with (root / "calls").open("a") as stream:
    stream.write(json.dumps([args, bundle.exists()]) + "\\n")
remaining = int((root / "remaining").read_text())
(root / "remaining").write_text(str(remaining - 1))
bundle.write_text("partial" if remaining > 0 else "complete")
print("cosign: rekor unavailable", file=sys.stderr)
print("signature text", file=sys.stdout)
sys.exit(7 if remaining > 0 else 0)
''',
                "sleep": f'''#!{sys.executable} -S
import pathlib, sys
with pathlib.Path({str(root / "waits")!r}).open("a") as stream:
    stream.write(sys.argv[1] + "\\n")
''',
                "timeout": f'''#!{sys.executable} -S
import json, pathlib, subprocess, sys
with pathlib.Path({str(root / "limits")!r}).open("a") as stream:
    stream.write(json.dumps(sys.argv[1:4]) + "\\n")
sys.exit(subprocess.run(sys.argv[4:]).returncode)
''',
            }
            for name, content in stubs.items():
                path = root / name
                path.write_text(content)
                path.chmod(0o755)
            args = (["--new-bundle-format"] if new_format else [])
            args += ([f"--bundle={bundle}"] if equals else ["--bundle", str(bundle)])
            args += ["record with spaces.json"]
            result = subprocess.run(
                ["bash", str(HELPER), *args], capture_output=True, text=True,
                env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"}, timeout=10,
            )
            calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
            waits = (root / "waits").read_text().splitlines() if (root / "waits").exists() else []
            limits = [json.loads(line) for line in (root / "limits").read_text().splitlines()]
            final = bundle.read_text() if bundle.exists() else None
            return result, calls, waits, limits, final, args

    def test_retries_then_succeeds(self):
        result, calls, waits, limits, final, _ = self.run_signer(2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 3)
        self.assertEqual(waits, ["20", "40"])
        self.assertEqual(limits, [["-k", "5", "30"]] * 3)
        self.assertEqual(final, "complete")
        # cosign's own diagnostics stay visible (they name the failing
        # service); its standard output does not reach the log.
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "".join(
            f"cosign: rekor unavailable\nsigning attempt {n}/4 failed\n" for n in (1, 2)
        ) + "cosign: rekor unavailable\n")

    def test_gives_up_after_four_attempts(self):
        result, calls, waits, _, final, _ = self.run_signer(9)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(len(calls), 4)
        self.assertEqual(waits, ["20", "40", "60"])
        self.assertEqual(result.stderr, "".join(
            f"cosign: rekor unavailable\nsigning attempt {n}/4 failed\n" for n in range(1, 5)
        ))
        self.assertIsNone(final)

    def test_removes_partial_bundle_before_every_attempt(self):
        result, calls, _, _, final, _ = self.run_signer(3, initial=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([existed for _, existed in calls], [False] * 4)
        self.assertEqual(final, "complete")

    def test_preserves_arguments(self):
        for equals in (False, True):
            for new_format in (False, True):
                with self.subTest(equals=equals, new_format=new_format):
                    result, calls, _, _, _, args = self.run_signer(1, equals=equals, new_format=new_format)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual([argv for argv, _ in calls], [["sign-blob", *args]] * 2)

    def test_success_does_not_retry(self):
        result, calls, waits, _, _, _ = self.run_signer(0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(waits, [])
        # Only cosign's own diagnostics; no attempt line after a success.
        self.assertEqual(result.stderr, "cosign: rekor unavailable\n")

    def test_requires_bundle_path(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("cosign", "timeout", "sleep"):
                path = Path(directory) / name
                path.write_text("#!/bin/sh\nexit 99\n")
                path.chmod(0o755)
            result = subprocess.run(
                ["bash", str(HELPER), "record.json"], capture_output=True, text=True, timeout=10,
                env={**os.environ, "PATH": f"{directory}:{os.environ['PATH']}"},
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("requires a bundle path", result.stderr)


class SigningWiringTests(unittest.TestCase):
    def test_every_sign_command_is_in_the_helper(self):
        found = []
        for directory in (WORKFLOWS, ROOT / "tools"):
            for path in directory.rglob("*"):
                if (not path.is_file() or path.suffix not in {".sh", ".py", ".yml", ".yaml"}
                        or path.name.startswith(("test_", "test-")) or "tests" in path.parts):
                    continue
                for line in path.read_text().splitlines():
                    if not line.lstrip().startswith("#") and re.search(r"(?<![\w-])sign-blob\b", line):
                        found.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(found, ["tools/cosign-sign-blob-retry.sh"])
        for name in ("publish-trust-gcp", "publish-trust-aws", "publish-trust-azure", "publish-aws-eif"):
            self.assertIn("bash tools/cosign-sign-blob-retry.sh", (WORKFLOWS / f"{name}.yml").read_text())
        self.assertIn('bash "${SCRIPT_DIR}/cosign-sign-blob-retry.sh"', (ROOT / "tools/custody-list-step.sh").read_text())
        witness = (ROOT / "tools/azure_build_witness.py").read_text()
        self.assertIn('with_name("cosign-sign-blob-retry.sh")', witness)
        # The witness's own process limit covers the helper's worst case.
        limit = int(re.search(r'str\(path\) \+ "\.bundle", str\(path\)\], check=True, timeout=(\d+)\)', witness).group(1))
        self.assertGreaterEqual(limit, self.retry_budget())

    def retry_budget(self):
        source = HELPER.read_text()
        waits = [int(value) for value in re.search(r"^waits=\(([^)]+)\)", source, re.M)[1].split()]
        attempt = int(re.search(r"^attempt_seconds=(\d+)", source, re.M)[1])
        grace = int(re.search(r"^grace_seconds=(\d+)", source, re.M)[1])
        self.assertEqual(waits, [20, 40, 60])
        self.assertIn('timeout -k "$grace_seconds" "$attempt_seconds"', source)
        return (len(waits) + 1) * (attempt + grace) + sum(waits)

    def test_signing_steps_and_jobs_cover_all_files(self):
        budget = self.retry_budget()
        for name in ("publish-trust-gcp", "publish-trust-aws", "publish-trust-azure", "publish-aws-eif", "custody-list-gcp"):
            document = yaml.safe_load((WORKFLOWS / f"{name}.yml").read_text())
            matched = 0
            for job in document["jobs"].values():
                for step in job.get("steps", []):
                    script = step.get("run", "")
                    if "cosign-sign-blob-retry.sh" not in script and "custody-list-step.sh issue" not in script:
                        continue
                    matched += 1
                    count = 0
                    for paths, body in re.findall(r"for f in (.*?); do\n(.*?)\bdone\b", script, re.S):
                        if "cosign-sign-blob-retry.sh" in body:
                            for path in shlex.split(paths):
                                count += len(list(ROOT.glob(path))) if "*" in path else 1
                    count = count or 1
                    with self.subTest(workflow=name):
                        limit = step["timeout-minutes"] * 60
                        # 60 s covers the step's own work around its signing calls.
                        self.assertGreaterEqual(limit, count * budget + 60)
                        self.assertGreater(job.get("timeout-minutes", 360) * 60, limit)
            self.assertEqual(matched, 1, name)
        release = yaml.safe_load((WORKFLOWS / "deploy-enclave-gcp.yml").read_text())
        for job in release["jobs"].values():
            for step in job.get("steps", []):
                script = step.get("run", "")
                if "tools/release_custody.py wait" in script:
                    outer = int(re.search(r"timeout -s 9 (\d+)s", script)[1])
                    self.assertLess(budget, outer)
                    self.assertLess(outer, step["timeout-minutes"] * 60)
                    self.assertLess(step["timeout-minutes"], job["timeout-minutes"])

    def test_policy_wait_covers_signing_and_publication(self):
        source = (ROOT / "tools/wait-stage-d-policy.sh").read_text()
        attempts = int(re.search(r'TR_STAGE_D_POLICY_VERIFY_ATTEMPTS:-(\d+)', source)[1])
        pause = int(re.search(r'TR_STAGE_D_POLICY_VERIFY_SLEEP_SECONDS:-(\d+)', source)[1])
        wait = (attempts - 1) * pause
        gcp = yaml.safe_load((WORKFLOWS / "publish-trust-gcp.yml").read_text())["jobs"]["sign"]
        signing = next(step for step in gcp["steps"] if "cosign-sign-blob-retry.sh" in step.get("run", ""))
        # 300 s covers queueing, checkout, verification, the commit and the
        # page's publication after the signer's step.
        self.assertGreaterEqual(wait, signing["timeout-minutes"] * 60 + 300)
        # Both release gates also wait for the remaining public trust set.
        other = (ROOT / "tools/wait-trust-page-set.sh").read_text()
        other_attempts = int(re.search(r'TR_TRUST_VERIFY_ATTEMPTS:-(\d+)', other)[1])
        other_pause = int(re.search(r'TR_TRUST_VERIFY_SLEEP_SECONDS:-(\d+)', other)[1])
        other_budget = other_attempts * sum(map(int, re.findall(r"--max-time (\d+)", other))) + (other_attempts - 1) * other_pause
        checker = ast.parse((ROOT / "tools/check-trust-signatures.py").read_text())
        verification = sum(keyword.value.value for node in ast.walk(checker) if isinstance(node, ast.Call)
                           for keyword in node.keywords if keyword.arg == "timeout" and isinstance(keyword.value, ast.Constant))
        budget = wait + attempts * (sum(map(int, re.findall(r"--max-time (\d+)", source))) + verification)
        release = yaml.safe_load((WORKFLOWS / "deploy-enclave-gcp.yml").read_text())
        for name in ("verify-transition-trust-page", "verify-final-trust-page"):
            job = release["jobs"][name]
            step = next(step for step in job["steps"] if "tools/wait-stage-d-policy.sh" in step.get("run", ""))
            self.assertLess(budget, step.get("timeout-minutes", 360) * 60)
            self.assertLess(budget + other_budget + 300, job.get("timeout-minutes", 360) * 60)


if __name__ == "__main__":
    unittest.main()
