#!/usr/bin/env python3
"""The custody list in the workflows: where its steps sit, that none of them
can fail or change a release while CUSTODY_LIST_MODE is `report`, and that the
release commits, the signer and the publishers carry the list as designed.

The steps are run as written, the way Actions runs a step that names no shell
(bash -e), with real git against a local origin and the small stand-in
programs of tools/test_custody_list_step.py. No network, no cloud CLI, no
real signing.

Run: python3 tools/test_custody_list_workflows.py
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest

import yaml

from test_custody_list_step import (
    DIGEST_A, DIGEST_B, DIGEST_C, FAKE_CURL, Harness, IDENTITY, LIST, MEDIA_TYPE, MIRROR, PRIMARY, STRAY,
    a_bundle, a_list, sha256,
)


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
DEPLOY = "deploy-enclave-gcp.yml"
MODE_IF = "env.CUSTODY_LIST_MODE == 'report' || env.CUSTODY_LIST_MODE == 'required'"
# Every custody step of the release workflow, by job, in order.
CUSTODY_STEPS = {
    "build-and-release": ["custody-transition", "custody-transition-confirm"],
    "verify-transition-trust-page": ["custody-transition-wait"],
    "finalize-trust-artifacts": ["custody-final", "custody-final-confirm"],
    "verify-final-trust-page": ["custody-final-wait"],
}
COMMIT_STEP = "Commit trust artifacts back to main"
FINALIZE_STEP = "Publish only the fully rolled-out digest in source artifacts"
# What a deploy reads from the cloud project, and the Stage D policy built from it.
CLOUD_OBSERVED = (
    "running", "RUNNING_DIGESTS", "RUNNING_REFERENCES", "instance-groups", "list-instances", "instance-templates",
    "GCP_ENCLAVE_MIGS_ACTUAL", "gcloud", "stage-d", "stage_d", "tee-image-reference", "metadata",
)


def text(name: str) -> str:
    return (WORKFLOWS / name).read_text()


def workflow(name: str) -> dict:
    return yaml.safe_load(text(name))


def steps(name: str, job: str) -> list[dict]:
    return workflow(name)["jobs"][job]["steps"]


def step(name: str, job: str, key: str) -> dict:
    """A step by its id or its name."""
    (found,) = [item for item in steps(name, job) if key in (item.get("id"), item.get("name"))]
    return found


def code(script: str) -> str:
    return "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))


def position(name: str, job: str, key: str) -> int:
    return next(index for index, item in enumerate(steps(name, job)) if key in (item.get("id"), item.get("name")))


def without_a_custody_list(site: Path) -> None:
    """A copy of the published trust page as it is before any custody list:
    these tests add their own, whatever the repository holds by now."""
    for name in ("gcp/custody-accepted.json", "trust/gcp/custody-accepted.json"):
        for path in (site / name, site / f"{name}.bundle"):
            path.unlink(missing_ok=True)


class TheMode(unittest.TestCase):
    def test_the_mode_is_one_workflow_level_variable_set_to_report(self) -> None:
        document = workflow(DEPLOY)
        self.assertEqual(document["env"]["CUSTODY_LIST_MODE"], "report")
        self.assertEqual(len(re.findall(r"^\s*CUSTODY_LIST_MODE:", text(DEPLOY), re.MULTILINE)), 1)
        for name, job in document["jobs"].items():
            self.assertNotIn("CUSTODY_LIST_MODE", job.get("env", {}), name)
            for item in job.get("steps", []):
                self.assertNotIn("CUSTODY_LIST_MODE", item.get("env", {}), item.get("name"))

    def test_the_custody_steps_are_these_and_no_other_job_has_one(self) -> None:
        for name, job in workflow(DEPLOY)["jobs"].items():
            ids = [item["id"] for item in job.get("steps", []) if str(item.get("id", "")).startswith("custody-")]
            self.assertEqual(ids, CUSTODY_STEPS.get(name, []), name)
            if name not in CUSTODY_STEPS:
                self.assertNotIn("custody", json.dumps(job).lower(), name)

    def test_every_custody_step_is_conditioned_on_the_mode(self) -> None:
        for job, ids in CUSTODY_STEPS.items():
            for key in ids:
                with self.subTest(step=key):
                    item = step(DEPLOY, job, key)
                    condition = item["if"]
                    # Runs in `report` and `required` and in no other mode.
                    self.assertIn("env.CUSTODY_LIST_MODE == 'required'", condition)
                    self.assertIn("env.CUSTODY_LIST_MODE == 'report'", condition)
                    self.assertNotIn("always()", condition)
                    self.assertNotIn("failure()", condition)
                    # Nothing but the script decides what a failure means.
                    self.assertEqual(sorted(set(item) - {"env"}), ["id", "if", "name", "run"])

    def test_the_conditions_are_exactly_these(self) -> None:
        wrote = "needs.{job}.outputs.custody_list_sha256 != ''"
        expected = {
            "custody-transition": f"${{{{ {MODE_IF} }}}}",
            "custody-transition-confirm":
                f"${{{{ ({MODE_IF}) && steps.custody-transition.outputs.prepared == 'true' }}}}",
            "custody-final-confirm": f"${{{{ ({MODE_IF}) && steps.custody-final.outputs.prepared == 'true' }}}}",
            # In report mode a run that wrote no transitional list writes no
            # final one and waits for none; `required` runs them regardless,
            # so that a missing list fails there.
            "custody-transition-wait": "${{ env.CUSTODY_LIST_MODE == 'required' || (env.CUSTODY_LIST_MODE == 'report' && "
                                       + wrote.format(job="build-and-release") + ") }}",
            "custody-final": "${{ env.CUSTODY_LIST_MODE == 'required' || (env.CUSTODY_LIST_MODE == 'report' && "
                             + wrote.format(job="build-and-release") + ") }}",
            "custody-final-wait": "${{ env.CUSTODY_LIST_MODE == 'required' || (env.CUSTODY_LIST_MODE == 'report' && "
                                  + wrote.format(job="finalize-trust-artifacts") + ") }}",
        }
        for job, ids in CUSTODY_STEPS.items():
            for key in ids:
                with self.subTest(step=key):
                    self.assertEqual(step(DEPLOY, job, key)["if"], expected[key])


class ReportModeCannotFailAStep(unittest.TestCase):
    """Each custody step's script, run as written, around a step script that
    fails, is missing, or succeeds."""

    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.root = Path(self._directory.name)
        (self.root / "tools").mkdir()
        (self.root / "bin").mkdir()
        (self.root / "bin" / "timeout").write_text(
            '#!/usr/bin/env bash\nif [ "$1" = "-k" ]; then shift 2; fi\necho "$1" >> "$TIMEOUT_LOG"\nshift\nexec "$@"\n')
        (self.root / "bin" / "timeout").chmod(0o755)

    def run_step(self, job: str, key: str, mode: str, behaviour: str | None) -> subprocess.CompletedProcess[str]:
        script = self.root / "tools" / "custody-list-step.sh"
        script.unlink(missing_ok=True)
        if behaviour is not None:
            script.write_text(f'echo "$@" >> "$CALL_LOG"\nenv | grep "^CUSTODY_PUBLISHED" >> "$CALL_LOG" || true\n{behaviour}\n')
        (self.root / "step.sh").write_text(step(DEPLOY, job, key)["run"])
        return subprocess.run(
            ["bash", "-e", str(self.root / "step.sh")], cwd=self.root, capture_output=True, text=True,
            env={"PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "CUSTODY_LIST_MODE": mode,
                 "TIMEOUT_LOG": str(self.root / "timeout.log"), "CALL_LOG": str(self.root / "calls.log"),
                 "DIGEST": DIGEST_A, "IMAGE_DIGEST": DIGEST_A, "TRANSITION_LIST_SHA256": "1" * 64,
                 "EXPECTED_LIST_SHA256": "2" * 64, "GITHUB_OUTPUT": str(self.root / "output")},
        )

    def test_a_failing_custody_step_is_a_warning_in_report_mode_and_a_failure_when_required(self) -> None:
        for job, ids in CUSTODY_STEPS.items():
            for key in ids:
                for name, behaviour, status in (
                    ("the script fails", "exit 7", 7),
                    ("the hard limit ends the script", "exit 124", 124),
                    ("the script is missing", None, 127),
                ):
                    with self.subTest(step=key, case=name):
                        report = self.run_step(job, key, "report", behaviour)
                        self.assertEqual(report.returncode, 0, report.stderr)
                        self.assertEqual(report.stdout.count("::warning::custody list (report mode):"), 1)
                        self.assertIn(f"(exit {status})", report.stdout)
                        self.assertNotIn("::error::", report.stdout)
                        required = self.run_step(job, key, "required", behaviour)
                        self.assertEqual(required.returncode, 1)
                        self.assertEqual(required.stdout.count("::error::custody list:"), 1)
                        self.assertIn(f"(exit {status})", required.stdout)
                        self.assertNotIn("::warning::", required.stdout)

    def test_a_custody_step_that_succeeds_says_nothing_in_either_mode(self) -> None:
        for job, ids in CUSTODY_STEPS.items():
            for key in ids:
                for mode in ("report", "required"):
                    with self.subTest(step=key, mode=mode):
                        result = self.run_step(job, key, mode, "exit 0")
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout, "")

    def test_each_step_calls_the_script_once_with_the_jobs_own_values(self) -> None:
        expected = {
            "custody-transition": f"transitional {DIGEST_A}",
            "custody-transition-confirm": "confirm",
            "custody-transition-wait": "wait-published " + "2" * 64,
            "custody-final": f"final {DIGEST_A} " + "1" * 64,
            "custody-final-confirm": "confirm",
            "custody-final-wait": "wait-published " + "2" * 64,
        }
        for job, ids in CUSTODY_STEPS.items():
            for key in ids:
                with self.subTest(step=key):
                    (self.root / "calls.log").unlink(missing_ok=True)
                    self.run_step(job, key, "report", "exit 0")
                    self.assertEqual((self.root / "calls.log").read_text().splitlines()[0], expected[key])
                    self.assertEqual(code(step(DEPLOY, job, key)["run"]).count("tools/custody-list-step.sh"), 1)

    def test_the_waits_are_two_quick_tries_in_report_mode_and_the_stage_d_budget_when_required(self) -> None:
        for job, key in (("verify-transition-trust-page", "custody-transition-wait"),
                         ("verify-final-trust-page", "custody-final-wait")):
            for mode, limit, attempts, pause in (("report", "45", "2", "5"), ("required", "1200", "60", "15")):
                with self.subTest(step=key, mode=mode):
                    for name in ("timeout.log", "calls.log"):
                        (self.root / name).unlink(missing_ok=True)
                    self.run_step(job, key, mode, "exit 0")
                    self.assertEqual((self.root / "timeout.log").read_text().split(), [limit])
                    calls = (self.root / "calls.log").read_text()
                    self.assertIn(f"CUSTODY_PUBLISHED_WAIT_ATTEMPTS={attempts}\n", calls)
                    self.assertIn(f"CUSTODY_PUBLISHED_WAIT_SLEEP_SECONDS={pause}\n", calls)

    def test_every_step_that_can_wait_has_a_hard_limit_of_its_own(self) -> None:
        limits = {}
        for job, ids in CUSTODY_STEPS.items():
            for key in ids:
                (self.root / "timeout.log").unlink(missing_ok=True)
                self.run_step(job, key, "report", "exit 0")
                log = self.root / "timeout.log"
                limits[key] = log.read_text().split() if log.exists() else []
        # confirm reads the local repository only; the others reach a network.
        self.assertEqual(limits, {
            "custody-transition": ["900"], "custody-transition-confirm": [], "custody-transition-wait": ["45"],
            "custody-final": ["120"], "custody-final-confirm": [], "custody-final-wait": ["45"],
        })


class TheSteps(unittest.TestCase):
    def test_the_transitional_list_is_prepared_after_the_digest_check_and_before_the_commit(self) -> None:
        job = "build-and-release"
        order = [position(DEPLOY, job, key) for key in (
            "resolve-digest", "stage-d-transition", "write-trust", "custody-transition", COMMIT_STEP,
            "custody-transition-confirm")]
        self.assertEqual(order, sorted(order))
        # Directly around the commit step: nothing else runs between them.
        self.assertEqual(order[3] + 1, order[4])
        self.assertEqual(order[4] + 1, order[5])
        self.assertEqual(order[5] + 1, len(steps(DEPLOY, job)))
        # The digest check itself: the tag must name the qualified image.
        self.assertIn('"${DIGEST}" == "$EXPECTED"', step(DEPLOY, job, "resolve-digest")["run"])

    def test_the_final_list_is_prepared_before_the_final_commit_and_confirmed_after(self) -> None:
        job = "finalize-trust-artifacts"
        order = [position(DEPLOY, job, key) for key in ("custody-final", "finalize", "custody-final-confirm")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(order[0] + 1, order[1])
        self.assertEqual(order[1] + 1, order[2])
        self.assertEqual(order[2] + 1, len(steps(DEPLOY, job)))

    def test_the_waits_come_after_every_existing_wait_of_their_jobs(self) -> None:
        for job, key in (("verify-transition-trust-page", "custody-transition-wait"),
                         ("verify-final-trust-page", "custody-final-wait")):
            with self.subTest(job=job):
                self.assertEqual(position(DEPLOY, job, key) + 1, len(steps(DEPLOY, job)))
                names = [item.get("name", "") for item in steps(DEPLOY, job)]
                self.assertTrue(names[-3].startswith("Wait for exact signed public"))
                self.assertTrue(names[-2].startswith("Wait for exact public"))

    def test_the_incoming_digest_is_the_one_the_stage_d_step_uses(self) -> None:
        self.assertIn('--incoming-digest "${DIGEST}"', step(DEPLOY, "build-and-release", "stage-d-transition")["run"])
        self.assertIn('custody-list-step.sh transitional "${DIGEST}" ',
                      step(DEPLOY, "build-and-release", "custody-transition")["run"])
        final = step(DEPLOY, "finalize-trust-artifacts", "custody-final")
        existing = step(DEPLOY, "finalize-trust-artifacts", "finalize")
        self.assertEqual(final["env"]["IMAGE_DIGEST"], existing["env"]["IMAGE_DIGEST"])
        self.assertEqual(final["env"]["IMAGE_DIGEST"], "${{ needs.build-and-release.outputs.image_digest }}")
        self.assertIn('custody-list-step.sh final "${IMAGE_DIGEST}" "${TRANSITION_LIST_SHA256}" ', final["run"])

    def test_no_custody_step_names_anything_read_from_the_cloud_project(self) -> None:
        for job, ids in CUSTODY_STEPS.items():
            for key in ids:
                item = step(DEPLOY, job, key)
                blob = code(item["run"]) + json.dumps(item.get("env", {})) + item["if"]
                for word in CLOUD_OBSERVED:
                    with self.subTest(step=key, word=word):
                        self.assertNotIn(word.lower(), blob.lower())
                self.assertNotIn("steps.stage-d-transition", blob)
        # Nor does the script they call, or the tool it calls, outside comments.
        script = code((ROOT / "tools" / "custody-list-step.sh").read_text())
        tool = (ROOT / "tools" / "write-custody-list.py").read_text().split('"""', 2)[2]
        for word in CLOUD_OBSERVED:
            with self.subTest(word=word):
                if word not in ("stage-d", "stage_d"):
                    self.assertNotIn(word.lower(), script.lower())
                self.assertNotIn(word.lower(), code(tool).lower())
        # The script names the Stage D wait script, which it reuses for the
        # "is it public" wait, and that script's two budget settings. It never
        # names the Stage D policy.
        self.assertEqual(sorted(set(re.findall(r"[A-Za-z_./-]*stage[-_]d[A-Za-z_./-]*", script, re.IGNORECASE))),
                         ["TR_STAGE_D_POLICY_VERIFY_ATTEMPTS", "TR_STAGE_D_POLICY_VERIFY_SLEEP_SECONDS",
                          "tools/wait-stage-d-policy.sh"])

    def test_this_run_wrote_a_list_travels_between_jobs_as_an_explicit_output(self) -> None:
        jobs = workflow(DEPLOY)["jobs"]
        self.assertEqual(jobs["build-and-release"]["outputs"]["custody_list_sha256"],
                         "${{ steps.custody-transition-confirm.outputs.list_sha256 }}")
        self.assertEqual(jobs["finalize-trust-artifacts"]["outputs"]["custody_list_sha256"],
                         "${{ steps.custody-final-confirm.outputs.list_sha256 }}")
        self.assertEqual(jobs["verify-transition-trust-page"]["outputs"],
                         {"custody_list_published": "${{ steps.custody-transition-wait.outputs.published_sha256 }}"})
        self.assertEqual(jobs["verify-final-trust-page"]["outputs"],
                         {"custody_list_published": "${{ steps.custody-final-wait.outputs.published_sha256 }}"})
        source = "${{ needs.build-and-release.outputs.custody_list_sha256 }}"
        self.assertEqual(step(DEPLOY, "verify-transition-trust-page", "custody-transition-wait")["env"],
                         {"EXPECTED_LIST_SHA256": source})
        self.assertEqual(step(DEPLOY, "finalize-trust-artifacts", "custody-final")["env"]["TRANSITION_LIST_SHA256"],
                         source)
        self.assertEqual(step(DEPLOY, "verify-final-trust-page", "custody-final-wait")["env"],
                         {"EXPECTED_LIST_SHA256": "${{ needs.finalize-trust-artifacts.outputs.custody_list_sha256 }}"})
        # The jobs' dependencies are what they were.
        self.assertEqual(jobs["verify-transition-trust-page"]["needs"], "build-and-release")
        self.assertEqual(jobs["finalize-trust-artifacts"]["needs"], ["build-and-release", "rollout"])
        self.assertEqual(jobs["verify-final-trust-page"]["needs"], ["build-and-release", "finalize-trust-artifacts"])

    def test_the_two_release_commit_steps_gain_one_line_each_that_cannot_fail(self) -> None:
        guard = 'if [ -n "${CUSTODY_LIST_STATE:-}" ]; then bash tools/custody-list-step.sh settle '
        commit = step(DEPLOY, "build-and-release", COMMIT_STEP)["run"]
        final = step(DEPLOY, "finalize-trust-artifacts", FINALIZE_STEP)["run"]
        for name, script, base in (("commit", commit, "'HEAD^'"), ("finalize", final, "HEAD")):
            with self.subTest(step=name):
                lines = [line.strip() for line in code(script).splitlines() if "custody" in line.lower()]
                self.assertEqual(len(lines), 1, lines)
                self.assertTrue(lines[0].startswith(guard + base + ' || echo "::warning::custody list: '), lines[0])
                self.assertTrue(lines[0].endswith('"; fi'), lines[0])
        # In the rebase path: after the trust artifacts are rebuilt on the new
        # base, before that function stages and amends.
        function = commit[commit.index("regenerate_trust_artifacts_after_rebase() {"):commit.index("\n}\n")]
        self.assertLess(function.index("python3 tools/write-trust-artifacts.py"), function.index(guard))
        self.assertLess(function.index(guard), function.index("git add trust-page/image-digest-gcp.txt"))
        self.assertLess(function.index("git add trust-page/image-digest-gcp.txt"),
                        function.index("git commit --amend --no-edit"))
        self.assertEqual(commit.count(guard), 1)
        # In the final step: after its pull, before it stages and commits.
        self.assertLess(final.index("git pull --rebase origin main"), final.index(guard))
        self.assertLess(final.index(guard), final.index("git add trust-page/image-digest-gcp.txt"))
        self.assertLess(final.index(guard), final.index("git commit -m"))

    def test_the_custody_paths_never_start_a_rollout(self) -> None:
        paths = workflow(DEPLOY)[True]["push"]["paths"]
        self.assertFalse([path for path in paths if path.startswith("trust-page")])
        # And a change to the tools the custody steps run does.
        for tool in ("tools/write-custody-list.py", "tools/custody-list-step.sh", "tools/wait-stage-d-policy.sh"):
            self.assertIn(tool, paths)
        # Every path the step script stages is one of the two copies.
        script = (ROOT / "tools" / "custody-list-step.sh").read_text()
        staged = [line.split()[2:] for line in script.splitlines() if line.strip().startswith("git add")]
        self.assertEqual(staged, [[LIST, MIRROR, "||", "return", "1"]])


class ReleaseHarness(Harness):
    """A checkout with the published trust page and the tools the release
    commit steps run."""

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.git(self.other, "pull", "--quiet", "--ff-only", "origin", "main")
        shutil.rmtree(self.other / "trust-page")
        shutil.copytree(ROOT / "trust-page", self.other / "trust-page")
        without_a_custody_list(self.other / "trust-page")
        # The fixed transition is the finalizer's immediate predecessor.
        for name in ("gcp", "trust/gcp"):
            shutil.copy2(ROOT / "tools/testdata/stage-d-accepted.json",
                         self.other / "trust-page" / name / "stage-d-accepted.json")
        for name in ("write-trust-artifacts.py", "check-trust-copies.py"):
            shutil.copy2(ROOT / "tools" / name, self.other / "tools" / name)
        self.git(self.other, "add", "-A")
        self.commit(self.other, "the published trust page")
        self.git(self.other, "push", "--quiet", "origin", "main")
        self.update_checkout()
        self.env.update(
            CUSTODY_LIST_MODE="report", GITHUB_RUN_NUMBER="600", SHA="0123456", DIGEST=DIGEST_A,
            IMAGE_DIGEST=DIGEST_A, IMAGE_REF="example.invalid/enclave:gcp-release-0123456",
            RUNNING_DIGESTS=DIGEST_B, RUNNING_REFERENCES="example.invalid/enclave:gcp-release-previous",
            TR_TRUST_PUSH_DEPLOY_KEY="",
        )

    def step(self, job: str, key: str, **env: str) -> subprocess.CompletedProcess[str]:
        """One step of the release workflow, as written, as Actions runs it;
        what earlier steps wrote to GITHUB_ENV is in its environment."""
        script = self.root / "step.sh"
        script.write_text(step(DEPLOY, job, key)["run"])
        carried = dict(line.split("=", 1) for line in (self.root / "github-env").read_text().splitlines())
        return subprocess.run(["bash", "-e", str(script)], cwd=self.work, env={**self.env, **carried, **env},
                              capture_output=True, text=True, timeout=180)

    def release_files(self) -> list[str]:
        return sorted(self.git(self.origin, "diff", "--name-only", "refs/heads/main^", "refs/heads/main").splitlines())

    def job(self, commit: str | None = None) -> None:
        """A new job: a fresh checkout of main, or of the older commit that
        triggered the run, with nothing carried over from another job."""
        shutil.rmtree(self.work)
        self.git(self.root, "clone", "--quiet", str(self.origin), str(self.work))
        if commit is not None:
            self.git(self.work, "checkout", "--quiet", "-B", "main", commit)
        for name in ("github-output", "github-env"):
            (self.root / name).write_text("")


class ReleaseCase(unittest.TestCase):
    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.h = ReleaseHarness(Path(self._directory.name).resolve())
        self.started = int(time.time())

    def assert_ok(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def main_list(self, rev: str = "refs/heads/main") -> list[str] | None:
        document = self.h.on_main(LIST, rev)
        return None if document is None else json.loads(document)["image_digests"]


class TransitionalReleaseCommit(ReleaseCase):
    def release(self, **env: str) -> tuple[subprocess.CompletedProcess[str], ...]:
        prepared = self.h.step("build-and-release", "custody-transition", **env)
        self.assert_ok(self.h.step("build-and-release", "write-trust"))
        commit = self.h.step("build-and-release", COMMIT_STEP)
        return prepared, commit

    def confirm(self, **env: str) -> subprocess.CompletedProcess[str]:
        # The step's own condition: only after a list was prepared.
        self.assertEqual(self.h.outputs().get("prepared"), "true")
        return self.h.step("build-and-release", "custody-transition-confirm", **env)

    def test_the_first_list_rides_in_the_release_commit(self) -> None:
        head = self.h.main_head()
        prepared, commit = self.release()
        self.assert_ok(prepared)
        self.assert_ok(commit)
        self.assertEqual(self.h.git(self.h.origin, "rev-parse", "refs/heads/main^"), head)
        self.assertEqual(self.main_list(), [DIGEST_A])
        self.assertEqual(self.h.on_main(MIRROR), self.h.on_main(LIST))
        # One commit: the list and the other trust-page artifacts together.
        files = self.h.release_files()
        self.assertIn(LIST, files)
        self.assertIn(MIRROR, files)
        self.assertIn("trust-page/gcp-release.json", files)
        self.assertEqual(self.h.git(self.h.origin, "log", "-1", "--format=%s", "refs/heads/main"),
                         f"[bot] enclave release 0123456: digest {DIGEST_A}")
        self.assert_ok(self.confirm())
        self.assertEqual(self.h.outputs()["list_sha256"], sha256(self.h.on_main(LIST) or b""))
        # Nothing was signed: no bundle exists, and cosign was never run.
        self.assertIsNone(self.h.on_main(f"{LIST}.bundle"))
        self.assertEqual(self.h.cosign_calls(), [])

    def test_a_checkout_behind_main_gets_the_list_computed_from_mains_list(self) -> None:
        # Since this run's commit, a release has finished and left its list.
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        head = self.h.main_head()
        prepared, commit = self.release()
        self.assert_ok(prepared)
        self.assert_ok(commit)
        self.assertIn("push rejected (attempt 1); rebasing onto origin/main", commit.stdout)
        self.assertIn("custody list: the prepared custody list is staged on", commit.stdout)
        self.assertEqual(self.h.git(self.h.origin, "rev-parse", "refs/heads/main^"), head)
        self.assertEqual(self.main_list(), [DIGEST_A, DIGEST_B])
        self.assertEqual(self.h.on_main(MIRROR), self.h.on_main(LIST))
        self.assert_ok(self.confirm())
        self.assertEqual(self.h.outputs()["list_sha256"], sha256(self.h.on_main(LIST) or b""))

    def test_a_list_that_changed_on_main_before_the_push_is_not_overwritten(self) -> None:
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        self.h.update_checkout()
        prepared = self.h.step("build-and-release", "custody-transition")
        self.assert_ok(prepared)
        # The prepared list is staged for the release commit. Then main's list
        # changes: digest B leaves it.
        self.assertEqual(sorted(self.h.staged()), [LIST, MIRROR])
        changed = a_list([DIGEST_C], self.started - 60)
        self.h.publish_list(changed)
        self.assert_ok(self.h.step("build-and-release", "write-trust"))
        commit = self.h.step("build-and-release", COMMIT_STEP)
        self.assert_ok(commit)
        self.assertIn("push rejected (attempt 1)", commit.stdout)
        self.assertIn("nothing staged", commit.stdout)
        # The release commit landed, without a custody list of its own.
        self.assertEqual(self.h.on_main(LIST), changed)
        self.assertEqual(self.h.on_main(MIRROR), changed)
        self.assertNotIn(LIST, self.h.release_files())
        self.assertNotIn(MIRROR, self.h.release_files())
        self.assertIn("trust-page/gcp-release.json", self.h.release_files())
        # Report mode: a warning, and this run "wrote no list".
        confirmed = self.confirm()
        self.assert_ok(confirmed)
        self.assertIn("::warning::custody list (report mode): the release commit does not carry", confirmed.stdout)
        self.assertNotIn("list_sha256", self.h.outputs())
        # Required: the same failure fails the job.
        self.assertEqual(self.confirm(CUSTODY_LIST_MODE="required").returncode, 1)

    def test_a_custody_failure_leaves_the_release_commit_as_it_would_have_been(self) -> None:
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        before = self.h.on_main(LIST)
        for case, env in (("the outside clock cannot be read", {"FAKE_OUTSIDE_CLOCK": "unreachable"}),
                          ("the clock is wrong", {"FAKE_OUTSIDE_CLOCK": "900"})):
            with self.subTest(case=case):
                harness = ReleaseHarness(Path(tempfile.mkdtemp(dir=self.h.root)).resolve())
                harness.publish_list(a_list([DIGEST_B], self.started - 3600))
                prepared = harness.step("build-and-release", "custody-transition", **env)
                self.assertEqual(prepared.returncode, 0, prepared.stderr)
                self.assertIn("::warning::custody list (report mode): no transitional list was prepared", prepared.stdout)
                self.assertEqual(harness.changed(), [])
                self.assertIsNone(harness.state())
                self.assertNotIn("prepared", harness.outputs())
                self.assertEqual(harness.step("build-and-release", "write-trust").returncode, 0)
                commit = harness.step("build-and-release", COMMIT_STEP)
                self.assertEqual(commit.returncode, 0, commit.stderr)
                self.assertNotIn("custody", commit.stdout + commit.stderr)
                with_custody_failing = harness.release_files()
                self.assertEqual(harness.on_main(LIST), before)
                # The same release with no custody step at all.
                plain = ReleaseHarness(Path(tempfile.mkdtemp(dir=self.h.root)).resolve())
                plain.publish_list(a_list([DIGEST_B], self.started - 3600))
                self.assertEqual(plain.step("build-and-release", "write-trust").returncode, 0)
                self.assertEqual(plain.step("build-and-release", COMMIT_STEP).returncode, 0)
                self.assertEqual(with_custody_failing, plain.release_files())
                # The same failure fails the job when the mode is `required`.
                required = ReleaseHarness(Path(tempfile.mkdtemp(dir=self.h.root)).resolve())
                required.publish_list(a_list([DIGEST_B], self.started - 3600))
                failed = required.step("build-and-release", "custody-transition", CUSTODY_LIST_MODE="required", **env)
                self.assertEqual(failed.returncode, 1)
                self.assertIn("::error::custody list: no transitional list was prepared", failed.stdout)

    def test_a_prepared_list_that_cannot_be_settled_never_fails_the_commit_step(self) -> None:
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        self.h.update_checkout()
        self.assert_ok(self.h.step("build-and-release", "custody-transition"))
        self.assertEqual(sorted(self.h.staged()), [LIST, MIRROR])
        # Main moves (so the commit step rebases), and the prepared list is
        # damaged before the commit step's one custody line reads it.
        self.h.push_to_main({"trust-page/mirrors.json": b"{}\n"}, "an unrelated commit")
        state = self.h.state()
        assert state is not None
        (state / "candidate.json").write_bytes(a_list([DIGEST_A, STRAY], self.started))
        self.assert_ok(self.h.step("build-and-release", "write-trust"))
        commit = self.h.step("build-and-release", COMMIT_STEP)
        self.assert_ok(commit)
        self.assertIn("::warning::custody list: the prepared list could not be settled after the rebase", commit.stdout)
        # The release commit landed and carries no change to the list at all.
        self.assertEqual(self.main_list(), [DIGEST_B])
        self.assertNotIn(LIST, self.h.release_files())
        self.assertNotIn(MIRROR, self.h.release_files())
        self.assertIn("trust-page/gcp-release.json", self.h.release_files())

    def test_without_a_prepared_list_no_custody_line_runs_in_the_commit_step(self) -> None:
        # No CUSTODY_LIST_STATE: the commit step's custody line is one test of
        # an empty variable, even through a rebase. (The script it would call
        # prints "custody list: ..." whatever it does.)
        self.h.push_to_main({"trust-page/mirrors.json": b"{}\n"}, "an unrelated commit")
        self.assert_ok(self.h.step("build-and-release", "write-trust"))
        commit = self.h.step("build-and-release", COMMIT_STEP)
        self.assert_ok(commit)
        self.assertIn("push rejected (attempt 1)", commit.stdout)
        self.assertNotIn("custody", commit.stdout + commit.stderr)


class FinalReleaseCommit(ReleaseCase):
    def transitional(self) -> bytes:
        document = a_list([DIGEST_A, DIGEST_B], self.started - 3600)
        self.h.publish_list(document)
        self.h.update_checkout()
        return document

    def test_the_final_list_rides_in_the_final_commit(self) -> None:
        transitional = self.transitional()
        head = self.h.main_head()
        prepared = self.h.step("finalize-trust-artifacts", "custody-final",
                               TRANSITION_LIST_SHA256=sha256(transitional))
        self.assert_ok(prepared)
        # Nothing in the checkout changed: the final step pulls into a clean tree.
        self.assertEqual(self.h.changed(), [])
        final = self.h.step("finalize-trust-artifacts", FINALIZE_STEP)
        self.assert_ok(final)
        self.assertEqual(self.h.git(self.h.origin, "rev-parse", "refs/heads/main^"), head)
        self.assertEqual(self.main_list(), [DIGEST_A])
        self.assertEqual(self.h.on_main(MIRROR), self.h.on_main(LIST))
        files = self.h.release_files()
        for name in (LIST, MIRROR, "trust-page/gcp/stage-d-accepted.json", "trust-page/gcp-release.json"):
            self.assertIn(name, files)
        self.assertEqual(json.loads(self.h.on_main("trust-page/gcp/stage-d-accepted.json") or b"{}")["kind"], "final")
        self.assertEqual(self.h.git(self.h.origin, "log", "-1", "--format=%s", "refs/heads/main"),
                         f"[bot] finalize enclave release {DIGEST_A}")
        confirmed = self.h.step("finalize-trust-artifacts", "custody-final-confirm")
        self.assert_ok(confirmed)
        self.assertEqual(self.h.outputs()["list_sha256"], sha256(self.h.on_main(LIST) or b""))
        # The bundle on main is still the transitional list's: signing follows the push.
        self.assertEqual(self.h.on_main(f"{LIST}.bundle"), a_bundle(transitional))
        self.assertEqual(self.h.cosign_calls(), [])

    def test_a_list_that_changed_on_main_is_not_replaced_by_the_final_one(self) -> None:
        transitional = self.transitional()
        self.assert_ok(self.h.step("finalize-trust-artifacts", "custody-final",
                                   TRANSITION_LIST_SHA256=sha256(transitional)))
        changed = a_list([DIGEST_A, DIGEST_C], self.started - 60)
        self.h.publish_list(changed)
        final = self.h.step("finalize-trust-artifacts", FINALIZE_STEP)
        self.assert_ok(final)
        self.assertIn("nothing staged", final.stdout)
        self.assertEqual(self.h.on_main(LIST), changed)
        self.assertNotIn(LIST, self.h.release_files())
        self.assertIn("trust-page/gcp/stage-d-accepted.json", self.h.release_files())
        confirmed = self.h.step("finalize-trust-artifacts", "custody-final-confirm")
        self.assert_ok(confirmed)
        self.assertIn("::warning::custody list (report mode): the release commit does not carry this run's final list",
                      confirmed.stdout)
        self.assertNotIn("list_sha256", self.h.outputs())

    def test_a_run_that_wrote_no_transitional_list_leaves_the_final_commit_alone(self) -> None:
        transitional = self.transitional()
        # Another list than this run's is on main; the mode is `report`.
        prepared = self.h.step("finalize-trust-artifacts", "custody-final", TRANSITION_LIST_SHA256="3" * 64)
        self.assertEqual(prepared.returncode, 0)
        self.assertIn("::warning::custody list (report mode): no final list was prepared", prepared.stdout)
        self.assertIsNone(self.h.state())
        final = self.h.step("finalize-trust-artifacts", FINALIZE_STEP)
        self.assert_ok(final)
        self.assertNotIn("custody", final.stdout + final.stderr)
        self.assertEqual(self.h.on_main(LIST), transitional)
        with_custody_failing = self.h.release_files()
        plain = ReleaseHarness(Path(tempfile.mkdtemp(dir=self.h.root)).resolve())
        plain.publish_list(transitional)
        plain.update_checkout()
        self.assertEqual(plain.step("finalize-trust-artifacts", FINALIZE_STEP).returncode, 0)
        self.assertEqual(with_custody_failing, plain.release_files())
        # `required` fails the job on the same input.
        failed = self.h.step("finalize-trust-artifacts", "custody-final", TRANSITION_LIST_SHA256="3" * 64,
                             CUSTODY_LIST_MODE="required")
        self.assertEqual(failed.returncode, 1)

    def test_a_final_list_that_cannot_be_settled_never_fails_the_final_step(self) -> None:
        transitional = self.transitional()
        self.assert_ok(self.h.step("finalize-trust-artifacts", "custody-final",
                                   TRANSITION_LIST_SHA256=sha256(transitional)))
        state = self.h.state()
        assert state is not None
        (state / "prior.sha256").unlink()
        final = self.h.step("finalize-trust-artifacts", FINALIZE_STEP)
        self.assert_ok(final)
        self.assertIn("::warning::custody list: the prepared final list could not be settled", final.stdout)
        self.assertEqual(self.h.on_main(LIST), transitional)
        self.assertNotIn(LIST, self.h.release_files())
        self.assertIn("trust-page/gcp/stage-d-accepted.json", self.h.release_files())


class Waits(ReleaseCase):
    def test_a_published_list_is_reported_and_an_unpublished_one_is_only_a_warning(self) -> None:
        document = a_list([DIGEST_A, DIGEST_B], self.started - 5)
        self.h.publish_list(document)
        for job, key in (("verify-transition-trust-page", "custody-transition-wait"),
                         ("verify-final-trust-page", "custody-final-wait")):
            with self.subTest(step=key):
                for name in ("github-output", "curl.log"):
                    (self.h.root / name).write_text("")
                self.h.serve(None, None)
                waited = self.h.step(job, key, EXPECTED_LIST_SHA256=sha256(document))
                self.assertEqual(waited.returncode, 0)
                self.assertIn("::warning::custody list (report mode): the signed", waited.stdout)
                self.assertIn("it is not reported as published", waited.stdout)
                self.assertEqual(self.h.outputs(), {})
                # Two tries and no more, each a fetch of the list.
                fetched = [url for url in self.h.urls() if url.split("?")[0].endswith("/gcp/custody-accepted.json")]
                self.assertEqual(len(fetched), 2)
                self.assertEqual(self.h.step(job, key, EXPECTED_LIST_SHA256=sha256(document),
                                             CUSTODY_LIST_MODE="required").returncode, 1)
                self.h.serve_main()
                (self.h.root / "curl.log").write_text("")
                waited = self.h.step(job, key, EXPECTED_LIST_SHA256=sha256(document))
                self.assert_ok(waited)
                self.assertNotIn("::warning::", waited.stdout)
                self.assertEqual(self.h.outputs(), {"published_sha256": sha256(document)})

    def test_a_list_issued_ahead_of_its_log_time_is_not_reported_as_published(self) -> None:
        issued = self.started - 5
        document = a_list([DIGEST_A], issued)
        self.h.publish_list(document, logged=issued - 301)
        self.h.serve_main()
        waited = self.h.step("verify-transition-trust-page", "custody-transition-wait",
                             EXPECTED_LIST_SHA256=sha256(document))
        self.assertEqual(waited.returncode, 0)
        self.assertIn("the clock that issued it is wrong", waited.stderr)
        self.assertIn("it is not reported as published", waited.stdout)
        self.assertEqual(self.h.outputs(), {})
        self.assertEqual(self.h.step("verify-transition-trust-page", "custody-transition-wait",
                                     EXPECTED_LIST_SHA256=sha256(document), CUSTODY_LIST_MODE="required").returncode, 1)


class AWholeLifeOfTheList(ReleaseCase):
    """The first list ever, a normal release, a failed release followed by a
    successful one, a daily re-issue and a prune: the real steps, in order,
    each job in a fresh checkout, with the signer signing after every push."""

    D = {number: "sha256:" + str(number) * 64 for number in range(1, 7)}

    def setUp(self) -> None:
        super().setUp()
        self.history: list[tuple[str, list[str]]] = []
        self.issued: list[int] = []
        self.run_number = 600

    def record(self, label: str) -> bytes:
        document = self.h.on_main(LIST)
        assert document is not None
        self.assertEqual(self.h.on_main(MIRROR), document)
        self.history.append((label, json.loads(document)["image_digests"]))
        self.issued.append(json.loads(document)["issued_at"])
        return document

    def sign_and_publish(self) -> None:
        self.h.sign()
        self.h.serve_main()
        time.sleep(1.1)  # the next list is written in a later second, as in life

    def build_and_release(self, number: int, triggering_commit: str) -> str:
        """build-and-release and verify-transition-trust-page for digest D[number]."""
        self.run_number += 1
        env = {"DIGEST": self.D[number], "IMAGE_DIGEST": self.D[number], "GITHUB_RUN_NUMBER": str(self.run_number)}
        self.h.job(triggering_commit)
        stage_d = step(DEPLOY, "build-and-release", "stage-d-transition")["run"]
        running = self.h.temp / "running-digests.txt"
        running.write_text(DIGEST_B + "\n")
        tail = ("set -euo pipefail\nprevious_args=(--accepted-policy trust-page/gcp/stage-d-accepted.json)\n"
                f"running_digests={running}\n" + stage_d[stage_d.index("python3 tools/write-stage-d-policy.py \\\n"):])
        self.assertEqual(subprocess.run(["bash", "-c", tail], cwd=self.h.work, env={**self.h.env, **env},
                                        capture_output=True).returncode, 0)
        for key in ("write-trust", "custody-transition", COMMIT_STEP, "custody-transition-confirm"):
            result = self.h.step("build-and-release", key, **env)
            self.assertEqual(result.returncode, 0, key + result.stdout + result.stderr)
            self.assertNotIn("::warning::", result.stdout, key)
        wrote = self.h.outputs()["list_sha256"]
        document = self.record(f"release {number}: before the rollout")
        self.assertEqual(sha256(document), wrote)
        self.sign_and_publish()
        self.h.job()
        waited = self.h.step("verify-transition-trust-page", "custody-transition-wait", EXPECTED_LIST_SHA256=wrote)
        self.assertEqual(waited.returncode, 0)
        self.assertEqual(self.h.outputs(), {"published_sha256": wrote})
        return wrote

    def finalize(self, number: int, wrote: str) -> None:
        """finalize-trust-artifacts and verify-final-trust-page, after a rollout that succeeded."""
        env = {"IMAGE_DIGEST": self.D[number], "GITHUB_RUN_NUMBER": str(self.run_number)}
        self.h.job()
        for key in ("custody-final", FINALIZE_STEP, "custody-final-confirm"):
            result = self.h.step("finalize-trust-artifacts", key, TRANSITION_LIST_SHA256=wrote, **env)
            self.assertEqual(result.returncode, 0, key + result.stdout + result.stderr)
            self.assertNotIn("::warning::", result.stdout, key)
        final = self.h.outputs()["list_sha256"]
        self.assertEqual(sha256(self.record(f"release {number}: after the rollout")), final)
        self.sign_and_publish()
        self.h.job()
        self.assertEqual(self.h.step("verify-final-trust-page", "custody-final-wait",
                                     EXPECTED_LIST_SHA256=final).returncode, 0)
        self.assertEqual(self.h.outputs(), {"published_sha256": final})

    def test_the_digests_in_each_list_from_the_first_release_to_a_prune(self) -> None:
        D = self.D
        # The first release with custody steps: main has no list.
        wrote = self.build_and_release(1, self.h.main_head())
        # Release 2 is pushed while release 1 is still rolling: its job will
        # check out a commit that is older than release 1's final list.
        second_trigger = self.h.main_head()
        self.finalize(1, wrote)
        wrote = self.build_and_release(2, second_trigger)
        third_trigger = self.h.main_head()
        self.finalize(2, wrote)
        # Release 3 fails in its rollout: no final list. Its candidate and
        # the image before it both stay listed.
        self.build_and_release(3, third_trigger)
        fourth_trigger = self.h.main_head()
        # Release 4 succeeds.
        wrote = self.build_and_release(4, fourth_trigger)
        self.finalize(4, wrote)
        # The daily re-issue.
        self.h.job()
        reissued = self.h.run("publish", "reissue")
        self.assertEqual(reissued.returncode, 0, reissued.stderr)
        self.record("daily re-issue")
        self.sign_and_publish()
        self.assertEqual(self.h.run("wait-published", self.h.outputs()["list_sha256"]).returncode, 0)
        # Two more releases fail, and a person prunes their candidates.
        self.build_and_release(5, self.h.main_head())
        self.build_and_release(6, self.h.main_head())
        self.h.job()
        pruned = self.h.run("publish", "prune", CUSTODY_PRUNE_KEEP=D[4])
        self.assertEqual(pruned.returncode, 0, pruned.stderr)
        self.record("prune, keeping the image in production")

        self.assertEqual(self.history, [
            ("release 1: before the rollout", [D[1]]),
            ("release 1: after the rollout", [D[1]]),
            ("release 2: before the rollout", [D[1], D[2]]),
            ("release 2: after the rollout", [D[2]]),
            ("release 3: before the rollout", [D[2], D[3]]),
            ("release 4: before the rollout", [D[2], D[3], D[4]]),
            ("release 4: after the rollout", [D[4]]),
            ("daily re-issue", [D[4]]),
            ("release 5: before the rollout", [D[4], D[5]]),
            ("release 6: before the rollout", [D[4], D[5], D[6]]),
            ("prune, keeping the image in production", [D[4]]),
        ])
        # Every list was issued later than the one before it.
        self.assertEqual(self.issued, sorted(set(self.issued)))
        # Every list main ever held came from this pipeline's own commits.
        subjects = self.h.git(self.h.origin, "log", "--format=%s", "refs/heads/main", "--", LIST).splitlines()
        self.assertEqual(len(subjects), 11)
        for subject in subjects:
            self.assertRegex(subject, r"^\[bot\] (enclave release|finalize enclave release|custody list: (reissue|prune)) ")


SIGNING_COSIGN = r"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FAKE_COSIGN_LOG"
command="$1"
shift
bundle=""
while [ "$#" -gt 1 ]; do
  if [ "$1" = --bundle ]; then bundle="$2"; shift 2; else shift; fi
done
if [ "$command" = sign-blob ]; then
  printf 'detached bundle for %s\r\n' "$1" > "$bundle"
fi
"""


class Signing(unittest.TestCase):
    SIGNER = "publish-trust-gcp.yml"
    NEW_FORMAT = 'cosign sign-blob --new-bundle-format --bundle "$f.bundle" "$f"'
    LEGACY = 'cosign sign-blob --bundle "$f.bundle" "$f"'

    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.root = Path(self._directory.name)
        shutil.copytree(ROOT / "trust-page", self.root / "trust-page")
        without_a_custody_list(self.root / "trust-page")
        (self.root / "bin").mkdir()
        (self.root / "bin" / "cosign").write_text(SIGNING_COSIGN)
        (self.root / "bin" / "cosign").chmod(0o755)
        self.log = self.root / "cosign.log"
        self.log.touch()
        self.env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
                    "FAKE_COSIGN_LOG": str(self.log), "GITHUB_REPOSITORY": "Lore-Hex/quill-cloud-proxy",
                    "GITHUB_REF": "refs/heads/main"}

    def run_step(self, name: str) -> subprocess.CompletedProcess[str]:
        script = self.root / "step.sh"
        script.write_text(step(self.SIGNER, "sign", name)["run"])
        return subprocess.run(["bash", "-e", str(script)], cwd=self.root, env=self.env, capture_output=True, text=True)

    def test_the_custody_list_takes_the_new_bundle_format_branch_and_never_the_legacy_one(self) -> None:
        script = step(self.SIGNER, "sign", "Sign the GCP Confidential Space record")["run"]
        branch = script[script.index('elif [ "$f" = "$custody_list" ]; then'):]
        branch = branch[:branch.index("\n  else\n")]
        self.assertIn(self.NEW_FORMAT, branch)
        self.assertNotIn(self.LEGACY, branch)
        self.assertIn('cp "$f" trust-page/trust/gcp/custody-accepted.json', branch)
        self.assertIn('cp "$f.bundle" trust-page/trust/gcp/custody-accepted.json.bundle', branch)
        # The whole step signs in the new format twice (the Stage D policy and
        # the custody list) and in the legacy format once, in the last branch.
        self.assertEqual(code(script).count(self.NEW_FORMAT), 2)
        self.assertEqual(code(script).count(self.LEGACY), 1)
        self.assertGreater(script.index(self.LEGACY), script.index(branch))
        self.assertEqual(code(script).count("custody_list=trust-page/gcp/custody-accepted.json"), 1)
        verify = step(self.SIGNER, "sign", "Verify each signature under THIS workflow's identity")["run"]
        branch = verify[verify.index('elif [ "$f" = "$custody_list" ]; then'):]
        branch = branch[:branch.index("\n  else\n")]
        self.assertIn("cosign verify-blob --new-bundle-format", branch)
        self.assertIn('--certificate-identity "$identity"', branch)

    def test_a_commit_that_changes_only_the_custody_list_starts_the_signer(self) -> None:
        paths = workflow(self.SIGNER)[True]["push"]["paths"]
        self.assertIn("trust-page/gcp/custody-accepted.json", paths)
        self.assertIn("trust-page/trust/gcp/custody-accepted.json", paths)
        self.assertFalse([path for path in paths if path.endswith(".bundle")])

    def test_the_list_is_signed_in_the_publish_workflow_and_nowhere_else(self) -> None:
        signing = re.compile(r"cosign\s+(sign|attest)|sign-blob|COSIGN_(PRIVATE_)?KEY|COSIGN_YES")
        self.assertRegex(text(self.SIGNER), signing)
        for name in (DEPLOY, "reissue-custody-list.yml", "prune-custody-list.yml", "verify-trust-freshness.yml",
                     "publish-trust-page.yml"):
            with self.subTest(workflow=name):
                self.assertIsNone(signing.search(text(name)))
        for tool in ("custody-list-step.sh", "write-custody-list.py", "wait-stage-d-policy.sh",
                     "check-trust-signatures.py"):
            with self.subTest(tool=tool):
                self.assertIsNone(signing.search((ROOT / "tools" / tool).read_text()))
        # Those workflows and tools run cosign only through the publishers'
        # checker, which only verifies.
        checker = (ROOT / "tools" / "check-trust-signatures.py").read_text()
        self.assertEqual(re.findall(r'\[cosign, "([a-z-]+)"\]', checker), ["verify-blob"])
        script = code((ROOT / "tools" / "custody-list-step.sh").read_text())
        self.assertEqual(sorted(set(re.findall(r"^.*cosign.*$", script, re.MULTILINE))), sorted({
            '    command -v cosign >/dev/null 2>&1 || die "cosign is not installed; the bundle on main cannot be verified"',
            '  command -v cosign >/dev/null 2>&1 || die "cosign is not installed"',
        }))
        self.assertNotIn("cosign", code((ROOT / "tools" / "write-custody-list.py").read_text().split('"""', 2)[2]))
        for name in (DEPLOY, "reissue-custody-list.yml", "prune-custody-list.yml"):
            for job in workflow(name)["jobs"].values():
                for item in job.get("steps", []):
                    self.assertNotIn("cosign", code(item.get("run", "")), item.get("name"))

    def test_the_signer_signs_the_list_once_and_copies_exact_bytes(self) -> None:
        document = a_list([DIGEST_A, DIGEST_B], 1788471000)
        (self.root / LIST).write_bytes(document)
        for stale in (False, True):
            with self.subTest(stale_copy=stale):
                for name in (MIRROR, f"{MIRROR}.bundle"):
                    if stale:
                        (self.root / name).write_bytes(b"stale\r\n")
                    else:
                        (self.root / name).unlink(missing_ok=True)
                self.log.write_text("")
                signed = self.run_step("Sign the GCP Confidential Space record")
                self.assertEqual(signed.returncode, 0, signed.stderr)
                self.assertEqual((self.root / LIST).read_bytes(), document)
                self.assertEqual((self.root / MIRROR).read_bytes(), document)
                self.assertEqual((self.root / f"{MIRROR}.bundle").read_bytes(),
                                 (self.root / f"{LIST}.bundle").read_bytes())
                custody = [line for line in self.log.read_text().splitlines() if "custody-accepted" in line]
                self.assertEqual(custody, [f"sign-blob --new-bundle-format --bundle {LIST}.bundle {LIST}"])
                verified = self.run_step("Verify each signature under THIS workflow's identity")
                self.assertEqual(verified.returncode, 0, verified.stderr)
                custody = [line for line in self.log.read_text().splitlines()
                           if "custody-accepted" in line and line.startswith("verify-blob")]
                self.assertEqual(custody, [
                    f"verify-blob --new-bundle-format --bundle {LIST}.bundle --certificate-identity "
                    f"{IDENTITY.format(plane='gcp')} --certificate-oidc-issuer "
                    f"https://token.actions.githubusercontent.com {LIST}"])
        # A copy that does not match after signing stops the signer before it commits.
        (self.root / MIRROR).write_bytes(document + b"\n")
        self.assertNotEqual(self.run_step("Verify each signature under THIS workflow's identity").returncode, 0)

    def test_the_signer_stages_the_copy_and_both_bundles(self) -> None:
        document = a_list([DIGEST_A], 1788471000)
        (self.root / LIST).write_bytes(document)
        self.assertEqual(self.run_step("Sign the GCP Confidential Space record").returncode, 0)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        staging = step(self.SIGNER, "sign", "Commit bundles")["run"].split("if git diff --cached --quiet; then", 1)[0]
        subprocess.run(["bash", "-c", staging], cwd=self.root, check=True, env=self.env)
        staged = subprocess.check_output(["git", "diff", "--cached", "--name-only"], cwd=self.root, text=True).splitlines()
        for name in (MIRROR, f"{LIST}.bundle", f"{MIRROR}.bundle"):
            self.assertIn(name, staged)

    def test_without_a_custody_list_the_signer_does_what_it_did(self) -> None:
        self.assertFalse((self.root / LIST).exists())
        self.assertEqual(self.run_step("Sign the GCP Confidential Space record").returncode, 0)
        self.assertEqual(self.run_step("Verify each signature under THIS workflow's identity").returncode, 0)
        self.assertNotIn("custody", self.log.read_text())
        self.assertFalse((self.root / MIRROR).exists())
        # Six documents signed, each verified: the same calls as before this list existed.
        calls = self.log.read_text().splitlines()
        self.assertEqual(len([line for line in calls if line.startswith("sign-blob")]), 6)
        self.assertEqual(len([line for line in calls if line.startswith("verify-blob")]), 6)


class Publishing(unittest.TestCase):
    """publish-trust-page.yml's live check, with and without a custody list."""

    FILES = ("gcp/custody-accepted.json", "trust/gcp/custody-accepted.json",
             "gcp/custody-accepted.json.bundle", "trust/gcp/custody-accepted.json.bundle")

    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.root = Path(self._directory.name)
        shutil.copytree(ROOT / "trust-page", self.root / "trust-page")
        without_a_custody_list(self.root / "trust-page")
        (self.root / "bin").mkdir()
        # The stand-in curl of the step tests: it serves a directory.
        (self.root / "bin" / "curl").write_text(FAKE_CURL)
        (self.root / "bin" / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n")
        for name in ("curl", "sleep"):
            (self.root / "bin" / name).chmod(0o755)
        self.log = self.root / "curl.log"
        self.log.touch()
        self.env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "GITHUB_RUN_ID": "offline",
                    "FAKE_CURL_LOG": str(self.log), "FAKE_SERVED": str(self.root / "served")}

    def add_list(self) -> None:
        document = a_list([DIGEST_A], 1788471000)
        for name in self.FILES:
            path = self.root / "trust-page" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(a_bundle(document) if name.endswith(".bundle") else document)

    def serve(self) -> Path:
        served = self.root / "served" / PRIMARY
        shutil.rmtree(served, ignore_errors=True)
        shutil.copytree(self.root / "trust-page", served)
        return served

    def check(self) -> subprocess.CompletedProcess[str]:
        script = step("publish-trust-page.yml", "publish", "Verify every plane's record and bundle actually published")["run"]
        script = script.replace("/tmp/body", str(self.root / "body"))
        self.log.write_text("")
        return subprocess.run(["bash", "-e", "-c", script], cwd=self.root, env=self.env, capture_output=True, text=True)

    def fetched(self) -> list[str]:
        return [url.split("?")[0].removeprefix(f"https://{PRIMARY}/") for url in self.log.read_text().splitlines()]

    def test_without_a_custody_list_none_of_its_urls_is_asked_for(self) -> None:
        self.serve()
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse([name for name in self.fetched() if "custody" in name])
        self.assertIn("gcp/stage-d-accepted.json", self.fetched())

    def test_with_a_custody_list_all_four_urls_must_serve_the_repository_bytes(self) -> None:
        self.add_list()
        served = self.serve()
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in self.FILES:
            self.assertIn(name, self.fetched())
        for name in self.FILES:
            original = (served / name).read_bytes()
            for failure in ("missing", "different bytes"):
                with self.subTest(name=name, failure=failure):
                    if failure == "missing":
                        (served / name).unlink()
                    else:
                        (served / name).write_bytes(original + b"\n")
                    result = self.check()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"https://{PRIMARY}/{name}", result.stdout)
                    self.assertIn("is not published (HTTP 404)" if failure == "missing"
                                  else "differs from the repo copy", result.stdout)
                    (served / name).write_bytes(original)

    def test_a_list_in_the_repository_without_its_copy_is_reported(self) -> None:
        self.add_list()
        self.serve()
        (self.root / "trust-page" / "trust/gcp/custody-accepted.json").unlink()
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("trust/gcp/custody-accepted.json differs from the repo copy", result.stdout)


class TheOtherWorkflows(unittest.TestCase):
    LOCK = {"group": "deploy-enclave-gcp", "cancel-in-progress": False, "queue": "max"}

    def test_the_reissue_runs_daily_and_by_hand_under_the_deploy_lock(self) -> None:
        document = workflow("reissue-custody-list.yml")
        triggers = document[True]
        self.assertEqual(sorted(triggers), ["schedule", "workflow_dispatch"])
        (schedule,) = triggers["schedule"]
        self.assertRegex(schedule["cron"], r"^\d+ \d+ \* \* \*$")
        self.assertEqual(triggers["workflow_dispatch"], {})
        self.assertEqual(document["concurrency"], self.LOCK)
        self.assertEqual(workflow(DEPLOY)["concurrency"], self.LOCK)

    def test_the_prune_is_started_only_by_a_person_with_the_digests_to_keep(self) -> None:
        document = workflow("prune-custody-list.yml")
        triggers = document[True]
        self.assertEqual(list(triggers), ["workflow_dispatch"])
        self.assertEqual(list(triggers["workflow_dispatch"]["inputs"]), ["keep"])
        self.assertIs(triggers["workflow_dispatch"]["inputs"]["keep"]["required"], True)
        self.assertEqual(document["concurrency"], self.LOCK)
        publish = step("prune-custody-list.yml", "prune", "publish")
        self.assertEqual(publish["env"]["CUSTODY_PRUNE_KEEP"], "${{ inputs.keep }}")
        self.assertEqual(publish["run"], "bash tools/custody-list-step.sh publish prune")
        # The input reaches the script as data, never as part of a command.
        self.assertNotIn("inputs.keep", "".join(item.get("run", "") for item in steps("prune-custody-list.yml", "prune")))

    def test_the_prune_workflow_says_what_pruning_means_for_a_running_image(self) -> None:
        header = text("prune-custody-list.yml").split("\nname: ", 1)[0]
        self.assertTrue(all(line.startswith("#") for line in header.splitlines()))
        flat = " ".join(line.lstrip("# ") for line in header.splitlines())
        for sentence in (
            "WHAT IT MEANS FOR AN IMAGE THAT IS STILL RUNNING.",
            "keeps the keys it already holds and can still pass them on",
            "It cannot be GIVEN keys any more",
            "Nothing in the cloud project is looked at",
        ):
            self.assertIn(sentence, flat)

    def test_both_commit_the_way_the_deploy_workflow_commits_trust_files(self) -> None:
        deploy_checkout = next(item for item in steps(DEPLOY, "build-and-release")
                               if str(item.get("uses", "")).startswith("actions/checkout@"))
        deploy_commit = step(DEPLOY, "build-and-release", COMMIT_STEP)
        script = (ROOT / "tools" / "custody-list-step.sh").read_text()
        for name, job in (("reissue-custody-list.yml", "reissue"), ("prune-custody-list.yml", "prune")):
            with self.subTest(workflow=name):
                document = workflow(name)
                # Nothing but a read of the repository for the job's own token;
                # the push uses the checkout's token or the deploy key.
                self.assertEqual(document["permissions"], {"contents": "read"})
                self.assertNotIn("permissions", document["jobs"][job])
                self.assertEqual(list(document["jobs"]), [job])
                self.assertEqual(document["jobs"][job]["if"],
                                 "${{ github.ref == 'refs/heads/main' && github.repository == 'Lore-Hex/quill-cloud-proxy' }}")
                self.assertLessEqual(document["jobs"][job]["timeout-minutes"], 30)
                checkout = steps(name, job)[0]
                self.assertEqual(checkout["uses"], deploy_checkout["uses"])
                self.assertEqual(checkout["with"], {"ref": "main", "token": deploy_checkout["with"]["token"]})
                publish = step(name, job, "publish")
                self.assertEqual(publish["env"]["TR_TRUST_PUSH_DEPLOY_KEY"],
                                 deploy_commit["env"]["TR_TRUST_PUSH_DEPLOY_KEY"])
                # No cloud identity: nothing in the cloud project is read.
                blob = text(name)
                for word in ("gcp-auth", "setup-gcloud", "aws-credentials", "id-token", "gcloud ", "workload_identity"):
                    self.assertNotIn(word, blob)
                self.assertNotIn("continue-on-error", json.dumps([item for item in steps(name, job)
                                                                  if item.get("id") != "cosign-install"]))
                wait = steps(name, job)[-1]
                self.assertEqual(wait["run"], 'bash tools/custody-list-step.sh wait-published "${LIST_SHA256}"')
                self.assertEqual(wait["env"]["LIST_SHA256"], "${{ steps.publish.outputs.list_sha256 }}")
        # The deploy key path is the deploy workflow's, line for line.
        for line in (
            'install -m 600 /dev/null "$RUNNER_TEMP/trust_push_key"',
            "printf '%s\\n' 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > "
            '"$RUNNER_TEMP/trust_push_known_hosts"',
            "git@github.com:Lore-Hex/quill-cloud-proxy.git",
        ):
            self.assertIn(line, deploy_commit["run"])
            self.assertIn(line.replace("$RUNNER_TEMP", "${RUNNER_TEMP}"), script)
        self.assertIn('git push "${PUSH_REMOTE}" HEAD:main', script)
        # Never a forced push, a rebase or a merge: a refused push reads main again.
        for word in ("--force", "push -f", "+HEAD", "git rebase", "git merge", "git pull"):
            self.assertNotIn(word, code(script))

    def test_the_reissue_does_nothing_more_when_there_is_no_list(self) -> None:
        wait = steps("reissue-custody-list.yml", "reissue")[-1]
        self.assertEqual(wait["if"], "${{ steps.publish.outputs.list_sha256 != '' }}")
        self.assertEqual(step("reissue-custody-list.yml", "reissue", "publish")["run"],
                         "bash tools/custody-list-step.sh publish reissue")
        self.assertNotIn("if", steps("prune-custody-list.yml", "prune")[-1])

    def test_the_freshness_check_is_a_job_of_its_own(self) -> None:
        document = workflow("verify-trust-freshness.yml")
        self.assertEqual(sorted(document["jobs"]), ["custody-list", "verify"])
        job = document["jobs"]["custody-list"]
        self.assertNotIn("needs", job)
        self.assertNotIn("if", job)
        # The job that was there has the steps it had.
        self.assertEqual([item.get("name", item.get("uses", item.get("run"))) for item in document["jobs"]["verify"]["steps"]],
                         ["actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                          "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065", "pip install cbor2",
                          "Compare PUBLISHED bytes to live attestations", "Open an issue on drift"])
        check = step("verify-trust-freshness.yml", "custody-list", "Check the newest signed custody list")
        self.assertIn("bash tools/custody-list-step.sh freshness", check["run"])
        self.assertIn("set -o pipefail", check["run"])
        self.assertNotIn("continue-on-error", check)
        # The script's own four looks ten minutes apart, inside a limit on the
        # job: a hung job would hold the workflow's concurrency group, and with
        # it the next run of the job above.
        self.assertNotIn("CUSTODY_FRESHNESS", text("verify-trust-freshness.yml"))
        self.assertNotIn("env", check)
        self.assertGreater(job["timeout-minutes"], 30)
        self.assertLessEqual(job["timeout-minutes"], 60)
        issue = step("verify-trust-freshness.yml", "custody-list", "Open an issue when the custody list is stale or too long")
        self.assertEqual(issue["if"], "failure()")
        self.assertIn("prune-custody-list.yml", issue["run"])
        self.assertIn("reissue-custody-list.yml", issue["run"])

    def test_the_tests_run_in_ci(self) -> None:
        listed = step("ci.yml", "trust-page-validation", "Test deploy gate helpers")["run"].splitlines()
        for name in ("test_custody_list.py", "test_custody_list_step.py", "test_custody_list_workflows.py"):
            self.assertIn(f"python3 tools/{name}", [line.strip() for line in listed])
            self.assertTrue((ROOT / "tools" / name).is_file())

    def test_the_checker_requires_the_new_bundle_format_at_the_custody_paths(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("check_trust_signatures", ROOT / "tools/check-trust-signatures.py")
        assert spec is not None and spec.loader is not None
        check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check)
        for path in ("gcp/custody-accepted.json", "trust/gcp/custody-accepted.json"):
            self.assertEqual(check.plane_of(path), "gcp")
            self.assertTrue(check.protobuf_bundle(path))
        for path in ("custody-accepted.json", "trust/custody-accepted.json", "aws/custody-accepted.json",
                     "gcp/custody-accepted.json.sig", "gcp/custody-accepted-old.json"):
            self.assertIsNone(check.plane_of(path))
        self.assertEqual(MEDIA_TYPE, "application/vnd.dev.sigstore.bundle.v0.3+json")


if __name__ == "__main__":
    unittest.main()
