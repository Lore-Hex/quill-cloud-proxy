"""Offline structural and shell-contract tests for release-boundary continuity."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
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
ENTRY_STEP = "Verify release continuity before rollout"
REPORT_STEP = "Report machines outside the inventory"
# Both stages use exactly the same CLI, outputs and time for entry.
ENTRY_STEP_CONTRACT = {
    "name": ENTRY_STEP,
    "id": "continuity-before",
    "timeout-minutes": 26,
    "env": {
        "INCOMING_DIGEST": "${{ needs.build-and-release.outputs.image_digest }}",
        "POLICY_SHA256": "${{ needs.build-and-release.outputs.stage_d_policy_sha256 }}",
        "GH_TOKEN": "${{ github.token }}",
    },
    "run": (
        'set -euo pipefail\n'
        'baseline_file="$(mktemp "${RUNNER_TEMP}/continuity-baseline-XXXXXX")"\n'
        'trap \'rm -f "$baseline_file"\' EXIT\n'
        'timeout -s 9 1510s "${RUNNER_TEMP}/proof-verifier/bin/python" -m tools.release_continuity before --run "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --source "$GITHUB_SHA" --incoming "$INCOMING_DIGEST" --policy-sha256 "$POLICY_SHA256" > "$baseline_file"\n'
        'python3 - "$baseline_file" <<\'PY\'\n'
        'import os, re, sys\n'
        '\n'
        'with open(sys.argv[1], "rb") as handle:\n'
        '    raw = handle.read(65538)\n'
        'if len(raw) > 65537:\n'
        '    raise SystemExit("continuity baseline exceeds size limit")\n'
        'if raw.endswith(b"\\n"):\n'
        '    raw = raw[:-1]\n'
        'if not (1 <= len(raw) <= 65536 and re.fullmatch(rb"[0-9a-fA-F]+", raw)):\n'
        '    raise SystemExit("continuity baseline must be a single hex line <=65536 chars")\n'
        'with open(os.environ["GITHUB_OUTPUT"], "ab") as output:\n'
        '    output.write(b"baseline=" + raw + b"\\n")\n'
        'PY\n'
    ),
}
REPORT_WARNING = (
    "::warning::release continuity: the report of a rule that does not block yet did not complete"
)


def _reporting_stage(jobs: dict) -> dict:
    """Reconstruct the earlier, isolated report for its shell and mutation tests."""
    fixture = copy.deepcopy(jobs)
    job = fixture["continuity-before"]
    at = job["steps"].index(_step_by_name(job, ENTRY_STEP))
    job["steps"].insert(at + 1, {
        "name": REPORT_STEP,
        "continue-on-error": True,
        "timeout-minutes": 2,
        "env": {"INCOMING_DIGEST": "${{ needs.build-and-release.outputs.image_digest }}"},
        "run": (
            "set -euo pipefail\n"
            'if ! timeout -s 9 110s "${RUNNER_TEMP}/proof-verifier/bin/python" -B -m tools.release_continuity outside '
            '--run "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --source "$GITHUB_SHA" --incoming "$INCOMING_DIGEST"; then\n'
            f"  echo '{REPORT_WARNING}'\n"
            "fi\n"
        ),
    })
    return fixture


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


class ClosingCommitTests(unittest.TestCase):
    """The step that publishes the final set, as a whole, against a repository whose main moves.

    GitHub refuses a push when main has moved since the fetch. The step has to
    start again from the new main then: a run that ends there has rolled out
    everywhere and keeps its deploy reservation.
    """

    IMAGE_REF = f"registry.example/enclave:gcp-release-{SYNTHETIC_SHA[:8]}"
    FINAL = f"[bot] finalize enclave release {SYNTHETIC_DIGEST_NEW}"
    # Counts the pushes, and moves main at the first ones.
    MOVE = """#!/bin/sh
n=$(($(cat "$PUSHES" 2>/dev/null || echo 0) + 1))
echo "$n" > "$PUSHES"
[ "$n" -le "$MOVES" ] || exit 0
unset $("$REAL_GIT" rev-parse --local-env-vars)
cd "$OTHER" && "$REAL_GIT" pull -q origin main && echo "$n" > "merged-$n" || exit 0
[ -z "$ALSO_CHANGE" ] || echo >> "$ALSO_CHANGE"
"$REAL_GIT" add -A && "$REAL_GIT" commit -q -m "merged $n" && "$REAL_GIT" push -q origin HEAD:main
exit 0
"""
    # git, except that main can move right before a push, and that the first
    # fetches and the answers to the first pushes can be lost. THEN is what
    # somebody else commits to main right after such a push.
    GIT = """#!/bin/sh
if [ "$1" = fetch ] && [ "${LOST_FETCHES:-0}" -gt "$(cat "$FETCHES" 2>/dev/null || echo 0)" ]; then
  echo $(($(cat "$FETCHES" 2>/dev/null || echo 0) + 1)) > "$FETCHES"
  exit 128
fi
[ "$1" != push ] || [ "$WHEN" != before ] || move
"$REAL_GIT" "$@"
code=$?
if [ "$1" = push ] && [ "${LOST_ANSWERS:-0}" -ge "$(cat "$PUSHES")" ]; then
  [ -z "${THEN:-}" ] || (cd "$OTHER" && "$REAL_GIT" pull -q origin main && sh -ec "$THEN" && "$REAL_GIT" push -q origin HEAD:main) >&2
  exit 1
fi
exit $code
"""

    def setUp(self) -> None:
        jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
        self.script = _step_by_name(
            jobs["finalize-trust-artifacts"],
            "Publish only the fully rolled-out digest in source artifacts",
        )["run"]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.origin, self.work, self.other = (self.root / name for name in ("origin.git", "work", "other"))
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        (bin_dir / "python3").symlink_to(sys.executable)
        stand_ins = {
            "git": self.GIT,
            "move": self.MOVE,
            "sleep": "#!/bin/sh\nexit 0\n",
            # Where git has the deploy key, it goes to GitHub through ssh.
            "ssh": '#!/bin/sh\necho "$@" > "$SSH_CALL"\nexec git-receive-pack "$ORIGIN"\n',
        }
        if shutil.which("sha256sum", path="/usr/bin:/bin") is None:
            stand_ins["sha256sum"] = '#!/bin/sh\nexec shasum -a 256 "$@"\n'
        for name, text in stand_ins.items():
            (bin_dir / name).write_text(text, encoding="utf-8")
            (bin_dir / name).chmod(0o755)
        real_git = shutil.which("git", path="/usr/bin:/bin")
        assert real_git is not None
        self.env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(self.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "REAL_GIT": real_git,
            "GITHUB_SHA": SYNTHETIC_SHA,
            "GITHUB_RUN_NUMBER": SYNTHETIC_RUN_NUMBER,
            "GITHUB_OUTPUT": str(self.root / "output"),
            "RUNNER_TEMP": str(self.root),
            "IMAGE_REF": self.IMAGE_REF,
            "IMAGE_DIGEST": SYNTHETIC_DIGEST_NEW,
            "TR_TRUST_PUSH_DEPLOY_KEY": "",
            "PUSHES": str(self.root / "pushes"),
            "FETCHES": str(self.root / "fetches"),
            "SSH_CALL": str(self.root / "ssh-call"),
            "ORIGIN": str(self.origin),
            "OTHER": str(self.other),
            "MOVES": "0",
            "WHEN": "during",
            "ALSO_CHANGE": "",
        }
        self._git(self.root, "config", "--global", "user.name", "someone")
        self._git(self.root, "config", "--global", "user.email", "someone@example.invalid")
        self._git(self.root, "config", "--global", "init.defaultBranch", "main")
        self._git(self.root, "init", "-q", "--bare", str(self.origin))
        self._git(self.root, "clone", "-q", str(self.origin), str(self.work))
        self._git(self.work, "checkout", "-q", "-B", "main")
        (self.work / "tools").mkdir()
        for tool in ("write-trust-artifacts.py", "write-stage-d-policy.py"):
            shutil.copyfile(ROOT / "tools" / tool, self.work / "tools" / tool)
        self._tool(
            "write-trust-artifacts.py", "--out-dir", "trust-page", "--commit", SYNTHETIC_SHA[:8],
            "--image-reference", self.IMAGE_REF, "--image-digest", SYNTHETIC_DIGEST_NEW,
            "--accepted-image-digests", SYNTHETIC_DIGEST_OLD,
            "--accepted-image-references", "registry.example/enclave:gcp-release-00000000",
        )
        self._tool(
            "write-stage-d-policy.py", "--output", "trust-page/gcp/stage-d-accepted.json",
            "--github-run-number", SYNTHETIC_RUN_NUMBER, "--kind", "transitional",
            "--issued-at", "2026-12-13T00:00:00Z", "--incoming-digest", SYNTHETIC_DIGEST_NEW,
            "--running-digest", SYNTHETIC_DIGEST_OLD,
        )
        policy = self.work / "trust-page" / "gcp" / "stage-d-accepted.json"
        (self.work / "trust-page" / "trust" / "gcp").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(policy, self.work / "trust-page" / "trust" / "gcp" / policy.name)
        self.env["EXPECTED_POLICY_SHA256"] = hashlib.sha256(policy.read_bytes()).hexdigest()
        self._git(self.work, "add", "-A")
        self._git(self.work, "commit", "-q", "-m", "transition")
        self._git(self.work, "push", "-q", "origin", "main")
        self._git(self.root, "clone", "-q", str(self.origin), str(self.other))
        hook = self.work / ".git" / "hooks" / "pre-push"
        hook.parent.mkdir(exist_ok=True)
        # git runs it when it has read where main is, and before it sends.
        hook.write_text('#!/bin/sh\n[ "$WHEN" != during ] || move\n', encoding="utf-8")
        hook.chmod(0o755)

    def _git(self, where: Path, *args: str) -> str:
        return subprocess.run(
            [self.env["REAL_GIT"], *args], cwd=where, env=self.env, check=True, capture_output=True, text=True, timeout=30
        ).stdout

    def _tool(self, name: str, *args: str) -> None:
        subprocess.run([sys.executable, f"tools/{name}", *args], cwd=self.work, check=True, timeout=30)

    def _close(self, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "-c", self.script], cwd=self.work, env={**self.env, **env}, capture_output=True, text=True, timeout=60
        )

    def _subjects(self) -> list[str]:
        return self._git(self.origin, "log", "--format=%s", "main").splitlines()

    def _on_main(self, path: str) -> bytes:
        return self._git(self.origin, "show", f"main:{path}").encode("utf-8")

    def _assert_published(self, proc: subprocess.CompletedProcess[str], *, merged: int, pushes: int) -> None:
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual((self.root / "pushes").read_text(encoding="utf-8").strip(), str(pushes))
        self.assertEqual(
            self._subjects(), [self.FINAL] + [f"merged {n}" for n in range(merged, 0, -1)] + ["transition"]
        )
        for n in range(1, merged + 1):
            self.assertEqual(self._on_main(f"merged-{n}"), f"{n}\n".encode())
        release_bytes = self._on_main("trust-page/gcp-release.json")
        self.assertEqual(self._on_main("trust-page/trust/gcp-release.json"), release_bytes)
        published = json.loads(release_bytes)
        self.assertEqual(published["release_state"], "current")
        self.assertEqual(published["accepted_image_digests"], [SYNTHETIC_DIGEST_NEW])
        policy_bytes = self._on_main("trust-page/gcp/stage-d-accepted.json")
        self.assertEqual(self._on_main("trust-page/trust/gcp/stage-d-accepted.json"), policy_bytes)
        policy = json.loads(policy_bytes)
        self.assertEqual((policy["kind"], policy["sequence"]), ("final", 2 * int(SYNTHETIC_RUN_NUMBER) + 1))
        self.assertEqual(policy["image_digests"], [SYNTHETIC_DIGEST_NEW])
        self.assertEqual(
            (self.root / "output").read_text(encoding="utf-8"),
            f"policy_sha256={hashlib.sha256(policy_bytes).hexdigest()}\n",
        )

    def _assert_not_published(self, proc: subprocess.CompletedProcess[str], *, merged: int, pushes: int) -> None:
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual((self.root / "pushes").read_text(encoding="utf-8").strip(), str(pushes))
        self.assertEqual(self._subjects(), [f"merged {n}" for n in range(merged, 0, -1)] + ["transition"])
        self.assertFalse((self.root / "output").exists())

    def test_the_final_set_is_published_at_the_first_push_when_main_rests(self) -> None:
        self._assert_published(self._close(), merged=0, pushes=1)

    def test_a_merge_between_the_fetch_and_the_push_costs_one_more_attempt(self) -> None:
        self._assert_published(self._close(MOVES="1", WHEN="before"), merged=1, pushes=2)

    def test_a_merge_during_the_push_costs_one_more_attempt(self) -> None:
        self._assert_published(self._close(MOVES="1"), merged=1, pushes=2)

    def test_four_merges_in_a_row_are_survived(self) -> None:
        self._assert_published(self._close(MOVES="4"), merged=4, pushes=5)

    def test_after_five_refused_pushes_the_step_fails(self) -> None:
        proc = self._close(MOVES="9")
        self._assert_not_published(proc, merged=5, pushes=5)
        self.assertIn("::error::it could not be confirmed", proc.stdout)

    def test_the_release_is_checked_again_on_the_new_main(self) -> None:
        proc = self._close(MOVES="1", ALSO_CHANGE="trust-page/trust/gcp-release.json")
        self._assert_not_published(proc, merged=1, pushes=1)
        self.assertIn("gcp-release.json drifted", proc.stderr)

    def test_the_policy_is_checked_again_on_the_new_main(self) -> None:
        proc = self._close(MOVES="1", ALSO_CHANGE="trust-page/trust/gcp/stage-d-accepted.json")
        self._assert_not_published(proc, merged=1, pushes=1)
        self.assertIn("stage-d-accepted.json drifted", proc.stderr)

    def test_a_push_whose_answer_was_lost_is_not_made_twice(self) -> None:
        self._assert_published(self._close(LOST_ANSWERS="1"), merged=0, pushes=1)

    def test_the_last_push_is_looked_for_too(self) -> None:
        self._assert_published(self._close(MOVES="4", LOST_ANSWERS="5"), merged=4, pushes=5)

    def test_a_later_merge_does_not_hide_a_push_whose_answer_was_lost(self) -> None:
        proc = self._close(LOST_ANSWERS="1", THEN="echo > later && git add later && git commit -q -m later")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self._subjects(), ["later", self.FINAL, "transition"])
        policy = self._on_main("trust-page/gcp/stage-d-accepted.json")
        self.assertEqual(json.loads(policy)["kind"], "final")
        self.assertEqual(
            (self.root / "output").read_text(encoding="utf-8"), f"policy_sha256={hashlib.sha256(policy).hexdigest()}\n"
        )

    def test_a_final_set_that_was_taken_back_is_published_again(self) -> None:
        proc = self._close(LOST_ANSWERS="1", THEN="git revert --no-edit HEAD && git commit -q --amend -m taken-back")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self._subjects(), [self.FINAL, "taken-back", self.FINAL, "transition"])
        policy = self._on_main("trust-page/gcp/stage-d-accepted.json")
        self.assertEqual(json.loads(policy)["kind"], "final")
        self.assertEqual(
            (self.root / "output").read_text(encoding="utf-8"), f"policy_sha256={hashlib.sha256(policy).hexdigest()}\n"
        )

    def test_a_final_set_that_was_changed_on_main_fails_the_step(self) -> None:
        # The commit leaves the second file as the transition had it.
        for path in ("trust-page/gcp-release.json", "trust-page/trust/image-digest-gcp.txt"):
            with self.subTest(path):
                self.setUp()
                proc = self._close(LOST_ANSWERS="1", THEN=f"echo >> {path}; git commit -q -a -m changed")
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(self._subjects(), ["changed", self.FINAL, "transition"])
                self.assertFalse((self.root / "output").exists())

    def test_the_step_names_every_file_of_the_final_set(self) -> None:
        self._assert_published(self._close(), merged=0, pushes=1)
        [line] = [line for line in self.script.splitlines() if line.startswith("final_set=(")]
        named = subprocess.run(
            ["bash", "-c", line + "\nprintf '%s\\n' \"${final_set[@]}\""], check=True, capture_output=True, text=True
        ).stdout.split()
        # Nothing but the two writers' files is below trust-page here.
        self.assertEqual(
            sorted(named), self._git(self.origin, "ls-tree", "-r", "--name-only", "main", "trust-page").splitlines()
        )

    def test_main_that_cannot_be_fetched_is_asked_again(self) -> None:
        self._assert_published(self._close(LOST_FETCHES="4"), merged=0, pushes=1)

    def test_the_deploy_key_pushes_and_is_tried_again_too(self) -> None:
        proc = self._close(MOVES="1", TR_TRUST_PUSH_DEPLOY_KEY="stand-in")
        self._assert_published(proc, merged=1, pushes=2)
        key = self.root / "trust_push_key"
        self.assertEqual(key.read_text(encoding="utf-8"), "stand-in\n")
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        call = (self.root / "ssh-call").read_text(encoding="utf-8")
        for part in (f"-i {key}", "IdentitiesOnly=yes", f"UserKnownHostsFile={self.root}/trust_push_known_hosts",
                     "git@github.com git-receive-pack 'Lore-Hex/quill-cloud-proxy.git'"):
            self.assertIn(part, call)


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
                expected_cli += ' --policy-sha256 "$POLICY_SHA256"'
            self.assertIn(expected_cli, verify["run"], job_name)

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
                # Exercise the release step with only jq and a stand-in for
                # the reservation command, including the failure exit.
                with tempfile.TemporaryDirectory() as root:
                    (Path(root) / "jq").symlink_to(shutil.which("jq"))
                    standin = (
                        'python3() {\n'
                        '  [[ "$*" = "tools/cloud-rollout.py release --cloud gcp" ]] || return 98\n'
                        '  echo "$TR_DEPLOY_OUTCOME"\n'
                        '}\n'
                    )
                    proc = subprocess.run(
                        ["/bin/bash", "-c", standin + release_script],
                        cwd=root,
                        env={"PATH": root, "RESULTS": json.dumps(payload)},
                        text=True,
                        capture_output=True,
                        timeout=5,
                    )
                    self.assertEqual(proc.returncode, 0 if expected == "success" else 1)
                    self.assertEqual(proc.stdout.splitlines()[0], expected)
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
        self, stdout_bytes: bytes, *, exit_code: int = 0
    ) -> tuple[subprocess.CompletedProcess[str], str, str, dict]:
        step = _step_by_name(self.jobs["continuity-before"], "Verify release continuity before rollout")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload_file = root / "payload.bin"
            payload_file.write_bytes(stdout_bytes)
            bin_dir, timeout_record, captured = self._make_runtime_stub(
                root,
                """
import json, os, sys
from pathlib import Path
Path(os.environ["CAPTURED"]).write_text(json.dumps({
    "argv": sys.argv[1:],
    "has_gh_token": "GH_TOKEN" in os.environ,
    "gh_token_is_the_jobs": os.environ.get("GH_TOKEN") == os.environ["EXPECTED_READER"],
}), encoding="utf-8")
sys.stdout.buffer.write(Path(os.environ["PAYLOAD_FILE"]).read_bytes())
sys.stdout.buffer.flush()
raise SystemExit(int(os.environ["STUB_EXIT"]))
""",
            )
            gh_output = root / "github-output.txt"
            gh_output.touch()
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
                "POLICY_SHA256": SYNTHETIC_POLICY_SHA256,
                "GH_TOKEN": SYNTHETIC_READER,
                # For the stub alone: it compares and records only the outcome.
                "EXPECTED_READER": SYNTHETIC_READER,
                "GITHUB_OUTPUT": str(gh_output),
                "TIMEOUT_RECORD": str(timeout_record),
                "CAPTURED": str(captured),
                "PAYLOAD_FILE": str(payload_file),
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
                gh_output.read_text(encoding="utf-8"),
                timeout_record.read_text(encoding="utf-8").strip() if timeout_record.exists() else "",
                json.loads(captured.read_text(encoding="utf-8")) if captured.exists() else {},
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
                proc, gh_out, timeout_arg, info = self._run_before_step(payload)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(gh_out, f"baseline={expected}\n")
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
                    ],
                )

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
                proc, gh_out, _, _ = self._run_before_step(payload, exit_code=rc)
                self.assertNotEqual(proc.returncode, 0)
                self.assertNotIn(SYNTHETIC_READER, proc.stdout + proc.stderr + gh_out)
                self.assertEqual(gh_out, "")
                self.assertEqual(proc.stdout, "")
                self.assertNotIn("deadbeef", proc.stdout + proc.stderr)
                self.assertNotIn("ef01", proc.stdout + proc.stderr)

    def test_entry_checks_outside_inventory_between_reservation_checks(self) -> None:
        self.assertIs(continuity.OUTSIDE_INVENTORY_BLOCKS, True)
        job = self.jobs["continuity-before"]
        steps = job["steps"]
        entry = _step_by_name(job, ENTRY_STEP)
        self.assertEqual(entry, ENTRY_STEP_CONTRACT)
        at = steps.index(entry)
        self.assertEqual(
            [s.get("name") for s in steps[at - 1:]],
            ["Verify shared cloud reservation before pre-rollout continuity check",
             ENTRY_STEP, "Verify shared cloud reservation after pre-rollout continuity check"],
        )
        self.assertNotIn(REPORT_STEP, json.dumps(self.jobs))
        self.assertNotIn("release_continuity outside", json.dumps(self.jobs))
        self.assertEqual(job["outputs"], {"baseline": "${{ steps.continuity-before.outputs.baseline }}"})
        self.assertEqual(
            set(re.findall(r"\bsteps\.([A-Za-z0-9_-]+)", json.dumps(job))),
            {"cosign-install", "continuity-before"},
        )

    def test_reporting_stage_judges_the_rule_in_a_step_of_its_own(self) -> None:
        self._assert_report_isolated(_reporting_stage(self.jobs))

    def _assert_report_isolated(self, jobs: dict) -> None:
        job = jobs["continuity-before"]
        steps = job["steps"]
        names = [s.get("name") for s in steps]
        entry_idx = names.index(ENTRY_STEP)
        # Entry is the step it is without the rule: nothing of the rule is in it.
        self.assertEqual(steps[entry_idx], ENTRY_STEP_CONTRACT)
        # The report comes right after it, and only once it has passed (no
        # condition of its own). It fails alone and has a time of its own.
        self.assertEqual(names.count(REPORT_STEP), 1)
        report = steps[entry_idx + 1]
        self.assertEqual(report.get("name"), REPORT_STEP)
        self.assertEqual(sorted(report), ["continue-on-error", "env", "name", "run", "timeout-minutes"])
        self.assertIs(report["continue-on-error"], True)
        self.assertEqual(report["timeout-minutes"], 2)
        self.assertEqual(report["env"], {"INCOMING_DIGEST": "${{ needs.build-and-release.outputs.image_digest }}"})
        self.assertNotIn("secrets.", json.dumps(report))
        # It prints, and writes to no file: not to the job's outputs or
        # environment, and to none that another step could read.
        self.assertEqual(
            report["run"],
            "set -euo pipefail\n"
            'if ! timeout -s 9 110s "${RUNNER_TEMP}/proof-verifier/bin/python" -B -m tools.release_continuity outside '
            '--run "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --source "$GITHUB_SHA" --incoming "$INCOMING_DIGEST"; then\n'
            f"  echo '{REPORT_WARNING}'\n"
            "fi\n",
        )
        # Its limit ends it before its step's, and gives the check its time.
        outer = int(re.search(r"timeout -s 9 (\d+)s", report["run"]).group(1))
        self.assertGreater(outer, continuity.REPORT_SECONDS)
        self.assertLess(outer, report["timeout-minutes"] * 60)
        # Nothing refers to it. It has no id; the job hands on entry's baseline
        # alone; no expression of the job names a step but the two it named
        # before the report; and the step after it is the reservation check.
        self.assertEqual(job["outputs"], {"baseline": "${{ steps.continuity-before.outputs.baseline }}"})
        self.assertEqual(
            set(re.findall(r"\bsteps\.([A-Za-z0-9_-]+)", json.dumps(job))),
            {"cosign-install", "continuity-before"},
        )
        self.assertEqual(
            [s.get("name") for s in steps[entry_idx + 2:]],
            ["Verify shared cloud reservation after pre-rollout continuity check"],
        )
        self.assertNotIn("outside", json.dumps(steps[entry_idx + 2:]))
        for other_name, other in jobs.items():
            if other_name != "continuity-before":
                self.assertNotIn("release_continuity outside", json.dumps(other), other_name)

    def _run_report_step(
        self, *, exit_code: int, printed: str
    ) -> tuple[subprocess.CompletedProcess[str], str, dict, dict, list[str]]:
        """Runs the report step as the job does, with a stand-in for the check
        that prints ``printed`` and exits with ``exit_code``. Returns the
        process, the time limit it gave the check, what the stand-in
        recorded, what is in each file that the runner hands a step for its
        outputs, and every file under ``$RUNNER_TEMP`` that the step made."""
        step = _step_by_name(_reporting_stage(self.jobs)["continuity-before"], REPORT_STEP)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, timeout_record, captured = self._make_runtime_stub(
                root,
                """
import json, os, sys
from pathlib import Path
Path(os.environ["CAPTURED"]).write_text(json.dumps({"argv": sys.argv[1:]}), encoding="utf-8")
sys.stdout.write(os.environ["STUB_PRINTS"])
sys.stdout.flush()
raise SystemExit(int(os.environ["STUB_EXIT"]))
""",
            )
            handed = {
                name: root / f"{name.lower()}.txt"
                for name in ("GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_STATE", "GITHUB_PATH", "GITHUB_STEP_SUMMARY")
            }
            for path in handed.values():
                path.touch()
            existing = {str(p.relative_to(root)) for p in root.rglob("*")}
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
                "TIMEOUT_RECORD": str(timeout_record),
                "CAPTURED": str(captured),
                "STUB_EXIT": str(exit_code),
                "STUB_PRINTS": printed,
                **{name: str(path) for name, path in handed.items()},
            }
            proc = subprocess.run(
                ["bash", "-c", wrapper + step["run"]],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            made = sorted(
                str(p.relative_to(root)) for p in root.rglob("*")
                if str(p.relative_to(root)) not in existing and p not in (timeout_record, captured)
            )
            return (
                proc,
                timeout_record.read_text(encoding="utf-8").strip() if timeout_record.exists() else "",
                json.loads(captured.read_text(encoding="utf-8")) if captured.exists() else {},
                {name: path.read_text(encoding="utf-8") for name, path in handed.items()},
                made,
            )

    def test_the_report_step_prints_what_the_rule_finds_and_hands_nothing_on(self) -> None:
        refused = continuity.NOTE_OUTPUT.format("outside_inventory") + "\n"
        nothing = continuity.REPORT_OUTPUT + "\n"
        for label, exit_code, printed, shown in (
            ("would_refuse", 0, refused, refused),
            ("would_refuse_nothing", 0, nothing, nothing),
            # A check that its limit ends, or that fails, leaves a warning.
            ("ended_by_its_limit", 137, "", REPORT_WARNING + "\n"),
            ("failed", 1, "", REPORT_WARNING + "\n"),
        ):
            with self.subTest(case=label):
                proc, timeout_arg, info, handed, made = self._run_report_step(
                    exit_code=exit_code, printed=printed
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual((proc.stdout, proc.stderr), (shown, ""))
                self.assertEqual(timeout_arg, "110s")
                self.assertEqual(
                    info["argv"],
                    [
                        "-B",
                        "-m",
                        "tools.release_continuity",
                        "outside",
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
                self.assertEqual(handed, dict.fromkeys(handed, ""))
                self.assertEqual(made, [])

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
        start_marker = "git reset --hard FETCH_HEAD\n"
        write_marker = "python3 tools/write-trust-artifacts.py"
        start_idx = run_script.index(start_marker)
        write_idx = run_script.index(write_marker)
        self.assertLess(start_idx, write_idx)
        revalidation = "set -euo pipefail\n" + run_script[start_idx + len(start_marker) : write_idx]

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
        now: int | str = 3700,
        date_status: int = 0,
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
            "date": '[ "$*" = "+%s" ] || exit 96\ncat "$CLOCK"\nexit "$DATE_STATUS"\n',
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
                "DATE_STATUS": str(date_status),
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
        # Even a plausible timestamp from a failed clock read is unusable.
        for now, status in (("soon", 0), ("", 0), ("1" * 13, 0), (12345, 1)):
            with self.subTest(now=now, status=status):
                proc, log, info = self._run_last_wave(
                    mode=("mark",), **nothing_else, now=now, date_status=status
                )
                self.assertEqual((proc.returncode, proc.stdout, log, info), (1, "", [], {}))
                self.assertEqual(proc.stderr, "last-wave check: the start of its step is not known\n")
        proc, log, info = self._run_last_wave("deadbeef", mark="soon")
        self.assertEqual((proc.returncode, proc.stderr), (1, "last-wave check: the start of its step is not known\n"))
        self.assertEqual((log, info), ([], {}))
        proc, log, info = self._run_last_wave(mode=("mark", "again"), **nothing_else)
        self.assertEqual((proc.returncode, proc.stdout, log), (2, "", []))

    def test_wave_failure_stops_before_the_last_region(self) -> None:
        """Run both step bodies with only shell functions for their commands."""
        rollout = self.jobs["rollout"]
        _, wave_name, last = release.ROLLOUT_STEPS
        wave = _step_by_name(rollout, wave_name)
        west = _step_by_name(rollout, last)
        for step in (wave, west):
            self.assertNotIn("continue-on-error", step)
            self.assertNotIn("if", step)
        stubs = r"""
date() { echo 1100; }
bash() {
  case "$1 $2" in
    "tools/last-wave-continuity.sh mark")
      echo mark >&2
      echo 1000
      return "$MARK_STATUS" ;;
    "tools/roll-secondary-wave.sh --")
      [[ -z "${BASELINE+x}" && -z "${LAST_WAVE_MARK+x}" ]] || return 96
      echo wave >&2
      return "$WAVE_STATUS" ;;
    "tools/last-wave-continuity.sh check")
      [[ "$BASELINE" == deadbeef && "$LAST_WAVE_MARK" == 1000 ]] || return 97
      echo check >&2
      return "$CHECK_STATUS" ;;
    "tools/roll-secondary-region.sh us-west1")
      echo west >&2 ;;
    *) return 98 ;;
  esac
}
"""
        for mark, prior, check, status, trace in (
            (1, 0, 0, 1, ["mark"]),
            (0, 7, 0, 7, ["mark", "wave"]),
            (0, 0, 1, 1, ["mark", "wave", "check"]),
            (0, 0, 124, 124, ["mark", "wave", "check"]),
            (0, 0, 137, 137, ["mark", "wave", "check"]),
            (0, 0, 0, 0, ["mark", "wave", "check", "west"]),
        ):
            with self.subTest(mark=mark, wave=prior, check=check), tempfile.TemporaryDirectory() as root:
                # The following step requires success. Run the bodies in
                # order with the runner's default errexit and no executables.
                proc = subprocess.run(
                    ["/bin/bash", "-e", "-c", stubs + wave["run"] + "\n" + west["run"]],
                    cwd=root, text=True, capture_output=True, timeout=5,
                    env={"PATH": root, "BASELINE": "deadbeef", "MARK_STATUS": str(mark),
                         "WAVE_STATUS": str(prior), "CHECK_STATUS": str(check),
                         "TR_US_WEST_FORWARD_SECONDS": west["env"]["TR_US_WEST_FORWARD_SECONDS"]},
                )
                self.assertEqual((proc.returncode, proc.stderr.splitlines()), (status, trace))
                self.assertEqual(proc.stdout, "")

    def test_primary_recovery_precedes_the_mark_and_preserves_failure(self) -> None:
        rollout = self.jobs["rollout"]
        recovery = _step_by_name(rollout, "Recover us-central1 after any failed rollout step")
        wave = _step_by_name(rollout, release.ROLLOUT_STEPS[1])
        self.assertLess(rollout["steps"].index(recovery), rollout["steps"].index(wave))
        self.assertEqual(recovery["if"], "${{ always() && (failure() || steps.canary_us.outcome == 'failure') }}")
        self.assertNotIn("continue-on-error", recovery)
        # Neither a successful recovery nor a failed one permits a new wave.
        standin = r"""
bash() {
  [[ "$1 $2" == "tools/recover-gcp-region.sh us-central1" ]] || return 98
  echo recovery
  return "$RECOVERY_STATUS"
}
"""
        for status in (0, 1, 65):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as root:
                proc = subprocess.run(
                    ["/bin/bash", "-e", "-c", standin + recovery["run"]],
                    cwd=root, text=True, capture_output=True, timeout=5,
                    env={"PATH": root, "RECOVERY_STATUS": str(status)},
                )
                self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (status or 1, "recovery\n", ""))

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
                'last_wave_mark="$(bash tools/last-wave-continuity.sh mark)" || exit 1',
                "bash tools/roll-secondary-wave.sh \\",
            ],
        )
        # The wave is given the regions of its step in the table of the
        # release's actions.
        rolled = tuple(
            commands[at + 1].removesuffix(" \\") for at, line in enumerate(commands) if line == "-- \\"
        )
        self.assertEqual(rolled, gate.ACTIONS[wave_name])
        # The check's exit status is the step's exit status.
        self.assertEqual(
            commands[-1],
            'BASELINE="${baseline}" LAST_WAVE_MARK="${last_wave_mark}" '
            "bash tools/last-wave-continuity.sh check",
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
        for step in (renewal, west):
            self.assertNotIn("if", step)
            self.assertNotIn("continue-on-error", step)
        self.assertNotIn("continue-on-error", rollout)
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

        steps = self.ci["jobs"]["trust-tools"]["steps"]
        rehearsal = next(s for s in steps if s.get("name") == "Rehearse replacement decisions offline")
        for line in (
            "python3 -m unittest tools.test_replacement_proof",
            "python3 -m unittest tools.test_replacement_metadata tools.test_replacement_final",
            "python3 -m unittest tools.test_replacement_journal",
            "python3 -m unittest tools.test_replacement_admission",
            "python3 -m unittest tools.test_replacement_action",
        ):
            self.assertIn(line, rehearsal["run"])
        continuity = next(s for s in steps if s.get("name") == "Test the deployment interlock and release continuity")
        self.assertEqual(continuity["run"].splitlines(), [
            "python3 -m unittest tools.test_deployment_interlock tools.test_release_continuity tools.test_continuity_workflow",
        ])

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

        steps = self.ci["jobs"]["trust-tools"]["steps"]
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

        report_mutations = (
            ("report_blocks", lambda j: _step_by_name(j["continuity-before"], REPORT_STEP).pop("continue-on-error")),
            ("report_without_its_time", lambda j: _step_by_name(j["continuity-before"], REPORT_STEP).pop("timeout-minutes")),
            ("report_named", lambda j: _step_by_name(j["continuity-before"], REPORT_STEP).__setitem__("id", "report")),
            (
                "report_after_a_failed_entry",
                lambda j: _step_by_name(j["continuity-before"], REPORT_STEP).__setitem__("if", "${{ !cancelled() }}"),
            ),
            (
                "report_hands_on_what_it_found",
                lambda j: replace_in_step(
                    j["continuity-before"], REPORT_STEP, '"$INCOMING_DIGEST"; then', '"$INCOMING_DIGEST" >> "$GITHUB_OUTPUT"; then'
                ),
            ),
            (
                "report_before_entry",
                lambda j: j["continuity-before"]["steps"].insert(
                    j["continuity-before"]["steps"].index(_step_by_name(j["continuity-before"], ENTRY_STEP)),
                    j["continuity-before"]["steps"].pop(
                        j["continuity-before"]["steps"].index(_step_by_name(j["continuity-before"], REPORT_STEP))
                    ),
                ),
            ),
            (
                "later_step_reads_the_report",
                lambda j: j["continuity-before"]["steps"][-1].__setitem__("if", "${{ steps.__run_8.outcome == 'success' }}"),
            ),
            (
                "entry_runs_the_rule",
                lambda j: replace_in_step(
                    j["continuity-before"], ENTRY_STEP, ' > "$baseline_file"', ' "$@" > "$baseline_file"'
                ),
            ),
            ("entry_given_more_time", lambda j: _step_by_name(j["continuity-before"], ENTRY_STEP).__setitem__("timeout-minutes", 27)),
        )
        for label, mutator in report_mutations:
            with self.subTest(mutation=label):
                reporting = _reporting_stage(self.jobs)
                mutator(reporting)
                with self.assertRaises(AssertionError):
                    self._assert_report_isolated(reporting)
        with self.assertRaises(AssertionError), patch.object(self, "jobs", _reporting_stage(self.jobs)):
            self.test_entry_checks_outside_inventory_between_reservation_checks()


if __name__ == "__main__":
    unittest.main()
