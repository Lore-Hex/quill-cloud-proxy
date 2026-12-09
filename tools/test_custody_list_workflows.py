#!/usr/bin/env python3
"""The custody list in the workflows: propose-and-promote isolation, byte
identity of existing deploy and signing jobs against origin/main, permissions
and concurrency boundaries, full lifecycle through the real workflow steps,
and live publication checks.

The steps are run as written, the way Actions runs a step that names no shell
(bash -e), with real git against a local origin and the stand-in programs of
tools/test_custody_list_step.py. No network, no cloud CLI, no real signing.

Run: python3 tools/test_custody_list_workflows.py
"""
from __future__ import annotations

import base64
import importlib.util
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

from test_check_trust_signatures import CERTIFICATE, CERTIFICATE_DER
from test_custody_list_step import (
    DEPLOY_IDENTITY, DIGEST_A, DIGEST_B, DIGEST_C, FAKE_COSIGN, FAKE_CURL, Harness, IDENTITY,
    LIST, LIST_BUNDLE, MEDIA_TYPE, MIRROR, MIRROR_BUNDLE, PRIMARY, PRUNE_IDENTITY, REISSUE_IDENTITY,
    REPO_SLUG, STRAY, a_bundle, a_list, a_statement, b64, sha256,
)


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
DEPLOY = "deploy-enclave-gcp.yml"
SIGNER = "publish-trust-gcp.yml"
REISSUE = "reissue-custody-list.yml"
PRUNE = "prune-custody-list.yml"
MODE_IF = "env.CUSTODY_LIST_MODE == 'report' || env.CUSTODY_LIST_MODE == 'required'"
NEW_DEPLOY_JOBS = ("custody-propose-transition", "custody-propose-final")
PRODUCER_PERMISSIONS = {"contents": "read", "id-token": "write", "actions": "write"}
MAINTENANCE_LOCK = {"group": "custody-list-maintenance", "cancel-in-progress": False, "queue": "max"}
CLOUD_OBSERVED = (
    "running", "RUNNING_DIGESTS", "RUNNING_REFERENCES", "instance-groups", "list-instances", "instance-templates",
    "GCP_ENCLAVE_MIGS_ACTUAL", "gcloud", "stage-d", "stage_d", "tee-image-reference", "metadata",
    "gcp-auth", "setup-gcloud", "workload_identity",
)


def text(name: str) -> str:
    return (WORKFLOWS / name).read_text()


def workflow(name: str) -> dict:
    return yaml.safe_load(text(name))


def origin_text(name: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(ROOT), "show", f"origin/main:.github/workflows/{name}"],
        text=True,
    )


def origin_workflow(name: str) -> dict:
    return yaml.safe_load(origin_text(name))


def steps(name: str, job: str) -> list[dict]:
    return workflow(name)["jobs"][job]["steps"]


def step(name: str, job: str, key: str) -> dict:
    (found,) = [item for item in steps(name, job) if key in (item.get("id"), item.get("name"))]
    return found


def code(script: str) -> str:
    return "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))


def without_a_custody_list(site: Path) -> None:
    for name in ("gcp/custody-accepted.json", "trust/gcp/custody-accepted.json"):
        for path in (site / name, site / f"{name}.bundle"):
            path.unlink(missing_ok=True)


class DeployWorkflowIsolation(unittest.TestCase):
    """F1 and permissions: existing deploy jobs and steps are byte-identical to
    origin/main; the two new jobs are isolated and carry no push credentials."""

    def test_existing_deploy_jobs_and_steps_are_identical_to_origin_main(self) -> None:
        orig = origin_workflow(DEPLOY)
        curr = workflow(DEPLOY)
        self.assertEqual(set(curr["jobs"]) - set(orig["jobs"]), set(NEW_DEPLOY_JOBS))
        self.assertEqual(set(orig["jobs"]) - set(curr["jobs"]), set())
        for job_name, orig_job in orig["jobs"].items():
            with self.subTest(job=job_name):
                self.assertEqual(curr["jobs"][job_name], orig_job)
                needs = orig_job.get("needs", [])
                if isinstance(needs, str):
                    needs = [needs]
                for custody_job in NEW_DEPLOY_JOBS:
                    self.assertNotIn(custody_job, needs)
        # Only CUSTODY_LIST_MODE added to env; concurrency and permissions unchanged.
        self.assertEqual(set(curr["env"]) - set(orig["env"]), {"CUSTODY_LIST_MODE"})
        for key, value in orig["env"].items():
            self.assertEqual(curr["env"][key], value)
        self.assertEqual(curr["concurrency"], orig["concurrency"])
        self.assertEqual(curr["permissions"], orig["permissions"])
        # Only the two custody tool paths added to push triggers.
        orig_paths = orig[True]["push"]["paths"]
        curr_paths = curr[True]["push"]["paths"]
        self.assertEqual(set(curr_paths) - set(orig_paths),
                         {"tools/write-custody-list.py", "tools/custody-list-step.sh"})
        self.assertEqual(set(orig_paths) - set(curr_paths), set())

    def test_the_mode_is_one_workflow_level_variable_set_to_report(self) -> None:
        document = workflow(DEPLOY)
        self.assertEqual(document["env"]["CUSTODY_LIST_MODE"], "report")
        self.assertEqual(len(re.findall(r"^\s*CUSTODY_LIST_MODE:", text(DEPLOY), re.MULTILINE)), 1)
        for name, job in document["jobs"].items():
            self.assertNotIn("CUSTODY_LIST_MODE", job.get("env", {}), name)
            for item in job.get("steps", []):
                self.assertNotIn("CUSTODY_LIST_MODE", item.get("env", {}), item.get("name"))
        # Comment explains how required mode will wire rollout later.
        self.assertIn("rollout", text(DEPLOY).split("custody-propose-transition:", 1)[0].split("CUSTODY_LIST_MODE", 1)[1])

    def test_the_two_new_deploy_jobs_have_exact_permissions_isolation_and_no_cloud_input(self) -> None:
        jobs = workflow(DEPLOY)["jobs"]
        trans = jobs["custody-propose-transition"]
        final = jobs["custody-propose-final"]
        self.assertEqual(trans["needs"], "build-and-release")
        self.assertEqual(final["needs"], ["build-and-release", "finalize-trust-artifacts", "custody-propose-transition"])
        self.assertIn("needs.custody-propose-transition.outputs.list_sha256 != ''", final["if"])
        for name, job in (("custody-propose-transition", trans), ("custody-propose-final", final)):
            with self.subTest(job=name):
                self.assertIs(job["continue-on-error"], True)
                self.assertEqual(job["permissions"], PRODUCER_PERMISSIONS)
                self.assertGreater(job["timeout-minutes"], 0)
                self.assertLessEqual(job["timeout-minutes"], 30)
                self.assertIn("github.ref == 'refs/heads/main'", job["if"])
                self.assertIn(f"github.repository == '{REPO_SLUG}'", job["if"])
                blob = json.dumps(job)
                self.assertNotIn("TRUST_PUSH_TOKEN", blob)
                self.assertNotIn("TR_TRUST_PUSH_DEPLOY_KEY", blob)
                checkout = job["steps"][0]
                self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
                self.assertNotIn("token", checkout.get("with", {}))
                propose = step(DEPLOY, name, "propose")
                wait = step(DEPLOY, name, "wait")
                self.assertEqual(propose["if"], f"${{{{ {MODE_IF} }}}}")
                self.assertEqual(wait["if"], f"${{{{ ({MODE_IF}) && steps.propose.outputs.list_sha256 != '' }}}}")
                self.assertEqual(propose["env"]["GH_TOKEN"], "${{ github.token }}")
                self.assertEqual(propose["env"]["IMAGE_DIGEST"], "${{ needs.build-and-release.outputs.image_digest }}")
                self.assertNotIn("${{", propose["run"])
                self.assertNotIn("${{", wait["run"])
                for word in CLOUD_OBSERVED:
                    self.assertNotIn(word.lower(), (code(propose["run"]) + code(wait["run"]) + json.dumps(propose["env"])).lower())

    def test_the_custody_paths_never_start_a_rollout(self) -> None:
        paths = workflow(DEPLOY)[True]["push"]["paths"]
        for path in paths:
            self.assertNotIn("trust-page", path)
            self.assertNotIn("custody-accepted", path)

    def test_failing_propose_or_wait_step_warns_in_report_and_errors_in_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "bin").mkdir()
            (root / "bin" / "timeout").write_text(
                '#!/usr/bin/env bash\nif [ "$1" = "-k" ]; then shift 2; fi\nshift\nexec "$@"\n'
            )
            (root / "bin" / "timeout").chmod(0o755)
            for job_name in NEW_DEPLOY_JOBS:
                for step_id in ("propose", "wait"):
                    script = root / "tools" / "custody-list-step.sh"
                    script.write_text("#!/usr/bin/env bash\nexit 7\n")
                    step_sh = root / "step.sh"
                    step_sh.write_text(step(DEPLOY, job_name, step_id)["run"])
                    env_base = {
                        "PATH": f"{root / 'bin'}:{os.environ['PATH']}",
                        "IMAGE_DIGEST": DIGEST_A,
                        "EXPECTED_LIST_SHA256": "1" * 64,
                    }
                    with self.subTest(job=job_name, step=step_id):
                        rep = subprocess.run(["bash", "-e", str(step_sh)], cwd=root,
                                             env={**env_base, "CUSTODY_LIST_MODE": "report"},
                                             capture_output=True, text=True)
                        self.assertEqual(rep.returncode, 1)
                        self.assertIn("::warning::custody list (report mode):", rep.stdout)
                        self.assertNotIn("::error::", rep.stdout)
                        req = subprocess.run(["bash", "-e", str(step_sh)], cwd=root,
                                             env={**env_base, "CUSTODY_LIST_MODE": "required"},
                                             capture_output=True, text=True)
                        self.assertEqual(req.returncode, 1)
                        self.assertIn("::error::custody list:", req.stdout)
                        self.assertNotIn("::warning::", req.stdout)


class PublishTrustGcpIsolation(unittest.TestCase):
    """F1 and F2 in publish-trust-gcp.yml: sign job, concurrency, permissions
    and push triggers are identical to origin/main; custody-promote is pinned
    and isolated; plain custody data commits are never signed by sign."""

    def test_sign_job_concurrency_permissions_and_push_triggers_are_identical_to_origin_main(self) -> None:
        orig = origin_workflow(SIGNER)
        curr = workflow(SIGNER)
        self.assertEqual(set(curr["jobs"]) - set(orig["jobs"]), {"custody-promote"})
        self.assertEqual(set(orig["jobs"]) - set(curr["jobs"]), set())
        self.assertEqual(curr["jobs"]["sign"], orig["jobs"]["sign"])
        self.assertEqual(curr["concurrency"], orig["concurrency"])
        self.assertEqual(curr["permissions"], orig["permissions"])
        self.assertEqual(curr[True]["push"], orig[True]["push"])
        # Custody paths are NOT push triggers of publish-trust-gcp.yml.
        for path in curr[True]["push"]["paths"]:
            self.assertNotIn("custody-accepted", path)
        # Exactly the four optional dispatch inputs.
        inputs = curr[True]["workflow_dispatch"]["inputs"]
        self.assertEqual(sorted(inputs), ["list_b64", "only", "statement_b64", "statement_bundle_b64"])
        for name, spec in inputs.items():
            self.assertIs(spec.get("required"), False, name)
        # custody-promote condition, needs, timeout, permissions and checkout pinned.
        promote_job = curr["jobs"]["custody-promote"]
        self.assertEqual(promote_job["needs"], "sign")
        self.assertEqual(
            promote_job["if"],
            "${{ github.event_name == 'workflow_dispatch' && inputs.only == 'custody' }}",
        )
        self.assertEqual(promote_job["timeout-minutes"], 10)
        self.assertNotIn("permissions", promote_job)
        self.assertEqual(promote_job["steps"][0], curr["jobs"]["sign"]["steps"][0])
        # Comment explains why sign runs on every dispatch.
        self.assertIn("concurrency group", text(SIGNER))
        self.assertIn("one more ordinary signing", text(SIGNER))

    def test_dispatch_inputs_reach_promote_only_through_env_never_run(self) -> None:
        promote_step = step(SIGNER, "custody-promote", "Verify, sign and promote the proposed custody list")
        self.assertEqual(promote_step["env"], {
            "CUSTODY_LIST_B64": "${{ inputs.list_b64 }}",
            "CUSTODY_STATEMENT_B64": "${{ inputs.statement_b64 }}",
            "CUSTODY_STATEMENT_BUNDLE_B64": "${{ inputs.statement_bundle_b64 }}",
        })
        self.assertEqual(promote_step["run"].strip(), "bash tools/custody-list-step.sh promote")
        for item in steps(SIGNER, "custody-promote"):
            self.assertNotIn("${{", item.get("run", ""))
            self.assertNotIn("inputs.", item.get("run", ""))

    def _setup_signer_repo(self, root: Path) -> tuple[Harness, Path]:
        h = Harness(root)
        # Populate the existing GCP trust files in origin/main so the real `sign` job can sign them.
        files: dict[str, bytes | None] = {}
        trust_src = ROOT / "trust-page"
        for rel in (
            "trust/gcp-release.json", "gcp-release.json",
            "trust/image-digest-gcp.txt", "image-digest-gcp.txt",
            "trust/image-reference-gcp.txt", "image-reference-gcp.txt",
            "trust/accepted-image-digests-gcp.txt", "accepted-image-digests-gcp.txt",
            "trust/accepted-image-references-gcp.txt", "accepted-image-references-gcp.txt",
            "gcp/stage-d-accepted.json", "trust/gcp/stage-d-accepted.json",
        ):
            files[f"trust-page/{rel}"] = (trust_src / rel).read_bytes()
        h.push_to_main(files, "seed gcp trust files")
        h.update_checkout()
        return h, h.work

    def _run_sign_job(self, h: Harness, **env: str) -> None:
        merged = {
            **h.env,
            "FAKE_COSIGN_SIGN_IDENTITY": IDENTITY.format(plane="gcp"),
            **env,
        }
        for name in (
            "Sign the GCP Confidential Space record",
            "Verify each signature under THIS workflow's identity",
            "Commit bundles",
        ):
            script = h.root / "sign-step.sh"
            script.write_text(step(SIGNER, "sign", name)["run"])
            res = subprocess.run(["bash", "-e", str(script)], cwd=h.work, env=merged,
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, f"{name}: {res.stdout}\n{res.stderr}")

    def test_f1_custody_failure_at_each_of_ten_steps_never_blocks_sign_of_stage_d(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            h, _ = self._setup_signer_repo(Path(tmp).resolve())
            now = int(time.time())
            prior = a_list([DIGEST_B], now - 3600)
            h.publish_list(prior)
            h.update_checkout()

            # Build a valid proposal, then force failure at each of the 10 steps in turn.
            doc = a_list([DIGEST_A, DIGEST_B], now)
            stmt = a_statement("transitional", doc, prior=prior, incoming=DIGEST_A,
                               source_commit=h.main_head(), created_at=now)
            bundle = a_bundle(stmt, identity=DEPLOY_IDENTITY, sha=h.main_head())
            valid = {"list_b64": b64(doc), "statement_b64": b64(stmt), "statement_bundle_b64": b64(bundle)}

            # First verify the real `sign` job signs and commits Stage D policy cleanly.
            self._run_sign_job(h)
            self.assertIsNotNone(h.on_main("trust-page/gcp/stage-d-accepted.json.bundle"))
            self.assertIsNotNone(h.on_main("trust-page/trust/gcp/stage-d-accepted.json.bundle"))
            custody_before = (h.on_main(LIST), h.on_main(MIRROR), h.on_main(LIST_BUNDLE), h.on_main(MIRROR_BUNDLE))

            promote_script = step(SIGNER, "custody-promote", "Verify, sign and promote the proposed custody list")["run"]
            off_stmt = a_statement("transitional", doc, prior=prior, incoming=DIGEST_A,
                                   source_commit="0" * 40, created_at=now)
            off_bundle = a_bundle(off_stmt, identity=DEPLOY_IDENTITY, sha="0" * 40)
            bad_doc = a_list([DIGEST_A, DIGEST_B, STRAY], now)
            bad_stmt = a_statement("transitional", bad_doc, prior=prior, incoming=DIGEST_A,
                                   source_commit=h.main_head(), created_at=now)
            bad_bundle = a_bundle(bad_stmt, identity=DEPLOY_IDENTITY, sha=h.main_head())
            stale_prior = a_list([DIGEST_C], now - 7200)
            ood_doc = a_list([DIGEST_A, DIGEST_C], now)
            ood_stmt = a_statement("transitional", ood_doc, prior=stale_prior, incoming=DIGEST_A,
                                   source_commit=h.main_head(), created_at=now)
            ood_bundle = a_bundle(ood_stmt, identity=DEPLOY_IDENTITY, sha=h.main_head())

            cases: list[tuple[int, dict[str, str], dict[str, str], int]] = [
                (1, {**valid, "list_b64": "not-base64!"}, {}, 1),
                (2, {**valid, "statement_b64": b64(b"{}\n")}, {}, 1),
                (3, valid, {"FAKE_COSIGN_FAIL_VERIFY": "1"}, 1),
                (4, {**valid, "list_b64": b64(a_list([DIGEST_C], now))}, {}, 1),
                (5, {"list_b64": b64(doc), "statement_b64": b64(off_stmt), "statement_bundle_b64": b64(off_bundle)}, {}, 1),
                (6, {"list_b64": b64(ood_doc), "statement_b64": b64(ood_stmt), "statement_bundle_b64": b64(ood_bundle)}, {}, 0),
                (7, {"list_b64": b64(bad_doc), "statement_b64": b64(bad_stmt), "statement_bundle_b64": b64(bad_bundle)}, {}, 1),
                (8, valid, {"FAKE_OUTSIDE_CLOCK": "unreachable"}, 1),
                (9, valid, {"FAKE_COSIGN_FAIL_SIGN": "1"}, 42),
            ]
            for step_num, fields, extra_env, expected_rc in cases:
                with self.subTest(step=step_num):
                    res = subprocess.run(
                        ["bash", "-e", "-c", promote_script],
                        cwd=h.work,
                        env={
                            **h.env,
                            "FAKE_COSIGN_SIGN_IDENTITY": IDENTITY.format(plane="gcp"),
                            "CUSTODY_LIST_B64": fields["list_b64"],
                            "CUSTODY_STATEMENT_B64": fields["statement_b64"],
                            "CUSTODY_STATEMENT_BUNDLE_B64": fields["statement_bundle_b64"],
                            **extra_env,
                        },
                        capture_output=True, text=True, timeout=60,
                    )
                    self.assertEqual(res.returncode, expected_rc, res.stdout + res.stderr)
                    # Stage D policy bundle still intact and custody files untouched.
                    self.assertEqual((h.on_main(LIST), h.on_main(MIRROR),
                                      h.on_main(LIST_BUNDLE), h.on_main(MIRROR_BUNDLE)), custody_before)
            # Step 10: push refused on custody-promote; sign still succeeded beforehand and custody untouched.
            pre_receive = h.origin / "hooks" / "pre-receive"
            pre_receive.write_text("#!/usr/bin/env bash\nexit 1\n")
            pre_receive.chmod(0o755)
            res10 = subprocess.run(
                ["bash", "-e", "-c", promote_script],
                cwd=h.work,
                env={
                    **h.env,
                    "FAKE_COSIGN_SIGN_IDENTITY": IDENTITY.format(plane="gcp"),
                    "CUSTODY_LIST_B64": valid["list_b64"],
                    "CUSTODY_STATEMENT_B64": valid["statement_b64"],
                    "CUSTODY_STATEMENT_BUNDLE_B64": valid["statement_bundle_b64"],
                },
                capture_output=True, text=True, timeout=60,
            )
            pre_receive.unlink()
            self.assertNotEqual(res10.returncode, 0)
            self.assertEqual((h.on_main(LIST), h.on_main(MIRROR),
                              h.on_main(LIST_BUNDLE), h.on_main(MIRROR_BUNDLE)), custody_before)
            # Run `sign` again after all custody failures: Stage D policy still signs & commits cleanly.
            h.update_checkout()
            self._run_sign_job(h)
            self.assertIsNotNone(h.on_main("trust-page/gcp/stage-d-accepted.json.bundle"))

    def test_f2_a_plain_data_commit_changing_the_custody_list_is_not_signed_by_sign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            h, _ = self._setup_signer_repo(Path(tmp).resolve())
            hand_written = a_list([STRAY], int(time.time()))
            h.push_to_main({LIST: hand_written, MIRROR: hand_written}, "hand-written data commit")
            h.update_checkout()
            (h.root / "cosign.jsonl").write_text("")
            self._run_sign_job(h)
            # No custody bundle was produced or committed, and cosign never touched custody-accepted.json.
            self.assertIsNone(h.on_main(LIST_BUNDLE))
            self.assertIsNone(h.on_main(MIRROR_BUNDLE))
            for call in h.cosign_calls():
                self.assertNotIn("custody-accepted", " ".join(call))


class AWholeLifeOfTheList(unittest.TestCase):
    """The first list ever, normal releases, failed releases, a daily re-issue
    and a prune: the real workflow steps through propose, dispatch and promote."""

    D = {number: "sha256:" + str(number) * 64 for number in range(1, 7)}

    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.h = Harness(Path(self._directory.name).resolve())
        self.history: list[tuple[str, list[str]]] = []
        self.issued: list[int] = []
        self.run_id = 200000

    def _run_workflow_step(self, wf: str, job: str, key: str, *, cwd: Path | None = None, **env: str) -> subprocess.CompletedProcess[str]:
        script = step(wf, job, key)["run"]
        return subprocess.run(
            ["bash", "-e", "-c", script],
            cwd=cwd or self.h.work,
            env={**self.h.env, "CUSTODY_LIST_MODE": "report", **env},
            capture_output=True, text=True, timeout=60,
        )

    def _promote_last_dispatch_and_serve(self, label: str) -> bytes:
        dispatch = self.h.dispatches()[-1]
        self.assertEqual(dispatch["workflow"], SIGNER)
        self.assertEqual(dispatch["ref"], "main")
        self.assertEqual(dispatch["fields"]["only"], "custody")
        res = self._run_workflow_step(
            SIGNER, "custody-promote", "Verify, sign and promote the proposed custody list",
            FAKE_COSIGN_SIGN_IDENTITY=IDENTITY.format(plane="gcp"),
            CUSTODY_LIST_B64=dispatch["fields"]["list_b64"],
            CUSTODY_STATEMENT_B64=dispatch["fields"]["statement_b64"],
            CUSTODY_STATEMENT_BUNDLE_B64=dispatch["fields"]["statement_bundle_b64"],
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        doc = self.h.on_main(LIST)
        bnd = self.h.on_main(LIST_BUNDLE)
        assert doc is not None and bnd is not None
        self.assertEqual(self.h.on_main(MIRROR), doc)
        self.assertEqual(self.h.on_main(MIRROR_BUNDLE), bnd)
        self.h.serve_main()
        self.history.append((label, json.loads(doc)["image_digests"]))
        self.issued.append(json.loads(doc)["issued_at"])
        time.sleep(1.1)
        return doc

    def _propose_transition(self, number: int, trigger_commit: str) -> str:
        self.run_id += 1
        self.h.reset_outputs()
        self.h.git(self.h.work, "fetch", "--quiet", "origin", "main")
        self.h.git(self.h.work, "checkout", "--quiet", "--detach", trigger_commit)
        res = self._run_workflow_step(
            DEPLOY, "custody-propose-transition", "propose",
            IMAGE_DIGEST=self.D[number],
            GITHUB_SHA=trigger_commit,
            GITHUB_RUN_ID=str(self.run_id),
            FAKE_COSIGN_SIGN_IDENTITY=DEPLOY_IDENTITY,
            FAKE_COSIGN_SIGN_SHA=trigger_commit,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        proposed_sha = self.h.outputs()["list_sha256"]
        doc = self._promote_last_dispatch_and_serve(f"release {number}: before the rollout")
        self.assertEqual(sha256(doc), proposed_sha)
        self.h.reset_outputs()
        waited = self._run_workflow_step(
            DEPLOY, "custody-propose-transition", "wait",
            EXPECTED_LIST_SHA256=proposed_sha,
            CUSTODY_PUBLISHED_WAIT_ATTEMPTS="1",
            CUSTODY_PUBLISHED_WAIT_SLEEP_SECONDS="0",
        )
        self.assertEqual(waited.returncode, 0, waited.stdout + waited.stderr)
        self.assertEqual(self.h.outputs()["published_sha256"], proposed_sha)
        return proposed_sha

    def _propose_final(self, number: int, trigger_commit: str) -> None:
        self.h.reset_outputs()
        res = self._run_workflow_step(
            DEPLOY, "custody-propose-final", "propose",
            IMAGE_DIGEST=self.D[number],
            GITHUB_SHA=trigger_commit,
            GITHUB_RUN_ID=str(self.run_id),
            FAKE_COSIGN_SIGN_IDENTITY=DEPLOY_IDENTITY,
            FAKE_COSIGN_SIGN_SHA=trigger_commit,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        proposed_sha = self.h.outputs()["list_sha256"]
        doc = self._promote_last_dispatch_and_serve(f"release {number}: after the rollout")
        self.assertEqual(sha256(doc), proposed_sha)
        self.h.reset_outputs()
        waited = self._run_workflow_step(
            DEPLOY, "custody-propose-final", "wait",
            EXPECTED_LIST_SHA256=proposed_sha,
            CUSTODY_PUBLISHED_WAIT_ATTEMPTS="1",
            CUSTODY_PUBLISHED_WAIT_SLEEP_SECONDS="0",
        )
        self.assertEqual(waited.returncode, 0, waited.stdout + waited.stderr)
        self.assertEqual(self.h.outputs()["published_sha256"], proposed_sha)

    def test_the_digests_in_each_list_from_the_first_release_to_a_prune(self) -> None:
        D = self.D
        c1 = self.h.main_head()
        self._propose_transition(1, c1)
        # Release 2 starts from an older commit while release 1 is rolling.
        c2 = self.h.main_head()
        self._propose_final(1, c1)
        self._propose_transition(2, c2)
        c3 = self.h.main_head()
        self._propose_final(2, c2)
        # Release 3 fails rollout: no final proposal.
        self._propose_transition(3, c3)
        c4 = self.h.main_head()
        # Release 4 succeeds.
        self._propose_transition(4, c4)
        self._propose_final(4, c4)
        # Daily re-issue.
        self.run_id += 1
        self.h.reset_outputs()
        reissue_sha = self.h.main_head()
        res = self._run_workflow_step(
            REISSUE, "reissue", "propose",
            GITHUB_SHA=reissue_sha,
            GITHUB_RUN_ID=str(self.run_id),
            FAKE_COSIGN_SIGN_IDENTITY=REISSUE_IDENTITY,
            FAKE_COSIGN_SIGN_SHA=reissue_sha,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        proposed_sha = self.h.outputs()["list_sha256"]
        self.assertEqual(sha256(self._promote_last_dispatch_and_serve("daily re-issue")), proposed_sha)
        # Releases 5 and 6 fail; operator prunes keeping D[4].
        self._propose_transition(5, self.h.main_head())
        self._propose_transition(6, self.h.main_head())
        self.run_id += 1
        self.h.reset_outputs()
        prune_sha = self.h.main_head()
        pruned = self._run_workflow_step(
            PRUNE, "prune", "propose",
            CUSTODY_PRUNE_KEEP=D[4],
            GITHUB_SHA=prune_sha,
            GITHUB_RUN_ID=str(self.run_id),
            FAKE_COSIGN_SIGN_IDENTITY=PRUNE_IDENTITY,
            FAKE_COSIGN_SIGN_SHA=prune_sha,
        )
        self.assertEqual(pruned.returncode, 0, pruned.stdout + pruned.stderr)
        self._promote_last_dispatch_and_serve("prune, keeping the image in production")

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
        self.assertEqual(self.issued, sorted(set(self.issued)))
        # Every commit on main touching the custody list touched all four served files together.
        commits = self.h.git(self.h.origin, "log", "--format=%H", "refs/heads/main", "--", LIST).splitlines()
        self.assertEqual(len(commits), 11)
        for commit in commits:
            touched = sorted(self.h.git(self.h.origin, "diff-tree", "--no-commit-id", "--name-only", "-r", commit).splitlines())
            self.assertEqual(touched, sorted([LIST, MIRROR, LIST_BUNDLE, MIRROR_BUNDLE]))
            subject = self.h.git(self.h.origin, "show", "-s", "--format=%s", commit)
            self.assertRegex(subject, r"^\[bot\] custody list: (transitional|final|reissue|prune) ")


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
    def test_reissue_and_prune_share_their_own_queued_concurrency_group_and_permissions(self) -> None:
        for name, job in ((REISSUE, "reissue"), (PRUNE, "prune")):
            with self.subTest(workflow=name):
                doc = workflow(name)
                self.assertEqual(doc["concurrency"], MAINTENANCE_LOCK)
                self.assertNotEqual(doc["concurrency"]["group"], workflow(DEPLOY)["concurrency"]["group"])
                self.assertEqual(doc["permissions"], PRODUCER_PERMISSIONS)
                self.assertNotIn("permissions", doc["jobs"][job])
                self.assertEqual(list(doc["jobs"]), [job])
                self.assertEqual(doc["jobs"][job]["if"],
                                 f"${{{{ github.ref == 'refs/heads/main' && github.repository == '{REPO_SLUG}' }}}}")
                self.assertGreater(doc["jobs"][job]["timeout-minutes"], 0)
                self.assertLessEqual(doc["jobs"][job]["timeout-minutes"], 30)
                checkout = steps(name, job)[0]
                self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
                self.assertEqual(checkout["with"], {"ref": "main"})
                blob = text(name)
                for forbidden in ("TRUST_PUSH_TOKEN", "TR_TRUST_PUSH_DEPLOY_KEY", "gcp-auth",
                                  "setup-gcloud", "aws-credentials", "gcloud ", "workload_identity"):
                    self.assertNotIn(forbidden, blob)
                propose = step(name, job, "propose")
                self.assertEqual(propose["env"]["GH_TOKEN"], "${{ github.token }}")
                self.assertEqual(propose["run"], f"bash tools/custody-list-step.sh propose {job}")
                wait = steps(name, job)[-1]
                self.assertEqual(wait["run"], 'bash tools/custody-list-step.sh wait-published "${LIST_SHA256}"')
                self.assertEqual(wait["env"]["LIST_SHA256"], "${{ steps.propose.outputs.list_sha256 }}")

        # Reissue triggers daily and manually; skips wait when no list exists.
        r_triggers = workflow(REISSUE)[True]
        self.assertEqual(sorted(r_triggers), ["schedule", "workflow_dispatch"])
        (schedule,) = r_triggers["schedule"]
        self.assertRegex(schedule["cron"], r"^\d+ \d+ \* \* \*$")
        self.assertEqual(steps(REISSUE, "reissue")[-1]["if"], "${{ steps.propose.outputs.list_sha256 != '' }}")

        # Prune triggers manually with required `keep` input passed via env, never run.
        p_triggers = workflow(PRUNE)[True]
        self.assertEqual(list(p_triggers), ["workflow_dispatch"])
        self.assertEqual(list(p_triggers["workflow_dispatch"]["inputs"]), ["keep"])
        self.assertIs(p_triggers["workflow_dispatch"]["inputs"]["keep"]["required"], True)
        self.assertEqual(step(PRUNE, "prune", "propose")["env"]["CUSTODY_PRUNE_KEEP"], "${{ inputs.keep }}")
        self.assertNotIn("inputs.keep", "".join(item.get("run", "") for item in steps(PRUNE, "prune")))
        self.assertNotIn("if", steps(PRUNE, "prune")[-1])

    def test_the_prune_workflow_says_what_pruning_means_for_a_running_image(self) -> None:
        header = text(PRUNE).split("\nname: ", 1)[0]
        self.assertTrue(all(line.startswith("#") for line in header.splitlines()))
        flat = " ".join(line.lstrip("# ") for line in header.splitlines())
        for sentence in (
            "WHAT IT MEANS FOR AN IMAGE THAT IS STILL RUNNING.",
            "keeps the keys it already holds and can still pass them on",
            "It cannot be GIVEN keys any more",
            "Nothing in the cloud project is looked at",
        ):
            self.assertIn(sentence, flat)

    def test_the_step_script_never_forces_amends_rebases_or_reads_cloud_state(self) -> None:
        script = code((ROOT / "tools" / "custody-list-step.sh").read_text())
        for forbidden in ("--force", "push -f", "+HEAD", "--amend", "git rebase", "git merge", "git pull"):
            self.assertNotIn(forbidden, script)
        for word in CLOUD_OBSERVED:
            self.assertNotIn(word.lower(), script.lower())
        self.assertNotIn("cosign", code((ROOT / "tools" / "write-custody-list.py").read_text().split('"""', 2)[2]))

    def test_the_freshness_check_is_a_job_of_its_own(self) -> None:
        document = workflow("verify-trust-freshness.yml")
        self.assertEqual(sorted(document["jobs"]), ["custody-list", "verify"])
        job = document["jobs"]["custody-list"]
        self.assertNotIn("needs", job)
        self.assertNotIn("if", job)
        check = step("verify-trust-freshness.yml", "custody-list", "Check the newest signed custody list")
        self.assertIn("bash tools/custody-list-step.sh freshness", check["run"])
        self.assertIn("set -o pipefail", check["run"])
        self.assertNotIn("continue-on-error", check)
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
