#!/usr/bin/env python3
"""Exercise the actual publication steps offline, without signing or publishing."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
POLICY = "gcp/stage-d-accepted.json"
STAGE_D_FILES = (
    POLICY,
    f"trust/{POLICY}",
    f"{POLICY}.bundle",
    f"trust/{POLICY}.bundle",
)
SYNTHETIC_FULL_SHA = "0123456789abcdef0123456789abcdef01234567"
SYNTHETIC_SHORT_SHA = SYNTHETIC_FULL_SHA[:7]
NEXT_FULL_SHA = "89abcdef0123456789abcdef0123456789abcdef"
NEXT_SHORT_SHA = NEXT_FULL_SHA[:7]
NEXT_DIGEST = "sha256:" + "c" * 64


def workflow_step(workflow: str, name: str) -> str:
    # Keep this entry point stdlib-only, like the other Stage D gate tests.
    text = (ROOT / ".github/workflows" / workflow).read_text()
    # Steps with an id put their name on the following line.
    step = text.split(f"name: {name}\n", 1)[1]
    lines = step.split("        run: |\n", 1)[1].splitlines()
    script = []
    for line in lines:
        if line and not line.startswith("          "):
            break
        script.append(line[10:])
    return "\n".join(script) + "\n"


class StageDPublicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(ROOT / "trust-page", self.root / "trust-page")
        # publish-trust-page.yml's validation step runs the shared copy check.
        (self.root / "tools").mkdir()
        shutil.copy2(ROOT / "tools/check-trust-copies.py", self.root / "tools")
        shutil.copy2(ROOT / "tools/cosign-sign-blob-retry.sh", self.root / "tools")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "GITHUB_RUN_ID": "offline",
            "GITHUB_REPOSITORY": "Lore-Hex/quill-cloud-proxy",
            "GITHUB_REF": "refs/heads/main",
        }

    def stub(self, name: str, script: str) -> None:
        path = self.bin / name
        path.write_text(
            "#!/usr/bin/env bash\nset -euo pipefail\n" + textwrap.dedent(script)
        )
        path.chmod(0o755)

    def run_step(self, workflow: str, name: str) -> subprocess.CompletedProcess[str]:
        return self.run_script(workflow_step(workflow, name))

    def run_script(self, script: str) -> subprocess.CompletedProcess[str]:
        # Isolate the existing live check's fixed temporary response filename.
        script = script.replace("/tmp/body", str(self.root / "body"))
        return subprocess.run(
            ["bash", "-c", script],
            cwd=self.root,
            env=self.env,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )

    def assert_passed(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def git(self, *args: str) -> str:
        return subprocess.check_output(
            ["git", *args], cwd=self.root, text=True, stderr=subprocess.STDOUT
        ).strip()

    def trust_snapshot(self) -> dict[Path, bytes]:
        return {
            p.relative_to(self.root): p.read_bytes()
            for p in sorted((self.root / "trust-page").rglob("*"))
            if p.is_file()
        }

    def github_outputs(self) -> dict[str, str]:
        return dict(
            line.split("=", 1)
            for line in (self.root / "output").read_text().splitlines()
            if "=" in line
        )

    def write_trust_records(
        self,
        *,
        commit: str,
        image_ref: str,
        image_digest: str,
        accepted_digests: str = "",
        accepted_references: str = "",
    ) -> None:
        cmd = [
            sys.executable,
            str(self.root / "tools/write-trust-artifacts.py"),
            "--out-dir",
            str(self.root / "trust-page"),
            "--commit",
            commit,
            "--image-reference",
            image_ref,
            "--image-digest",
            image_digest,
        ]
        if accepted_digests:
            cmd.extend(["--accepted-image-digests", accepted_digests])
        if accepted_references:
            cmd.extend(["--accepted-image-references", accepted_references])
        subprocess.run(cmd, cwd=self.root, check=True)

    def prepare_release(self, kind: str, missing_mirror: bool) -> None:
        (self.root / "tools").mkdir(exist_ok=True)
        for name in ("write-stage-d-policy.py", "write-trust-artifacts.py"):
            shutil.copy2(ROOT / "tools" / name, self.root / "tools" / name)
        canonical = self.root / "trust-page" / POLICY
        canonical.parent.mkdir(parents=True, exist_ok=True)
        # The fixed transition is the finalizer's immediate predecessor.
        shutil.copy2(ROOT / "tools/testdata/stage-d-accepted.json", canonical)
        policy_bytes = canonical.read_bytes()
        policy = json.loads(policy_bytes)
        predecessor_digest, previous_digest = policy["image_digests"]
        predecessor_run = policy["sequence"] // 2
        predecessor_ref = f"example.invalid/enclave:gcp-release-{SYNTHETIC_SHORT_SHA}"
        previous_ref = "example.invalid/enclave:gcp-release-previous"
        self.write_trust_records(
            commit=SYNTHETIC_SHORT_SHA,
            image_ref=predecessor_ref,
            image_digest=predecessor_digest,
            accepted_digests=f"{previous_digest},{predecessor_digest}",
            accepted_references=f"{previous_ref},{predecessor_ref}",
        )
        mirror = self.root / "trust-page/trust" / POLICY
        if missing_mirror:
            shutil.rmtree(mirror.parent, ignore_errors=True)
        else:
            mirror.parent.mkdir(parents=True, exist_ok=True)
            mirror.write_bytes(policy_bytes)
            mirror_bundle = self.root / "trust-page/trust" / f"{POLICY}.bundle"
            source_bundle = ROOT / "trust-page/trust" / f"{POLICY}.bundle"
            if source_bundle.exists() and not mirror_bundle.exists():
                shutil.copy2(source_bundle, mirror_bundle)
        (self.root / "output").unlink(missing_ok=True)
        self.git("init", "-q")
        self.git("config", "user.name", "Offline publication test")
        self.git("config", "user.email", "offline@example.invalid")
        self.git("add", "trust-page")
        self.git("commit", "-qm", "baseline", "--allow-empty")
        if kind == "transitional":
            full_sha = NEXT_FULL_SHA
            short_sha = NEXT_SHORT_SHA
            target_digest = NEXT_DIGEST
            target_ref = f"example.invalid/enclave:gcp-release-{NEXT_SHORT_SHA}"
            running_digests = predecessor_digest
            running_references = predecessor_ref
            run_number = predecessor_run + 1
        else:
            full_sha = SYNTHETIC_FULL_SHA
            short_sha = SYNTHETIC_SHORT_SHA
            target_digest = predecessor_digest
            target_ref = predecessor_ref
            running_digests = previous_digest
            running_references = previous_ref
            run_number = predecessor_run
        self.env.update(
            GITHUB_SHA=full_sha,
            GITHUB_RUN_NUMBER=str(run_number),
            GITHUB_OUTPUT=str(self.root / "output"),
            EXPECTED_POLICY_SHA256=hashlib.sha256(policy_bytes).hexdigest(),
            SHA=short_sha,
            DIGEST=target_digest,
            IMAGE_DIGEST=target_digest,
            IMAGE_REF=target_ref,
            RUNNING_DIGESTS=running_digests,
            RUNNING_REFERENCES=running_references,
            TR_TRUST_PUSH_DEPLOY_KEY="",
        )
        # Run real local Git, but never contact a remote from these workflow steps:
        # this directory, as a test leaves it, stands for main as it was fetched.
        self.env["REAL_GIT"] = shutil.which("git")
        self.stub("git", 'case "$1" in pull|fetch|reset|push) exit 0 ;; esac\nexec "$REAL_GIT" "$@"\n')
        self.stub("cosign", 'echo "deploy must not sign" >&2; exit 99\n')
        # Keep the host's real sha256sum when installed; supply a portable local
        # fallback only on systems where sha256sum is absent.
        if shutil.which("sha256sum") is None:
            if shutil.which("shasum") is not None:
                self.stub("sha256sum", 'exec shasum -a 256 "$@"\n')
            else:
                self.stub(
                    "sha256sum",
                    """\
                    exec python3 - "$@" <<'PY'
                    import hashlib, pathlib, sys
                    for path in sys.argv[1:]:
                        print(f"{hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()}  {path}")
                    PY
                    """,
                )

    def release_script(self, kind: str) -> str:
        workflow = "deploy-enclave-gcp.yml"
        if kind == "final":
            return workflow_step(
                workflow, "Publish only the fully rolled-out digest in source artifacts"
            )
        script = workflow_step(workflow, "Build verified transitional Stage D accepted set")
        # Exercise the actual document-writing tail with recorded discovery
        # inputs; the preceding curl/cosign/gcloud discovery is outside this test.
        start = script.index("python3 tools/write-stage-d-policy.py \\\n")
        (self.root / "running-digests.txt").write_text(
            self.env["RUNNING_DIGESTS"] + "\n"
        )
        return (
            "set -euo pipefail\n"
            "previous_args=(--accepted-policy trust-page/gcp/stage-d-accepted.json)\n"
            "running_digests=running-digests.txt\n"
            + script[start:]
            + workflow_step(workflow, "Write transitional trust-page artifacts")
            + workflow_step(workflow, "Commit trust artifacts back to main")
        )

    def check_release_commit(self, kind: str) -> None:
        for missing_mirror in (False, True):
            with self.subTest(kind=kind, missing_mirror=missing_mirror):
                if kind == "final" and missing_mirror:
                    # Finalization refuses an absent transition mirror; when a
                    # release starts without one, the preceding transitional
                    # producer creates it for the new image before finalization.
                    self.prepare_release("transitional", missing_mirror=True)
                    baseline_policy = json.loads(
                        (self.root / "trust-page" / POLICY).read_text()
                    )
                    self.assertNotIn(
                        self.env["IMAGE_DIGEST"], baseline_policy["image_digests"]
                    )
                    self.assert_passed(
                        self.run_script(self.release_script("transitional"))
                    )
                    self.env["EXPECTED_POLICY_SHA256"] = self.github_outputs()[
                        "policy_sha256"
                    ]
                    (self.root / "output").unlink(missing_ok=True)
                else:
                    self.prepare_release(kind, missing_mirror)
                    if kind == "transitional":
                        baseline_policy = json.loads(
                            (self.root / "trust-page" / POLICY).read_text()
                        )
                        baseline_release = json.loads(
                            (self.root / "trust-page/gcp-release.json").read_text()
                        )
                        self.assertNotIn(
                            self.env["IMAGE_DIGEST"], baseline_policy["image_digests"]
                        )
                        self.assertNotEqual(baseline_release["commit"], self.env["SHA"])
                        self.assertNotIn(
                            self.env["IMAGE_DIGEST"],
                            baseline_release["accepted_image_digests"],
                        )
                        self.assertNotIn(
                            self.env["IMAGE_REF"],
                            baseline_release["accepted_image_references"],
                        )
                bundles = {
                    p.relative_to(self.root): p.read_bytes()
                    for p in (self.root / "trust-page").rglob("*.bundle")
                }
                self.assert_passed(self.run_script(self.release_script(kind)))
                canonical = (self.root / "trust-page" / POLICY).read_bytes()
                policy = json.loads(canonical)
                self.assertEqual(policy["kind"], kind)
                self.assertEqual(
                    (self.root / "trust-page/trust" / POLICY).read_bytes(), canonical
                )
                changed = self.git("diff", "--name-only", "HEAD^", "HEAD").splitlines()
                for name in (POLICY, f"trust/{POLICY}"):
                    self.assertIn(f"trust-page/{name}", changed)
                    committed = subprocess.check_output(
                        ["git", "show", f"HEAD:trust-page/{name}"], cwd=self.root
                    )
                    self.assertEqual(committed, canonical)
                release = json.loads(
                    (self.root / "trust-page/gcp-release.json").read_text()
                )
                self.assertEqual(release["commit"], self.env["SHA"])
                self.assertEqual(release["image_digest"], self.env["IMAGE_DIGEST"])
                self.assertEqual(release["image_reference"], self.env["IMAGE_REF"])
                self.assertEqual(
                    (self.root / "trust-page/gcp-release.json").read_bytes(),
                    (self.root / "trust-page/trust/gcp-release.json").read_bytes(),
                )
                if kind == "transitional":
                    self.assertIn(self.env["IMAGE_DIGEST"], policy["image_digests"])
                    self.assertEqual(release["release_state"], "rolling")
                    self.assertIn(
                        self.env["IMAGE_DIGEST"], release["accepted_image_digests"]
                    )
                    self.assertIn(
                        self.env["IMAGE_REF"], release["accepted_image_references"]
                    )
                else:
                    self.assertEqual(
                        policy["image_digests"], [self.env["IMAGE_DIGEST"]]
                    )
                    self.assertEqual(release["release_state"], "current")
                    self.assertEqual(
                        release["accepted_image_digests"], [self.env["IMAGE_DIGEST"]]
                    )
                    self.assertEqual(
                        release["accepted_image_references"], [self.env["IMAGE_REF"]]
                    )
                    self.assertEqual(
                        self.github_outputs()["policy_sha256"],
                        hashlib.sha256(canonical).hexdigest(),
                    )
                    if missing_mirror:
                        self.assertEqual(release["commit"], NEXT_SHORT_SHA)
                        self.assertEqual(release["image_digest"], NEXT_DIGEST)
                        self.assertEqual(policy["image_digests"], [NEXT_DIGEST])
                self.assertEqual(
                    {p.relative_to(self.root): p.read_bytes()
                     for p in (self.root / "trust-page").rglob("*.bundle")},
                    bundles,
                )
                self.assert_passed(self.run_step(
                    "publish-trust-page.yml", "Validate AWS and Azure trust records"
                ))

    def test_transitional_release_commits_document_and_mirror_together(self) -> None:
        self.check_release_commit("transitional")

    def test_transition_preserves_running_release_missing_from_queued_checkout(self) -> None:
        self.prepare_release("transitional", False)
        running = "sha256:" + "e" * 64
        reference = "example.invalid/enclave:gcp-release-earlier-queued-run"
        self.env.update(RUNNING_DIGESTS=running, RUNNING_REFERENCES=reference)
        self.assert_passed(self.run_step(
            "deploy-enclave-gcp.yml", "Write transitional trust-page artifacts"
        ))
        release = json.loads((self.root / "trust-page/gcp-release.json").read_text())
        self.assertIn(running, release["accepted_image_digests"])
        self.assertIn(reference, release["accepted_image_references"])
        self.assertIn(self.env["DIGEST"], release["accepted_image_digests"])
        self.assertEqual(release["release_state"], "rolling")
        for name in ("accepted-image-digests-gcp.txt", "accepted-image-references-gcp.txt", "gcp-release.json"):
            self.assertEqual((self.root / "trust-page" / name).read_bytes(),
                             (self.root / "trust-page/trust" / name).read_bytes())

    def test_transition_refuses_missing_running_inventory(self) -> None:
        self.prepare_release("transitional", False)
        for variable in ("RUNNING_DIGESTS", "RUNNING_REFERENCES"):
            with self.subTest(variable=variable):
                value = self.env.pop(variable)
                before = (self.root / "trust-page/gcp-release.json").read_bytes()
                result = self.run_step("deploy-enclave-gcp.yml", "Write transitional trust-page artifacts")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(before, (self.root / "trust-page/gcp-release.json").read_bytes())
                self.env[variable] = value

    def test_running_inventory_outputs_feed_transitional_allowlist(self) -> None:
        self.prepare_release("transitional", False)
        digest = "sha256:" + "e" * 64
        reference = "example.invalid/enclave:gcp-release-running"
        (self.root / "running-digests.txt").write_text(digest + "\n" + digest + "\n")
        (self.root / "running-references.txt").write_text(reference + "\n" + reference + "\n")
        script = workflow_step("deploy-enclave-gcp.yml", "Build verified transitional Stage D accepted set")
        start = script.index('sort -u -o "${running_digests}"')
        end = script.index("python3 tools/write-stage-d-policy.py \\\n", start)
        self.assert_passed(self.run_script(
            'set -euo pipefail\nrunning_digests=running-digests.txt\n'
            'running_references=running-references.txt\n' + script[start:end]
        ))
        outputs = dict(line.split("=", 1) for line in (self.root / "output").read_text().splitlines())
        self.assertEqual(outputs["running_digests"], digest)
        self.assertEqual(outputs["running_references"], reference)
        workflow = (ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text()
        self.assertIn('printf \'%s\\n\' "${image_ref}" >> "${running_references}"', workflow)
        self.assertIn("RUNNING_DIGESTS: ${{ steps.stage-d-transition.outputs.running_digests }}", workflow)
        self.assertIn("RUNNING_REFERENCES: ${{ steps.stage-d-transition.outputs.running_references }}", workflow)

    def test_final_release_commits_document_and_mirror_together(self) -> None:
        self.check_release_commit("final")

    def test_final_release_refuses_missing_or_mismatched_transition_state(self) -> None:
        canonical_policy = self.root / "trust-page" / POLICY
        mirror_policy = self.root / "trust-page/trust" / POLICY
        canonical_release = self.root / "trust-page/gcp-release.json"
        mirror_release = self.root / "trust-page/trust/gcp-release.json"

        def rewrite_policy(mutate) -> None:
            payload = json.loads(canonical_policy.read_text(encoding="utf-8"))
            mutate(payload)
            raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
            canonical_policy.write_bytes(raw)
            mirror_policy.write_bytes(raw)
            self.env["EXPECTED_POLICY_SHA256"] = hashlib.sha256(raw).hexdigest()

        cases = [
            (
                "missing_policy_mirror",
                True,
                lambda: None,
                ("FileNotFoundError", f"trust-page/trust/{POLICY}"),
            ),
            (
                "drifted_policy_mirror",
                False,
                lambda: mirror_policy.write_bytes(mirror_policy.read_bytes() + b"\n"),
                (f"trust-page/trust/{POLICY} drifted from trust-page/{POLICY}",),
            ),
            (
                "missing_release_mirror",
                False,
                lambda: mirror_release.unlink(),
                ("FileNotFoundError", "trust-page/trust/gcp-release.json"),
            ),
            (
                "drifted_release_mirror",
                False,
                lambda: mirror_release.write_bytes(mirror_release.read_bytes() + b"\n"),
                (
                    "trust-page/trust/gcp-release.json drifted from trust-page/gcp-release.json",
                ),
            ),
            (
                "missing_policy_hash",
                False,
                lambda: self.env.pop("EXPECTED_POLICY_SHA256"),
                ("KeyError", "EXPECTED_POLICY_SHA256"),
            ),
            (
                "empty_policy_hash",
                False,
                lambda: self.env.update(EXPECTED_POLICY_SHA256=""),
                ("invalid EXPECTED_POLICY_SHA256",),
            ),
            (
                "stale_policy_hash",
                False,
                lambda: self.env.update(EXPECTED_POLICY_SHA256="0" * 64),
                ("published Stage D policy digest does not match this run",),
            ),
            (
                "wrong_commit",
                False,
                lambda: self.env.update(GITHUB_SHA="f" * 40),
                ("published transition commit does not match GITHUB_SHA",),
            ),
            (
                "short_commit",
                False,
                lambda: self.env.update(GITHUB_SHA=SYNTHETIC_SHORT_SHA),
                ("invalid GITHUB_SHA",),
            ),
            (
                "missing_rolling_record",
                False,
                lambda: canonical_release.unlink(),
                ("FileNotFoundError", "trust-page/gcp-release.json"),
            ),
            (
                "non_rolling_record",
                False,
                lambda: self.write_trust_records(
                    commit=SYNTHETIC_SHORT_SHA,
                    image_ref=self.env["IMAGE_REF"],
                    image_digest=self.env["IMAGE_DIGEST"],
                ),
                ("published release_state is not rolling",),
            ),
            (
                "wrong_rolling_digest",
                False,
                lambda: self.env.update(IMAGE_DIGEST=self.env["RUNNING_DIGESTS"]),
                ("published image_digest does not match IMAGE_DIGEST",),
            ),
            (
                "missing_policy",
                False,
                lambda: canonical_policy.unlink(),
                (f"could not read Stage D policy trust-page/{POLICY}",),
            ),
            (
                "non_transitional_policy",
                False,
                lambda: rewrite_policy(lambda p: p.__setitem__("kind", "final")),
                ("published Stage D policy does not match this run's transition",),
            ),
            (
                "wrong_run_number",
                False,
                lambda: self.env.update(GITHUB_RUN_NUMBER="601"),
                ("published Stage D policy does not match this run's transition",),
            ),
            (
                "policy_without_incoming_digest",
                False,
                lambda: rewrite_policy(
                    lambda p: p.__setitem__("image_digests", [self.env["RUNNING_DIGESTS"]])
                ),
                ("published Stage D policy does not list IMAGE_DIGEST",),
            ),
        ]

        for name, missing_mirror, mutate, expected_errors in cases:
            with self.subTest(case=name):
                self.prepare_release("final", missing_mirror=missing_mirror)
                mutate()
                before_head = self.git("rev-parse", "HEAD")
                before_trust = self.trust_snapshot()
                result = self.run_script(self.release_script("final"))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                for expected in expected_errors:
                    self.assertIn(expected, result.stderr)
                self.assertEqual(self.git("rev-parse", "HEAD"), before_head)
                self.assertEqual(self.trust_snapshot(), before_trust)

    def test_release_refuses_a_copy_that_differs(self) -> None:
        for kind in ("transitional", "final"):
            with self.subTest(kind=kind):
                self.prepare_release(kind, missing_mirror=False)
                before = self.git("rev-parse", "HEAD")
                self.env["REAL_CP"] = shutil.which("cp")
                self.stub("cp", '"$REAL_CP" "$@"\nprintf "corrupt\\n" >> "$2"\n')
                result = self.run_script(self.release_script(kind))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(
                    (self.root / "trust-page/trust" / POLICY)
                    .read_bytes()
                    .endswith(b"corrupt\n"),
                    result.stdout + result.stderr,
                )
                self.assertEqual(self.git("rev-parse", "HEAD"), before)

    def test_sign_once_copies_exact_document_and_bundle_and_stages_mirror(self) -> None:
        self.stub(
            "cosign",
            r"""
            printf '%s\n' "$*" >> cosign.log
            command="$1"
            shift
            bundle=""
            while [ "$#" -gt 1 ]; do
              if [ "$1" = --bundle ]; then bundle="$2"; shift 2; else shift; fi
            done
            if [ "$command" = sign-blob ]; then
              printf 'detached bundle for %s\r\n' "$1" > "$bundle"
            fi
        """,
        )
        self.stub("timeout", 'shift 3; exec "$@"\n')
        canonical = self.root / "trust-page" / POLICY
        original = canonical.read_bytes()
        # Both first publication and replacement of a stale mirror must work.
        for stale in (False, True):
            with self.subTest(stale=stale):
                for name in (POLICY, f"{POLICY}.bundle"):
                    mirror = self.root / "trust-page/trust" / name
                    if stale:
                        mirror.write_bytes(b"stale\r\n")
                    else:
                        mirror.unlink(missing_ok=True)
                (self.root / "cosign.log").write_text("")
                self.assert_passed(
                    self.run_step(
                        "publish-trust-gcp.yml",
                        "Sign the GCP Confidential Space record",
                    )
                )
                self.assertEqual(canonical.read_bytes(), original)
                for name in (POLICY, f"{POLICY}.bundle"):
                    self.assertEqual(
                        (self.root / "trust-page" / name).read_bytes(),
                        (self.root / "trust-page/trust" / name).read_bytes(),
                    )
                policy_signs = [
                    line
                    for line in (self.root / "cosign.log").read_text().splitlines()
                    if "stage-d-accepted" in line
                ]
                self.assertEqual(len(policy_signs), 1)
                self.assertIn("sign-blob --new-bundle-format", policy_signs[0])
                self.assert_passed(
                    self.run_step(
                        "publish-trust-gcp.yml",
                        "Verify each signature under THIS workflow's identity",
                    )
                )

        # Run only the staging portion in an empty scratch repo: no commits/pushes.
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        staging = workflow_step("publish-trust-gcp.yml", "Commit bundles").split(
            "if git diff --cached --quiet; then",
            1,
        )[0]
        subprocess.run(["bash", "-c", staging], cwd=self.root, check=True)
        staged = subprocess.check_output(
            ["git", "diff", "--cached", "--name-only"],
            cwd=self.root,
            text=True,
        ).splitlines()
        for name in (f"trust/{POLICY}", f"{POLICY}.bundle", f"trust/{POLICY}.bundle"):
            self.assertIn(f"trust-page/{name}", staged)

    def test_static_validation_requires_documents_and_exact_bytes(self) -> None:
        workflow = "publish-trust-page.yml"
        step = "Validate AWS and Azure trust records"
        self.assert_passed(self.run_step(workflow, step))
        for name in STAGE_D_FILES:
            path = self.root / "trust-page" / name
            original = path.read_bytes()
            for mutation in ("missing", "different_bytes"):
                if mutation == "missing" and name.endswith(".bundle"):
                    continue
                with self.subTest(name=name, mutation=mutation):
                    if mutation == "missing":
                        path.unlink()
                    else:
                        # A text comparison normalizes CRLF, but detached signatures
                        # bind those bytes too. The one-line bundle has no newline.
                        path.write_bytes(
                            original.replace(b"\n", b"\r\n")
                            if b"\n" in original
                            else original + b"\n"
                        )
                    result = self.run_step(workflow, step)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn(
                        f"missing trust-page/{name}"
                        if mutation == "missing"
                        else f"trust-page/{name.removeprefix('trust/')} and "
                        f"trust-page/trust/{name.removeprefix('trust/')} differ",
                        result.stderr,
                    )
                    path.write_bytes(original)

    def test_bundle_lag_allows_missing_or_identically_stale_bundles(self) -> None:
        # New documents with the previous signature pair are the ordinary
        # release commit. Mirror absence also occurs on first publication.
        canonical = self.root / "trust-page" / POLICY
        canonical.write_bytes(canonical.read_bytes() + b"\n")
        (self.root / "trust-page/trust" / POLICY).write_bytes(canonical.read_bytes())
        bundles = [self.root / "trust-page" / name for name in STAGE_D_FILES[2:]]
        originals = [path.read_bytes() for path in bundles]
        self.prepare_live_stubs()
        for missing in ((), (0,), (1,), (0, 1)):
            with self.subTest(missing=missing):
                for i, (path, original) in enumerate(zip(bundles, originals)):
                    served = self.root / "served" / path.relative_to(self.root / "trust-page")
                    for target in (path, served):
                        if i in missing:
                            target.unlink(missing_ok=True)
                        else:
                            target.write_bytes(original)
                self.assert_passed(self.run_step(
                    "publish-trust-page.yml", "Validate AWS and Azure trust records"
                ))
                (self.root / "curl.log").write_text("")
                live = self.run_step(
                    "publish-trust-page.yml",
                    "Verify every plane's record and bundle actually published",
                )
                if missing:
                    # Relaxing the static assertion does not waive live coverage.
                    self.assertNotEqual(live.returncode, 0, live.stdout + live.stderr)
                    self.assertIn("not published (HTTP 404)", live.stdout)
                else:
                    self.assert_passed(live)
                fetched = (self.root / "curl.log").read_text().splitlines()
                for name in STAGE_D_FILES:
                    self.assertIn(name, fetched)

    def prepare_live_stubs(self) -> None:
        shutil.copytree(self.root / "trust-page", self.root / "served")
        self.stub("sleep", "exit 0\n")
        self.stub(
            "curl",
            r"""
            output=""
            url=""
            while [ "$#" -gt 0 ]; do
              case "$1" in
                -o) output="$2"; shift 2 ;;
                -w) shift 2 ;;
                https://*) url="$1"; shift ;;
                *) shift ;;
              esac
            done
            file="${url#https://trust.trustedrouter.com/}"
            file="${file%%\?*}"
            printf '%s\n' "$file" >> curl.log
            if [ "${BAD_HTTP_PATH:-}" = "$file" ]; then
              printf '%s' "$BAD_HTTP_CODE"
            elif [ -f "served/$file" ]; then
              cp "served/$file" "$output"
              printf 200
            else
              printf 404
            fi
        """,
        )

    def test_live_validation_fetches_all_four_urls(self) -> None:
        self.prepare_live_stubs()
        self.assert_passed(
            self.run_step(
                "publish-trust-page.yml",
                "Verify every plane's record and bundle actually published",
            )
        )
        fetched = (self.root / "curl.log").read_text().splitlines()
        for name in STAGE_D_FILES:
            self.assertIn(name, fetched)

    def test_live_validation_rejects_non_200_and_different_bytes_at_either_path(
        self,
    ) -> None:
        self.prepare_live_stubs()
        for name in STAGE_D_FILES:
            path = self.root / "served" / name
            original = path.read_bytes()
            for failure in ("404", "302", "503", "different_bytes"):
                with self.subTest(name=name, failure=failure):
                    if failure == "different_bytes":
                        path.write_bytes(original + b"\n")
                    else:
                        self.env.update(BAD_HTTP_PATH=name, BAD_HTTP_CODE=failure)
                    result = self.run_step(
                        "publish-trust-page.yml",
                        "Verify every plane's record and bundle actually published",
                    )
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn(
                        f"https://trust.trustedrouter.com/{name}", result.stdout
                    )
                    self.assertIn(
                        "differs from the repo copy"
                        if failure == "different_bytes"
                        else f"HTTP {failure}",
                        result.stdout,
                    )
                    self.env.pop("BAD_HTTP_PATH", None)
                    path.write_bytes(original)


if __name__ == "__main__":
    unittest.main()
