"""Keep CI and shipped Go binaries on the reviewed security-patched toolchains."""
from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.26.12"
BUILDERS = {
    "builder": "golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff",
    "privatemode": "golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f",
}


class GoToolchainPinsTest(unittest.TestCase):
    def test_modules_use_patched_toolchain(self):
        for name in ("go.mod", "sidecar/go.mod"):
            with self.subTest(module=name):
                content = (ROOT / "enclave-go" / name).read_text()
                self.assertEqual(re.findall(r"^go (\S+)$", content, re.M), [VERSION])

    def test_all_go_image_stages_are_pinned_and_patched(self):
        stages = []
        for path in sorted((ROOT / "enclave-go").glob("Dockerfile*")):
            for line in path.read_text().splitlines():
                if not line.startswith("FROM ") or "golang:" not in line:
                    continue
                match = re.fullmatch(r"FROM (?:--platform=\$BUILDPLATFORM )?(golang:\S+) AS (\S+)", line)
                with self.subTest(dockerfile=path.name, line=line):
                    self.assertIsNotNone(match)
                    image, stage = match.groups()
                    self.assertIn(stage, BUILDERS)
                    self.assertEqual(image, BUILDERS[stage])
                    stages.append(stage)
        self.assertEqual(stages.count("builder"), 6)
        self.assertEqual(stages.count("privatemode"), 3)

    def test_ci_and_release_toolchains_match_modules(self):
        found = []
        for name in ("ci.yml", "deploy-enclave-gcp.yml"):
            workflow = yaml.safe_load((ROOT / ".github/workflows" / name).read_text())
            for job in workflow["jobs"].values():
                for step in job.get("steps", []):
                    if step.get("uses", "").startswith("actions/setup-go@"):
                        with self.subTest(workflow=name, step=step):
                            self.assertEqual(step["with"]["go-version"], VERSION)
                            found.append(name)
        self.assertEqual(found.count("ci.yml"), 2)
        self.assertEqual(found.count("deploy-enclave-gcp.yml"), 1)

    def test_required_host_job_runs_the_full_suite_for_each_sidecar(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
        steps = [s for s in jobs["parent"]["steps"] if s.get("working-directory") == "enclave-go/sidecar"]
        self.assertCountEqual([s["env"]["CLOUD_TAG"] for s in steps], ["cloud_aws", "cloud_gcp"])
        for step in steps:
            self.assertEqual(step["if"], "${{ !cancelled() && steps.sidecar-go.outcome == 'success' }}")
            self.assertFalse(step.get("continue-on-error", False))
            self.assertEqual(step["run"].splitlines(), [
                'go build -tags "$CLOUD_TAG" ./...',
                'go vet -tags "$CLOUD_TAG" ./...',
                'go test -count=1 -race -tags "$CLOUD_TAG" ./...',
                'go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 -tags "$CLOUD_TAG" ./...',
            ])


if __name__ == "__main__":
    unittest.main()
