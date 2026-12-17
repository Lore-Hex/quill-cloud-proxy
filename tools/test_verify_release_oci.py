import hashlib
import io
import json
import re
import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml

from tools.verify_release_oci import verify

ROOT = Path(__file__).resolve().parents[1]
BUILDKIT_ENGINE = (
    "mirror.gcr.io/moby/buildkit:v0.34.1"
    "@sha256:99368f3e46177c6405b9740e4461d91cee004128daeecca78d4ceac50ec1da5c"
)
DOCKERFILES = (
    "enclave-go/Dockerfile.enclave",
    "enclave-go/Dockerfile.enclave.azure.multi",
    "enclave-go/Dockerfile.enclave.gcp",
    "enclave-go/Dockerfile.enclave.gcp.multi",
    "enclave-go/Dockerfile.enclave.gcp.anthropic",
    "enclave-go/Dockerfile.parent-pump",
    "enclave-go/rampart/Dockerfile.test",
    "enclave-go/tools/kms-denial-probe/Dockerfile",
    "tools/nitro-builder/Dockerfile",
)
ALLOWED_ECR_STAGE = {
    "tools/nitro-builder/Dockerfile": (
        "public.ecr.aws/amazonlinux/amazonlinux"
        "@sha256:d724666caf360c5cd021688d52575551d07897fd54b1e56e9d81a6e697e7b7d4"
    ),
}
DIRECTIVE = re.compile(r"\s*#\s*(?:syntax|escape|check)\s*=", re.I)
FROM_LINE = re.compile(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*", re.I)
PINNED_MIRROR_IMAGE = re.compile(
    r"mirror\.gcr\.io/library/[a-z0-9._-]+:[a-zA-Z0-9._-]+@sha256:[0-9a-f]{64}"
)
HISTORICAL_QUALIFY_SOURCE = "efea558310ea66c74e6ea1c9748fd05dc6359fe7"
QUALIFY_FIXTURE_DOCKERFILE_SHA256 = (
    "03b082f1948f2f3eb50ca9ed53b030cfda0ffe7cf2eba572fb51829c81b7273f"
)


class ReleaseOCI(unittest.TestCase):
    def check(self, mutation=None):
        blobs = {}

        def descriptor(data, kind):
            digest = hashlib.sha256(data).hexdigest()
            blobs["blobs/sha256/" + digest] = data
            return {"mediaType": "application/vnd.oci.image." + kind,
                    "size": len(data), "digest": "sha256:" + digest}

        layer = descriptor(b"compressed layer bytes", "layer.v1.tar+gzip")
        arch = "arm64" if mutation == "arch" else "amd64"
        config = descriptor(json.dumps({"os": "linux", "architecture": arch}).encode(), "config.v1+json")
        if mutation == "size":
            layer["size"] += 1
        manifest = descriptor(json.dumps({"schemaVersion": 2, "layers": [layer], "config": config}).encode(),
                              "manifest.v1+json")
        index = [manifest, manifest] if mutation == "multi" else [manifest]
        blobs["index.json"] = json.dumps({"manifests": index}).encode()
        if mutation in {"layer", "config", "manifest"}:
            digest = {"layer": layer, "config": config, "manifest": manifest}[mutation]["digest"]
            key = "blobs/sha256/" + digest[7:]
            blobs[key] = b"x" * len(blobs[key])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "image.tar"
            with tarfile.open(path, "w") as archive:
                for name, data in blobs.items():
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
                    if mutation == "duplicate" and name == "index.json":
                        archive.addfile(member, io.BytesIO(data))
            digest = layer["digest"] if mutation == "exporter" else manifest["digest"]
            return verify(path, {"containerimage.digest": digest}, "azure", "a" * 40)

    def test_complete(self):
        self.assertEqual("azure", self.check()["plane"])

    def test_no_partial_or_ambiguous_proof(self):
        for mutation in ("layer", "config", "manifest", "size", "multi", "exporter", "duplicate", "arch"):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(mutation)


class ReleaseRegistryAndQualificationPolicy(unittest.TestCase):
    def test_buildkit_engines_use_pinned_mirror_only(self):
        for script, var in (
            ("tools/build-release-oci.sh", "engine"),
            ("tools/build-aws-eif-image.sh", "image"),
        ):
            with self.subTest(script=script):
                text = (ROOT / script).read_text()
                self.assertIn(f"{var}='{BUILDKIT_ENGINE}'", text.splitlines())
                self.assertEqual(text.count("moby/buildkit"), 1)
                self.assertEqual(text.count(BUILDKIT_ENGINE), 1)
                self.assertEqual(text.count("docker buildx create"), 1)
                self.assertIn(
                    f'docker buildx create --driver docker-container --driver-opt "image=${var}"',
                    text,
                )
                self.assertEqual(text.count("docker buildx build"), 1)
                self.assertIn('docker buildx build --builder "$builder"', text)
                for forbidden in ("docker buildx use", "docker build ", "registry-mirrors", "docker.io"):
                    self.assertNotIn(forbidden, text)

    def test_dockerfiles_use_pinned_mirror_external_stages(self):
        for name in DOCKERFILES:
            with self.subTest(dockerfile=name):
                lines = (ROOT / name).read_text().splitlines()
                stages = set()
                mirror_count = 0
                ecr_count = 0
                from_count = 0
                for number, line in enumerate(lines, 1):
                    self.assertIsNone(DIRECTIVE.match(line), f"{name}:{number}: unsupported parser directive")
                    if re.match(r"\s*FROM(?:\s|$)", line, re.I):
                        from_count += 1
                        self.assertFalse(
                            line.rstrip().endswith(("\\", "`")),
                            f"{name}:{number}: multi-line FROM is not allowed",
                        )
                        match = FROM_LINE.fullmatch(line)
                        self.assertIsNotNone(match, f"{name}:{number}: invalid FROM syntax")
                        image, stage = match[1], match[2]
                        if stage:
                            stages.add(stage)
                        if image == "scratch":
                            continue
                        if name in ALLOWED_ECR_STAGE and image == ALLOWED_ECR_STAGE[name]:
                            ecr_count += 1
                            continue
                        self.assertIsNotNone(
                            PINNED_MIRROR_IMAGE.fullmatch(image),
                            f"{name}:{number}: external stage must use pinned mirror.gcr.io/library image: {image}",
                        )
                        mirror_count += 1
                    elif not line.lstrip().startswith("#"):
                        for copy_from in re.finditer(r"--from=(\S+)", line):
                            self.assertIn(
                                copy_from.group(1),
                                stages,
                                f"{name}:{number}: COPY --from must reference an internal stage",
                            )
                self.assertGreaterEqual(from_count, 2)
                self.assertGreaterEqual(mirror_count, 1)
                self.assertEqual(ecr_count, 1 if name in ALLOWED_ECR_STAGE else 0)

    def test_qualify_workflow_separates_pr_and_release_trust(self):
        path = ROOT / ".github/workflows/qualify-release-oci.yml"
        raw = path.read_text()
        workflow = yaml.safe_load(raw)
        triggers = workflow["on"] if "on" in workflow else workflow[True]

        self.assertEqual(workflow["permissions"], {"contents": "read"})
        for forbidden in ("id-token", "secrets."):
            self.assertNotIn(forbidden, raw)
        self.assertNotIn(HISTORICAL_QUALIFY_SOURCE, raw)
        self.assertIn("pull_request", triggers)
        self.assertIs(triggers["workflow_dispatch"]["inputs"]["source"]["required"], True)
        self.assertIs(triggers["workflow_call"]["inputs"]["source"]["required"], True)
        self.assertEqual(
            workflow["env"]["SOURCE"],
            "${{ github.event_name == 'pull_request' && github.sha || inputs.source }}",
        )

        for job_name, job in workflow["jobs"].items():
            for step in job["steps"]:
                if "run" in step:
                    self.assertNotIn(
                        "${{",
                        step["run"],
                        f"{job_name}/{step.get('name')}: pass workflow inputs and contexts via env",
                    )

        build = workflow["jobs"]["build"]
        matrix = build["strategy"]["matrix"]
        self.assertEqual(matrix["replica"], [1, 2])
        self.assertEqual(
            matrix["plane"],
            "${{ github.event_name != 'pull_request' && inputs.gcp_only && fromJSON('[\"gcp\"]') || fromJSON('[\"gcp\",\"azure\"]') }}",
        )

        steps = build["steps"]
        checkout = steps[0]
        self.assertIs(checkout["with"]["persist-credentials"], False)
        self.assertEqual(checkout["with"]["fetch-depth"], 0)

        pr_idx = next(i for i, s in enumerate(steps) if s.get("if") == "github.event_name == 'pull_request'")
        non_pr_idx = next(i for i, s in enumerate(steps) if s.get("if") == "github.event_name != 'pull_request'")
        build_idx = next(
            i for i, s in enumerate(steps)
            if 'bash tools/build-release-oci.sh "$PLANE" "$SOURCE" "$RUNNER_TEMP/image"' in s.get("run", "")
        )
        self.assertLess(pr_idx, build_idx)
        self.assertLess(non_pr_idx, build_idx)

        pr_step = steps[pr_idx]
        self.assertEqual(pr_step["env"]["EXPECTED_SHA"], "${{ github.sha }}")
        self.assertEqual(pr_step["env"]["PR_BASE_SHA"], "${{ github.event.pull_request.base.sha }}")
        for line in (
            '[[ "$SOURCE" =~ ^[a-f0-9]{40}$ ]]',
            '[[ "$PR_BASE_SHA" =~ ^[a-f0-9]{40}$ ]]',
            '[[ "$SOURCE" == "$EXPECTED_SHA" ]]',
            '[[ "$(git rev-parse --verify HEAD)" == "$SOURCE" ]]',
            'git merge-base --is-ancestor "$PR_BASE_SHA" origin/main',
            'git merge-base --is-ancestor "$PR_BASE_SHA" "$SOURCE"',
        ):
            self.assertIn(line, pr_step["run"])

        non_pr_step = steps[non_pr_idx]
        self.assertEqual(non_pr_step["env"]["INPUT_SOURCE"], "${{ inputs.source }}")
        for line in (
            '[[ "$INPUT_SOURCE" =~ ^[a-f0-9]{40}$ ]]',
            '[[ "$SOURCE" == "$INPUT_SOURCE" ]]',
            'git merge-base --is-ancestor "$SOURCE" origin/main',
        ):
            self.assertIn(line, non_pr_step["run"])
        self.assertNotIn("if ", non_pr_step["run"])
        self.assertNotIn("case ", non_pr_step["run"])

        tarball_steps = [
            s for s in steps
            if str(s.get("with", {}).get("name", "")).startswith("oci-image-")
        ]
        self.assertEqual(len(tarball_steps), 1)
        self.assertEqual(
            tarball_steps[0]["if"],
            "github.event_name != 'pull_request' && matrix.replica == 1 && github.ref == 'refs/heads/main'",
        )

        compare = workflow["jobs"]["compare"]
        self.assertEqual(compare["needs"], "build")
        digests = next(s for s in compare["steps"] if s.get("id") == "digests")
        self.assertEqual(
            digests["env"]["GCP_ONLY"],
            "${{ github.event_name != 'pull_request' && inputs.gcp_only || false }}",
        )
        self.assertIn('[[ "$SOURCE" =~ ^[a-f0-9]{40}$ ]]', digests["run"])
        self.assertIn('cmp "$a" "oci-record-${plane}-2/record.json"', digests["run"])
        self.assertIn("--arg source \"$SOURCE\"", digests["run"])

    def test_nitro_qualification_uses_pinned_worker_and_verified_recipe(self):
        text = (ROOT / "tools/nitro-builder/qualify.sh").read_text()

        self.assertIn("set -euo pipefail", text)
        self.assertEqual(text.count("build-aws-eif-image.sh"), 1)
        self.assertNotIn("bash tools/build-aws-eif-image.sh", text)
        self.assertNotIn("--file enclave-go/Dockerfile.enclave", text)

        transform = (
            r"sed -E 's#^(FROM (--platform=[$]BUILDPLATFORM )?)(golang|rust|node):#"
            r"\1mirror.gcr.io/library/\3:#' enclave-go/Dockerfile.enclave"
            ' > "$tmp/Dockerfile.fixture"'
        )
        verify_recipe = (
            rf"printf '%s  %s\n' {QUALIFY_FIXTURE_DOCKERFILE_SHA256}"
            ' "$tmp/Dockerfile.fixture" | sha256sum -c -'
        )
        build_cmd = (
            'bash "$root/tools/build-aws-eif-image.sh" --platform linux/amd64'
            ' --file "$tmp/Dockerfile.fixture"'
        )
        image_inspect = 'image=$(docker image inspect --format \'{{.Id}}\' "$tag")'
        image_check = (
            'jq -e --arg image "$image" \'.enclave_image_id == $image\' "$tmp/approved.json" >/dev/null'
        )

        for snippet in (transform, verify_recipe, build_cmd, image_inspect, image_check):
            self.assertIn(snippet, text)

        self.assertLess(text.index(transform), text.index(verify_recipe))
        self.assertLess(text.index(verify_recipe), text.index(build_cmd))
        self.assertLess(text.index(build_cmd), text.index(image_inspect))
        self.assertLess(text.index(image_inspect), text.index(image_check))
