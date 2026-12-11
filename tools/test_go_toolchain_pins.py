"""Keep CI and shipped Go binaries on the reviewed security-patched toolchains."""
import ast
from pathlib import Path
import re
import shlex
import subprocess
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.26.12"
BUILDERS = {
    "builder": "golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff",
    "privatemode": "golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f",
}
# Location is part of each pin: another file cannot supply a missing stage.
STAGE_PINS = {
    ("enclave-go/Dockerfile.enclave", "builder"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave", "privatemode"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave.azure.multi", "builder"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave.azure.multi", "privatemode"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave.gcp", "builder"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave.gcp.anthropic", "builder"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave.gcp.multi", "builder"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave.gcp.multi", "privatemode"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.parent-pump", "builder"): BUILDERS["builder"],
    ("enclave-go/tools/kms-denial-probe/Dockerfile", "build"): BUILDERS["builder"],
}
SETUP_GO = {
    ".github/workflows/ci.yml": 2,
    ".github/workflows/deploy-enclave-gcp.yml": 1,
    ".github/workflows/publish-aws-eif.yml": 1,
}
# These tools are not shipped. Their older mutation-run compiler is intentional;
# changing or removing any selector requires review, just like a shipped pin.
TEST_TOOLCHAINS = {
    "tools/check_async_settle_mutations.py": "go1.24.13",
    "enclave-go/internal/speculation/testdata/eligibility_mutations.py": "go1.24.13",
    "enclave-go/internal/shadowcoord/testdata/mutate.py": "go1.24.13",
}
# No reviewed external COPY/RUN Go images, Docker ENV/ARG selectors, module
# toolchain directives, or workflow/action image/download selectors exist today.
DOCKER_IMAGE_PINS = {}
DOCKER_TOOLCHAINS = {}
MODULE_TOOLCHAINS = {}
WORKFLOW_SELECTORS = {}
DOWNLOAD = re.compile(
    r"go[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:rc|beta)[0-9]+)?"
    r"\.[a-z0-9]+-[a-z0-9]+\.tar\.gz"
    r"|golang\.org/dl/go[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:rc|beta)[0-9]+)?"
)


def _tracked_files():
    try:
        result = subprocess.run(
            ["git", "ls-files", "--cached", "-z"], cwd=ROOT,
            check=True, capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise AssertionError(
            "Cannot enumerate repository-owned files: git ls-files must succeed "
            "from the repository root (Git and an index are required)."
        ) from error
    return sorted(set(result.stdout.decode("utf-8").rstrip("\0").split("\0")) - {""})


def _regular_file(name):
    """Never open symlinks, including a symlink in a parent directory."""
    path = ROOT
    for part in Path(name).parts:
        path = path / part
        if path.is_symlink():
            return False
    return path.is_file()


def _go_image(image):
    # Includes registry-qualified and digest-only official Go image references.
    return image.removeprefix("docker://").split("@", 1)[0].rsplit("/", 1)[-1].split(":", 1)[0] == "golang"


def _docker_instructions(content):
    """Join Docker continuations and discard full-line Docker comments."""
    escape = "\\"
    pending = ""
    start = 0
    for number, line in enumerate(content.splitlines(), 1):
        directive = re.fullmatch(r"\s*#\s*escape=([`\\])\s*", line, re.I)
        if directive and not pending:
            escape = directive[1]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not pending:
            start = number
        line = line.rstrip()
        if line.endswith(escape):
            pending += line[:-1] + " "
            continue
        instruction = pending + line
        pending = ""
        match = re.fullmatch(r"\s*([a-z]+)\s+(.*)", instruction, re.I)
        if match:
            yield start, match[1].upper(), match[2]
    assert not pending, "Unfinished Docker instruction continuation"


def _docker_flags(body):
    """Read only leading instruction flags, never the RUN shell command."""
    lexer = shlex.shlex(body, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    for token in lexer:
        if not token.startswith("--"):
            break
        yield token


class GoToolchainPinsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = _tracked_files()

    def source_text(self, name):
        self.assertTrue(name in self.files, f"Required source file is not tracked: {name}")
        self.assertTrue(_regular_file(name), f"Required source must be a regular file: {name}")
        return (ROOT / name).read_text()

    def yaml_document(self, name):
        try:
            document = yaml.safe_load(self.source_text(name))
        except yaml.YAMLError:
            self.fail(f"Invalid YAML in {name}")
        self.assertIsInstance(document, dict, f"{name}: workflow/action document must be a mapping")
        return document

    def test_modules_use_patched_toolchain(self):
        for name in ("enclave-go/go.mod", "enclave-go/sidecar/go.mod"):
            with self.subTest(module=name):
                content = re.sub(r"//[^\n]*", "", self.source_text(name))
                self.assertEqual(re.findall(r"^\s*go\s+(\S+)\s*$", content, re.M), [VERSION])
                self.assertEqual(
                    re.findall(r"^\s*toolchain\s+(\S+)\s*$", content, re.M),
                    MODULE_TOOLCHAINS.get(name, []), f"{name}: unreviewed module toolchain",
                )

    def test_explicit_script_toolchains(self):
        name = "enclave-go/third_party/privatemode/build.sh"
        tokens = shlex.split(self.source_text(name), comments=True)
        self.assertEqual([t for t in tokens if t.startswith("GOTOOLCHAIN=")], ["GOTOOLCHAIN=local"])
        for name, version in TEST_TOOLCHAINS.items():
            with self.subTest(script=name):
                tree = ast.parse(self.source_text(name))
                selectors = [node.value for node in ast.walk(tree)
                             if isinstance(node, ast.keyword) and node.arg == "GOTOOLCHAIN"]
                self.assertTrue(all(isinstance(value, ast.Constant) for value in selectors))
                self.assertEqual([value.value for value in selectors], [version])

    def test_all_go_image_stages_are_pinned_and_patched(self):
        stages, external, selectors = {}, {}, {}
        for name in self.files:
            if not Path(name).name.startswith("Dockerfile") or not _regular_file(name):
                continue
            for line, instruction, body in _docker_instructions(self.source_text(name)):
                with self.subTest(dockerfile=name, line=line):
                    if instruction == "FROM":
                        tokens = shlex.split(body)
                        while tokens and tokens[0].startswith("--"):
                            tokens.pop(0)
                        self.assertTrue(len(tokens) == 1 or (len(tokens) == 3 and tokens[1].upper() == "AS"),
                                        "Expected FROM image [AS stage]")
                        image = tokens[0]
                        stage = tokens[2] if len(tokens) == 3 else "<unnamed>"
                        key = (name, stage)
                        if key in STAGE_PINS or _go_image(image):
                            self.assertNotIn(key, stages, "Duplicate Go stage")
                            stages[key] = image
                    elif instruction in ("COPY", "RUN"):
                        images = []
                        for flag in _docker_flags(body):
                            if instruction == "COPY" and flag.startswith("--from="):
                                images.append(flag.partition("=")[2])
                            elif instruction == "RUN" and flag.startswith("--mount="):
                                images.extend(part.partition("=")[2] for part in flag[8:].split(",")
                                              if part.startswith("from="))
                        for index, image in enumerate(images):
                            if _go_image(image):
                                external[(name, line, instruction, index)] = image
                    elif instruction in ("ENV", "ARG"):
                        tokens = shlex.split(body)
                        values = [t.partition("=")[2] for t in tokens if t.startswith("GOTOOLCHAIN=")]
                        if tokens and tokens[0] == "GOTOOLCHAIN":
                            values.append(" ".join(tokens[1:]))
                        if values:
                            selectors[(name, line, instruction)] = values
        self.assertEqual(stages, STAGE_PINS, "Go stages must match their reviewed file, name and image")
        self.assertEqual(external, DOCKER_IMAGE_PINS, "Unreviewed COPY/RUN Go image")
        self.assertEqual(selectors, DOCKER_TOOLCHAINS, "Unreviewed Docker GOTOOLCHAIN selector")

    def test_ci_and_release_toolchains_match_modules(self):
        found, selectors = {}, {}

        def image_at(name, location, value):
            self.assertIsInstance(value, str, f"{name}: {location} image must be a string")
            if _go_image(value):
                selectors[(name, location)] = value

        def steps_at(name, location, steps):
            self.assertIsInstance(steps, list, f"{name}: {location} steps must be a list")
            for index, step in enumerate(steps):
                self.assertIsInstance(step, dict, f"{name}: {location} step must be a mapping")
                if str(step.get("uses", "")).startswith("actions/setup-go@"):
                    inputs = step.get("with", {})
                    self.assertIsInstance(inputs, dict, f"{name}: setup-go inputs must be a mapping")
                    self.assertEqual(inputs.get("go-version"), VERSION, f"{name}: setup-go pin")
                    self.assertNotIn("go-version-file", inputs, f"{name}: unreviewed setup-go selector")
                    found[name] = found.get(name, 0) + 1
                if "run" in step:
                    self.assertIsInstance(step["run"], str, f"{name}: run must be a string")
                    # Ignore shell comments while preserving quoted URLs.
                    command = " ".join(shlex.split(step["run"], comments=True))
                    downloads = DOWNLOAD.findall(command)
                    if downloads:
                        selectors[(name, f"{location}/steps/{index}/run")] = downloads

        for name in self.files:
            path = Path(name)
            workflow = path.parent.as_posix() == ".github/workflows" and path.suffix in (".yml", ".yaml")
            action = path.name in ("action.yml", "action.yaml")
            if not (workflow or action) or not _regular_file(name):
                continue
            with self.subTest(document=name):
                document = self.yaml_document(name)
                if workflow:
                    jobs = document.get("jobs")
                    self.assertIsInstance(jobs, dict, f"{name}: jobs must be a mapping")
                    for job_name, job in jobs.items():
                        self.assertIsInstance(job, dict, f"{name}: job must be a mapping")
                        location = f"jobs/{job_name}"
                        if "container" in job:
                            container = job["container"]
                            image_at(name, location + "/container", container.get("image") if isinstance(container, dict) else container)
                        services = job.get("services", {})
                        self.assertIsInstance(services, dict, f"{name}: services must be a mapping")
                        for service_name, service in services.items():
                            self.assertIsInstance(service, dict, f"{name}: service must be a mapping")
                            image_at(name, location + f"/services/{service_name}", service.get("image"))
                        steps_at(name, location, job.get("steps", []))
                if action:
                    runs = document.get("runs")
                    self.assertIsInstance(runs, dict, f"{name}: runs must be a mapping")
                    self.assertIsInstance(runs.get("using"), str, f"{name}: runs.using must be a string")
                    if runs["using"] == "docker":
                        image_at(name, "runs/image", runs.get("image"))
                    if runs["using"] == "composite":
                        steps_at(name, "runs", runs.get("steps"))
        self.assertEqual(found, SETUP_GO)
        self.assertEqual(selectors, WORKFLOW_SELECTORS, "Unreviewed workflow/action Go selector")

    def test_required_host_job_runs_the_full_suite_for_each_sidecar(self):
        jobs = self.yaml_document(".github/workflows/ci.yml")["jobs"]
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
