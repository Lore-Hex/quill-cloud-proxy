"""Pin the Go toolchain selectors this repository uses today, by file.

Literal searches of tracked regular files inventory every GOTOOLCHAIN and
golang: occurrence, Go distribution archive/downloader name, and go.work path.
The archive names recognized are the forms the Go project publishes:
go<version>.<os>-<arch>.tar.gz|zip, go<version>.src.tar.gz and
go1.4-bootstrap-<date>.tar.gz, besides golang.org/dl/go<version> and
dl.google.com/go/.
Only Markdown prose and this test are excluded from the text searches. New,
changed, removed, or repeated occurrences require review into the inventory,
including occurrences in comments, examples, and here-document data. Named
Docker stages, setup-go steps, and the owned module directives retain their pins.

This does not prove that no other mechanism can choose a compiler. A compiler
fetched by an indirect script, a URL built at run time, and other mechanisms
without these literal selectors remain review matters. We do not interpret
shell commands or resolve expressions to determine the effective compiler.

Dockerfiles are read line by line, not parsed: every line whose first word is
FROM must be one single-line "FROM [--platform=...] image [AS stage]" and, for a
Go image or a pinned stage name, exactly its reviewed pin; each pin must appear
exactly once. A Dockerfile that would need more than this fails the test: a
parser directive (# syntax=, # escape=, # check=) anywhere, or a FROM continued
onto another line. The guard is against drift, such as a pin left behind by a
version bump; a Dockerfile written to mislead a reader is a review matter.
"""
from collections import Counter
from pathlib import Path
import re
import subprocess
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.26.12"
NEAR_VERSION = "1.27.5"
SIDECAR_VERSION = "1.27.5"
BUILDERS = {
    "builder": "mirror.gcr.io/library/golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff",
    "privatemode": "mirror.gcr.io/library/golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f",
}
# Location is part of each pin: another file cannot supply a missing stage.
STAGE_PINS = {
    ("enclave-go/Dockerfile.enclave", "builder"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave", "privatemode"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave", "confai"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave", "sidecar"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave.azure.multi", "builder"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave.azure.multi", "privatemode"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave.azure.multi", "confai"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave.azure.multi", "sidecar"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave.gcp", "builder"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave.gcp.anthropic", "builder"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave.gcp.multi", "builder"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave.gcp.multi", "local-model-build"): BUILDERS["builder"],
    ("enclave-go/Dockerfile.enclave.gcp.multi", "privatemode"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave.gcp.multi", "confai"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave.gcp.multi", "near"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.enclave.gcp.multi", "sidecar"): BUILDERS["privatemode"],
    ("enclave-go/Dockerfile.parent-pump", "builder"): BUILDERS["builder"],
    ("enclave-go/tools/kms-denial-probe/Dockerfile", "build"): BUILDERS["builder"],
}
SETUP_GO = {
    ".github/workflows/ci.yml": 4,
    ".github/workflows/deploy-enclave-gcp.yml": 1,
    ".github/workflows/publish-aws-eif.yml": 1,
}
# Exact literal text, with multiplicity and file location. local/auto policies
# and the older mutation-run compiler are intentional reviewed selections.
TOOLCHAIN_LITERALS = [
    ("enclave-go/Dockerfile.enclave", "GOTOOLCHAIN=local"),
    ("enclave-go/Dockerfile.enclave", "GOTOOLCHAIN=local"),  # attest-sidecar
    ("enclave-go/Dockerfile.enclave.azure.multi", "GOTOOLCHAIN=local"),
    ("enclave-go/Dockerfile.enclave.azure.multi", "GOTOOLCHAIN=local"),  # attest-sidecar
    ("enclave-go/Dockerfile.enclave.gcp.multi", "GOTOOLCHAIN=local"),
    ("enclave-go/Dockerfile.enclave.gcp.multi", "GOTOOLCHAIN=local"),  # NEAR transport
    ("enclave-go/Dockerfile.enclave.gcp.multi", "GOTOOLCHAIN=local"),  # attest-sidecar
    ("enclave-go/third_party/privatemode/build.sh", "GOTOOLCHAIN=local"),
    ("docs/evidence/privatemode-v164-build-review.sh", "GOTOOLCHAIN=local"),
    ("tools/check_e0_mutations.py", 'GOTOOLCHAIN="auto"'),
    (".github/actions/osv-scanner/action.yml", "GOTOOLCHAIN=auto"),
    ("tools/check_async_settle_mutations.py", 'GOTOOLCHAIN="go1.24.13"'),
    ("enclave-go/internal/speculation/testdata/eligibility_mutations.py", 'GOTOOLCHAIN="go1.24.13"'),
    ("enclave-go/internal/shadowcoord/testdata/mutate.py", 'GOTOOLCHAIN="go1.24.13"'),
    ("enclave-go/internal/trustedrouter/testdata/async_live_main/source.txt", "GOTOOLCHAIN=go1.24.13"),
]
IMAGE_LITERALS = [
    (name, image.rsplit("/", 1)[-1]) for (name, stage), image in STAGE_PINS.items()
] + [
    ("enclave-go/Dockerfile.enclave", "golang:1.26-bookworm"),
    ("enclave-go/Dockerfile.enclave", "golang:1.26-bookworm"),
    ("tools/test_verify_pcr0_build_args.py", r"golang:[^\s]+"),
    ("tools/test_verify_pcr0_build_args.py", r"golang:[^\s]+"),
    ("tools/test_verify_pcr0_build_args.py", r"golang:[^\s]+"),
    ("tools/test_verify_pcr0_build_args.py", r"golang:[^\s]+"),
    ("tools/test_verify_pcr0_build_args.py", r"golang:[^\s]+"),
    ("tools/test_verify_pcr0_build_args.py", r"golang:[^\s]+"),
]
# No reviewed module toolchain directives, downloads, workspaces, or action
# documents outside .github/actions exist today. A COPY --from= of a Go image
# would be a golang: literal, which the literal inventory refuses unless listed.
MODULE_TOOLCHAINS = {}
DOWNLOAD_LITERALS = []
EXTRA_ACTIONS = set()
DOWNLOAD = re.compile(
    r"go[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:rc|beta)[0-9]+)?"
    r"\.(?:[a-z0-9]+-[a-z0-9]+|src)\.(?:tar\.gz|zip)"
    r"|go1\.4-bootstrap-[0-9]{8}\.tar\.gz"
    r"|golang\.org/dl/go[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:rc|beta)[0-9]+)?"
    r"|dl\.google\.com/go/"
)


def _literal_text(content, marker, tail):
    """Find every marker, retaining its adjacent literal text without parsing.

    The tails include the current selector values, quotes for environment
    assignments, and image tags/digests. Each marker is counted separately even
    when several occur on one line. No comments or shell expansions are removed.
    """
    for match in re.finditer(re.escape(marker), content):
        yield re.match(tail, content[match.start():])[0]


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


DIRECTIVE = re.compile(r"\s*#\s*(?:syntax|escape|check)\s*=", re.I)
FROM_LINE = re.compile(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*", re.I)


def _from_lines(content):
    """Every line whose first word is FROM, with its line number. Docker
    continuations, here-documents and parser directives are not interpreted."""
    for number, line in enumerate(content.splitlines(), 1):
        if re.match(r"\s*FROM(?:\s|$)", line, re.I):
            yield number, line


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
        for name, version in {
            "enclave-go/go.mod": VERSION,
            "enclave-go/sidecar/go.mod": SIDECAR_VERSION,
            "enclave-go/near-transport/go.mod": NEAR_VERSION,
        }.items():
            with self.subTest(module=name):
                content = re.sub(r"//[^\n]*", "", self.source_text(name))
                self.assertEqual(re.findall(r"^\s*go\s+(\S+)\s*$", content, re.M), [version])
                self.assertEqual(
                    re.findall(r"^\s*toolchain\s+(\S+)\s*$", content, re.M),
                    MODULE_TOOLCHAINS.get(name, []), f"{name}: unreviewed module toolchain",
                )

    def test_literal_selector_inventory(self):
        toolchains, images, downloads = [], [], []
        for name in self.files:
            if name.endswith(".md") or name == "tools/test_go_toolchain_pins.py":
                continue
            if not _regular_file(name):
                continue
            # Include all tracked regular files, even non-UTF-8 data. Never walk
            # dependency directories or follow links beyond the Git inventory.
            content = (ROOT / name).read_bytes().decode("utf-8", errors="surrogateescape")
            toolchains.extend((name, text) for text in _literal_text(
                content, "GOTOOLCHAIN",
                r"GOTOOLCHAIN[^\s;\"',]*(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s;]*)"))
            images.extend((name, text) for text in _literal_text(
                content, "golang:", r"[^\s'\"`,;]+"))
            downloads.extend((name, match[0]) for match in DOWNLOAD.finditer(content))
        for label, actual, expected in (
            ("GOTOOLCHAIN", toolchains, TOOLCHAIN_LITERALS),
            ("golang:", images, IMAGE_LITERALS),
            ("Go download", downloads, DOWNLOAD_LITERALS),
        ):
            with self.subTest(selector=label):
                self.assertEqual(Counter(actual), Counter(expected),
                                 f"{label}: literal occurrences must match the reviewed inventory")

    def test_no_tracked_go_work(self):
        self.assertEqual([name for name in self.files if Path(name).name == "go.work"], [],
                         "New Go workspace files require review")

    def test_all_go_image_stages_are_pinned_and_patched(self):
        stages = {}
        for name in sorted({name for name, stage in STAGE_PINS}):
            content = self.source_text(name)
            for number, line in enumerate(content.splitlines(), 1):
                with self.subTest(dockerfile=name, line=number):
                    self.assertIsNone(DIRECTIVE.match(line),
                                      "Parser directives are not read by this check; extend it first")
            for number, line in _from_lines(content):
                with self.subTest(dockerfile=name, line=number):
                    self.assertFalse(line.rstrip().endswith(("\\", "`")),
                                     "A FROM continued onto another line is not read by this check")
                    match = FROM_LINE.fullmatch(line)
                    self.assertIsNotNone(match, "Expected one-line FROM [--platform=...] image [AS stage]")
                    image, stage = match[1], match[2] or "<unnamed>"
                    key = (name, stage)
                    if key in STAGE_PINS or _go_image(image):
                        self.assertNotIn(key, stages, "Duplicate Go stage")
                        stages[key] = image
        self.assertEqual(stages, STAGE_PINS, "Go stages must match their reviewed file, name and image")

    def test_local_workers_use_the_pinned_builder(self):
        content = (ROOT / "enclave-go/Dockerfile.enclave.gcp.multi").read_text()
        for worker in ("peanut", "walnut"):
            self.assertEqual(content.splitlines().count(f"FROM local-model-build AS {worker}-build"), 1)

    def test_ci_and_release_toolchains_match_modules(self):
        found = {}

        def steps_at(name, location, steps):
            self.assertIsInstance(steps, list, f"{name}: {location} steps must be a list")
            for index, step in enumerate(steps):
                self.assertIsInstance(step, dict, f"{name}: {location} step must be a mapping")
                if str(step.get("uses", "")).startswith("actions/setup-go@"):
                    inputs = step.get("with", {})
                    self.assertIsInstance(inputs, dict, f"{name}: setup-go inputs must be a mapping")
                    if (name, location) == (".github/workflows/ci.yml", "jobs/near-transport"):
                        expected_version = NEAR_VERSION
                    elif (name, location) == (".github/workflows/ci.yml", "jobs/parent"):
                        self.assertEqual(step.get("id"), "sidecar-go", f"{name}: {location} setup-go step id")
                        expected_version = SIDECAR_VERSION
                    else:
                        expected_version = VERSION
                    self.assertEqual(inputs.get("go-version"), expected_version,
                                     f"{name}: {location} setup-go pin")
                    self.assertNotIn("go-version-file", inputs, f"{name}: unreviewed setup-go selector")
                    found[name] = found.get(name, 0) + 1

        for name in self.files:
            path = Path(name)
            workflow = path.parent.as_posix() == ".github/workflows" and path.suffix in (".yml", ".yaml")
            action = (name.startswith(".github/actions/") and path.name in ("action.yml", "action.yaml")) or name in EXTRA_ACTIONS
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
                        steps_at(name, location, job.get("steps", []))
                if action:
                    runs = document.get("runs")
                    self.assertIsInstance(runs, dict, f"{name}: runs must be a mapping")
                    self.assertIsInstance(runs.get("using"), str, f"{name}: runs.using must be a string")
                    if runs["using"] == "composite":
                        steps_at(name, "runs", runs.get("steps"))
        self.assertEqual(found, SETUP_GO)
        ci_jobs = self.yaml_document(".github/workflows/ci.yml")["jobs"]
        for job_name in ("near-transport", "parent"):
            steps = ci_jobs[job_name]["steps"]
            self.assertEqual(sum(str(s.get("uses", "")).startswith("actions/setup-go@") for s in steps), 1)

    def test_required_host_job_runs_the_full_suite_for_each_sidecar(self):
        jobs = self.yaml_document(".github/workflows/ci.yml")["jobs"]
        steps = [s for s in jobs["parent"]["steps"] if s.get("working-directory") == "enclave-go/sidecar"]
        # The first only downloads, and tries again; nothing that tests is retried.
        download = steps.pop(0)
        self.assertEqual(download["run"].splitlines(), [
            '"$GITHUB_WORKSPACE/tools/ci-fetch.sh" go mod download',
            'git ls-files --error-unmatch go.mod go.sum  # a missing one would be made anew, and git diff does not show a new file',
            'git diff --exit-code -- go.mod go.sum  # the download would mend them, and hide that they need it',
            '"$GITHUB_WORKSPACE/tools/ci-fetch.sh" go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 -version',
        ])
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
