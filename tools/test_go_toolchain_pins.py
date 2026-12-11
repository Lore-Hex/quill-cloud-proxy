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

Dockerfiles are read for FROM and COPY --from= only, skipping here-document
bodies by a simple rule: a delimiter that is one unquoted or fully quoted word,
with $((...)) arithmetic up to one level of nesting not taken for one. Other
here-document forms (a partly quoted or escaped delimiter, deeper arithmetic)
are not understood; the reader then takes the rest of the file for body text,
a pinned stage goes missing and the test fails. It fails closed: extend the
reader when a Dockerfile needs such a form.
"""
from collections import Counter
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
# Exact literal text, with multiplicity and file location. local/auto policies
# and the older mutation-run compiler are intentional reviewed selections.
TOOLCHAIN_LITERALS = [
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
    (name, image) for (name, stage), image in STAGE_PINS.items()
] + [
    ("enclave-go/Dockerfile.enclave", "golang:1.26-bookworm"),
    ("enclave-go/Dockerfile.enclave", "golang:1.26-bookworm"),
    ("tools/test_verify_pcr0_build_args.py", r"golang:[^\s]+"),
    ("tools/test_verify_pcr0_build_args.py", r"golang:[^\s]+"),
    ("tools/test_verify_pcr0_build_args.py", r"golang:[^\s]+"),
]
# No reviewed external COPY Go images, module toolchain directives, downloads,
# workspaces, or action documents outside .github/actions exist today.
DOCKER_IMAGE_PINS = {}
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


def _docker_instructions(content):
    """Read FROM/COPY, skipping Docker here-document bodies and comments.

    RUN text is used only to locate here-document delimiters, never split into
    shell words. Quoted strings and shell comments cannot open a here-document.
    """
    heredoc = re.compile(
        r"'[^']*'"
        + r'|"(?:\\.|[^"\\])*"|\\.|(?<!\S)\#.*'
        + r"|(?<!<)<<(?!<)(?P<tabs>-?)[ \t]*"
        + r"(?:'(?P<single>[^']+)'|\"(?P<double>[^\"]+)\"|(?P<bare>[^\s'\"<>|;&()\\]+))"
    )
    arithmetic = re.compile(r"\$\(\((?:[^()]|\([^()]*\))*\)\)")
    escape = "\\"
    pending = ""
    start = 0
    bodies = []
    # Docker reads parser directives (# escape=, # syntax=, # check=) only at
    # the very top of the file: the first comment, blank line or instruction
    # that is not a directive ends that preamble, and a later "# escape="
    # line is an ordinary comment.
    preamble = True
    for number, line in enumerate(content.splitlines(), 1):
        if bodies:
            delimiter, tabs = bodies[0]
            if (line.lstrip("\t") if tabs else line) == delimiter:
                bodies.pop(0)
            continue
        if preamble:
            directive = re.fullmatch(r"\s*#\s*([a-z]+)\s*=\s*(\S+)\s*", line, re.I)
            if directive:
                if directive[1].lower() == "escape" and directive[2] in ("`", "\\"):
                    escape = directive[2]
                continue
            preamble = False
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
            kind, body = match[1].upper(), match[2]
            if kind in ("RUN", "COPY"):
                # Shell arithmetic such as $((1<<2)) shifts; it opens no here-document.
                body = arithmetic.sub(" ", body)
                for marker in heredoc.finditer(body):
                    delimiter = marker["single"] or marker["double"] or marker["bare"]
                    if delimiter:
                        bodies.append((delimiter, marker["tabs"] == "-"))
            if kind in ("FROM", "COPY"):
                yield start, kind, body
    assert not pending, "Unfinished Docker instruction continuation"


def _docker_flags(body):
    """Read only leading COPY flags, never here-document data."""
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
        stages, external = {}, {}
        # Only owned builder files need instruction parsing. The literal search
        # covers new Go image occurrences in every tracked non-prose file.
        for name in sorted({name for name, stage in STAGE_PINS}):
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
                    elif instruction == "COPY":
                        for flag in _docker_flags(body):
                            if flag.startswith("--from="):
                                image = flag.partition("=")[2]
                                if _go_image(image):
                                    external[(name, line)] = image
        self.assertEqual(stages, STAGE_PINS, "Go stages must match their reviewed file, name and image")
        self.assertEqual(external, DOCKER_IMAGE_PINS, "Unreviewed COPY Go image")

    def test_ci_and_release_toolchains_match_modules(self):
        found = {}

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
