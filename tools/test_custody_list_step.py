#!/usr/bin/env python3
"""tools/custody-list-step.sh, with real git against a local origin.

Every test gets its own origin repository, a checkout of it (the job's), and
a second clone that plays everything else that writes to main: the signing
workflow, another pipeline run, a person. cosign, curl, sleep and timeout are
small programs written here: the cosign accepts a bundle only for the bytes
and the workflow identity it records, and only verifies; the curl serves the
trust hosts from a directory and an outside clock from this machine's. No
network, no cloud CLI, no real signing.

Run: python3 tools/test_custody_list_step.py
"""
from __future__ import annotations

import atexit
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

from test_check_trust_signatures import CERTIFICATE, CERTIFICATE_DER


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = "tools/custody-list-step.sh"
LIST = "trust-page/gcp/custody-accepted.json"
MIRROR = "trust-page/trust/gcp/custody-accepted.json"
TOOLS = ("custody-list-step.sh", "write-custody-list.py", "check-trust-signatures.py", "aws_eif_manifest.py",
         "wait-stage-d-policy.sh", "write-stage-d-policy.py")
MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
# Written out here rather than read from the checker.
IDENTITY = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-{plane}.yml@refs/heads/main"
PRIMARY = "trust.trustedrouter.com"
MIRROR_HOST = "trust.quill.lorehex.co"
DIGEST_A = "sha256:8ce7f0f3" + "0" * 54 + "aa"
DIGEST_B = "sha256:b1c0f84d" + "0" * 54 + "bb"
DIGEST_C = "sha256:" + "c" * 64
STRAY = "sha256:" + "5" * 64
DAY = 24 * 3600

FAKE_COSIGN = r"""#!/usr/bin/env python3
import hashlib, json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_COSIGN_LOG"], "a") as log:
    log.write(json.dumps(args) + "\n")
if args[:1] != ["verify-blob"]:
    print("this cosign only verifies", file=sys.stderr)
    sys.exit(97)
def value(flag):
    return args[args.index(flag) + 1]
bundle = json.load(open(value("--bundle")))
digest = hashlib.sha256(open(args[-1], "rb").read()).hexdigest()
ok = (
    bundle.get("fake_sha256") == digest
    and bundle.get("fake_identity") == value("--certificate-identity")
    and value("--certificate-oidc-issuer") == "https://token.actions.githubusercontent.com"
    and ("--new-bundle-format" in args) == ("mediaType" in bundle)
)
if not ok:
    print("Error: the bundle does not verify this document", file=sys.stderr)
sys.exit(0 if ok else 1)
"""

FAKE_CURL = r"""#!/usr/bin/env python3
import json, os, sys, time
from email.utils import formatdate
args = sys.argv[1:]
url = next(arg for arg in args if arg.startswith("https://"))
out = args[args.index("-o") + 1] if "-o" in args else None
code_wanted = "-w" in args
fail = any(arg.startswith("-") and not arg.startswith("--") and "f" in arg for arg in args)
with open(os.environ["FAKE_CURL_LOG"], "a") as log:
    log.write(url + "\n")
if url.startswith("https://api.github.com/"):
    clock = os.environ.get("FAKE_OUTSIDE_CLOCK", "0")
    if clock == "unreachable":
        print("curl: (6) Could not resolve host", file=sys.stderr)
        sys.exit(6)
    date = "" if clock == "no-date" else "date: %s\r\n" % formatdate(time.time() + int(clock), usegmt=True)
    with open(out, "w", newline="") as handle:
        handle.write("HTTP/2 200 \r\nserver: github.com\r\n" + date + "\r\n")
    sys.exit(0)
host, _, path = url[len("https://"):].partition("/")
path = path.split("?", 1)[0]
source = os.path.join(os.environ["FAKE_SERVED"], host, path)
status = json.loads(os.environ.get("FAKE_HTTP_STATUS", "{}")).get(host + "/" + path)
if status is None:
    status = 200 if os.path.isfile(source) else 404
if status == 200:
    with open(source, "rb") as handle, open(out, "wb") as target:
        target.write(handle.read())
elif fail:
    print("curl: (22) The requested URL returned error: %d" % status, file=sys.stderr)
    sys.exit(22)
elif out:
    with open(out, "w") as target:
        target.write("an error page\n")
if code_wanted:
    sys.stdout.write(str(status))
"""

FAKE_SLEEP = """#!/usr/bin/env bash
echo "$1" >> "$FAKE_SLEEP_LOG"
if [ -n "${FAKE_SLEEP_HOOK:-}" ]; then "${FAKE_SLEEP_HOOK}"; fi
"""

# timeout -k N LIMIT command...: records LIMIT and runs the command.
FAKE_TIMEOUT = """#!/usr/bin/env bash
if [ "$1" = "-k" ]; then shift 2; fi
echo "$1" >> "$FAKE_TIMEOUT_LOG"
shift
exec "$@"
"""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def a_list(digests: list[str], issued_at: int, lifetime: int = 14 * DAY) -> bytes:
    payload = {
        "schema": "tr.custody-accepted/1",
        "plane": "gcp",
        "issued_at": issued_at,
        "expires_at": issued_at + lifetime,
        "image_digests": sorted(digests),
    }
    return (json.dumps(payload, indent=2) + "\n").encode()


def a_bundle(document: bytes, *, plane: str = "gcp", legacy: bool = False, logged: int | None = None) -> bytes:
    """What the fake cosign accepts for `document` from publish-trust-<plane>.yml."""
    bundle: dict = {"fake_sha256": sha256(document), "fake_identity": IDENTITY.format(plane=plane)}
    if legacy:
        bundle["cert"] = CERTIFICATE
    else:
        issued = json.loads(document)["issued_at"]
        bundle.update(
            mediaType=MEDIA_TYPE,
            verificationMaterial={
                "certificate": {"rawBytes": CERTIFICATE_DER},
                "tlogEntries": [{"integratedTime": str(issued + 30 if logged is None else logged)}],
            },
            messageSignature={"signature": "AA=="},
        )
    return json.dumps(bundle).encode()


class Harness:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.origin = root / "origin.git"
        self.other = root / "other"
        self.work = root / "work"
        self.bin = root / "bin"
        self.served = root / "served"
        self.temp = root / "runner-temp"
        for directory in (self.bin, self.served, self.temp):
            directory.mkdir()
        for name, body in (("cosign", FAKE_COSIGN), ("curl", FAKE_CURL), ("sleep", FAKE_SLEEP),
                           ("timeout", FAKE_TIMEOUT)):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        self.env = {
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "HOME": str(root),
            "TMPDIR": str(self.temp),
            "RUNNER_TEMP": str(self.temp),
            "GITHUB_OUTPUT": str(root / "github-output"),
            "GITHUB_ENV": str(root / "github-env"),
            "GITHUB_RUN_ID": "offline",
            "FAKE_COSIGN_LOG": str(root / "cosign.jsonl"),
            "FAKE_CURL_LOG": str(root / "curl.log"),
            "FAKE_SLEEP_LOG": str(root / "sleep.log"),
            "FAKE_TIMEOUT_LOG": str(root / "timeout.log"),
            "FAKE_SERVED": str(self.served),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            # Nothing waits in a test unless the test says so.
            "CUSTODY_SIGNATURE_WAIT_SECONDS": "0",
            "CUSTODY_SIGNATURE_WAIT_SLEEP_SECONDS": "0",
            "CUSTODY_PUBLISHED_WAIT_ATTEMPTS": "1",
            "CUSTODY_PUBLISHED_WAIT_SLEEP_SECONDS": "0",
            "CUSTODY_FRESHNESS_LOOKS": "1",
        }
        for name in ("github-output", "github-env", "cosign.jsonl", "curl.log", "sleep.log", "timeout.log"):
            (root / name).touch()
        # The three repositories are built once and copied: an origin, the
        # second clone, and the job's checkout.
        template = self._template()
        for name in ("origin.git", "other", "work"):
            shutil.copytree(template / name, root / name, symlinks=True)
        for clone in (self.other, self.work):
            self.git(clone, "remote", "set-url", "origin", str(self.origin))

    _built: Path | None = None

    @classmethod
    def _template(cls) -> Path:
        if cls._built is not None:
            return cls._built
        root = Path(tempfile.mkdtemp(prefix="custody-list-repositories-")).resolve()
        atexit.register(shutil.rmtree, root, True)
        env = {"PATH": os.environ["PATH"], "HOME": str(root), "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_CONFIG_NOSYSTEM": "1"}

        def git(cwd: Path, *args: str) -> None:
            subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)

        origin, other = root / "origin.git", root / "other"
        git(root, "init", "--quiet", "--bare", str(origin))
        # As GitHub does: a push that is not a fast-forward is refused.
        git(origin, "config", "receive.denyNonFastForwards", "true")
        git(root, "init", "--quiet", str(other))
        (other / "tools").mkdir()
        for name in TOOLS:
            shutil.copy2(ROOT / "tools" / name, other / "tools" / name)
        (other / "trust-page").mkdir()
        (other / "trust-page" / "index.html").write_text("<html></html>\n")
        git(other, "add", "-A")
        git(other, "-c", "user.name=Somebody else", "-c", "user.email=else@example.invalid",
            "commit", "--quiet", "-m", "base")
        git(other, "branch", "-M", "main")
        git(other, "remote", "add", "origin", str(origin))
        git(other, "push", "--quiet", "origin", "main")
        git(origin, "symbolic-ref", "HEAD", "refs/heads/main")
        git(root, "clone", "--quiet", str(origin), str(root / "work"))
        cls._built = root
        return root

    # git ------------------------------------------------------------------
    def git(self, cwd: Path, *args: str, check: bool = True) -> str:
        result = subprocess.run(["git", *args], cwd=cwd, env=self.env, capture_output=True, text=True)
        if check and result.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {result.stderr}")
        return result.stdout.strip()

    def commit(self, cwd: Path, message: str) -> str:
        self.git(cwd, "-c", "user.name=Somebody else", "-c", "user.email=else@example.invalid",
                 "commit", "--quiet", "-m", message)
        return self.git(cwd, "rev-parse", "HEAD")

    def push_to_main(self, files: dict[str, bytes | None], message: str) -> str:
        """Another writer lands a commit on origin/main."""
        self.git(self.other, "pull", "--quiet", "--ff-only", "origin", "main")
        for name, content in files.items():
            path = self.other / name
            if content is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
        self.git(self.other, "add", "-A")
        head = self.commit(self.other, message)
        self.git(self.other, "push", "--quiet", "origin", "main")
        return head

    def main_head(self) -> str:
        return self.git(self.origin, "rev-parse", "refs/heads/main")

    def on_main(self, path: str, rev: str = "refs/heads/main") -> bytes | None:
        result = subprocess.run(["git", "cat-file", "blob", f"{rev}:{path}"], cwd=self.origin, env=self.env,
                                capture_output=True)
        return result.stdout if result.returncode == 0 else None

    def update_checkout(self) -> None:
        self.git(self.work, "pull", "--quiet", "--ff-only", "origin", "main")

    # the pipeline's other actors --------------------------------------------
    def publish_list(self, document: bytes, *, signed: bool = True, **bundle: object) -> str:
        """A release or re-issue commits a list; then, if signed, the signer signs it."""
        head = self.push_to_main({LIST: document, MIRROR: document}, "[bot] a custody list")
        return self.sign(**bundle) if signed else head

    def sign(self, **bundle: object) -> str:
        """publish-trust-gcp.yml: sign main's list, copy it and the bundle under trust/."""
        self.git(self.other, "pull", "--quiet", "--ff-only", "origin", "main")
        document = (self.other / LIST).read_bytes()
        signature = a_bundle(document, **bundle)  # type: ignore[arg-type]
        return self.push_to_main({MIRROR: document, f"{LIST}.bundle": signature, f"{MIRROR}.bundle": signature},
                                 "[bot] sign gcp trust artifacts")

    def serve(self, document: bytes | None, bundle: bytes | None, host: str = PRIMARY) -> None:
        directory = self.served / host / "gcp"
        directory.mkdir(parents=True, exist_ok=True)
        for name, content in (("custody-accepted.json", document), ("custody-accepted.json.bundle", bundle)):
            if content is None:
                (directory / name).unlink(missing_ok=True)
            else:
                (directory / name).write_bytes(content)

    def serve_main(self, host: str = PRIMARY) -> None:
        self.serve(self.on_main(LIST), self.on_main(f"{LIST}.bundle"), host)

    def hook(self, name: str, body: str) -> str:
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body)
        path.chmod(0o755)
        return str(path)

    # the script -----------------------------------------------------------
    def run(self, *args: str, cwd: Path | None = None, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", SCRIPT, *args], cwd=cwd or self.work, env={**self.env, **env},
                              capture_output=True, text=True, timeout=120)

    def outputs(self) -> dict[str, str]:
        lines = (self.root / "github-output").read_text().splitlines()
        return dict(line.split("=", 1) for line in lines)

    def state(self) -> Path | None:
        for line in (self.root / "github-env").read_text().splitlines():
            if line.startswith("CUSTODY_LIST_STATE="):
                return Path(line.split("=", 1)[1])
        return None

    def cosign_calls(self) -> list[list[str]]:
        return [json.loads(line) for line in (self.root / "cosign.jsonl").read_text().splitlines()]

    def urls(self) -> list[str]:
        return (self.root / "curl.log").read_text().splitlines()

    def sleeps(self) -> list[str]:
        return (self.root / "sleep.log").read_text().splitlines()

    def staged(self) -> list[str]:
        return self.git(self.work, "diff", "--cached", "--name-only").splitlines()

    def changed(self) -> list[str]:
        return self.git(self.work, "status", "--porcelain").splitlines()


class StepCase(unittest.TestCase):
    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.h = Harness(Path(self._directory.name).resolve())
        self.started = int(time.time())

    def assert_ok(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def assert_nothing_prepared(self) -> None:
        self.assertIsNone(self.h.state())
        self.assertNotIn("prepared", self.h.outputs())
        self.assertEqual(self.h.changed(), [])

    def candidate(self) -> dict:
        state = self.h.state()
        assert state is not None
        return json.loads((state / "candidate.json").read_bytes())

    def assert_written_now(self, issued_at: int) -> None:
        self.assertGreaterEqual(issued_at, self.started)
        self.assertLessEqual(issued_at, int(time.time()))


class Transitional(StepCase):
    def test_the_first_list_names_the_incoming_digest_and_is_staged(self) -> None:
        result = self.h.run("transitional", DIGEST_A)
        self.assert_ok(result)
        self.assertIn("holds no custody list: this is the first", result.stdout)
        candidate = self.candidate()
        self.assertEqual(candidate["image_digests"], [DIGEST_A])
        self.assert_written_now(candidate["issued_at"])
        self.assertEqual(candidate["expires_at"] - candidate["issued_at"], 14 * DAY)
        # The checkout is main's head, so both copies are staged at once.
        self.assertEqual(sorted(self.h.staged()), [LIST, MIRROR])
        state = self.h.state()
        assert state is not None
        for path in (LIST, MIRROR):
            self.assertEqual((self.h.work / path).read_bytes(), (state / "candidate.json").read_bytes())
        self.assertEqual(self.h.outputs(), {"prepared": "true"})
        self.assertEqual((state / "prior.sha256").read_text(), "absent\n")
        # Nothing is signed here, and cosign is never shown a list main does not hold.
        self.assertEqual(self.h.cosign_calls(), [])

    def test_a_later_list_is_the_incoming_digest_and_mains_signed_list(self) -> None:
        previous = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(previous)
        self.h.update_checkout()
        self.assert_ok(self.h.run("transitional", DIGEST_A))
        self.assertEqual(self.candidate()["image_digests"], [DIGEST_A, DIGEST_B])
        state = self.h.state()
        assert state is not None
        self.assertEqual((state / "prior.sha256").read_text().strip(), sha256(previous))
        self.assertEqual(sorted(self.h.staged()), [LIST, MIRROR])
        # One verification, of the list main holds, as the publishers verify it.
        (call,) = self.h.cosign_calls()
        self.assertEqual(call[:2], ["verify-blob", "--new-bundle-format"])
        self.assertEqual(call[call.index("--certificate-identity") + 1], IDENTITY.format(plane="gcp"))
        self.assertTrue(call[-1].endswith("/main/gcp/custody-accepted.json"), call[-1])
        self.assertEqual(Path(call[-1]).read_bytes(), previous)

    def test_the_previous_list_is_mains_not_the_checkouts(self) -> None:
        # The job checked out the triggering commit; main has moved on since,
        # and a release has replaced the list.
        self.h.publish_list(a_list([DIGEST_B], self.started - 7200))
        self.h.update_checkout()
        newer = a_list([DIGEST_C], self.started - 3600)
        self.h.publish_list(newer)
        self.assert_ok(self.h.run("transitional", DIGEST_A))
        self.assertEqual(self.candidate()["image_digests"], [DIGEST_A, DIGEST_C])
        # The checkout's commit holds another list, so nothing is staged on it:
        # the list is staged once the release commit sits on main's head.
        self.assertEqual(self.h.changed(), [])

    def test_the_trust_host_is_never_asked_for_the_previous_list(self) -> None:
        # The host serves an old list, properly signed, that main has since
        # replaced. It must not come back.
        old = a_list([DIGEST_B, STRAY], self.started - 20 * DAY)
        for host in (PRIMARY, MIRROR_HOST):
            self.h.serve(old, a_bundle(old), host)
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        self.assert_ok(self.h.run("transitional", DIGEST_A))
        self.assertEqual(self.candidate()["image_digests"], [DIGEST_A, DIGEST_B])
        self.assertEqual(self.h.urls(), ["https://api.github.com/"])

    def test_a_fetch_that_fails_is_never_a_first_list(self) -> None:
        self.h.git(self.h.work, "remote", "set-url", "origin", str(self.h.root / "no-such-repository.git"))
        result = self.h.run("transitional", DIGEST_A)
        self.assertEqual(result.returncode, 1)
        self.assertIn("a fetch that failed never means there is no list yet", result.stderr)
        self.assert_nothing_prepared()

    def test_an_unsigned_list_on_main_is_not_built_on(self) -> None:
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600), signed=False)
        result = self.h.run("transitional", DIGEST_A)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not signed: it has no bundle beside it yet", result.stderr)
        self.assert_nothing_prepared()

    def test_a_bundle_for_other_bytes_is_not_a_signature(self) -> None:
        # The signer signed the list before this one; the new list is on main
        # with the old bundle beside it, as after every commit that changes it.
        self.h.publish_list(a_list([DIGEST_B], self.started - 7200))
        self.h.push_to_main({name: a_list([DIGEST_B, STRAY], self.started - 3600) for name in (LIST, MIRROR)},
                            "a list the signer has not seen")
        result = self.h.run("transitional", DIGEST_A)
        self.assertEqual(result.returncode, 1)
        self.assertIn("its bundle on main does not verify for these bytes", result.stderr)
        self.assert_nothing_prepared()

    def test_the_signature_is_waited_for_and_main_is_read_again(self) -> None:
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600), signed=False)
        # The signing workflow finishes during the second wait.
        hook = self.h.hook("signer-catches-up", f"""
count="$(wc -l < "$FAKE_SLEEP_LOG")"
if [ "$count" -eq 2 ]; then
  cd {self.h.other}
  git pull --quiet --ff-only origin main
  cp "{self.h.root}/bundle" {LIST}.bundle
  cp "{self.h.root}/bundle" {MIRROR}.bundle
  git add -A
  git -c user.name=signer -c user.email=signer@example.invalid commit --quiet -m "[bot] sign gcp trust artifacts"
  git push --quiet origin main
fi
""")
        (self.h.root / "bundle").write_bytes(a_bundle(a_list([DIGEST_B], self.started - 3600)))
        result = self.h.run("transitional", DIGEST_A, CUSTODY_SIGNATURE_WAIT_SECONDS="600",
                            CUSTODY_SIGNATURE_WAIT_SLEEP_SECONDS="15", FAKE_SLEEP_HOOK=hook)
        self.assert_ok(result)
        self.assertEqual(self.h.sleeps(), ["15", "15"])
        self.assertEqual(self.candidate()["image_digests"], [DIGEST_A, DIGEST_B])
        self.assertIn("is ahead of its signature", result.stdout)

    def test_the_wait_for_a_signature_is_bounded(self) -> None:
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600), signed=False)
        began = time.monotonic()
        result = self.h.run("transitional", DIGEST_A, CUSTODY_SIGNATURE_WAIT_SECONDS="3",
                            CUSTODY_SIGNATURE_WAIT_SLEEP_SECONDS="1",
                            FAKE_SLEEP_HOOK=self.h.hook("really-sleep", "/bin/sleep 1\n"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("waited 3s for publish-trust-gcp.yml", result.stderr)
        # It stopped at its deadline (which is in whole seconds, so up to one
        # second early), after at most one reading of main per second waited.
        self.assertLessEqual(len(self.h.sleeps()), 3)
        self.assertGreaterEqual(time.monotonic() - began, 2)
        self.assert_nothing_prepared()

    def test_a_legacy_bundle_or_another_workflows_signature_is_refused(self) -> None:
        for name, bundle in (("a legacy bundle", {"legacy": True}), ("the AWS signer", {"plane": "aws"}),
                             ("the Azure signer", {"plane": "azure"})):
            with self.subTest(bundle=name):
                harness = Harness(Path(tempfile.mkdtemp(dir=self.h.root)).resolve())
                harness.publish_list(a_list([DIGEST_B], self.started - 3600), **bundle)
                result = harness.run("transitional", DIGEST_A)
                self.assertEqual(result.returncode, 1)
                self.assertIn("its bundle on main does not verify for these bytes", result.stderr)
                self.assertIn("not a protobuf bundle" if name == "a legacy bundle" else "is not signed by",
                              result.stderr)
                self.assertIsNone(harness.state())

    def test_the_copy_under_trust_must_be_the_same_list(self) -> None:
        document = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(document)
        self.h.push_to_main({MIRROR: a_list([DIGEST_B, STRAY], self.started - 3600)}, "the copy drifts")
        result = self.h.run("transitional", DIGEST_A)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"its copy at {MIRROR} is missing or different", result.stderr)
        self.assert_nothing_prepared()

    def test_an_invalid_list_on_main_is_refused_without_waiting(self) -> None:
        stage_d = json.dumps({"schema": "tr.stage-d-accepted/1", "plane": "gcp", "sequence": 3, "kind": "final",
                              "issued_at": "2026-09-03T21:30:00Z", "image_digests": [STRAY]}).encode()
        self.h.push_to_main({LIST: stage_d, MIRROR: stage_d, f"{LIST}.bundle": a_bundle(a_list([STRAY], 1))},
                            "not a custody list")
        result = self.h.run("transitional", DIGEST_A, CUSTODY_SIGNATURE_WAIT_SECONDS="4")
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not a valid custody list", result.stderr)
        self.assertEqual(self.h.sleeps(), [])
        self.assert_nothing_prepared()

    def test_a_bundle_or_a_copy_without_the_list_is_not_no_list(self) -> None:
        for path in (MIRROR, f"{LIST}.bundle", f"{MIRROR}.bundle"):
            with self.subTest(path=path):
                harness = Harness(Path(tempfile.mkdtemp(dir=self.h.root)).resolve())
                harness.push_to_main({path: a_list([STRAY], self.started - 3600)}, "a stray file")
                result = harness.run("transitional", DIGEST_A)
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"holds {path} but not {LIST}", result.stderr)
                self.assertIsNone(harness.state())

    def test_a_list_that_is_a_link_is_not_read(self) -> None:
        self.h.git(self.h.other, "pull", "--quiet", "--ff-only", "origin", "main")
        (self.h.other / "trust-page" / "gcp").mkdir(parents=True)
        (self.h.other / "elsewhere.json").write_bytes(a_list([STRAY], self.started - 3600))
        (self.h.other / LIST).symlink_to("../../elsewhere.json")
        self.h.git(self.h.other, "add", "-A")
        self.h.commit(self.h.other, "a link")
        self.h.git(self.h.other, "push", "--quiet", "origin", "main")
        result = self.h.run("transitional", DIGEST_A)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not a regular file", result.stderr)
        self.assert_nothing_prepared()

    def test_a_wrong_clock_writes_no_list(self) -> None:
        # The outside clock here is this machine's, moved by the given seconds.
        # The exact limit (60 passes, 61 does not) is tested on the tool with
        # fixed numbers; these offsets stay clear of it whatever a busy
        # machine adds between the two readings.
        for clock, reason in (("90", "does not agree with the outside clock"),
                              ("-90", "does not agree with the outside clock"),
                              ("86400", "does not agree with the outside clock"),
                              ("unreachable", "could not read an outside clock"),
                              ("no-date", "does not agree with the outside clock")):
            with self.subTest(outside_clock=clock):
                result = self.h.run("transitional", DIGEST_A, FAKE_OUTSIDE_CLOCK=clock)
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)
                self.assertIn("no list is written", result.stderr)
                self.assert_nothing_prepared()
                self.assertEqual(list(self.h.temp.glob("custody-list-*/candidate.json")), [])
        for clock in ("30", "-30"):
            with self.subTest(outside_clock=clock):
                harness = Harness(Path(tempfile.mkdtemp(dir=self.h.root)).resolve())
                self.assertEqual(harness.run("transitional", DIGEST_A, FAKE_OUTSIDE_CLOCK=clock).returncode, 0)

    def test_a_list_the_next_steps_cannot_be_told_about_is_not_left_staged(self) -> None:
        # The checkout is main's head, so the list is staged; then the step
        # cannot write its output, or cannot write the next steps' environment.
        unwritable = self.h.root / "a-directory"
        unwritable.mkdir()
        for name in ("GITHUB_OUTPUT", "GITHUB_ENV"):
            with self.subTest(unwritable=name):
                result = self.h.run("transitional", DIGEST_A, **{name: str(unwritable)})
                self.assertEqual(result.returncode, 1)
                self.assertIn("could not hand the prepared custody list to the release commit step", result.stderr)
                self.assertEqual(self.h.changed(), [])
                self.assertIsNone(self.h.state())
                for path in (LIST, MIRROR):
                    self.assertFalse((self.h.work / path).exists())
        # The step's own output is written first: when only the environment
        # could not be written, the confirm step runs and finds no list.
        self.assertEqual(self.h.outputs(), {"prepared": "true"})
        self.assertEqual(self.h.run("confirm").returncode, 1)
        # With a previous list in the checkout, both copies are that list again.
        previous = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(previous)
        self.h.update_checkout()
        result = self.h.run("transitional", DIGEST_A, GITHUB_ENV=str(unwritable))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.h.changed(), [])
        for path in (LIST, MIRROR):
            self.assertEqual((self.h.work / path).read_bytes(), previous)

    def test_without_cosign_a_signed_list_cannot_be_built_on(self) -> None:
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        (self.h.bin / "cosign").unlink()
        path = ":".join(part for part in self.h.env["PATH"].split(":")
                        if not (Path(part) / "cosign").exists())
        result = self.h.run("transitional", DIGEST_A, PATH=path, CUSTODY_SIGNATURE_WAIT_SECONDS="4")
        self.assertEqual(result.returncode, 1)
        self.assertIn("cosign is not installed; the bundle on main cannot be verified", result.stderr)
        # At once: a signature that can never be checked is not waited for.
        self.assertEqual(self.h.sleeps(), [])
        self.assert_nothing_prepared()

    def test_the_incoming_digest_is_one_digest(self) -> None:
        for value in ("", f"{DIGEST_A},{STRAY}", "sha256:" + "A" * 64, "latest"):
            with self.subTest(value=value):
                result = self.h.run("transitional", value)
                self.assertEqual(result.returncode, 1)
                self.assertIn("not an image digest", result.stderr)
                self.assert_nothing_prepared()

    def test_a_full_list_refuses_a_new_digest(self) -> None:
        full = ["sha256:" + f"{index:064x}" for index in range(64)]
        self.h.publish_list(a_list(full, self.started - 3600))
        result = self.h.run("transitional", DIGEST_A)
        self.assertEqual(result.returncode, 1)
        self.assertIn("more than 64", result.stderr)
        self.assert_nothing_prepared()


class Settle(StepCase):
    def prepared(self, digest: str = DIGEST_A) -> dict[str, str]:
        self.assert_ok(self.h.run("transitional", digest))
        state = self.h.state()
        assert state is not None
        return {"CUSTODY_LIST_STATE": str(state)}

    def release_commit(self) -> str:
        """The job's own commit, as the release commit step makes it."""
        (self.h.work / "trust-page" / "index.html").write_text("<html>a release</html>\n")
        self.h.git(self.h.work, "add", "trust-page/index.html")
        return self.h.commit(self.h.work, "[bot] enclave release")

    def test_the_list_is_staged_after_the_rebase_onto_main(self) -> None:
        # The checkout is the triggering commit; main is ahead and holds a list.
        previous = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(previous)
        env = self.prepared()
        self.assertEqual(self.h.changed(), [])
        self.release_commit()
        self.h.git(self.h.work, "fetch", "--quiet", "origin", "main")
        self.h.git(self.h.work, "-c", "user.name=x", "-c", "user.email=x@example.invalid",
                   "rebase", "--quiet", "-X", "theirs", "origin/main")
        result = self.h.run("settle", "HEAD^", **env)
        self.assert_ok(result)
        self.assertEqual(sorted(self.h.staged()), [LIST, MIRROR])
        for path in (LIST, MIRROR):
            self.assertEqual(json.loads((self.h.work / path).read_bytes())["image_digests"], [DIGEST_A, DIGEST_B])

    def test_a_list_computed_from_another_list_is_dropped_after_the_rebase(self) -> None:
        # The release commit carries the prepared list; before it lands, main's
        # list changes. The rebase would keep the commit's version.
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        self.h.update_checkout()
        env = self.prepared()
        self.assertEqual(sorted(self.h.staged()), [LIST, MIRROR])
        self.release_commit()
        changed = a_list([DIGEST_C], self.started - 60)
        self.h.publish_list(changed)
        self.h.git(self.h.work, "fetch", "--quiet", "origin", "main")
        self.h.git(self.h.work, "-c", "user.name=x", "-c", "user.email=x@example.invalid",
                   "rebase", "--quiet", "-X", "theirs", "origin/main")
        # Without the settle, the stale list would be pushed.
        self.assertEqual(json.loads(self.h.git(self.h.work, "show", f"HEAD:{LIST}"))["image_digests"],
                         [DIGEST_A, DIGEST_B])
        result = self.h.run("settle", "HEAD^", **env)
        self.assert_ok(result)
        self.assertIn("nothing staged", result.stdout)
        for path in (LIST, MIRROR):
            self.assertEqual((self.h.work / path).read_bytes(), changed)
        self.h.git(self.h.work, "-c", "user.name=x", "-c", "user.email=x@example.invalid",
                   "commit", "--quiet", "--amend", "--no-edit")
        self.assertEqual(self.h.git(self.h.work, "diff", "--name-only", "HEAD^", "HEAD").splitlines(),
                         ["trust-page/index.html"])

    def test_a_first_list_is_dropped_when_main_got_one_meanwhile(self) -> None:
        env = self.prepared()
        self.release_commit()
        other = a_list([DIGEST_C], self.started - 60)
        self.h.publish_list(other)
        self.h.git(self.h.work, "fetch", "--quiet", "origin", "main")
        self.h.git(self.h.work, "-c", "user.name=x", "-c", "user.email=x@example.invalid",
                   "rebase", "--quiet", "-X", "theirs", "origin/main")
        self.assert_ok(self.h.run("settle", "HEAD^", **env))
        for path in (LIST, MIRROR):
            self.assertEqual((self.h.work / path).read_bytes(), other)

    def test_a_first_list_that_no_longer_applies_leaves_no_file(self) -> None:
        # Staged on the checkout, then settled against a commit that has no
        # list and is not the one it was prepared for: both files go.
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        self.h.update_checkout()
        env = self.prepared()
        self.assertEqual(sorted(self.h.staged()), [LIST, MIRROR])
        base = self.h.git(self.h.work, "rev-list", "--max-parents=0", "HEAD")
        self.assert_ok(self.h.run("settle", base, **env))
        for path in (LIST, MIRROR):
            self.assertFalse((self.h.work / path).exists())
        self.assertEqual(self.h.git(self.h.work, "ls-files", "--", LIST, MIRROR), "")

    def test_a_failed_install_puts_both_copies_back(self) -> None:
        previous = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(previous)
        self.h.update_checkout()
        env = self.prepared()
        self.h.git(self.h.work, "reset", "--quiet", "--", LIST, MIRROR)
        self.h.git(self.h.work, "checkout", "--quiet", "--", LIST, MIRROR)
        # The second copy cannot be written.
        real_cp = shutil.which("cp")
        self.h.hook("cp", f"""
case "$2" in
  {MIRROR}) echo "cp: {MIRROR}: no space left" >&2; exit 1 ;;
esac
exec {real_cp} "$@"
""")
        result = self.h.run("settle", "HEAD", **env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("could not put the prepared custody list in place", result.stderr)
        self.assertEqual(self.h.changed(), [])
        for path in (LIST, MIRROR):
            self.assertEqual((self.h.work / path).read_bytes(), previous)

    def test_nothing_is_settled_without_a_prepared_list(self) -> None:
        result = self.h.run("settle", "HEAD")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no custody list was prepared in this job", result.stderr)
        self.assertEqual(self.h.changed(), [])
        empty = self.h.root / "empty-state"
        empty.mkdir()
        self.assertEqual(self.h.run("settle", "HEAD", CUSTODY_LIST_STATE=str(empty)).returncode, 1)

    def test_a_prepared_list_that_changed_is_not_settled(self) -> None:
        env = self.prepared()
        self.h.git(self.h.work, "reset", "--quiet", "--", LIST, MIRROR)
        for path in (LIST, MIRROR):
            (self.h.work / path).unlink()
        state = Path(env["CUSTODY_LIST_STATE"])
        (state / "candidate.json").write_bytes(a_list([DIGEST_A, STRAY], self.started))
        result = self.h.run("settle", "HEAD", **env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("changed after it was written", result.stderr)
        self.assertEqual(self.h.changed(), [])

    def test_settle_needs_a_commit(self) -> None:
        env = self.prepared()
        result = self.h.run("settle", "no-such-revision", **env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not a commit", result.stderr)


class Confirm(StepCase):
    def committed(self) -> dict[str, str]:
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        self.h.update_checkout()
        self.assert_ok(self.h.run("transitional", DIGEST_A))
        state = self.h.state()
        assert state is not None
        self.h.commit(self.h.work, "[bot] enclave release")
        return {"CUSTODY_LIST_STATE": str(state)}

    def test_the_release_commit_holds_the_prepared_list(self) -> None:
        env = self.committed()
        result = self.h.run("confirm", **env)
        self.assert_ok(result)
        self.assertEqual(self.h.outputs()["list_sha256"], sha256((self.h.work / LIST).read_bytes()))

    def test_a_commit_without_the_list_is_not_confirmed(self) -> None:
        env = self.committed()
        self.h.git(self.h.work, "rm", "--quiet", LIST)
        self.h.commit(self.h.work, "the list is gone")
        result = self.h.run("confirm", **env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not hold the prepared custody list", result.stderr)
        self.assertNotIn("list_sha256", self.h.outputs())

    def test_a_commit_whose_copy_differs_is_not_confirmed(self) -> None:
        env = self.committed()
        (self.h.work / MIRROR).write_bytes(a_list([DIGEST_A, DIGEST_B, STRAY], self.started))
        self.h.git(self.h.work, "add", MIRROR)
        self.h.git(self.h.work, "-c", "user.name=x", "-c", "user.email=x@example.invalid", "commit", "--quiet",
                   "--amend", "--no-edit")
        result = self.h.run("confirm", **env)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"at {MIRROR}", result.stderr)
        self.assertNotIn("list_sha256", self.h.outputs())

    def test_a_commit_on_another_list_is_not_confirmed(self) -> None:
        env = self.committed()
        # The same content, but its parent no longer holds the list it was computed from.
        self.h.git(self.h.work, "reset", "--quiet", "--soft", "HEAD^")
        (self.h.root / "kept.json").write_bytes((self.h.work / LIST).read_bytes())
        other = a_list([DIGEST_C], self.started - 60)
        for path in (LIST, MIRROR):
            (self.h.work / path).write_bytes(other)
        self.h.git(self.h.work, "add", LIST, MIRROR)
        self.h.commit(self.h.work, "another list underneath")
        for path in (LIST, MIRROR):
            shutil.copy(self.h.root / "kept.json", self.h.work / path)
        self.h.git(self.h.work, "add", LIST, MIRROR)
        self.h.commit(self.h.work, "[bot] enclave release")
        result = self.h.run("confirm", **env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not sit on the list its custody list was computed from", result.stderr)
        self.assertNotIn("list_sha256", self.h.outputs())

    def test_a_list_changed_in_the_working_tree_is_not_confirmed(self) -> None:
        env = self.committed()
        (self.h.work / LIST).write_bytes(a_list([DIGEST_A, DIGEST_B, STRAY], self.started))
        result = self.h.run("confirm", **env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not the committed one", result.stderr)


class Final(StepCase):
    def transitional_on_main(self, digests: list[str] | None = None) -> bytes:
        document = a_list(digests or [DIGEST_A, DIGEST_B], self.started - 3600)
        self.h.publish_list(document)
        return document

    def test_the_final_list_names_the_rolled_out_digest_alone(self) -> None:
        transitional = self.transitional_on_main()
        result = self.h.run("final", DIGEST_A, sha256(transitional))
        self.assert_ok(result)
        candidate = self.candidate()
        self.assertEqual(candidate["image_digests"], [DIGEST_A])
        self.assert_written_now(candidate["issued_at"])
        # Prepared outside the checkout: the release step pulls into a clean tree.
        self.assertEqual(self.h.changed(), [])
        self.assertEqual(self.h.outputs(), {"prepared": "true"})
        # This job has no cosign, and the outside clock is still asked.
        self.assertEqual(self.h.cosign_calls(), [])
        self.assertEqual(self.h.urls(), ["https://api.github.com/"])

    def test_the_final_list_is_staged_by_settle_on_mains_head(self) -> None:
        transitional = self.transitional_on_main()
        self.assert_ok(self.h.run("final", DIGEST_A, sha256(transitional)))
        state = self.h.state()
        assert state is not None
        self.h.update_checkout()
        self.assert_ok(self.h.run("settle", "HEAD", CUSTODY_LIST_STATE=str(state)))
        self.assertEqual(sorted(self.h.staged()), [LIST, MIRROR])
        self.h.commit(self.h.work, "[bot] finalize enclave release")
        self.assert_ok(self.h.run("confirm", CUSTODY_LIST_STATE=str(state)))
        self.assertEqual(json.loads((self.h.work / LIST).read_bytes())["image_digests"], [DIGEST_A])

    def test_only_the_list_this_run_wrote_is_finalized(self) -> None:
        self.transitional_on_main()
        other = sha256(a_list([DIGEST_A], self.started - 7200))
        result = self.h.run("final", DIGEST_A, other)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not the transitional list this run wrote", result.stderr)
        self.assert_nothing_prepared()

    def test_a_run_that_wrote_no_transitional_list_writes_no_final_one(self) -> None:
        self.transitional_on_main()
        for value in ("", "absent", "not-a-sha"):
            with self.subTest(value=value):
                result = self.h.run("final", DIGEST_A, value)
                self.assertEqual(result.returncode, 1)
                self.assertIn("wrote no transitional custody list, so it writes no final one", result.stderr)
                self.assert_nothing_prepared()

    def test_the_final_digest_must_be_in_the_transitional_list(self) -> None:
        transitional = self.transitional_on_main([DIGEST_B, DIGEST_C])
        result = self.h.run("final", DIGEST_A, sha256(transitional))
        self.assertEqual(result.returncode, 1)
        self.assertIn("the transitional list of this release was not published", result.stderr)
        self.assert_nothing_prepared()

    def test_no_final_list_when_main_holds_none_or_two_different_copies(self) -> None:
        result = self.h.run("final", DIGEST_A, "0" * 64)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not the transitional list this run wrote", result.stderr)
        transitional = self.transitional_on_main()
        self.h.push_to_main({MIRROR: a_list([DIGEST_A, STRAY], self.started - 3600)}, "the copy drifts")
        result = self.h.run("final", DIGEST_A, sha256(transitional))
        self.assertEqual(result.returncode, 1)
        self.assertIn("the two copies of the custody list on origin/main differ", result.stderr)
        self.assert_nothing_prepared()

    def test_a_final_list_the_next_steps_cannot_be_told_about_is_a_failure(self) -> None:
        transitional = self.transitional_on_main()
        unwritable = self.h.root / "a-directory"
        unwritable.mkdir()
        result = self.h.run("final", DIGEST_A, sha256(transitional), GITHUB_ENV=str(unwritable))
        self.assertEqual(result.returncode, 1)
        self.assertIn("could not hand the prepared custody list to the release commit step", result.stderr)
        self.assertEqual(self.h.changed(), [])
        self.assertIsNone(self.h.state())

    def test_a_wrong_clock_writes_no_final_list(self) -> None:
        transitional = self.transitional_on_main()
        for clock in ("90", "unreachable"):
            with self.subTest(outside_clock=clock):
                result = self.h.run("final", DIGEST_A, sha256(transitional), FAKE_OUTSIDE_CLOCK=clock)
                self.assertEqual(result.returncode, 1)
                self.assertIn("no list is written", result.stderr)
                self.assert_nothing_prepared()


class WaitPublished(StepCase):
    def published(self, logged: int | None = None, digests: list[str] | None = None) -> bytes:
        document = a_list(digests or [DIGEST_A], self.started - 5)
        self.h.publish_list(document, logged=logged)
        self.h.serve_main()
        return document

    def test_a_signed_public_list_with_a_plausible_issue_time_is_published(self) -> None:
        document = self.published()
        result = self.h.run("wait-published", sha256(document))
        self.assert_ok(result)
        self.assertEqual(self.h.outputs(), {"published_sha256": sha256(document)})
        self.assertIn("public custody list matches the committed bytes", result.stdout)
        (call,) = self.h.cosign_calls()
        self.assertEqual(call[:2], ["verify-blob", "--new-bundle-format"])
        self.assertEqual(call[call.index("--certificate-identity") + 1], IDENTITY.format(plane="gcp"))

    def test_main_must_hold_the_list_this_run_committed(self) -> None:
        self.published()
        result = self.h.run("wait-published", sha256(a_list([DIGEST_B], self.started)))
        self.assertEqual(result.returncode, 1)
        self.assertIn("origin/main does not hold the custody list this run committed", result.stderr)
        self.assertEqual(self.h.outputs(), {})
        for value in ("", "absent"):
            with self.subTest(value=value):
                self.assertEqual(self.h.run("wait-published", value).returncode, 1)
        self.assertEqual(self.h.outputs(), {})

    def test_what_the_trust_page_serves_must_be_these_bytes_signed_by_the_gcp_signer(self) -> None:
        document = self.published()
        good = a_bundle(document)
        older = a_list([DIGEST_A, DIGEST_B], self.started - 3600)
        for name, served, bundle in (
            ("nothing", None, None),
            ("no bundle", document, None),
            ("the list before", older, a_bundle(older)),
            ("a bundle for other bytes", document, a_bundle(older)),
            ("a legacy bundle", document, a_bundle(document, legacy=True)),
            ("the AWS signer's bundle", document, a_bundle(document, plane="aws")),
        ):
            with self.subTest(served=name):
                self.h.serve(served, bundle)
                result = self.h.run("wait-published", sha256(document))
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(self.h.outputs(), {})
        self.h.serve(document, good)
        self.assert_ok(self.h.run("wait-published", sha256(document)))

    def test_an_issue_time_ahead_of_the_log_time_is_not_published(self) -> None:
        issued = self.started - 5
        document = self.published(logged=issued - 301)
        result = self.h.run("wait-published", sha256(document))
        self.assertEqual(result.returncode, 1)
        self.assertIn("the clock that issued it is wrong", result.stderr)
        self.assertEqual(self.h.outputs(), {})
        # Exactly 300 seconds is still accepted.
        self.h.sign(logged=issued - 300)
        self.h.serve_main()
        self.assert_ok(self.h.run("wait-published", sha256(document)))

    def test_the_wait_takes_its_budget_from_the_caller(self) -> None:
        document = self.published()
        self.h.serve(None, None)
        result = self.h.run("wait-published", sha256(document), CUSTODY_PUBLISHED_WAIT_ATTEMPTS="3",
                            CUSTODY_PUBLISHED_WAIT_SLEEP_SECONDS="7")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.h.sleeps(), ["7", "7"])
        self.assertIn("attempt 3/3: exact signed custody list has not converged", result.stdout)


class Publish(StepCase):
    def listed(self, digests: list[str] | None = None, age: int = 3600) -> bytes:
        document = a_list(digests or [DIGEST_A, DIGEST_B], self.started - age)
        self.h.publish_list(document)
        return document

    def test_a_reissue_commits_the_same_digests_on_mains_head(self) -> None:
        previous = self.listed()
        head = self.h.main_head()
        result = self.h.run("publish", "reissue")
        self.assert_ok(result)
        new = self.h.on_main(LIST)
        assert new is not None
        issued = json.loads(new)
        self.assertEqual(issued["image_digests"], [DIGEST_A, DIGEST_B])
        self.assert_written_now(issued["issued_at"])
        self.assertGreater(issued["issued_at"], json.loads(previous)["issued_at"])
        self.assertEqual(self.h.on_main(MIRROR), new)
        self.assertEqual(self.h.outputs(), {"list_sha256": sha256(new)})
        # One commit, on exactly the head that was read, touching the two files.
        self.assertEqual(self.h.git(self.h.origin, "rev-parse", "refs/heads/main^"), head)
        self.assertEqual(sorted(self.h.git(self.h.origin, "diff", "--name-only", head, "refs/heads/main").splitlines()),
                         [LIST, MIRROR])
        self.assertRegex(self.h.git(self.h.origin, "log", "-1", "--format=%an <%ae> %s", "refs/heads/main"),
                         r"^github-actions\[bot\] <41898282\+github-actions\[bot\]@users\.noreply\.github\.com> "
                         r"\[bot\] custody list: reissue at \d+ \(2 digests\)$")
        # Signed nowhere here: cosign verified the previous list and nothing else.
        (call,) = self.h.cosign_calls()
        self.assertEqual(call[0], "verify-blob")
        self.assertEqual(self.h.on_main(f"{LIST}.bundle"), a_bundle(previous))

    def test_a_reissue_from_an_old_checkout_still_builds_on_mains_head(self) -> None:
        self.listed([DIGEST_B], age=7200)
        self.h.update_checkout()
        self.h.publish_list(a_list([DIGEST_C], self.started - 3600))
        self.assert_ok(self.h.run("publish", "reissue"))
        self.assertEqual(json.loads(self.h.on_main(LIST) or b"{}")["image_digests"], [DIGEST_C])

    def test_no_list_on_main_means_nothing_to_reissue(self) -> None:
        head = self.h.main_head()
        result = self.h.run("publish", "reissue")
        self.assert_ok(result)
        self.assertIn("::notice::custody list: origin/main holds no custody list yet; nothing to re-issue",
                      result.stdout)
        self.assertEqual(self.h.main_head(), head)
        self.assertEqual(self.h.outputs(), {})

    def test_an_unsigned_or_wrongly_signed_list_is_not_reissued(self) -> None:
        self.h.publish_list(a_list([DIGEST_A], self.started - 3600), signed=False)
        head = self.h.main_head()
        result = self.h.run("publish", "reissue")
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not signed", result.stderr)
        self.h.sign(plane="aws")
        head = self.h.main_head()
        self.assertEqual(self.h.run("publish", "reissue").returncode, 1)
        self.assertEqual(self.h.main_head(), head)
        self.assertEqual(self.h.outputs(), {})

    def test_the_trust_host_cannot_bring_a_removed_digest_back(self) -> None:
        old = a_list([DIGEST_A, STRAY], self.started - 10 * DAY)
        for host in (PRIMARY, MIRROR_HOST):
            self.h.serve(old, a_bundle(old), host)
        self.listed([DIGEST_A])
        self.assert_ok(self.h.run("publish", "reissue"))
        self.assertEqual(json.loads(self.h.on_main(LIST) or b"{}")["image_digests"], [DIGEST_A])
        self.assertEqual(self.h.urls(), ["https://api.github.com/"])

    def git_that_loses_the_first_push(self, body: str) -> str:
        """A git whose first push finds that main has just moved."""
        real_git = shutil.which("git")
        marker = self.h.root / "pushed-once"
        return self.h.hook("git", f"""
if [ "${{1:-}}" = push ] && [ ! -e "{marker}" ]; then
  touch "{marker}"
  (
    unset GIT_DIR GIT_WORK_TREE
    {body}
  )
fi
exec {real_git} "$@"
""")

    def test_a_refused_push_reads_the_head_again_and_computes_again(self) -> None:
        self.listed([DIGEST_A, DIGEST_B])
        # While this run was between its read and its push, a release's final
        # list removed digest B and was signed.
        final = a_list([DIGEST_A], self.started - 1)
        (self.h.root / "final.json").write_bytes(final)
        (self.h.root / "final.bundle").write_bytes(a_bundle(final))
        self.git_that_loses_the_first_push(f"""
    cd {self.h.other}
    {shutil.which("git")} pull --quiet --ff-only origin main
    cp {self.h.root}/final.json {LIST}; cp {self.h.root}/final.json {MIRROR}
    cp {self.h.root}/final.bundle {LIST}.bundle; cp {self.h.root}/final.bundle {MIRROR}.bundle
    {shutil.which("git")} add -A
    {shutil.which("git")} -c user.name=release -c user.email=release@example.invalid commit --quiet -m "[bot] finalize"
    {shutil.which("git")} push --quiet origin main
""")
        time.sleep(1.1)  # the next list needs a later second than the final list's
        result = self.h.run("publish", "reissue")
        self.assert_ok(result)
        self.assertIn("the push was refused (attempt 1)", result.stdout)
        new = json.loads(self.h.on_main(LIST) or b"{}")
        # B does not come back: the second attempt re-issued the final list.
        self.assertEqual(new["image_digests"], [DIGEST_A])
        self.assertGreater(new["issued_at"], json.loads(final)["issued_at"])
        self.assertEqual(self.h.on_main(LIST, "refs/heads/main^"), final)
        self.assertEqual(len(self.h.cosign_calls()), 2)

    def test_a_push_that_is_always_refused_gives_up_without_a_list(self) -> None:
        self.listed()
        real_git = shutil.which("git")
        self.h.hook("git", f"""
if [ "${{1:-}}" = push ]; then echo "remote: refused" >&2; exit 1; fi
exec {real_git} "$@"
""")
        head = self.h.main_head()
        result = self.h.run("publish", "reissue")
        self.assertEqual(result.returncode, 1)
        self.assertIn("could not publish the custody list after 3 attempts", result.stderr)
        self.assertEqual(self.h.main_head(), head)
        self.assertEqual(self.h.outputs(), {})

    def test_with_a_deploy_key_the_push_goes_the_deploy_workflows_way(self) -> None:
        self.listed()
        real_git = shutil.which("git")
        # No network here: the push to GitHub's SSH address is recorded and
        # then made to the local origin.
        self.h.hook("git", f"""
if [ "${{1:-}}" = push ] && [ "${{3:-}}" = HEAD:main ]; then
  printf '%s\\n' "$2" > "{self.h.root}/pushed-to"
  printf '%s\\n' "${{GIT_SSH_COMMAND:-}}" > "{self.h.root}/ssh-command"
  shift 2
  exec {real_git} push origin "$@"
fi
exec {real_git} "$@"
""")
        result = self.h.run("publish", "reissue", TR_TRUST_PUSH_DEPLOY_KEY="a deploy key\nin two lines")
        self.assert_ok(result)
        self.assertEqual((self.h.root / "pushed-to").read_text(), "git@github.com:Lore-Hex/quill-cloud-proxy.git\n")
        key, hosts = self.h.temp / "trust_push_key", self.h.temp / "trust_push_known_hosts"
        self.assertEqual((self.h.root / "ssh-command").read_text(),
                         f"ssh -i {key} -o IdentitiesOnly=yes -o UserKnownHostsFile={hosts}\n")
        self.assertEqual(key.read_text(), "a deploy key\nin two lines\n")
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        # GitHub's published Ed25519 host key, as the deploy workflow pins it.
        self.assertEqual(hosts.read_text(), "github.com ssh-ed25519 "
                         "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
        self.assertNotIn("a deploy key", result.stdout + result.stderr)
        # Without the key, the push is to origin, with the checkout's token.
        (self.h.root / "pushed-to").unlink()
        self.h.sign()
        time.sleep(1.1)
        self.assert_ok(self.h.run("publish", "reissue"))
        self.assertEqual((self.h.root / "pushed-to").read_text(), "origin\n")
        self.assertEqual((self.h.root / "ssh-command").read_text(), "\n")

    def test_a_prune_keeps_only_the_named_digests(self) -> None:
        self.listed([DIGEST_A, DIGEST_B, DIGEST_C])
        result = self.h.run("publish", "prune", CUSTODY_PRUNE_KEEP=f"{DIGEST_C}, {DIGEST_A}")
        self.assert_ok(result)
        new = self.h.on_main(LIST)
        assert new is not None
        self.assertEqual(json.loads(new)["image_digests"], [DIGEST_A, DIGEST_C])
        self.assertEqual(self.h.on_main(MIRROR), new)
        self.assertEqual(self.h.outputs(), {"list_sha256": sha256(new)})
        self.assertIn("custody list: prune at", self.h.git(self.h.origin, "log", "-1", "--format=%s", "refs/heads/main"))

    def test_a_prune_cannot_add_keep_nothing_or_start_a_list(self) -> None:
        self.listed([DIGEST_A, DIGEST_B])
        head = self.h.main_head()
        for keep, reason in (
            (f"{DIGEST_A} {STRAY}", "prune only removes"),
            ("", "prune needs at least one digest to keep"),
            (" , ", "prune needs at least one digest to keep"),
            (f"{DIGEST_A} *", "not an image digest"),
            (f"{DIGEST_A} {DIGEST_A}", "more than once"),
        ):
            with self.subTest(keep=keep):
                result = self.h.run("publish", "prune", CUSTODY_PRUNE_KEEP=keep)
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)
                self.assertEqual(self.h.main_head(), head)
        harness = Harness(Path(tempfile.mkdtemp(dir=self.h.root)).resolve())
        result = harness.run("publish", "prune", CUSTODY_PRUNE_KEEP=DIGEST_A)
        self.assertEqual(result.returncode, 1)
        self.assertIn("there is nothing to prune", result.stderr)
        self.assertEqual(self.h.outputs(), {})

    def test_a_checkout_with_changes_of_its_own_publishes_nothing(self) -> None:
        self.listed()
        head = self.h.main_head()
        (self.h.work / "trust-page" / "index.html").write_text("edited\n")
        result = self.h.run("publish", "reissue")
        self.assertEqual(result.returncode, 1)
        self.assertIn("the checkout has changes of its own", result.stderr)
        self.assertEqual(self.h.main_head(), head)

    def test_a_wrong_clock_publishes_nothing(self) -> None:
        self.listed()
        head = self.h.main_head()
        for clock in ("-3600", "unreachable"):
            with self.subTest(outside_clock=clock):
                result = self.h.run("publish", "reissue", FAKE_OUTSIDE_CLOCK=clock)
                self.assertEqual(result.returncode, 1)
                self.assertIn("no list is written", result.stderr)
                self.assertEqual(self.h.main_head(), head)

    def test_publish_takes_reissue_or_prune(self) -> None:
        self.listed()
        for kind in ("", "transitional", "final"):
            with self.subTest(kind=kind):
                self.assertEqual(self.h.run("publish", kind).returncode, 1)


class Freshness(StepCase):
    def serve_list(self, age: int, host: str = PRIMARY, digests: list[str] | None = None, **bundle: object) -> None:
        document = a_list(digests or [DIGEST_A], self.started - age)
        self.h.serve(document, a_bundle(document, **bundle), host)  # type: ignore[arg-type]

    def test_no_list_anywhere_is_a_clean_skip(self) -> None:
        result = self.h.run("freshness")
        self.assert_ok(result)
        self.assertIn("::notice::custody list: no trust host serves a custody list yet; nothing to check",
                      result.stdout)

    def test_a_young_signed_list_passes(self) -> None:
        for host in (PRIMARY, MIRROR_HOST):
            self.serve_list(3600, host)
        result = self.h.run("freshness")
        self.assert_ok(result)
        self.assertRegex(result.stdout, r"age_seconds=3[67][0-9][0-9] digests=1\b")
        self.assertEqual(len(self.h.cosign_calls()), 2)
        self.assertEqual(len(self.h.urls()), 4)

    def test_the_newest_list_across_the_hosts_is_the_one_judged(self) -> None:
        self.serve_list(5 * DAY, PRIMARY)
        self.serve_list(3600, MIRROR_HOST)
        self.assert_ok(self.h.run("freshness"))
        self.serve_list(5 * DAY, MIRROR_HOST)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::custody list:", result.stdout)
        self.assertIn("more than three days", result.stdout)
        self.assertIn("reissue-custody-list.yml", result.stdout)

    def test_a_list_with_more_than_sixteen_digests_fails_and_names_the_prune_workflow(self) -> None:
        self.serve_list(60, digests=["sha256:" + f"{index:064x}" for index in range(17)])
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("names 17 digests, more than 16", result.stdout)
        self.assertIn("prune-custody-list.yml", result.stdout)
        self.serve_list(60, digests=["sha256:" + f"{index:064x}" for index in range(16)])
        self.assert_ok(self.h.run("freshness"))

    def test_a_list_that_does_not_verify_does_not_count(self) -> None:
        # Young, but signed by another workflow: it is not the newest list.
        self.serve_list(60, PRIMARY, plane="aws")
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::warning::custody list: https://trust.trustedrouter.com serves a custody list that does not verify",
                      result.stdout)
        self.assertIn("::error::custody list: no trust host serves a custody list that verifies", result.stdout)
        # With a stale verified list beside it, the stale one is judged.
        self.serve_list(5 * DAY, MIRROR_HOST)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("more than three days", result.stdout)
        # And with a young verified one, the check passes with the warning.
        self.serve_list(60, MIRROR_HOST)
        result = self.h.run("freshness")
        self.assert_ok(result)
        self.assertIn("::warning::", result.stdout)

    def test_a_list_without_its_bundle_or_an_error_answer_does_not_count(self) -> None:
        document = a_list([DIGEST_A], self.started - 60)
        self.h.serve(document, None, PRIMARY)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("did not serve the list and its bundle (HTTP 200/404)", result.stdout)
        self.h.serve(document, a_bundle(document), PRIMARY)
        status = json.dumps({f"{PRIMARY}/gcp/custody-accepted.json": 503})
        result = self.h.run("freshness", FAKE_HTTP_STATUS=status)
        self.assertEqual(result.returncode, 1)
        self.assertIn("(HTTP 503/200)", result.stdout)

    def test_an_invalid_document_with_a_good_signature_does_not_count(self) -> None:
        stale_schema = json.dumps({"schema": "tr.custody-accepted/1", "plane": "gcp", "issued_at": self.started,
                                   "expires_at": self.started + 30 * DAY, "image_digests": [DIGEST_A]}).encode()
        bundle = json.loads(a_bundle(a_list([DIGEST_A], self.started)))
        bundle["fake_sha256"] = sha256(stale_schema)
        self.h.serve(stale_schema, json.dumps(bundle).encode(), PRIMARY)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("serves a signed document that is not a valid custody list", result.stdout)
        self.assertIn("valid for 1 second up to 15 days", result.stdout)

    def test_a_signed_list_a_gateway_would_refuse_does_not_count(self) -> None:
        # Signed and valid, but issued more than 300 seconds ahead of its
        # signature's log time.
        issued = self.started - 60
        self.serve_list(60, PRIMARY, logged=issued - 301)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::warning::custody list: https://trust.trustedrouter.com serves a signed custody list that a "
                      "gateway would refuse", result.stdout)
        self.assertIn("the clock that issued it is wrong", result.stdout)
        self.assertIn("::error::custody list: no trust host serves a custody list that verifies", result.stdout)
        # Exactly 300 seconds ahead counts.
        self.serve_list(60, PRIMARY, logged=issued - 300)
        self.assert_ok(self.h.run("freshness"))
        # A bundle above the 64 KiB a gateway reads: the signature is good and
        # the list still does not count.
        document = a_list([DIGEST_A], issued)
        self.h.serve(document, a_bundle(document) + b" " * (64 * 1024), PRIMARY)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("a gateway would refuse", result.stdout)
        self.assertIn("is larger than 65536 bytes", result.stdout)
        # With a stale list a gateway accepts on the other host, that one is judged.
        self.serve_list(5 * DAY, MIRROR_HOST)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("more than three days", result.stdout)

    def test_a_young_list_that_has_expired_fails(self) -> None:
        document = a_list([DIGEST_A], self.started - 7200, lifetime=3600)
        self.h.serve(document, a_bundle(document), PRIMARY)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertRegex(result.stdout, r"::error::custody list: .*the newest custody list expired 36[0-9][0-9] seconds ago")

    # The check as the workflow runs it: neither setting given.
    def as_the_workflow_runs_it(self, **env: str) -> subprocess.CompletedProcess[str]:
        environment = {key: value for key, value in {**self.h.env, **env}.items()
                       if not key.startswith("CUSTODY_FRESHNESS_")}
        return subprocess.run(["bash", SCRIPT, "freshness"], cwd=self.h.work, env=environment,
                              capture_output=True, text=True, timeout=120)

    def test_a_failure_that_lasts_fails_after_four_looks_ten_minutes_apart(self) -> None:
        self.serve_list(5 * DAY, PRIMARY)
        result = self.as_the_workflow_runs_it()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.h.sleeps(), ["600", "600", "600"])
        # Every look says what it found; only the last one as a failure.
        self.assertEqual(result.stdout.count("more than three days"), 4)
        self.assertEqual(result.stdout.count("::error::"), 1)
        for look in (1, 2, 3):
            self.assertRegex(result.stdout,
                             rf"(?m)^look {look} of 4, not the last: custody list: .*the newest custody list was issued")
        self.assertLess(result.stdout.index("look 3 of 4"), result.stdout.index("::error::"))
        # Each look asks both hosts again, and never a URL an earlier look asked for.
        urls = self.h.urls()
        self.assertEqual(len(urls), 16)
        self.assertEqual(len(set(urls)), 16)
        self.assertEqual(len(self.h.cosign_calls()), 4)

    def test_a_failure_that_is_over_by_the_next_look_is_a_pass_with_one_warning(self) -> None:
        # A publication under way: the host serves the new list and still the
        # bundle of the list before.
        document = a_list([DIGEST_A], self.started - 60)
        before = a_list([DIGEST_A], self.started - 3600)
        self.h.serve(document, a_bundle(before), PRIMARY)
        arrived = self.h.root / "arrived.bundle"
        arrived.write_bytes(a_bundle(document))
        target = self.h.served / PRIMARY / "gcp" / "custody-accepted.json.bundle"
        hook = self.h.hook("the-bundle-arrives", f'cp "{arrived}" "{target}"\n')
        result = self.as_the_workflow_runs_it(FAKE_SLEEP_HOOK=hook)
        self.assert_ok(result)
        self.assertEqual(self.h.sleeps(), ["600"])
        self.assertNotIn("::error::", result.stdout)
        self.assertEqual(result.stdout.count("::warning::"), 1)
        self.assertIn("::warning::custody list: the check passed only on look 2; the earlier looks in this log did not",
                      result.stdout)
        self.assertIn("look 1 of 4, not the last: custody list: https://trust.trustedrouter.com serves a custody list "
                      "that does not verify", result.stdout)
        self.assertIn("look 1 of 4, not the last: custody list: no trust host serves a custody list that verifies",
                      result.stdout)
        self.assertRegex(result.stdout, r"age_seconds=[0-9]+ digests=1\b")

    def test_a_pass_on_the_first_look_looks_once_and_says_nothing_more(self) -> None:
        self.serve_list(3600, PRIMARY)
        result = self.as_the_workflow_runs_it()
        self.assert_ok(result)
        self.assertEqual(self.h.sleeps(), [])
        self.assertNotIn("::warning::", result.stdout)
        self.assertNotIn("look 1", result.stdout)
        self.assertEqual(len(self.h.urls()), 4)

    def test_the_number_of_looks_is_one_to_nine(self) -> None:
        self.serve_list(5 * DAY, PRIMARY)
        for value in ("0", "10", "x", "-1", "4 "):
            with self.subTest(looks=value):
                result = self.h.run("freshness", CUSTODY_FRESHNESS_LOOKS=value)
                self.assertEqual(result.returncode, 1)
                self.assertIn("CUSTODY_FRESHNESS_LOOKS must be 1 to 9", result.stderr)
        self.assertEqual(self.h.urls(), [])
        result = self.h.run("freshness", CUSTODY_FRESHNESS_LOOKS="2", CUSTODY_FRESHNESS_SLEEP_SECONDS="7")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.h.sleeps(), ["7"])


class WaitScriptForTheCustodyList(StepCase):
    """tools/wait-stage-d-policy.sh with its second argument."""

    def wait(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", "tools/wait-stage-d-policy.sh", *args], cwd=self.h.work,
                              env={**self.h.env, "TR_STAGE_D_POLICY_VERIFY_ATTEMPTS": "1",
                                   "TR_STAGE_D_POLICY_VERIFY_SLEEP_SECONDS": "0", **env},
                              capture_output=True, text=True, timeout=60)

    def test_the_custody_list_is_fetched_compared_and_verified_at_its_own_path(self) -> None:
        document = a_list([DIGEST_A], self.started)
        expected = self.h.root / "expected.json"
        expected.write_bytes(document)
        self.h.serve(document, a_bundle(document))
        kept = self.h.root / "kept"
        result = self.wait(str(expected), "custody", str(kept))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "public custody list matches the committed bytes and its bundle verifies "
                                        "under publish-trust-gcp.yml\n")
        self.assertEqual((kept / "custody-accepted.json").read_bytes(), document)
        self.assertEqual((kept / "custody-accepted.json.bundle").read_bytes(), a_bundle(document))
        self.assertEqual([url.split("?")[0] for url in self.h.urls()],
                         [f"https://{PRIMARY}/gcp/custody-accepted.json",
                          f"https://{PRIMARY}/gcp/custody-accepted.json.bundle"])

    def test_other_bytes_or_an_invalid_expected_list_fail(self) -> None:
        document = a_list([DIGEST_A], self.started)
        expected = self.h.root / "expected.json"
        expected.write_bytes(document)
        self.h.serve(document + b"\n", a_bundle(document + b"\n"))
        result = self.wait(str(expected), "custody")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "attempt 1/1: exact signed custody list has not converged\n")
        self.assertIn("public custody list or exact-identity bundle did not converge", result.stderr)
        expected.write_bytes(b'{"schema": "tr.stage-d-accepted/1"}\n')
        result = self.wait(str(expected), "custody")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.h.urls()[2:], [])

    def test_an_unknown_document_is_a_usage_error(self) -> None:
        expected = self.h.root / "expected.json"
        expected.write_bytes(a_list([DIGEST_A], self.started))
        result = self.wait(str(expected), "aws")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown trust document 'aws'", result.stderr)
        self.assertEqual(self.h.urls(), [])

    def test_with_one_argument_it_is_the_stage_d_wait_it_was(self) -> None:
        policy = (ROOT / "tools" / "testdata" / "stage-d-accepted.json").read_bytes()
        expected = self.h.root / "stage-d-accepted.json"
        expected.write_bytes(policy)
        directory = self.h.served / PRIMARY / "gcp"
        directory.mkdir(parents=True)
        (directory / "stage-d-accepted.json").write_bytes(policy)
        bundle = {"fake_sha256": sha256(policy), "fake_identity": IDENTITY.format(plane="gcp"),
                  "mediaType": MEDIA_TYPE, "verificationMaterial": {"certificate": {"rawBytes": CERTIFICATE_DER}}}
        (directory / "stage-d-accepted.json.bundle").write_text(json.dumps(bundle))
        result = self.wait(str(expected))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "public Stage D policy matches the committed bytes and its bundle verifies "
                                        "under publish-trust-gcp.yml\n")
        self.assertEqual([url.split("?")[0] for url in self.h.urls()],
                         [f"https://{PRIMARY}/gcp/stage-d-accepted.json",
                          f"https://{PRIMARY}/gcp/stage-d-accepted.json.bundle"])
        (directory / "stage-d-accepted.json").write_bytes(policy + b"\n")
        result = self.wait(str(expected), TR_STAGE_D_POLICY_VERIFY_ATTEMPTS="2")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "attempt 1/2: exact signed Stage D policy has not converged\n"
                                        "attempt 2/2: exact signed Stage D policy has not converged\n")
        self.assertEqual(result.stderr, "public Stage D policy or exact-identity bundle did not converge\n")
        self.assertEqual(self.h.sleeps(), ["0"])


if __name__ == "__main__":
    unittest.main()
