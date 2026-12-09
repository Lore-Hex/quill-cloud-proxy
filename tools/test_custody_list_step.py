#!/usr/bin/env python3
"""tools/custody-list-step.sh, with real git against a local origin.

Every test gets its own origin repository, a checkout of it (the job's), and
a second clone that plays everything else that writes to main. cosign, gh,
curl, sleep and timeout are small stand-in programs written here:
- cosign signs and verifies by workflow identity and GitHub certificate claims
  (repository, ref, workflow sha);
- gh records workflow_dispatch calls and their base64 inputs;
- curl serves the trust hosts from a directory and an outside clock from this
  machine's.
No network, no cloud CLI, no real signing.

Run: python3 tools/test_custody_list_step.py
"""
from __future__ import annotations

import atexit
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time
import unittest

from test_check_trust_signatures import CERTIFICATE, CERTIFICATE_DER


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = "tools/custody-list-step.sh"
LIST = "trust-page/gcp/custody-accepted.json"
MIRROR = "trust-page/trust/gcp/custody-accepted.json"
LIST_BUNDLE = f"{LIST}.bundle"
MIRROR_BUNDLE = f"{MIRROR}.bundle"
TOOLS = ("custody-list-step.sh", "write-custody-list.py", "check-trust-signatures.py", "aws_eif_manifest.py",
         "wait-stage-d-policy.sh", "write-stage-d-policy.py")
MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
REPO_SLUG = "Lore-Hex/quill-cloud-proxy"
# Written out here rather than read from the script or checker.
IDENTITY = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-{plane}.yml@refs/heads/main"
DEPLOY_IDENTITY = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/deploy-enclave-gcp.yml@refs/heads/main"
REISSUE_IDENTITY = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/reissue-custody-list.yml@refs/heads/main"
PRUNE_IDENTITY = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/prune-custody-list.yml@refs/heads/main"
PRIMARY = "trust.trustedrouter.com"
MIRROR_HOST = "trust.quill.lorehex.co"
DIGEST_A = "sha256:8ce7f0f3" + "0" * 54 + "aa"
DIGEST_B = "sha256:b1c0f84d" + "0" * 54 + "bb"
DIGEST_C = "sha256:" + "c" * 64
STRAY = "sha256:" + "5" * 64
DAY = 24 * 3600

FAKE_COSIGN = r"""#!/usr/bin/env python3
import hashlib, json, os, sys, time
args = sys.argv[1:]
with open(os.environ["FAKE_COSIGN_LOG"], "a") as log:
    log.write(json.dumps(args) + "\n")

def value(flag):
    return args[args.index(flag) + 1]

cmd = args[0] if args else ""
if cmd == "sign-blob":
    if os.environ.get("FAKE_COSIGN_FAIL_SIGN") == "1":
        print("Error: signing service unavailable", file=sys.stderr)
        sys.exit(42)
    target = args[-1]
    bundle_path = value("--bundle")
    raw = open(target, "rb").read()
    digest = hashlib.sha256(raw).hexdigest()
    identity = os.environ.get(
        "FAKE_COSIGN_SIGN_IDENTITY",
        "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-gcp.yml@refs/heads/main",
    )
    repo = os.environ.get("FAKE_COSIGN_SIGN_REPO", "Lore-Hex/quill-cloud-proxy")
    ref = os.environ.get("FAKE_COSIGN_SIGN_REF", "refs/heads/main")
    sha = os.environ.get("FAKE_COSIGN_SIGN_SHA", os.environ.get("GITHUB_SHA", ""))
    bundle = {
        "fake_sha256": digest,
        "fake_identity": identity,
        "fake_repo": repo,
        "fake_ref": ref,
        "fake_sha": sha,
    }
    if "--new-bundle-format" in args:
        logged = int(time.time()) + int(os.environ.get("FAKE_COSIGN_LOG_OFFSET", "0"))
        if os.environ.get("FAKE_COSIGN_LOG_TIME"):
            logged = int(os.environ["FAKE_COSIGN_LOG_TIME"])
        media_type = os.environ.get("FAKE_COSIGN_MEDIA_TYPE", "application/vnd.dev.sigstore.bundle.v0.3+json")
        bundle.update(
            mediaType=media_type,
            verificationMaterial={
                "certificate": {"rawBytes": os.environ["FAKE_CERT_DER"]},
                "tlogEntries": [{"integratedTime": str(logged)}],
            },
            messageSignature={"signature": "AA=="},
        )
    else:
        bundle["cert"] = os.environ["FAKE_CERT_B64"]
    data = json.dumps(bundle).encode()
    if os.environ.get("FAKE_COSIGN_OVERSIZE_BUNDLE") == "1":
        data = data + b" " * (65537 - len(data))
    with open(bundle_path, "wb") as handle:
        handle.write(data)
    sys.exit(0)

if cmd == "verify-blob":
    fail_match = os.environ.get("FAKE_COSIGN_FAIL_VERIFY_MATCH", "")
    if os.environ.get("FAKE_COSIGN_FAIL_VERIFY") == "1" or (fail_match and fail_match in " ".join(args)):
        print("Error: forced verify failure", file=sys.stderr)
        sys.exit(1)
    bundle = json.load(open(value("--bundle")))
    digest = hashlib.sha256(open(args[-1], "rb").read()).hexdigest()
    ok = (
        bundle.get("fake_sha256") == digest
        and bundle.get("fake_identity") == value("--certificate-identity")
        and value("--certificate-oidc-issuer") == "https://token.actions.githubusercontent.com"
        and ("--new-bundle-format" in args) == ("mediaType" in bundle)
    )
    if "--certificate-github-workflow-repository" in args:
        ok = ok and bundle.get("fake_repo") == value("--certificate-github-workflow-repository")
    if "--certificate-github-workflow-ref" in args:
        ok = ok and bundle.get("fake_ref") == value("--certificate-github-workflow-ref")
    if "--certificate-github-workflow-sha" in args:
        ok = ok and bundle.get("fake_sha") == value("--certificate-github-workflow-sha")
    if not ok:
        print("Error: the bundle does not verify this document", file=sys.stderr)
    sys.exit(0 if ok else 1)

print(f"unsupported cosign command: {cmd}", file=sys.stderr)
sys.exit(97)
"""

FAKE_GH = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if os.environ.get("FAKE_GH_FAIL") == "1":
    print("gh: workflow dispatch refused", file=sys.stderr)
    sys.exit(1)
fields = {}
ref = None
workflow = None
i = 0
if args[:2] == ["workflow", "run"]:
    workflow = args[2] if len(args) > 2 else None
    i = 3
    while i < len(args):
        if args[i] == "--ref" and i + 1 < len(args):
            ref = args[i + 1]
            i += 2
        elif args[i] == "-f" and i + 1 < len(args):
            k, _, v = args[i + 1].partition("=")
            fields[k] = v
            i += 2
        else:
            i += 1
entry = {"args": args, "workflow": workflow, "ref": ref, "fields": fields}
with open(os.environ["FAKE_GH_LOG"], "a") as log:
    log.write(json.dumps(entry) + "\n")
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

FAKE_TIMEOUT = """#!/usr/bin/env bash
if [ "$1" = "-k" ]; then shift 2; fi
echo "$1" >> "$FAKE_TIMEOUT_LOG"
shift
exec "$@"
"""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def a_list(digests: list[str], issued_at: int, lifetime: int = 14 * DAY) -> bytes:
    payload = {
        "schema": "tr.custody-accepted/1",
        "plane": "gcp",
        "issued_at": issued_at,
        "expires_at": issued_at + lifetime,
        "image_digests": sorted(digests),
    }
    return (json.dumps(payload, indent=2) + "\n").encode()


def a_statement(
    kind: str,
    document: bytes,
    *,
    prior: bytes | None = None,
    incoming: str | None = None,
    source_commit: str,
    run_id: str = "100001",
    created_at: int,
) -> bytes:
    payload: dict = {
        "schema": "tr.custody-proposal/1",
        "plane": "gcp",
        "kind": kind,
        "prior_sha256": "none" if prior is None else sha256(prior),
        "list_sha256": sha256(document),
        "source_commit": source_commit,
        "run_id": run_id,
        "created_at": created_at,
    }
    if incoming is not None:
        payload["incoming"] = incoming
    return (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode()


def a_bundle(
    document: bytes,
    *,
    plane: str = "gcp",
    identity: str | None = None,
    legacy: bool = False,
    logged: int | None = None,
    repo: str = REPO_SLUG,
    ref: str = "refs/heads/main",
    sha: str = "",
) -> bytes:
    """What the fake cosign accepts for `document`."""
    bundle: dict = {
        "fake_sha256": sha256(document),
        "fake_identity": identity if identity is not None else IDENTITY.format(plane=plane),
        "fake_repo": repo,
        "fake_ref": ref,
        "fake_sha": sha,
    }
    if legacy:
        bundle["cert"] = CERTIFICATE
    else:
        if logged is None:
            try:
                parsed = json.loads(document)
                base_time = parsed.get("issued_at") or parsed.get("created_at") or int(time.time())
            except ValueError:
                base_time = int(time.time())
            logged = int(base_time) + 30
        bundle.update(
            mediaType=MEDIA_TYPE,
            verificationMaterial={
                "certificate": {"rawBytes": CERTIFICATE_DER},
                "tlogEntries": [{"integratedTime": str(logged)}],
            },
            messageSignature={"signature": "AA=="},
        )
    return json.dumps(bundle).encode()


def producer_identity(kind: str) -> str:
    return {
        "transitional": DEPLOY_IDENTITY,
        "final": DEPLOY_IDENTITY,
        "reissue": REISSUE_IDENTITY,
        "prune": PRUNE_IDENTITY,
    }[kind]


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
        for name, body in (("cosign", FAKE_COSIGN), ("gh", FAKE_GH), ("curl", FAKE_CURL),
                           ("sleep", FAKE_SLEEP), ("timeout", FAKE_TIMEOUT)):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        self.env = {
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "HOME": str(root),
            "TMPDIR": str(self.temp),
            "RUNNER_TEMP": str(self.temp),
            "GITHUB_OUTPUT": str(root / "github-output"),
            "GITHUB_ENV": str(root / "github-env"),
            "GITHUB_RUN_ID": "100001",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REPOSITORY": REPO_SLUG,
            "FAKE_COSIGN_LOG": str(root / "cosign.jsonl"),
            "FAKE_GH_LOG": str(root / "gh.jsonl"),
            "FAKE_CURL_LOG": str(root / "curl.log"),
            "FAKE_SLEEP_LOG": str(root / "sleep.log"),
            "FAKE_TIMEOUT_LOG": str(root / "timeout.log"),
            "FAKE_SERVED": str(self.served),
            "FAKE_CERT_DER": CERTIFICATE_DER,
            "FAKE_CERT_B64": CERTIFICATE,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "CUSTODY_PUBLISHED_WAIT_ATTEMPTS": "1",
            "CUSTODY_PUBLISHED_WAIT_SLEEP_SECONDS": "0",
            "CUSTODY_FRESHNESS_LOOKS": "1",
        }
        for name in ("github-output", "github-env", "cosign.jsonl", "gh.jsonl", "curl.log", "sleep.log", "timeout.log"):
            (root / name).touch()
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
        """Land a custody list on main: when signed, all four files in one commit."""
        if not signed:
            return self.push_to_main({LIST: document, MIRROR: document}, "[bot] unsigned custody list")
        signature = a_bundle(document, **bundle)  # type: ignore[arg-type]
        return self.push_to_main(
            {LIST: document, MIRROR: document, LIST_BUNDLE: signature, MIRROR_BUNDLE: signature},
            "[bot] custody list: published",
        )

    def serve(self, document: bytes | None, bundle: bytes | None, host: str = PRIMARY) -> None:
        directory = self.served / host / "gcp"
        directory.mkdir(parents=True, exist_ok=True)
        for name, content in (("custody-accepted.json", document), ("custody-accepted.json.bundle", bundle)):
            if content is None:
                (directory / name).unlink(missing_ok=True)
            else:
                (directory / name).write_bytes(content)

    def serve_main(self, host: str = PRIMARY) -> None:
        self.serve(self.on_main(LIST), self.on_main(LIST_BUNDLE), host)

    def hook(self, name: str, body: str) -> str:
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body)
        path.chmod(0o755)
        return str(path)

    # the script -----------------------------------------------------------
    def run(self, *args: str, cwd: Path | None = None, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", SCRIPT, *args], cwd=cwd or self.work, env={**self.env, **env},
                              capture_output=True, text=True, timeout=120)

    def propose(self, kind: str, *args: str, sha: str | None = None, **env: str) -> subprocess.CompletedProcess[str]:
        commit = sha if sha is not None else self.git(self.work, "rev-parse", "HEAD")
        merged = {
            "GITHUB_SHA": commit,
            "FAKE_COSIGN_SIGN_IDENTITY": producer_identity(kind),
            "FAKE_COSIGN_SIGN_SHA": commit,
            **env,
        }
        return self.run("propose", kind, *args, **merged)

    def promote(self, fields: dict[str, str] | None = None, **env: str) -> subprocess.CompletedProcess[str]:
        if fields is None:
            fields = self.dispatches()[-1]["fields"]
        merged = {
            "FAKE_COSIGN_SIGN_IDENTITY": IDENTITY.format(plane="gcp"),
            "CUSTODY_LIST_B64": fields.get("list_b64", ""),
            "CUSTODY_STATEMENT_B64": fields.get("statement_b64", ""),
            "CUSTODY_STATEMENT_BUNDLE_B64": fields.get("statement_bundle_b64", ""),
            **env,
        }
        return self.run("promote", **merged)

    def outputs(self) -> dict[str, str]:
        lines = (self.root / "github-output").read_text().splitlines()
        return dict(line.split("=", 1) for line in lines if "=" in line)

    def reset_outputs(self) -> None:
        (self.root / "github-output").write_text("")

    def cosign_calls(self) -> list[list[str]]:
        return [json.loads(line) for line in (self.root / "cosign.jsonl").read_text().splitlines() if line]

    def dispatches(self) -> list[dict]:
        return [json.loads(line) for line in (self.root / "gh.jsonl").read_text().splitlines() if line]

    def urls(self) -> list[str]:
        return (self.root / "curl.log").read_text().splitlines()

    def sleeps(self) -> list[str]:
        return (self.root / "sleep.log").read_text().splitlines()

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

    def assert_written_now(self, issued_at: int) -> None:
        self.assertGreaterEqual(issued_at, self.started)
        self.assertLessEqual(issued_at, int(time.time()) + 1)

    def make_proposal(
        self,
        kind: str,
        document: bytes,
        *,
        prior: bytes | None = None,
        incoming: str | None = None,
        source_commit: str | None = None,
        created_at: int | None = None,
        sign_identity: str | None = None,
        sign_repo: str = REPO_SLUG,
        sign_ref: str = "refs/heads/main",
        sign_sha: str | None = None,
        statement_bytes: bytes | None = None,
    ) -> dict[str, str]:
        commit = self.h.main_head() if source_commit is None else source_commit
        stmt = statement_bytes if statement_bytes is not None else a_statement(
            kind, document, prior=prior, incoming=incoming, source_commit=commit,
            created_at=self.started if created_at is None else created_at,
        )
        bundle = a_bundle(
            stmt,
            identity=producer_identity(kind) if sign_identity is None else sign_identity,
            repo=sign_repo,
            ref=sign_ref,
            sha=commit if sign_sha is None else sign_sha,
        )
        return {
            "only": "custody",
            "list_b64": b64(document),
            "statement_b64": b64(stmt),
            "statement_bundle_b64": b64(bundle),
        }


class Propose(StepCase):
    def test_the_first_transitional_proposal_builds_signs_and_dispatches(self) -> None:
        head_before = self.h.main_head()
        result = self.h.propose("transitional", DIGEST_A)
        self.assert_ok(result)
        self.assertEqual(self.h.main_head(), head_before)
        self.assertEqual(self.h.changed(), [])
        (dispatch,) = self.h.dispatches()
        self.assertEqual(dispatch["workflow"], "publish-trust-gcp.yml")
        self.assertEqual(dispatch["ref"], "main")
        self.assertEqual(dispatch["fields"]["only"], "custody")
        proposed = base64.b64decode(dispatch["fields"]["list_b64"])
        stmt = json.loads(base64.b64decode(dispatch["fields"]["statement_b64"]))
        self.assertEqual(json.loads(proposed)["image_digests"], [DIGEST_A])
        self.assert_written_now(json.loads(proposed)["issued_at"])
        self.assertEqual(stmt["schema"], "tr.custody-proposal/1")
        self.assertEqual(stmt["kind"], "transitional")
        self.assertEqual(stmt["incoming"], DIGEST_A)
        self.assertEqual(stmt["prior_sha256"], "none")
        self.assertEqual(stmt["list_sha256"], sha256(proposed))
        self.assertEqual(stmt["source_commit"], head_before)
        self.assertEqual(stmt["run_id"], "100001")
        self.assertEqual(self.h.outputs(), {"list_sha256": sha256(proposed)})

    def test_a_later_transitional_proposal_reads_mains_signed_list_not_the_checkout(self) -> None:
        self.h.publish_list(a_list([DIGEST_B], self.started - 7200))
        self.h.update_checkout()
        newer = a_list([DIGEST_C], self.started - 3600)
        self.h.publish_list(newer)
        result = self.h.propose("transitional", DIGEST_A)
        self.assert_ok(result)
        (dispatch,) = self.h.dispatches()
        proposed = json.loads(base64.b64decode(dispatch["fields"]["list_b64"]))
        stmt = json.loads(base64.b64decode(dispatch["fields"]["statement_b64"]))
        self.assertEqual(proposed["image_digests"], [DIGEST_A, DIGEST_C])
        self.assertEqual(stmt["prior_sha256"], sha256(newer))
        self.assertEqual(self.h.changed(), [])

    def test_the_trust_host_is_never_asked_for_the_previous_list(self) -> None:
        old = a_list([DIGEST_B, STRAY], self.started - 20 * DAY)
        for host in (PRIMARY, MIRROR_HOST):
            self.h.serve(old, a_bundle(old), host)
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        self.assert_ok(self.h.propose("transitional", DIGEST_A))
        proposed = json.loads(base64.b64decode(self.h.dispatches()[-1]["fields"]["list_b64"]))
        self.assertEqual(proposed["image_digests"], [DIGEST_A, DIGEST_B])
        self.assertEqual(self.h.urls(), ["https://api.github.com/"])

    def test_a_fetch_that_fails_is_never_a_first_list(self) -> None:
        self.h.git(self.h.work, "remote", "set-url", "origin", str(self.h.root / "no-such-repository.git"))
        result = self.h.propose("transitional", DIGEST_A)
        self.assertEqual(result.returncode, 1)
        self.assertIn("a fetch that failed never means there is no list yet", result.stderr)
        self.assertEqual(self.h.dispatches(), [])

    def test_an_unsigned_or_mismatched_list_on_main_is_refused(self) -> None:
        prior = a_list([DIGEST_B], self.started - 3600)
        cases = {
            "missing bundle": {LIST: prior, MIRROR: prior},
            "wrong signer": {LIST: prior, MIRROR: prior, LIST_BUNDLE: a_bundle(prior, plane="aws"),
                             MIRROR_BUNDLE: a_bundle(prior, plane="aws")},
            "legacy bundle": {LIST: prior, MIRROR: prior, LIST_BUNDLE: a_bundle(prior, legacy=True),
                              MIRROR_BUNDLE: a_bundle(prior, legacy=True)},
            "different mirror": {LIST: prior, MIRROR: a_list([DIGEST_C], self.started - 3600),
                                 LIST_BUNDLE: a_bundle(prior), MIRROR_BUNDLE: a_bundle(prior)},
            "different mirror bundle": {LIST: prior, MIRROR: prior, LIST_BUNDLE: a_bundle(prior),
                                        MIRROR_BUNDLE: a_bundle(prior, logged=self.started)},
            "invalid list": {LIST: b"{}\n", MIRROR: b"{}\n", LIST_BUNDLE: a_bundle(b"{}\n"),
                             MIRROR_BUNDLE: a_bundle(b"{}\n")},
            "companion without list": {MIRROR: prior},
        }
        for name, files in cases.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    h = Harness(Path(tmp).resolve())
                    h.push_to_main(files, name)
                    res = h.propose("transitional", DIGEST_A)
                    self.assertEqual(res.returncode, 1, name)
                    self.assertEqual(h.dispatches(), [])

    def test_a_wrong_clock_proposes_nothing(self) -> None:
        for offset in ("61", "-61", "unreachable", "no-date"):
            with self.subTest(offset=offset):
                res = self.h.propose("transitional", DIGEST_A, FAKE_OUTSIDE_CLOCK=offset)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(self.h.dispatches(), [])

    def test_final_proposes_incoming_alone_and_refuses_when_absent(self) -> None:
        # No list on main -> refused.
        self.assertEqual(self.h.propose("final", DIGEST_A).returncode, 1)
        # Main holds B -> final A refused.
        self.h.publish_list(a_list([DIGEST_B], self.started - 3600))
        self.assertEqual(self.h.propose("final", DIGEST_A).returncode, 1)
        # Main holds A+B -> final A succeeds.
        trans = a_list([DIGEST_A, DIGEST_B], self.started - 1800)
        self.h.publish_list(trans)
        self.assert_ok(self.h.propose("final", DIGEST_A))
        proposed = json.loads(base64.b64decode(self.h.dispatches()[-1]["fields"]["list_b64"]))
        stmt = json.loads(base64.b64decode(self.h.dispatches()[-1]["fields"]["statement_b64"]))
        self.assertEqual(proposed["image_digests"], [DIGEST_A])
        self.assertEqual(stmt["kind"], "final")
        self.assertEqual(stmt["incoming"], DIGEST_A)
        self.assertEqual(stmt["prior_sha256"], sha256(trans))

    def test_reissue_skips_cleanly_before_first_list_and_proposes_unchanged_after(self) -> None:
        skip = self.h.propose("reissue")
        self.assert_ok(skip)
        self.assertIn("::notice::", skip.stdout)
        self.assertEqual(self.h.dispatches(), [])
        self.assertEqual(self.h.outputs(), {})
        prior = a_list([DIGEST_A, DIGEST_B], self.started - 3600)
        self.h.publish_list(prior)
        self.assert_ok(self.h.propose("reissue"))
        proposed = json.loads(base64.b64decode(self.h.dispatches()[-1]["fields"]["list_b64"]))
        stmt = json.loads(base64.b64decode(self.h.dispatches()[-1]["fields"]["statement_b64"]))
        self.assertEqual(proposed["image_digests"], [DIGEST_A, DIGEST_B])
        self.assertEqual(stmt["kind"], "reissue")
        self.assertNotIn("incoming", stmt)

    def test_prune_proposes_subset_and_refuses_additions_empty_or_no_list(self) -> None:
        self.assertEqual(self.h.propose("prune", CUSTODY_PRUNE_KEEP=DIGEST_A).returncode, 1)
        self.h.publish_list(a_list([DIGEST_A, DIGEST_B, DIGEST_C], self.started - 3600))
        self.assertEqual(self.h.propose("prune", CUSTODY_PRUNE_KEEP="").returncode, 1)
        self.assertEqual(self.h.propose("prune", CUSTODY_PRUNE_KEEP=f"{DIGEST_A},{STRAY}").returncode, 1)
        self.assert_ok(self.h.propose("prune", CUSTODY_PRUNE_KEEP=f"{DIGEST_C} , {DIGEST_A}"))
        proposed = json.loads(base64.b64decode(self.h.dispatches()[-1]["fields"]["list_b64"]))
        self.assertEqual(proposed["image_digests"], [DIGEST_A, DIGEST_C])


class Promote(StepCase):
    def test_first_and_subsequent_proposals_promote_all_four_files_in_one_commit(self) -> None:
        # 1. First list (transitional --first)
        self.assert_ok(self.h.propose("transitional", DIGEST_A))
        head_before = self.h.main_head()
        self.assert_ok(self.h.promote())
        head_after = self.h.main_head()
        self.assertNotEqual(head_after, head_before)
        changed_files = sorted(self.h.git(self.h.origin, "diff-tree", "--no-commit-id", "--name-only", "-r", head_after).splitlines())
        self.assertEqual(changed_files, sorted([LIST, MIRROR, LIST_BUNDLE, MIRROR_BUNDLE]))
        first_doc = self.h.on_main(LIST)
        assert first_doc is not None
        self.assertEqual(self.h.on_main(MIRROR), first_doc)
        self.assertEqual(self.h.on_main(LIST_BUNDLE), self.h.on_main(MIRROR_BUNDLE))
        self.assertEqual(json.loads(first_doc)["image_digests"], [DIGEST_A])

        # 2. Transitional B, Final B, Reissue, Prune — each in a later second.
        time.sleep(1.1)
        self.h.update_checkout()
        self.assert_ok(self.h.propose("transitional", DIGEST_B))
        self.assert_ok(self.h.promote())
        self.assertEqual(json.loads(self.h.on_main(LIST) or b"{}")["image_digests"], [DIGEST_A, DIGEST_B])

        time.sleep(1.1)
        self.h.update_checkout()
        self.assert_ok(self.h.propose("prune", CUSTODY_PRUNE_KEEP=DIGEST_B))
        self.assert_ok(self.h.promote())
        self.assertEqual(json.loads(self.h.on_main(LIST) or b"{}")["image_digests"], [DIGEST_B])

        time.sleep(1.1)
        self.h.update_checkout()
        self.assert_ok(self.h.propose("reissue"))
        self.assert_ok(self.h.promote())
        self.assertEqual(json.loads(self.h.on_main(LIST) or b"{}")["image_digests"], [DIGEST_B])

        time.sleep(1.1)
        self.h.update_checkout()
        self.assert_ok(self.h.propose("final", DIGEST_B))
        self.assert_ok(self.h.promote())
        self.assertEqual(json.loads(self.h.on_main(LIST) or b"{}")["image_digests"], [DIGEST_B])

    def test_promote_refuses_non_main_ref_and_other_repository(self) -> None:
        self.assert_ok(self.h.propose("transitional", DIGEST_A))
        head = self.h.main_head()
        for env in ({"GITHUB_REF": "refs/heads/feature"}, {"GITHUB_REF": ""}, {"GITHUB_REPOSITORY": "Other/repo"}):
            with self.subTest(env=env):
                res = self.h.promote(**env)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(self.h.main_head(), head)

    def test_dispatch_inputs_survive_all_base64_chars_max_sizes_and_refuse_bad_inputs(self) -> None:
        # 1. Maximum sizes: 16 KiB list, 4 KiB statement, 64 KiB bundle survive verbatim.
        base_list = a_list([DIGEST_A], self.started)
        padded_list = base_list + b" " * (16384 - len(base_list))
        self.assertEqual(len(padded_list), 16384)
        base_stmt = a_statement("transitional", padded_list, prior=None, incoming=DIGEST_A,
                                source_commit=self.h.main_head(), created_at=self.started)
        padded_stmt = base_stmt + b" " * (4096 - len(base_stmt))
        self.assertEqual(len(padded_stmt), 4096)
        base_bundle = a_bundle(padded_stmt, identity=DEPLOY_IDENTITY, sha=self.h.main_head())
        padded_bundle = base_bundle + b" " * (65536 - len(base_bundle))
        self.assertEqual(len(padded_bundle), 65536)
        fields = {
            "list_b64": b64(padded_list),
            "statement_b64": b64(padded_stmt),
            "statement_bundle_b64": b64(padded_bundle),
        }
        self.assert_ok(self.h.promote(fields))
        self.assertEqual(self.h.on_main(LIST), padded_list)

        # 2. Bad base64 (line break, wrong alphabet, over limit, shell metacharacters) refused BEFORE cosign.
        marker = self.h.root / "shell-ran"
        bad_inputs = {
            "list line break": {**fields, "list_b64": fields["list_b64"][:20] + "\n" + fields["list_b64"][20:]},
            "statement line break": {**fields, "statement_b64": fields["statement_b64"] + "\r\n"},
            "bundle line break": {**fields, "statement_bundle_b64": fields["statement_bundle_b64"] + "\n"},
            "wrong alphabet": {**fields, "list_b64": fields["list_b64"].replace("+", "-") + "_"},
            "list over 16 KiB": {**fields, "list_b64": b64(padded_list + b" ")},
            "statement over 4 KiB": {**fields, "statement_b64": b64(padded_stmt + b" ")},
            "bundle over 64 KiB": {**fields, "statement_bundle_b64": b64(padded_bundle + b" ")},
            "shell command substitution text": {**fields, "list_b64": f"$(touch {marker})"},
            "empty input": {**fields, "statement_b64": ""},
        }
        for name, bad in bad_inputs.items():
            with self.subTest(case=name):
                (self.h.root / "cosign.jsonl").write_text("")
                res = self.h.promote(bad)
                self.assertEqual(res.returncode, 1, name)
                self.assertEqual(self.h.cosign_calls(), [], f"cosign was called for {name}")
                self.assertFalse(marker.exists(), f"shell command text ran for {name}")

    def test_f2_refuses_wrong_workflow_ref_repo_and_workflow_sha(self) -> None:
        prior = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(prior)
        head = self.h.main_head()
        doc = a_list([DIGEST_A, DIGEST_B], self.started)
        cases = {
            "wrong workflow (reissue signing transitional)": self.make_proposal(
                "transitional", doc, prior=prior, incoming=DIGEST_A, sign_identity=REISSUE_IDENTITY),
            "wrong workflow (signer signing transitional)": self.make_proposal(
                "transitional", doc, prior=prior, incoming=DIGEST_A, sign_identity=IDENTITY.format(plane="gcp")),
            "wrong workflow (deploy signing reissue)": self.make_proposal(
                "reissue", a_list([DIGEST_B], self.started), prior=prior, sign_identity=DEPLOY_IDENTITY),
            "wrong workflow (deploy signing prune)": self.make_proposal(
                "prune", a_list([DIGEST_B], self.started), prior=prior, sign_identity=DEPLOY_IDENTITY),
            "wrong ref in identity": self.make_proposal(
                "transitional", doc, prior=prior, incoming=DIGEST_A,
                sign_identity=DEPLOY_IDENTITY.replace("refs/heads/main", "refs/heads/other")),
            "wrong ref claim": self.make_proposal(
                "transitional", doc, prior=prior, incoming=DIGEST_A, sign_ref="refs/heads/other"),
            "wrong repo claim": self.make_proposal(
                "transitional", doc, prior=prior, incoming=DIGEST_A, sign_repo="Other/quill-cloud-proxy"),
            "wrong workflow sha claim": self.make_proposal(
                "transitional", doc, prior=prior, incoming=DIGEST_A, sign_sha="9" * 40),
        }
        for name, fields in cases.items():
            with self.subTest(case=name):
                res = self.h.promote(fields)
                self.assertEqual(res.returncode, 1, name)
                self.assertEqual(self.h.main_head(), head)

    def test_f2_refuses_statement_for_other_list_bytes_and_non_main_source_commit(self) -> None:
        prior = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(prior)
        head = self.h.main_head()
        doc = a_list([DIGEST_A, DIGEST_B], self.started)
        # Statement signed for `doc`, but list_b64 carries other bytes.
        mismatch = self.make_proposal("transitional", doc, prior=prior, incoming=DIGEST_A)
        mismatch["list_b64"] = b64(a_list([DIGEST_A, DIGEST_B, STRAY], self.started))
        res = self.h.promote(mismatch)
        self.assertEqual(res.returncode, 1)
        self.assertIn("does not match statement", res.stderr)
        self.assertEqual(self.h.main_head(), head)

        # source_commit on a separate branch, not an ancestor of main.
        self.h.git(self.h.other, "checkout", "--quiet", "-b", "side-branch")
        (self.h.other / "side.txt").write_text("off-main\n")
        self.h.git(self.h.other, "add", "side.txt")
        side_commit = self.h.commit(self.h.other, "side commit")
        self.h.git(self.h.other, "push", "--quiet", "origin", "side-branch")
        self.h.git(self.h.other, "checkout", "--quiet", "main")
        off_main = self.make_proposal("transitional", doc, prior=prior, incoming=DIGEST_A, source_commit=side_commit)
        res = self.h.promote(off_main)
        self.assertEqual(res.returncode, 1)
        self.assertIn("not an ancestor of origin/main", res.stderr)
        self.assertEqual(self.h.main_head(), head)

    def test_f2_refuses_each_kind_breaking_its_rule_and_hand_written_stray_digest(self) -> None:
        prior = a_list([DIGEST_A, DIGEST_B], self.started - 3600)
        self.h.publish_list(prior)
        head = self.h.main_head()
        cases = {
            "hand-written stray digest in transitional": self.make_proposal(
                "transitional", a_list([DIGEST_A, DIGEST_B, DIGEST_C, STRAY], self.started),
                prior=prior, incoming=DIGEST_C),
            "transitional drops prior digest": self.make_proposal(
                "transitional", a_list([DIGEST_C], self.started), prior=prior, incoming=DIGEST_C),
            "final keeps extra digest": self.make_proposal(
                "final", a_list([DIGEST_A, DIGEST_B], self.started), prior=prior, incoming=DIGEST_A),
            "final incoming not in prior": self.make_proposal(
                "final", a_list([DIGEST_C], self.started), prior=prior, incoming=DIGEST_C),
            "reissue statement for list with one more digest": self.make_proposal(
                "reissue", a_list([DIGEST_A, DIGEST_B, STRAY], self.started), prior=prior),
            "reissue removes digest": self.make_proposal(
                "reissue", a_list([DIGEST_A], self.started), prior=prior),
            "prune adds unlisted digest": self.make_proposal(
                "prune", a_list([DIGEST_A, STRAY], self.started), prior=prior),
            "issue time not later than prior": self.make_proposal(
                "reissue", a_list([DIGEST_A, DIGEST_B], self.started - 3600), prior=prior),
            "validity 15 days instead of 14": self.make_proposal(
                "reissue", a_list([DIGEST_A, DIGEST_B], self.started, lifetime=15 * DAY), prior=prior),
        }
        for name, fields in cases.items():
            with self.subTest(case=name):
                res = self.h.promote(fields)
                self.assertEqual(res.returncode, 1, name)
                self.assertEqual(self.h.main_head(), head)

    def test_f2_refuses_stale_or_future_created_at_and_bad_list_times(self) -> None:
        prior = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(prior)
        head = self.h.main_head()
        cases = {
            "stale created_at (>1h old)": self.make_proposal(
                "reissue", a_list([DIGEST_B], self.started), prior=prior, created_at=self.started - 3605),
            "future created_at (>now)": self.make_proposal(
                "reissue", a_list([DIGEST_B], self.started), prior=prior, created_at=self.started + 60),
            "expired proposed list": self.make_proposal(
                "reissue", a_list([DIGEST_B], self.started - 14 * DAY - 10),
                prior=a_list([DIGEST_B], self.started - 14 * DAY - 20)),
            "list issued >300s ahead": self.make_proposal(
                "reissue", a_list([DIGEST_B], int(time.time()) + 360), prior=prior),
        }
        for name, fields in cases.items():
            with self.subTest(case=name):
                if name == "expired proposed list":
                    with tempfile.TemporaryDirectory() as tmp:
                        h = Harness(Path(tmp).resolve())
                        old_prior = a_list([DIGEST_B], self.started - 14 * DAY - 20)
                        h.publish_list(old_prior)
                        exp_doc = a_list([DIGEST_B], self.started - 14 * DAY - 10)
                        stmt = a_statement("reissue", exp_doc, prior=old_prior, source_commit=h.main_head(),
                                           created_at=self.started)
                        f = {"list_b64": b64(exp_doc), "statement_b64": b64(stmt),
                             "statement_bundle_b64": b64(a_bundle(stmt, identity=REISSUE_IDENTITY, sha=h.main_head()))}
                        res = h.promote(f)
                        self.assertEqual(res.returncode, 1, name)
                else:
                    res = self.h.promote(fields)
                    self.assertEqual(res.returncode, 1, name)
                    self.assertEqual(self.h.main_head(), head)

    def test_out_of_date_proposal_prints_notice_exits_zero_and_changes_nothing(self) -> None:
        prior = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(prior)
        self.h.update_checkout()
        # Two proposals computed from the same accepted list.
        self.assert_ok(self.h.propose("transitional", DIGEST_A))
        first_fields = self.h.dispatches()[-1]["fields"]
        self.assert_ok(self.h.propose("transitional", DIGEST_C))
        second_fields = self.h.dispatches()[-1]["fields"]
        # First promotes.
        self.assert_ok(self.h.promote(first_fields))
        head_after_first = self.h.main_head()
        list_after_first = self.h.on_main(LIST)
        # Second is out of date: notice, exit 0, nothing changes.
        second = self.h.promote(second_fields)
        self.assert_ok(second)
        self.assertIn("::notice::", second.stdout)
        self.assertIn("out of date", second.stdout)
        self.assertEqual(self.h.main_head(), head_after_first)
        self.assertEqual(self.h.on_main(LIST), list_after_first)

    def test_f4_bad_log_time_and_oversize_bundle_are_never_committed(self) -> None:
        self.assert_ok(self.h.propose("transitional", DIGEST_A))
        head_before = self.h.main_head()
        cases = {
            "issue time >300s ahead of log time": {"FAKE_COSIGN_LOG_OFFSET": "-400"},
            "bundle over 64 KiB": {"FAKE_COSIGN_OVERSIZE_BUNDLE": "1"},
            "wrong bundle mediaType": {"FAKE_COSIGN_MEDIA_TYPE": "application/vnd.dev.sigstore.bundle+json;version=0.1"},
        }
        for name, env in cases.items():
            with self.subTest(case=name):
                res = self.h.promote(**env)
                self.assertEqual(res.returncode, 1, name)
                self.assertEqual(self.h.main_head(), head_before)
                self.assertIsNone(self.h.on_main(LIST))

    def test_push_retry_on_unrelated_move_succeeds_and_on_list_change_ends_out_of_date(self) -> None:
        prior = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(prior)
        self.h.update_checkout()
        self.assert_ok(self.h.propose("transitional", DIGEST_A))
        fields = self.h.dispatches()[-1]["fields"]

        # 1. First push rejected because main moved for an unrelated file -> retry succeeds.
        once = self.h.root / "moved-once"
        pre_receive = self.h.origin / "hooks" / "pre-receive"
        pre_receive.write_text(
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            f"if [ ! -f '{once}' ]; then\n"
            f"  touch '{once}'\n"
            "  unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_QUARANTINE_PATH\n"
            f"  git -C '{self.h.other}' pull --quiet --ff-only origin main\n"
            f"  printf 'note\\n' > '{self.h.other}/unrelated.txt'\n"
            f"  git -C '{self.h.other}' add unrelated.txt\n"
            f"  git -C '{self.h.other}' -c user.name=Other -c user.email=o@e.invalid commit --quiet -m unrelated\n"
            f"  git -C '{self.h.other}' push --quiet origin main\n"
            "  exit 1\n"
            "fi\n"
        )
        pre_receive.chmod(0o755)
        res = self.h.promote(fields)
        self.assert_ok(res)
        self.assertIn("the push was refused (attempt 1)", res.stdout)
        self.assertEqual(json.loads(self.h.on_main(LIST) or b"{}")["image_digests"], [DIGEST_A, DIGEST_B])
        self.assertEqual(self.h.on_main("unrelated.txt"), b"note\n")
        pre_receive.unlink()

        # 2. Push rejected because another custody list landed -> retry ends out of date (exit 0).
        time.sleep(1.1)
        self.h.update_checkout()
        self.assert_ok(self.h.propose("reissue"))
        reissue_fields = self.h.dispatches()[-1]["fields"]
        competing = a_list([DIGEST_A], self.started + 2)
        competing_bundle = a_bundle(competing)
        comp_list_src = self.h.root / "competing.json"
        comp_bundle_src = self.h.root / "competing.bundle"
        comp_list_src.write_bytes(competing)
        comp_bundle_src.write_bytes(competing_bundle)
        moved_list = self.h.root / "moved-list"
        pre_receive.write_text(
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            f"if [ ! -f '{moved_list}' ]; then\n"
            f"  touch '{moved_list}'\n"
            "  unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_QUARANTINE_PATH\n"
            f"  git -C '{self.h.other}' pull --quiet --ff-only origin main\n"
            f"  cp '{comp_list_src}' '{self.h.other}/{LIST}'\n"
            f"  cp '{comp_list_src}' '{self.h.other}/{MIRROR}'\n"
            f"  cp '{comp_bundle_src}' '{self.h.other}/{LIST_BUNDLE}'\n"
            f"  cp '{comp_bundle_src}' '{self.h.other}/{MIRROR_BUNDLE}'\n"
            f"  git -C '{self.h.other}' add '{LIST}' '{MIRROR}' '{LIST_BUNDLE}' '{MIRROR_BUNDLE}'\n"
            f"  git -C '{self.h.other}' -c user.name=Other -c user.email=o@e.invalid commit --quiet -m competing\n"
            f"  git -C '{self.h.other}' push --quiet origin main\n"
            "  exit 1\n"
            "fi\n"
        )
        pre_receive.chmod(0o755)
        res2 = self.h.promote(reissue_fields)
        self.assert_ok(res2)
        self.assertIn("out of date", res2.stdout)
        self.assertEqual(self.h.on_main(LIST), competing)
        pre_receive.unlink()

        # 3. Push always refused -> fails after 3 attempts, main unchanged.
        head_before = self.h.main_head()
        time.sleep(1.1)
        self.h.update_checkout()
        self.assert_ok(self.h.propose("reissue"))
        always_fail = self.h.dispatches()[-1]["fields"]
        pre_receive.write_text("#!/usr/bin/env bash\nexit 1\n")
        pre_receive.chmod(0o755)
        res3 = self.h.promote(always_fail)
        self.assertEqual(res3.returncode, 1)
        self.assertIn("after 3 attempts", res3.stderr)
        self.assertEqual(self.h.main_head(), head_before)

    def test_checkout_git_extraheader_is_propagated_to_fresh_clone_with_mode_0600(self) -> None:
        self.h.git(self.h.work, "config", "--local", "http.https://github.com/.extraheader",
                   "AUTHORIZATION: basic dGVzdDp0b2tlbg==")
        target = self.h.root / "clone-auth-check"
        target.mkdir()
        self.h.git(target, "init", "--quiet")
        lib = self.h.root / "lib.sh"
        body = (self.h.work / SCRIPT).read_text().split("\ncommand=", 1)[0]
        lib.write_text(body + "\n")
        res = subprocess.run(
            ["bash", "-c", f'source "{lib}"; copy_checkout_git_auth "{target}"'],
            cwd=self.h.work, env=self.h.env, capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        cfg = target / ".git" / "config"
        self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)
        got = self.h.git(target, "config", "--local", "http.https://github.com/.extraheader")
        self.assertEqual(got, "AUTHORIZATION: basic dGVzdDp0b2tlbg==")

    def test_each_of_the_ten_promotion_steps_fails_cleanly_leaving_main_untouched(self) -> None:
        prior = a_list([DIGEST_B], self.started - 3600)
        self.h.publish_list(prior)
        self.h.update_checkout()
        head = self.h.main_head()
        valid = self.make_proposal("transitional", a_list([DIGEST_A, DIGEST_B], self.started),
                                   prior=prior, incoming=DIGEST_A)
        # Step 1: bad base64
        self.assertEqual(self.h.promote({**valid, "list_b64": "not base64!"}).returncode, 1)
        self.assertEqual(self.h.main_head(), head)
        # Step 2: invalid statement JSON
        self.assertEqual(self.h.promote({**valid, "statement_b64": b64(b"{}\n")}).returncode, 1)
        self.assertEqual(self.h.main_head(), head)
        # Step 3: statement signature fails verification
        self.assertEqual(self.h.promote(valid, FAKE_COSIGN_FAIL_VERIFY="1").returncode, 1)
        self.assertEqual(self.h.main_head(), head)
        # Step 4: list_sha256 mismatch
        self.assertEqual(self.h.promote({**valid, "list_b64": b64(a_list([DIGEST_C], self.started))}).returncode, 1)
        self.assertEqual(self.h.main_head(), head)
        # Step 5: source_commit not an ancestor of main
        off = self.make_proposal("transitional", a_list([DIGEST_A, DIGEST_B], self.started),
                                 prior=prior, incoming=DIGEST_A, source_commit="0" * 40)
        self.assertEqual(self.h.promote(off).returncode, 1)
        self.assertEqual(self.h.main_head(), head)
        # Step 6: out of date -> exit 0, notice, main untouched
        stale_prior = a_list([DIGEST_C], self.started - 7200)
        ood = self.make_proposal("transitional", a_list([DIGEST_A, DIGEST_C], self.started),
                                 prior=stale_prior, incoming=DIGEST_A)
        res6 = self.h.promote(ood)
        self.assertEqual(res6.returncode, 0)
        self.assertIn("out of date", res6.stdout)
        self.assertEqual(self.h.main_head(), head)
        # Step 7: check-proposal fails (stray digest)
        bad_rule = self.make_proposal("transitional", a_list([DIGEST_A, DIGEST_B, STRAY], self.started),
                                      prior=prior, incoming=DIGEST_A)
        self.assertEqual(self.h.promote(bad_rule).returncode, 1)
        self.assertEqual(self.h.main_head(), head)
        # Step 8: outside clock unreachable
        self.assertEqual(self.h.promote(valid, FAKE_OUTSIDE_CLOCK="unreachable").returncode, 1)
        self.assertEqual(self.h.main_head(), head)
        # Step 9: cosign sign-blob fails
        self.assertNotEqual(self.h.promote(valid, FAKE_COSIGN_FAIL_SIGN="1").returncode, 0)
        self.assertEqual(self.h.main_head(), head)
        # Step 10: push refused
        pre_receive = self.h.origin / "hooks" / "pre-receive"
        pre_receive.write_text("#!/usr/bin/env bash\nexit 1\n")
        pre_receive.chmod(0o755)
        self.assertEqual(self.h.promote(valid).returncode, 1)
        self.assertEqual(self.h.main_head(), head)
        pre_receive.unlink()


class WaitPublished(StepCase):
    def test_a_signed_public_list_with_a_plausible_issue_time_is_published(self) -> None:
        document = a_list([DIGEST_A], self.started)
        self.h.serve(document, a_bundle(document, logged=self.started - 300))
        result = self.h.run("wait-published", sha256(document))
        self.assert_ok(result)
        self.assertEqual(self.h.outputs(), {"published_sha256": sha256(document)})

    def test_what_the_trust_page_serves_must_be_these_bytes_signed_by_the_gcp_signer(self) -> None:
        document = a_list([DIGEST_A], self.started)
        other = a_list([DIGEST_B], self.started)
        for name, served in (
            ("nothing served", (None, None)),
            ("another list", (other, a_bundle(other))),
            ("signed by another plane", (document, a_bundle(document, plane="aws"))),
            ("legacy bundle", (document, a_bundle(document, legacy=True))),
        ):
            with self.subTest(case=name):
                self.h.serve(*served)
                self.assertEqual(self.h.run("wait-published", sha256(document)).returncode, 1)
                self.assertEqual(self.h.outputs(), {})

    def test_an_issue_time_ahead_of_the_log_time_is_not_published(self) -> None:
        document = a_list([DIGEST_A], self.started)
        self.h.serve(document, a_bundle(document, logged=self.started - 301))
        result = self.h.run("wait-published", sha256(document))
        self.assertEqual(result.returncode, 1)
        self.assertIn("the clock that issued it is wrong", result.stderr)
        self.assertEqual(self.h.outputs(), {})

    def test_the_wait_takes_its_budget_from_the_caller_and_converges_on_later_attempt(self) -> None:
        document = a_list([DIGEST_A], self.started)
        bundle = a_bundle(document)
        doc_src = self.h.root / "later.json"
        bnd_src = self.h.root / "later.bundle"
        doc_src.write_bytes(document)
        bnd_src.write_bytes(bundle)
        target_dir = self.h.served / PRIMARY / "gcp"
        hook = self.h.hook("serve-later", (
            f"mkdir -p '{target_dir}'\n"
            f"cp '{doc_src}' '{target_dir}/custody-accepted.json'\n"
            f"cp '{bnd_src}' '{target_dir}/custody-accepted.json.bundle'\n"
        ))
        result = self.h.run(
            "wait-published", sha256(document),
            CUSTODY_PUBLISHED_WAIT_ATTEMPTS="3",
            CUSTODY_PUBLISHED_WAIT_SLEEP_SECONDS="7",
            FAKE_SLEEP_HOOK=hook,
        )
        self.assert_ok(result)
        self.assertEqual(self.h.sleeps(), ["7"])


class Freshness(StepCase):
    def test_no_list_on_hosts_and_none_on_main_is_a_clean_skip(self) -> None:
        result = self.h.run("freshness")
        self.assert_ok(result)
        self.assertIn("::notice::custody list: no trust host serves a custody list and origin/main holds none", result.stdout)
        self.assertEqual(self.h.sleeps(), [])

    def test_f5_main_has_list_and_both_hosts_404_fails_after_four_looks(self) -> None:
        self.h.publish_list(a_list([DIGEST_A], self.started - 3600))
        result = self.h.run("freshness", CUSTODY_FRESHNESS_LOOKS="4", CUSTODY_FRESHNESS_SLEEP_SECONDS="600")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.h.sleeps(), ["600", "600", "600"])
        self.assertIn("::error::custody list: origin/main holds", result.stdout)

    def test_f5_main_has_companion_file_and_both_hosts_404_fails(self) -> None:
        doc = a_list([DIGEST_A], self.started - 3600)
        for path in (MIRROR, LIST_BUNDLE, MIRROR_BUNDLE):
            with self.subTest(companion=path):
                with tempfile.TemporaryDirectory() as tmp:
                    h = Harness(Path(tmp).resolve())
                    h.push_to_main({path: a_bundle(doc) if path.endswith(".bundle") else doc}, "companion")
                    res = h.run("freshness")
                    self.assertEqual(res.returncode, 1)
                    self.assertIn(f"origin/main holds {path}", res.stdout)

    def test_f5_unreadable_repository_and_both_hosts_404_fails(self) -> None:
        self.h.git(self.h.work, "remote", "set-url", "origin", str(self.h.root / "missing-origin.git"))
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("origin/main could not be read", result.stdout)

    def test_a_young_signed_list_passes(self) -> None:
        document = a_list([DIGEST_A], self.started - 2 * DAY)
        self.h.serve(document, a_bundle(document), PRIMARY)
        self.h.serve(document, a_bundle(document), MIRROR_HOST)
        result = self.h.run("freshness")
        self.assert_ok(result)
        self.assertIn("digests=1", result.stdout)

    def test_the_newest_list_across_the_hosts_is_the_one_judged(self) -> None:
        stale = a_list([DIGEST_A], self.started - 4 * DAY)
        fresh = a_list([DIGEST_A], self.started - 1 * DAY)
        self.h.serve(stale, a_bundle(stale), PRIMARY)
        self.h.serve(fresh, a_bundle(fresh), MIRROR_HOST)
        self.assert_ok(self.h.run("freshness"))
        self.h.serve(stale, a_bundle(stale), MIRROR_HOST)
        res = self.h.run("freshness")
        self.assertEqual(res.returncode, 1)
        self.assertIn("more than three days", res.stdout)

    def test_a_list_with_more_than_sixteen_digests_fails_and_names_the_prune_workflow(self) -> None:
        seventeen = a_list(["sha256:" + f"{index:064x}" for index in range(17)], self.started)
        self.h.serve(seventeen, a_bundle(seventeen), PRIMARY)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("prune-custody-list.yml", result.stdout)

    def test_a_list_that_does_not_verify_does_not_count(self) -> None:
        fresh = a_list([DIGEST_A], self.started)
        self.h.serve(fresh, a_bundle(fresh, plane="aws"), PRIMARY)
        self.h.serve(fresh, a_bundle(fresh, legacy=True), MIRROR_HOST)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no trust host serves a custody list that verifies", result.stdout)

    def test_a_list_without_its_bundle_or_an_error_answer_does_not_count(self) -> None:
        fresh = a_list([DIGEST_A], self.started)
        self.h.serve(fresh, None, PRIMARY)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("HTTP 200/404", result.stdout)

    def test_an_invalid_document_with_a_good_signature_does_not_count(self) -> None:
        bad = b'{"schema": "tr.custody-accepted/1"}\n'
        self.h.serve(bad, a_bundle(bad, logged=self.started), PRIMARY)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("not a valid custody list", result.stdout)

    def test_a_signed_list_a_gateway_would_refuse_does_not_count(self) -> None:
        fresh = a_list([DIGEST_A], self.started)
        self.h.serve(fresh, a_bundle(fresh, logged=self.started - 301), PRIMARY)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("a gateway would refuse", result.stdout)

    def test_a_young_list_that_has_expired_fails(self) -> None:
        expired = a_list([DIGEST_A], self.started - 3600, lifetime=60)
        self.h.serve(expired, a_bundle(expired), PRIMARY)
        result = self.h.run("freshness")
        self.assertEqual(result.returncode, 1)
        self.assertIn("expired", result.stdout)

    def test_a_failure_that_is_over_by_the_next_look_is_a_pass_with_one_warning(self) -> None:
        fresh = a_list([DIGEST_A], self.started)
        bundle = a_bundle(fresh)
        doc_src = self.h.root / "fresh.json"
        bnd_src = self.h.root / "fresh.bundle"
        doc_src.write_bytes(fresh)
        bnd_src.write_bytes(bundle)
        target = self.h.served / PRIMARY / "gcp"
        self.h.publish_list(fresh)
        hook = self.h.hook("serve-fresh", (
            f"mkdir -p '{target}'\n"
            f"cp '{doc_src}' '{target}/custody-accepted.json'\n"
            f"cp '{bnd_src}' '{target}/custody-accepted.json.bundle'\n"
        ))
        result = self.h.run("freshness", CUSTODY_FRESHNESS_LOOKS="4", CUSTODY_FRESHNESS_SLEEP_SECONDS="600",
                            FAKE_SLEEP_HOOK=hook)
        self.assert_ok(result)
        self.assertEqual(self.h.sleeps(), ["600"])
        self.assertIn("::warning::custody list: the check passed only on look 2", result.stdout)
        self.assertNotIn("::error::", result.stdout)

    def test_the_number_of_looks_is_one_to_nine(self) -> None:
        for bad in ("0", "10", "-1", "abc"):
            with self.subTest(looks=bad):
                self.assertEqual(self.h.run("freshness", CUSTODY_FRESHNESS_LOOKS=bad).returncode, 1)


class WaitScriptForTheCustodyList(StepCase):
    def test_the_custody_list_is_fetched_compared_and_verified_at_its_own_path(self) -> None:
        document = a_list([DIGEST_A], self.started)
        expected = self.h.root / "expected.json"
        expected.write_bytes(document)
        verified = self.h.root / "verified"
        self.h.serve(document, a_bundle(document), PRIMARY)
        result = subprocess.run(
            ["bash", "tools/wait-stage-d-policy.sh", str(expected), "custody", str(verified)],
            cwd=self.h.work,
            env={**self.h.env, "TR_STAGE_D_POLICY_VERIFY_ATTEMPTS": "1",
                 "TR_STAGE_D_POLICY_VERIFY_SLEEP_SECONDS": "0"},
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((verified / "custody-accepted.json").read_bytes(), document)
        self.assertTrue((verified / "custody-accepted.json.bundle").is_file())

    def test_other_bytes_or_an_invalid_expected_list_fail(self) -> None:
        document = a_list([DIGEST_A], self.started)
        other = a_list([DIGEST_B], self.started)
        expected = self.h.root / "expected.json"
        expected.write_bytes(document)
        self.h.serve(other, a_bundle(other), PRIMARY)
        res = subprocess.run(
            ["bash", "tools/wait-stage-d-policy.sh", str(expected), "custody"],
            cwd=self.h.work,
            env={**self.h.env, "TR_STAGE_D_POLICY_VERIFY_ATTEMPTS": "1",
                 "TR_STAGE_D_POLICY_VERIFY_SLEEP_SECONDS": "0"},
            capture_output=True, text=True,
        )
        self.assertNotEqual(res.returncode, 0)

    def test_an_unknown_document_is_a_usage_error(self) -> None:
        expected = self.h.root / "expected.json"
        expected.write_bytes(a_list([DIGEST_A], self.started))
        res = subprocess.run(
            ["bash", "tools/wait-stage-d-policy.sh", str(expected), "other"],
            cwd=self.h.work, env=self.h.env, capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
