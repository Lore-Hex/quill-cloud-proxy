#!/usr/bin/env python3
"""End-to-end offline tests for tools/custody-list-step.sh.

Uses real local bare Git repositories and doubles on PATH for gh, cosign, curl
and mv. Never touches the network and never reads Git metadata of the enclosing
repository. Every test that runs issue, stage, confirm or health verifies that
refs/heads/main of the test repository is unchanged before and after.

Run: python3 tools/test_custody_list_step.py
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import zipfile


TOOLS_DIR = Path(__file__).resolve().parent
STEP_SCRIPT = TOOLS_DIR / "custody-list-step.sh"
TOOL_SCRIPT = TOOLS_DIR / "write-custody-list.py"
STAGE_D_SCRIPT = TOOLS_DIR / "write-stage-d-policy.py"

SPEC = importlib.util.spec_from_file_location("write_custody_list", TOOL_SCRIPT)
assert SPEC is not None and SPEC.loader is not None
cl = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cl)

D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64
D3 = "sha256:" + "3" * 64

# Throwaway self-signed test certificate so real `openssl x509 -inform DER -noout` succeeds.
CERTIFICATE_PEM = b"""-----BEGIN CERTIFICATE-----
MIIBozCCAUmgAwIBAgIUeaC2wIdrZLC1as9lQoRi1gixThYwCgYIKoZIzj0EAwIw
JjEkMCIGA1UEAwwbY2hlY2stdHJ1c3Qtc2lnbmF0dXJlcyB0ZXN0MCAXDTI2MDky
NzExMjUxMVoYDzIxMjYwOTAzMTEyNTExWjAmMSQwIgYDVQQDDBtjaGVjay10cnVz
dC1zaWduYXR1cmVzIHRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT4qWXg
VybmAlFzzPg2fEt+/R8L+Z4KOr7I7SmAGrB08K8GDzM9K5oLLWtGzRFfTx1ZwyIe
PUguoLA5UN8fyZ32o1MwUTAdBgNVHQ4EFgQUQHbn1kAAIO+HK0P/61YnET6qLQww
HwYDVR0jBBgwFoAUQHbn1kAAIO+HK0P/61YnET6qLQwwDwYDVR0TAQH/BAUwAwEB
/zAKBggqhkjOPQQDAgNIADBFAiA/wn+FfBskIgkGF+aP/0ltO0NK+93ZOczXOcmv
yKYEBgIhANdT2V/lJuuVRe3qR1WPqbqZCX9r0vSLI2nqQm9++i6j
-----END CERTIFICATE-----
"""
CERTIFICATE_DER_B64 = "".join(CERTIFICATE_PEM.decode("ascii").splitlines()[1:-1])

FAKE_COSIGN = textwrap.dedent(
    f"""\
    #!{sys.executable}
    import base64, hashlib, json, os, subprocess, sys, time
    args = sys.argv[1:]
    log_path = os.environ.get("COSIGN_LOG")
    if log_path:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(args) + "\\n")
    if os.environ.get("COSIGN_HANG") == "1":
        time.sleep(60)
        sys.exit(1)
    cmd = args[0] if args else ""
    if cmd == "sign-blob":
        if os.environ.get("COSIGN_SIGN_FAIL") == "1":
            print("fake cosign: sign-blob failed", file=sys.stderr)
            sys.exit(1)
        hook = os.environ.get("COSIGN_SIGN_HOOK")
        if hook:
            subprocess.run([sys.executable, hook], check=True)
        bundle_path = args[args.index("--bundle") + 1]
        target_path = args[-1]
        raw = open(target_path, "rb").read()
        now = int(time.time())
        if os.environ.get("COSIGN_BAD_LOG_TIME") == "1":
            log_time = now - 600
        else:
            log_time = now
        if os.environ.get("COSIGN_BAD_BUNDLE_FORM") == "1":
            bundle = {{
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {{
                    "publicKey": {{"hint": "bare"}},
                    "tlogEntries": [{{"integratedTime": str(log_time)}}],
                }},
                "messageSignature": {{"signature": "c2ln"}},
                "fake_sha256": hashlib.sha256(raw).hexdigest(),
                "fake_identity": {cl.SIGNER_IDENTITY!r},
                "fake_issuer": {cl.OIDC_ISSUER!r},
            }}
        else:
            bundle = {{
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {{
                    "certificate": {{"rawBytes": {CERTIFICATE_DER_B64!r}}},
                    "tlogEntries": [{{"integratedTime": str(log_time)}}],
                }},
                "messageSignature": {{"signature": "c2ln"}},
                "fake_sha256": hashlib.sha256(raw).hexdigest(),
                "fake_identity": {cl.SIGNER_IDENTITY!r},
                "fake_issuer": {cl.OIDC_ISSUER!r},
            }}
        with open(bundle_path, "w", encoding="utf-8") as fh:
            json.dump(bundle, fh)
            fh.write("\\n")
        sys.exit(0)
    if cmd == "verify-blob":
        if os.environ.get("COSIGN_VERIFY_FAIL") == "1":
            print("fake cosign: verify-blob failed", file=sys.stderr)
            sys.exit(1)
        def val(flag):
            return args[args.index(flag) + 1]
        bundle = json.load(open(val("--bundle"), encoding="utf-8"))
        raw = open(args[-1], "rb").read()
        ok = (
            "--new-bundle-format" in args
            and bundle.get("fake_sha256") == hashlib.sha256(raw).hexdigest()
            and bundle.get("fake_identity") == val("--certificate-identity")
            and bundle.get("fake_issuer") == val("--certificate-oidc-issuer")
        )
        if not ok:
            print("fake cosign: bundle verification mismatch", file=sys.stderr)
        sys.exit(0 if ok else 1)
    print(f"fake cosign: unexpected command {{args!r}}", file=sys.stderr)
    sys.exit(2)
    """
)

FAKE_CURL = textwrap.dedent(
    f"""\
    #!/bin/sh
    if [ -n "${{CURL_LOG:-}}" ]; then
      sep=""
      line="["
      for arg in "$@"; do
        line="${{line}}${{sep}}\\"${{arg}}\\""
        sep=","
      done
      printf '%s]\\n' "${{line}}" >> "${{CURL_LOG}}"
    fi
    if [ "${{CURL_HANG:-0}}" = "1" ]; then
      exec {sys.executable} -c 'import sys, time; time.sleep(60); sys.exit(1)'
    fi
    out_path=""
    is_head=0
    url=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -o) out_path="$2"; shift 2 ;;
        --connect-timeout|--max-time|--max-filesize|-w) shift 2 ;;
        --head|-I) is_head=1; shift ;;
        http://*|https://*) url="$1"; shift ;;
        *) shift ;;
      esac
    done
    if [ -z "${{url}}" ]; then
      exit 2
    fi
    no_scheme="${{url#*://}}"
    no_query="${{no_scheme%%\\?*}}"
    host="${{no_query%%/*}}"
    rel="${{no_query#*/}}"
    if [ "${{host}}" = "api.github.com" ] && [ "${{is_head}}" -eq 1 ]; then
      exec {sys.executable} - "${{out_path}}" <<'PY'
    import os, pathlib, sys, time
    from datetime import datetime, timezone
    if os.environ.get("CLOCK_FAIL") == "1":
        sys.exit(22)
    skew = int(os.environ.get("CLOCK_SKEW_SECONDS", "0"))
    ts = int(time.time()) - skew
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    date_hdr = dt.strftime("%a, %d %b %Y %H:%M:%S GMT")
    body = f"HTTP/2 200\\r\\nDate: {{date_hdr}}\\r\\n\\r\\n".encode("iso-8859-1")
    out_path = sys.argv[1]
    if out_path:
        pathlib.Path(out_path).write_bytes(body)
    else:
        sys.stdout.buffer.write(body)
    PY
    fi
    target="${{SERVED_DIR}}/${{host}}/${{rel}}"
    if [ ! -f "${{target}}" ]; then
      printf '404: %s\\n' "${{url}}" >&2
      exit 22
    fi
    if [ -n "${{out_path}}" ]; then
      cp "${{target}}" "${{out_path}}"
    else
      cat "${{target}}"
    fi
    """
)

FAKE_GH = textwrap.dedent(
    f"""\
    #!{sys.executable}
    import json, os, pathlib, subprocess, sys
    args = sys.argv[1:]
    log_path = os.environ.get("GH_LOG")
    if log_path:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(args) + "\\n")
    if not args:
        sys.exit(2)
    if args[0] == "api":
        endpoint = args[1]
        fail_file = os.environ.get("GH_API_FAIL_COUNT_FILE")
        if fail_file and pathlib.Path(fail_file).is_file():
            remaining = int(pathlib.Path(fail_file).read_text().strip() or "0")
            if remaining > 0:
                pathlib.Path(fail_file).write_text(str(remaining - 1))
                print("fake gh api: transient error", file=sys.stderr)
                sys.exit(1)
        api_dir = pathlib.Path(os.environ["GH_API_DIR"])
        mapping = json.loads((api_dir / "routes.json").read_text(encoding="utf-8"))
        if endpoint not in mapping:
            print(f"fake gh api: 404 {{endpoint}}", file=sys.stderr)
            sys.exit(1)
        entry = mapping[endpoint]
        if isinstance(entry, dict) and "file" in entry:
            sys.stdout.buffer.write((api_dir / entry["file"]).read_bytes())
        else:
            sys.stdout.write(json.dumps(entry))
        sys.exit(0)
    if args[:2] == ["workflow", "run"]:
        hook = os.environ.get("GH_DISPATCH_HOOK")
        if hook:
            subprocess.run([sys.executable, hook], check=True)
        sys.exit(0)
    if args[:2] == ["issue", "list"]:
        issues_file = os.environ.get("GH_ISSUES_FILE")
        if issues_file and pathlib.Path(issues_file).is_file():
            sys.stdout.write(pathlib.Path(issues_file).read_text(encoding="utf-8"))
        else:
            sys.stdout.write("[]")
        sys.exit(0)
    if args[:2] in (["issue", "comment"], ["issue", "create"]):
        record_file = os.environ.get("GH_ISSUE_ACTION_LOG")
        body_path = args[args.index("--body-file") + 1]
        body_text = pathlib.Path(body_path).read_text(encoding="utf-8")
        if record_file:
            with open(record_file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({{"args": args, "body": body_text}}) + "\\n")
        sys.exit(0)
    print(f"fake gh: unexpected {{args!r}}", file=sys.stderr)
    sys.exit(2)
    """
)

FAKE_SLEEP = textwrap.dedent(
    """\
    #!/bin/sh
    if [ -n "${SLEEP_LOG:-}" ]; then
      if [ "$#" -eq 1 ]; then
        printf '["%s"]\\n' "$1" >> "${SLEEP_LOG}"
      else
        printf 'bad-args:%s\\n' "$*" >> "${SLEEP_LOG}"
      fi
    fi
    exit 0
    """
)


def signed_pair_bytes(
    digests: list[str],
    *,
    issued_at: int,
    validity: int = cl.VALIDITY_SECONDS,
    integrated_time: int | None = None,
    identity: str = cl.SIGNER_IDENTITY,
    issuer: str = cl.OIDC_ISSUER,
    media_type: str = cl.BUNDLE_MEDIA_TYPE,
    public_key: bool = False,
) -> tuple[bytes, bytes]:
    payload = {
        "schema": cl.SCHEMA,
        "plane": cl.PLANE,
        "issued_at": issued_at,
        "expires_at": issued_at + validity,
        "image_digests": sorted(digests),
    }
    list_raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    vm: dict = {"tlogEntries": [{"integratedTime": str(issued_at if integrated_time is None else integrated_time)}]}
    if public_key:
        vm["publicKey"] = {"hint": "bare"}
    else:
        vm["certificate"] = {"rawBytes": CERTIFICATE_DER_B64}
    bundle = {
        "mediaType": media_type,
        "verificationMaterial": vm,
        "messageSignature": {"signature": "c2ln"},
        "fake_sha256": hashlib.sha256(list_raw).hexdigest(),
        "fake_identity": identity,
        "fake_issuer": issuer,
    }
    bundle_raw = (json.dumps(bundle) + "\n").encode("utf-8")
    return list_raw, bundle_raw


def make_record_zip_bytes(digest: str, source: str, plane: str = "gcp") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "record.json",
            json.dumps({"digest": digest, "plane": plane, "source": source}, sort_keys=True),
        )
    return buf.getvalue()


class StepHarness(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.origin = self.root / "origin.git"
        self.checkout = self.root / "checkout"
        self.bin_dir = self.root / "bin"
        self.served_dir = self.root / "served"
        self.api_dir = self.root / "gh-api"
        self.bin_dir.mkdir()
        self.served_dir.mkdir()
        self.api_dir.mkdir()
        (self.api_dir / "routes.json").write_text("{}\n", encoding="utf-8")

        self.cosign_log = self.root / "cosign.jsonl"
        self.curl_log = self.root / "curl.jsonl"
        self.gh_log = self.root / "gh.jsonl"
        self.sleep_log = self.root / "sleep.jsonl"
        self.github_output = self.root / "github-output.txt"
        for log in (self.cosign_log, self.curl_log, self.gh_log, self.sleep_log, self.github_output):
            log.touch()

        for name, content in (
            ("cosign", FAKE_COSIGN),
            ("curl", FAKE_CURL),
            ("gh", FAKE_GH),
            ("sleep", FAKE_SLEEP),
        ):
            path = self.bin_dir / name
            path.write_text(content, encoding="utf-8")
            path.chmod(0o755)
        # Ensure `python3` resolves to the active interpreter.
        py_wrapper = self.bin_dir / "python3"
        py_wrapper.write_text(f"#!/bin/sh\nexec {sys.executable} \"$@\"\n", encoding="utf-8")
        py_wrapper.chmod(0o755)

        self._git(self.root, "init", "--bare", "--initial-branch=main", str(self.origin))
        self._git(self.root, "clone", "--quiet", str(self.origin), str(self.checkout))
        self._git(self.checkout, "config", "user.name", "Test User")
        self._git(self.checkout, "config", "user.email", "test@example.invalid")

        # Copy only the tools this script runs into the checkout (no .git from real repo).
        tools_dst = self.checkout / "tools"
        tools_dst.mkdir()
        for src in (STEP_SCRIPT, TOOL_SCRIPT, STAGE_D_SCRIPT):
            shutil.copy2(src, tools_dst / src.name)
        (self.checkout / "trust-page/gcp").mkdir(parents=True)
        self.commit_stage_d(kind="transitional", sequence=200, digests=[D1])

    def _git(self, cwd: Path, *args: str) -> str:
        return subprocess.check_output(
            ["git", *args], cwd=cwd, text=True, stderr=subprocess.STDOUT
        ).strip()

    def main_sha(self) -> tuple[str, str]:
        return (
            self._git(self.origin, "rev-parse", "refs/heads/main"),
            self._git(self.checkout, "rev-parse", "refs/heads/main"),
        )

    def custody_sha(self) -> str | None:
        proc = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", "refs/heads/custody-list-gcp"],
            cwd=self.origin,
            capture_output=True,
            text=True,
        )
        return proc.stdout.strip() if proc.returncode == 0 else None

    def commit_stage_d(self, *, kind: str, sequence: int, digests: list[str]) -> str:
        policy = {
            "schema": "tr.stage-d-accepted/1",
            "plane": "gcp",
            "sequence": sequence,
            "kind": kind,
            "issued_at": "2026-12-08T12:00:00Z",
            "image_digests": sorted(digests),
        }
        target = self.checkout / "trust-page/gcp/stage-d-accepted.json"
        target.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
        self._git(self.checkout, "add", "trust-page/gcp/stage-d-accepted.json", "tools")
        self._git(self.checkout, "commit", "-qm", f"stage-d {kind} {sequence}")
        self._git(self.checkout, "push", "-q", "origin", "main")
        return self._git(self.checkout, "rev-parse", "HEAD")

    def write_custody_branch(
        self,
        list_raw: bytes,
        bundle_raw: bytes,
        *,
        extra_files: dict[str, tuple[str, bytes]] | None = None,
        list_mode: str = "100644",
    ) -> str:
        """Create a commit directly on origin's custody-list-gcp branch."""
        list_blob = subprocess.check_output(
            ["git", "hash-object", "-w", "--stdin"], cwd=self.origin, input=list_raw
        ).decode().strip()
        bundle_blob = subprocess.check_output(
            ["git", "hash-object", "-w", "--stdin"], cwd=self.origin, input=bundle_raw
        ).decode().strip()
        entries = [
            f"{list_mode} blob {list_blob}\tcustody-accepted.json",
            f"100644 blob {bundle_blob}\tcustody-accepted.json.bundle",
        ]
        for name, (mode, content) in (extra_files or {}).items():
            blob = subprocess.check_output(
                ["git", "hash-object", "-w", "--stdin"], cwd=self.origin, input=content
            ).decode().strip()
            entries.append(f"{mode} blob {blob}\t{name}")
        tree = subprocess.check_output(
            ["git", "mktree"], cwd=self.origin, input=("\n".join(entries) + "\n").encode()
        ).decode().strip()
        parent = self.custody_sha()
        cmd = ["git", "commit-tree", tree, "-m", "test custody commit"]
        if parent:
            cmd.extend(["-p", parent])
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        }
        commit = subprocess.check_output(cmd, cwd=self.origin, env=env, text=True).strip()
        self._git(self.origin, "update-ref", "refs/heads/custody-list-gcp", commit)
        return commit

    def set_gh_build_record(self, *, run_number: int, head_sha: str, digest: str, run_id: int = 9001) -> None:
        zip_bytes = make_record_zip_bytes(digest, head_sha)
        (self.api_dir / "rec1.zip").write_bytes(zip_bytes)
        (self.api_dir / "rec2.zip").write_bytes(zip_bytes)
        routes = {
            f"repos/{cl.REPO_SLUG}/actions/workflows/{cl.DEPLOY_WORKFLOW_FILE}/runs?branch=main&per_page=100&page=1": {
                "workflow_runs": [
                    {
                        "id": run_id,
                        "run_number": run_number,
                        "path": cl.DEPLOY_WORKFLOW_PATH,
                        "head_branch": "main",
                        "event": "push",
                        "repository": {"full_name": cl.REPO_SLUG},
                        "head_repository": {"full_name": cl.REPO_SLUG},
                        "head_sha": head_sha,
                        "status": "in_progress",
                        "conclusion": None,
                    }
                ]
            },
            f"repos/{cl.REPO_SLUG}/actions/runs/{run_id}/artifacts?per_page=100": {
                "artifacts": [
                    {
                        "id": 101,
                        "name": "oci-record-gcp-1",
                        "expired": False,
                        "size_in_bytes": len(zip_bytes),
                        "workflow_run": {"id": run_id, "head_sha": head_sha},
                    },
                    {
                        "id": 102,
                        "name": "oci-record-gcp-2",
                        "expired": False,
                        "size_in_bytes": len(zip_bytes),
                        "workflow_run": {"id": run_id, "head_sha": head_sha},
                    },
                ]
            },
            f"repos/{cl.REPO_SLUG}/actions/artifacts/101/zip": {"file": "rec1.zip"},
            f"repos/{cl.REPO_SLUG}/actions/artifacts/102/zip": {"file": "rec2.zip"},
        }
        (self.api_dir / "routes.json").write_text(json.dumps(routes), encoding="utf-8")

    def serve_pair(self, host: str, list_raw: bytes | None, bundle_raw: bytes | None) -> None:
        base = self.served_dir / host / "gcp"
        base.mkdir(parents=True, exist_ok=True)
        for name, data in (("custody-accepted.json", list_raw), ("custody-accepted.json.bundle", bundle_raw)):
            target = base / name
            if data is None:
                target.unlink(missing_ok=True)
            else:
                target.write_bytes(data)

    def make_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            **os.environ,
            "PATH": f"{self.bin_dir}:{os.environ['PATH']}",
            "COSIGN_LOG": str(self.cosign_log),
            "CURL_LOG": str(self.curl_log),
            "GH_LOG": str(self.gh_log),
            "SLEEP_LOG": str(self.sleep_log),
            "SERVED_DIR": str(self.served_dir),
            "GH_API_DIR": str(self.api_dir),
            "GITHUB_OUTPUT": str(self.github_output),
            "GITHUB_RUN_ID": "12345",
        }
        if extra:
            env.update(extra)
        return env

    def read_sleep_args(self) -> list[list[str]]:
        return [
            json.loads(line)
            for line in self.sleep_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def run_stage_with_limit(
        self,
        site_dir: Path,
        base_url: str,
        limit: int,
        *,
        extra_env: dict[str, str] | None = None,
        timeout: int = 15,
    ) -> subprocess.CompletedProcess[str]:
        before_main = self.main_sha()
        proc = subprocess.run(
            [
                "bash",
                "-c",
                'source tools/custody-list-step.sh && stage_with_limit "$1" "$2" "$3"',
                "_",
                str(site_dir),
                base_url,
                str(limit),
            ],
            cwd=self.checkout,
            env=self.make_env(extra_env),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        self.assertEqual(self.main_sha(), before_main, "refs/heads/main must never change")
        return proc

    def run_step(
        self,
        *args: str,
        extra_env: dict[str, str] | None = None,
        timeout: int = 30,
    ) -> subprocess.CompletedProcess[str]:
        before_main = self.main_sha()
        proc = subprocess.run(
            ["bash", "tools/custody-list-step.sh", *args],
            cwd=self.checkout,
            env=self.make_env(extra_env),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        self.assertEqual(self.main_sha(), before_main, "refs/heads/main must never change")
        return proc

    def parse_outputs(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for line in self.github_output.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out[k] = v
        return out

    def branch_tree_and_files(self) -> tuple[list[str], bytes, bytes]:
        sha = self.custody_sha()
        assert sha is not None
        lines = self._git(self.origin, "ls-tree", sha).splitlines()
        list_raw = subprocess.check_output(
            ["git", "show", f"{sha}:custody-accepted.json"], cwd=self.origin
        )
        bundle_raw = subprocess.check_output(
            ["git", "show", f"{sha}:custody-accepted.json.bundle"], cwd=self.origin
        )
        return lines, list_raw, bundle_raw


class IssueTests(StepHarness):
    def test_first_list_transitional_final_and_reissue_without_api(self) -> None:
        head1 = self._git(self.checkout, "rev-parse", "HEAD")
        self.set_gh_build_record(run_number=100, head_sha=head1, digest=D1)

        # 1. First list without a branch: orphan commit with exact 2-file tree.
        res = self.run_step("issue")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        first_commit = self.custody_sha()
        assert first_commit is not None
        parents = self._git(self.origin, "show", "-s", "--format=%P", first_commit)
        self.assertEqual(parents, "")
        tree_lines, list_raw, _ = self.branch_tree_and_files()
        self.assertEqual(len(tree_lines), 2)
        self.assertEqual(json.loads(list_raw)["image_digests"], [D1])
        outs = self.parse_outputs()
        self.assertEqual(outs["list_sha256"], hashlib.sha256(list_raw).hexdigest())
        self.assertEqual(outs["degraded"], "false")

        # 2. Transitional step: S has [D1, D2, D3_cloud], build record names D2 -> list is [D1, D2].
        head2 = self.commit_stage_d(kind="transitional", sequence=202, digests=[D1, D2, D3])
        self.set_gh_build_record(run_number=101, head_sha=head2, digest=D2, run_id=9002)
        # Ensure strictly rising timestamp.
        time.sleep(1.1)
        self.github_output.write_text("", encoding="utf-8")
        res = self.run_step("issue")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        second_commit = self.custody_sha()
        assert second_commit is not None
        self.assertEqual(self._git(self.origin, "show", "-s", "--format=%P", second_commit), first_commit)
        _, list_raw2, _ = self.branch_tree_and_files()
        self.assertEqual(json.loads(list_raw2)["image_digests"], [D1, D2])
        self.assertEqual(self.parse_outputs()["degraded"], "false")

        # 3. Re-issue without any API call (transitional S subset of P).
        self.commit_stage_d(kind="transitional", sequence=202, digests=[D1, D2])
        self.gh_log.write_text("", encoding="utf-8")
        time.sleep(1.1)
        self.github_output.write_text("", encoding="utf-8")
        res = self.run_step("issue")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.gh_log.read_text(encoding="utf-8"), "")
        _, list_raw3, _ = self.branch_tree_and_files()
        self.assertEqual(json.loads(list_raw3)["image_digests"], [D1, D2])
        self.assertEqual(self.parse_outputs()["degraded"], "false")

        # 4. Final step: S final [D2] -> collapses to [D2] alone.
        head3 = self.commit_stage_d(kind="final", sequence=203, digests=[D2])
        self.set_gh_build_record(run_number=101, head_sha=head3, digest=D2, run_id=9002)
        time.sleep(1.1)
        self.github_output.write_text("", encoding="utf-8")
        res = self.run_step("issue")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        _, list_raw4, _ = self.branch_tree_and_files()
        self.assertEqual(json.loads(list_raw4)["image_digests"], [D2])
        self.assertEqual(self.parse_outputs()["degraded"], "false")

        # 5. Re-issue without any API call when final S equals P.
        self.gh_log.write_text("", encoding="utf-8")
        time.sleep(1.1)
        self.github_output.write_text("", encoding="utf-8")
        res = self.run_step("issue")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.gh_log.read_text(encoding="utf-8"), "")
        _, list_raw5, _ = self.branch_tree_and_files()
        self.assertEqual(json.loads(list_raw5)["image_digests"], [D2])
        self.assertEqual(self.parse_outputs()["degraded"], "false")

    def test_expired_prior_is_renewed_and_unreadable_branch_signs_nothing(self) -> None:
        now = int(time.time())
        expired_l, expired_b = signed_pair_bytes([D1], issued_at=now - cl.VALIDITY_SECONDS - 3600)
        self.write_custody_branch(expired_l, expired_b)
        self.gh_log.write_text("", encoding="utf-8")
        res = self.run_step("issue")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        _, renewed_raw, _ = self.branch_tree_and_files()
        renewed = json.loads(renewed_raw)
        self.assertEqual(renewed["image_digests"], [D1])
        self.assertGreater(renewed["issued_at"], now - 60)
        self.assertEqual(self.gh_log.read_text(encoding="utf-8"), "")

        # Unreadable custody branch (ls-remote exits != 0, 2) must refuse and sign nothing,
        # even when a valid build record exists that would allow issuing a first list.
        head = self._git(self.checkout, "rev-parse", "HEAD")
        self.set_gh_build_record(run_number=100, head_sha=head, digest=D1)
        real_git = shutil.which("git")
        assert real_git is not None
        git_double = self.bin_dir / "git"
        git_double.write_text(
            f"#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = ls-remote ]; then exit 128; fi; done\nexec {real_git} \"$@\"\n",
            encoding="utf-8",
        )
        git_double.chmod(0o755)
        try:
            before = self.custody_sha()
            self.cosign_log.write_text("", encoding="utf-8")
            self.github_output.write_text("", encoding="utf-8")
            res = self.run_step("issue")
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(self.custody_sha(), before)
            self.assertEqual(self.github_output.read_text(encoding="utf-8"), "")
            signed = [
                json.loads(line)
                for line in self.cosign_log.read_text(encoding="utf-8").splitlines()
                if json.loads(line)[0] == "sign-blob"
            ]
            self.assertEqual(signed, [])
        finally:
            git_double.unlink(missing_ok=True)

    def test_degraded_reissue_and_api_retry(self) -> None:
        now = int(time.time())
        prior_list, prior_bundle = signed_pair_bytes([D1], issued_at=now - 100)
        self.write_custody_branch(prior_list, prior_bundle)
        # S asks for D2, but gh api routes are empty -> 3 tries with 5s pauses -> degraded reissue of [D1].
        self.commit_stage_d(kind="transitional", sequence=202, digests=[D1, D2])
        (self.api_dir / "routes.json").write_text("{}\n", encoding="utf-8")
        self.sleep_log.write_text("", encoding="utf-8")
        res = self.run_step("issue", extra_env={"CUSTODY_API_RETRY_SLEEP_SECONDS": "0"})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        _, new_list, _ = self.branch_tree_and_files()
        self.assertEqual(json.loads(new_list)["image_digests"], [D1])
        self.assertEqual(self.parse_outputs()["degraded"], "true")
        self.assertEqual(self.read_sleep_args(), [["5"], ["5"]])

        # Transient API error (2 failures, succeeds on 3rd try) -> two 5s pauses and non-degraded update.
        head = self._git(self.checkout, "rev-parse", "HEAD")
        self.set_gh_build_record(run_number=101, head_sha=head, digest=D2, run_id=9002)
        fail_counter = self.root / "fail-count"
        fail_counter.write_text("2", encoding="utf-8")
        time.sleep(1.1)
        self.github_output.write_text("", encoding="utf-8")
        self.sleep_log.write_text("", encoding="utf-8")
        res = self.run_step("issue", extra_env={"GH_API_FAIL_COUNT_FILE": str(fail_counter)})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        _, updated_list, _ = self.branch_tree_and_files()
        self.assertEqual(json.loads(updated_list)["image_digests"], [D1, D2])
        self.assertEqual(self.parse_outputs()["degraded"], "false")
        self.assertEqual(self.read_sleep_args(), [["5"], ["5"]])

    def test_invalid_prior_branch_signs_nothing_and_leaves_branch_untouched(self) -> None:
        now = int(time.time())
        good_list, good_bundle = signed_pair_bytes([D1], issued_at=now - 100)
        bad_id_list, bad_id_bundle = signed_pair_bytes(
            [D1],
            issued_at=now - 100,
            identity="https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-gcp.yml@refs/heads/main",
        )
        cases = {
            "wrong signer identity": (bad_id_list, bad_id_bundle, None, "100644"),
            "extra file in tree": (good_list, good_bundle, {"extra.txt": ("100644", b"x")}, "100644"),
            "executable mode": (good_list, good_bundle, None, "100755"),
            "symlink in tree": (good_list, good_bundle, None, "120000"),
        }
        for label, (l_raw, b_raw, extra, mode) in cases.items():
            with self.subTest(case=label):
                before = self.write_custody_branch(l_raw, b_raw, extra_files=extra, list_mode=mode)
                self.cosign_log.write_text("", encoding="utf-8")
                self.github_output.write_text("", encoding="utf-8")
                res = self.run_step("issue")
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual(self.custody_sha(), before)
                self.assertEqual(self.github_output.read_text(encoding="utf-8"), "")
                signed = [
                    json.loads(line)
                    for line in self.cosign_log.read_text(encoding="utf-8").splitlines()
                    if json.loads(line)[0] == "sign-blob"
                ]
                self.assertEqual(signed, [])

    def test_branch_moved_during_run_refuses_push_without_forcing(self) -> None:
        now = int(time.time())
        p_list, p_bundle = signed_pair_bytes([D1], issued_at=now - 200)
        self.write_custody_branch(p_list, p_bundle)
        # Hook advances custody-list-gcp on origin during cosign sign-blob.
        concurrent_list, concurrent_bundle = signed_pair_bytes([D1, D3], issued_at=now - 100)
        hook = self.root / "advance_branch.py"
        hook.write_text(
            textwrap.dedent(
                f"""\
                import os, subprocess
                origin = {str(self.origin)!r}
                lb = subprocess.check_output(["git", "hash-object", "-w", "--stdin"], cwd=origin, input={concurrent_list!r}).decode().strip()
                bb = subprocess.check_output(["git", "hash-object", "-w", "--stdin"], cwd=origin, input={concurrent_bundle!r}).decode().strip()
                tree = subprocess.check_output(["git", "mktree"], cwd=origin, input=f"100644 blob {{lb}}\\tcustody-accepted.json\\n100644 blob {{bb}}\\tcustody-accepted.json.bundle\\n".encode()).decode().strip()
                parent = subprocess.check_output(["git", "rev-parse", "refs/heads/custody-list-gcp"], cwd=origin, text=True).strip()
                env = {{**os.environ, "GIT_AUTHOR_NAME": "C", "GIT_AUTHOR_EMAIL": "c@e", "GIT_COMMITTER_NAME": "C", "GIT_COMMITTER_EMAIL": "c@e"}}
                commit = subprocess.check_output(["git", "commit-tree", tree, "-p", parent, "-m", "concurrent"], cwd=origin, env=env, text=True).strip()
                subprocess.check_call(["git", "update-ref", "refs/heads/custody-list-gcp", commit], cwd=origin)
                """
            ),
            encoding="utf-8",
        )
        self.github_output.write_text("", encoding="utf-8")
        res = self.run_step("issue", extra_env={"COSIGN_SIGN_HOOK": str(hook)})
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(self.github_output.read_text(encoding="utf-8"), "")
        _, on_branch, _ = self.branch_tree_and_files()
        self.assertEqual(on_branch, concurrent_list)

    def test_failure_at_each_step_before_push_leaves_branch_and_outputs_untouched(self) -> None:
        now = int(time.time())
        p_list, p_bundle = signed_pair_bytes([D1], issued_at=now - 100)
        before = self.write_custody_branch(p_list, p_bundle)
        # S matches P so Step A triggers direct re-issue down to clock/sign/verify/log-time.
        failures = {
            "clock skew": {"CLOCK_SKEW_SECONDS": "120"},
            "outside clock unavailable": {"CLOCK_FAIL": "1"},
            "sign failure": {"COSIGN_SIGN_FAIL": "1"},
            "verify failure": {"COSIGN_VERIFY_FAIL": "1"},
            "bundle form failure": {"COSIGN_BAD_BUNDLE_FORM": "1"},
            "log time failure": {"COSIGN_BAD_LOG_TIME": "1"},
        }
        for label, extra in failures.items():
            with self.subTest(failure=label):
                self.github_output.write_text("", encoding="utf-8")
                res = self.run_step("issue", extra_env=extra)
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual(self.custody_sha(), before)
                self.assertEqual(self.github_output.read_text(encoding="utf-8"), "")

    def test_included_git_config_extraheader_is_copied(self) -> None:
        extra_cfg = self.root / "included.gitconfig"
        extra_cfg.write_text('[http "https://example.invalid"]\n\textraheader = "AUTHORIZATION: basic dGVzdA=="\n', encoding="utf-8")
        self._git(self.checkout, "config", "--local", "include.path", str(extra_cfg))
        now = int(time.time())
        p_list, p_bundle = signed_pair_bytes([D1], issued_at=now - 100)
        self.write_custody_branch(p_list, p_bundle)
        res = self.run_step("issue")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class StageTests(StepHarness):
    def _site_snapshot(self, site: Path) -> dict[str, str]:
        snap: dict[str, str] = {}
        for path in sorted(site.rglob("*")):
            if path.is_file():
                rel = path.relative_to(site).as_posix()
                if rel not in ("gcp/custody-accepted.json", "gcp/custody-accepted.json.bundle"):
                    snap[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
        return snap

    def test_every_candidate_combination_and_tie_breaker(self) -> None:
        now = int(time.time())
        older_l, older_b = signed_pair_bytes([D1], issued_at=now - 200)
        newer_l, newer_b = signed_pair_bytes([D1, D2], issued_at=now - 100)
        tie_live_l, tie_live_b = signed_pair_bytes([D3], issued_at=now - 100)
        bad_l, bad_b = signed_pair_bytes([D1], issued_at=now - cl.VALIDITY_SECONDS - 10)  # expired

        site = self.checkout / "trust-page"
        (site / "index.html").write_text("<html>ok</html>\n", encoding="utf-8")
        before_snap = self._site_snapshot(site)

        cases = [
            # (label, branch_pair, live_pair, expected_list)
            ("both absent", None, None, None),
            ("branch invalid, live absent", (bad_l, bad_b), None, None),
            ("branch absent, live invalid", None, (bad_l, bad_b), None),
            ("both invalid", (bad_l, bad_b), (bad_l, bad_b), None),
            ("branch valid only", (older_l, older_b), None, older_l),
            ("live valid only", None, (older_l, older_b), older_l),
            ("branch valid, live invalid", (older_l, older_b), (bad_l, bad_b), older_l),
            ("branch invalid, live valid", (bad_l, bad_b), (older_l, older_b), older_l),
            ("branch newer than live", (newer_l, newer_b), (older_l, older_b), newer_l),
            ("live newer than branch", (older_l, older_b), (newer_l, newer_b), newer_l),
            ("tie chooses branch", (newer_l, newer_b), (tie_live_l, tie_live_b), newer_l),
        ]
        for label, br_pair, lv_pair, expected in cases:
            with self.subTest(case=label):
                # Reset branch and live host.
                subprocess.run(
                    ["git", "update-ref", "-d", "refs/heads/custody-list-gcp"],
                    cwd=self.origin,
                    check=False,
                )
                if br_pair is not None:
                    self.write_custody_branch(*br_pair)
                self.serve_pair(
                    "trust.trustedrouter.com",
                    lv_pair[0] if lv_pair else None,
                    lv_pair[1] if lv_pair else None,
                )
                # Pre-seed stale destination files to ensure removal when nothing counts.
                (site / "gcp/custody-accepted.json").write_bytes(b"stale")
                (site / "gcp/custody-accepted.json.bundle").write_bytes(b"stale")

                res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertEqual(len(res.stdout.strip().splitlines()), 1)
                self.assertEqual(self._site_snapshot(site), before_snap)
                dst_l = site / "gcp/custody-accepted.json"
                dst_b = site / "gcp/custody-accepted.json.bundle"
                if expected is None:
                    self.assertFalse(dst_l.exists())
                    self.assertFalse(dst_b.exists())
                else:
                    self.assertEqual(dst_l.read_bytes(), expected)
                    self.assertTrue(dst_b.is_file())

    def test_every_reason_a_candidate_does_not_count(self) -> None:
        now = int(time.time())
        site = self.checkout / "trust-page"
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        bad_der_bundle = json.loads(good_b)
        bad_der_bundle["verificationMaterial"]["certificate"]["rawBytes"] = base64.b64encode(b"not-der").decode("ascii")
        unsorted_list = json.dumps(
            {
                "schema": cl.SCHEMA,
                "plane": cl.PLANE,
                "issued_at": now - 100,
                "expires_at": now - 100 + cl.VALIDITY_SECONDS,
                "image_digests": [D2, D1],
            }
        ).encode("utf-8")
        bad_cases = {
            "expired": signed_pair_bytes([D1], issued_at=now - cl.VALIDITY_SECONDS - 1),
            "bad log time": signed_pair_bytes([D1], issued_at=now - 100, integrated_time=now - 500),
            "wrong signer identity": signed_pair_bytes(
                [D1],
                issued_at=now - 100,
                identity="https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/other.yml@refs/heads/main",
            ),
            "wrong OIDC issuer": signed_pair_bytes(
                [D1],
                issued_at=now - 100,
                issuer="https://accounts.google.com",
            ),
            "signature hash mismatch": (good_l.replace(D1.encode(), D2.encode()), good_b),
            "invalid DER certificate": (good_l, (json.dumps(bad_der_bundle) + "\n").encode("utf-8")),
            "bare publicKey in bundle": signed_pair_bytes([D1], issued_at=now - 100, public_key=True),
            "wrong bundle mediaType": signed_pair_bytes([D1], issued_at=now - 100, media_type="application/json"),
            "invalid JSON list": (b"{not json", good_b),
            "invalid list schema (unsorted digests)": (unsorted_list, good_b),
            "oversized list": (good_l + b" " * cl.MAX_LIST_BYTES, good_b),
            "oversized bundle": (good_l, good_b + b" " * cl.MAX_BUNDLE_BYTES),
        }
        self.serve_pair("trust.trustedrouter.com", None, None)
        for label, (l_raw, b_raw) in bad_cases.items():
            with self.subTest(source="branch", reason=label):
                self.write_custody_branch(l_raw, b_raw)
                res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertFalse((site / "gcp/custody-accepted.json").exists())
                self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())

        # Branch tree anomalies (extra file, symlink, executable mode) do not count.
        for label, extra, mode in (
            ("extra file", {"extra.txt": ("100644", b"x")}, "100644"),
            ("symlink in tree", None, "120000"),
            ("executable mode", None, "100755"),
        ):
            with self.subTest(source="branch-tree", reason=label):
                self.write_custody_branch(good_l, good_b, extra_files=extra, list_mode=mode)
                res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                self.assertEqual(res.returncode, 0)
                self.assertFalse((site / "gcp/custody-accepted.json").exists())
                self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())

        # Live host candidates are checked by every rule as well, and curl carries both limits + max-filesize.
        subprocess.run(["git", "update-ref", "-d", "refs/heads/custody-list-gcp"], cwd=self.origin, check=False)
        for label in ("expired", "bad log time", "wrong signer identity", "oversized list", "oversized bundle"):
            with self.subTest(source="live", reason=label):
                self.curl_log.write_text("", encoding="utf-8")
                self.serve_pair("trust.trustedrouter.com", *bad_cases[label])
                res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertFalse((site / "gcp/custody-accepted.json").exists())
                self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())
                curl_calls = [json.loads(line) for line in self.curl_log.read_text(encoding="utf-8").splitlines()]
                self.assertTrue(curl_calls)
                for call in curl_calls:
                    self.assertIn("--connect-timeout", call)
                    self.assertEqual(call[call.index("--connect-timeout") + 1], "5")
                    self.assertIn("--max-time", call)
                    self.assertEqual(call[call.index("--max-time") + 1], "15")
                    self.assertIn("--max-filesize", call)

    def test_sigterm_between_the_two_moves_never_leaves_one_file_alone(self) -> None:
        now = int(time.time())
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        self.write_custody_branch(good_l, good_b)
        self.serve_pair("trust.trustedrouter.com", None, None)

        site = self.checkout / "trust-page"
        before_main = self.main_sha()
        before_snap = self._site_snapshot(site)
        moved_marker = self.root / "moved-first"
        release_marker = self.root / "release-mv"
        real_mv = shutil.which("mv")
        assert real_mv is not None

        mv_double = self.bin_dir / "mv"
        mv_double.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import pathlib, subprocess, sys, time
                subprocess.check_call([{real_mv!r}, *sys.argv[1:]])
                if any(arg.endswith("/custody-accepted.json") for arg in sys.argv[1:]):
                    pathlib.Path({str(moved_marker)!r}).write_text("done")
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline and not pathlib.Path({str(release_marker)!r}).exists():
                        time.sleep(0.02)
                """
            ),
            encoding="utf-8",
        )
        mv_double.chmod(0o755)
        self.addCleanup(mv_double.unlink, missing_ok=True)

        proc = subprocess.Popen(
            ["bash", "tools/custody-list-step.sh", "stage", str(site), "https://trust.trustedrouter.com"],
            cwd=self.checkout,
            env=self.make_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not moved_marker.exists():
            time.sleep(0.02)
        self.assertTrue(moved_marker.exists(), "mv double never reached the window between the two moves")
        # Confirm we actually caught the window where destination 1 exists and destination 2 does not.
        self.assertTrue((site / "gcp/custody-accepted.json").exists())
        self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())

        proc.terminate()
        release_marker.write_text("go", encoding="utf-8")
        proc.communicate(timeout=10)

        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse((site / "gcp/custody-accepted.json").exists())
        self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())
        leftover_temps = list((site / "gcp").glob(".custody-accepted*"))
        self.assertEqual(leftover_temps, [])
        self.assertEqual(self._site_snapshot(site), before_snap)
        self.assertEqual(self.main_sha(), before_main, "refs/heads/main must never change")

    def test_hanging_git_curl_or_cosign_double_ends_within_limits_and_stages_nothing(self) -> None:
        now = int(time.time())
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        site = self.checkout / "trust-page"

        # 1. Hanging curl with absent branch (test entry passes small limit argument).
        subprocess.run(["git", "update-ref", "-d", "refs/heads/custody-list-gcp"], cwd=self.origin, check=False)
        t0 = time.monotonic()
        res = self.run_stage_with_limit(
            site, "https://trust.trustedrouter.com", 1,
            extra_env={"CURL_HANG": "1"},
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertLess(time.monotonic() - t0, 6.0)
        self.assertFalse((site / "gcp/custody-accepted.json").exists())

        # 2. Hanging cosign with valid branch and live.
        self.write_custody_branch(good_l, good_b)
        self.serve_pair("trust.trustedrouter.com", good_l, good_b)
        t0 = time.monotonic()
        res = self.run_stage_with_limit(
            site, "https://trust.trustedrouter.com", 1,
            extra_env={"COSIGN_HANG": "1"},
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertLess(time.monotonic() - t0, 8.0)
        self.assertFalse((site / "gcp/custody-accepted.json").exists())

        # 3. Hanging git fetch with absent live.
        self.serve_pair("trust.trustedrouter.com", None, None)
        real_git = shutil.which("git")
        assert real_git is not None
        git_double = self.bin_dir / "git"
        git_double.write_text(
            f"#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = fetch ]; then exec {sys.executable} -c 'import time; time.sleep(60)'; fi; done\nexec {real_git} \"$@\"\n",
            encoding="utf-8",
        )
        git_double.chmod(0o755)
        try:
            t0 = time.monotonic()
            res = self.run_stage_with_limit(
                site, "https://trust.trustedrouter.com", 1,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertLess(time.monotonic() - t0, 6.0)
            self.assertFalse((site / "gcp/custody-accepted.json").exists())
        finally:
            git_double.unlink(missing_ok=True)

    def test_stage_real_20s_limit_holds_for_hanging_command(self) -> None:
        # End-to-end test using the real 20-second constant (no shortened limit),
        # also confirming an unrelated environment variable has no effect.
        site = self.checkout / "trust-page"
        subprocess.run(["git", "update-ref", "-d", "refs/heads/custody-list-gcp"], cwd=self.origin, check=False)
        t0 = time.monotonic()
        res = self.run_step(
            "stage", str(site), "https://trust.trustedrouter.com",
            extra_env={"CURL_HANG": "1", "CUSTODY_STAGE_CMD_TIMEOUT": "1"},
            timeout=35,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertGreaterEqual(elapsed, 19.0)
        self.assertLess(elapsed, 28.0)
        self.assertFalse((site / "gcp/custody-accepted.json").exists())
        self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())


class ConfirmTests(StepHarness):
    def _assert_all_curl_calls_carry_both_time_limits(self) -> None:
        calls = [json.loads(line) for line in self.curl_log.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(calls)
        for call in calls:
            self.assertIn("--connect-timeout", call)
            self.assertEqual(call[call.index("--connect-timeout") + 1], "5")
            self.assertIn("--max-time", call)
            self.assertEqual(call[call.index("--max-time") + 1], "15")
            self.assertIn("--max-filesize", call)

    def test_good_at_first_look_does_not_start_publisher(self) -> None:
        now = int(time.time())
        l_raw, b_raw = signed_pair_bytes([D1], issued_at=now - 100)
        expected = hashlib.sha256(l_raw).hexdigest()
        for host in ("trust.trustedrouter.com", "trust.quill.lorehex.co"):
            self.serve_pair(host, l_raw, b_raw)

        self.sleep_log.write_text("", encoding="utf-8")
        res = self.run_step("confirm", expected)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.gh_log.read_text(encoding="utf-8"), "")
        self.assertEqual(self.read_sleep_args(), [])
        self._assert_all_curl_calls_carry_both_time_limits()

    def test_starts_publisher_once_after_phase1_and_confirms_in_phase2(self) -> None:
        now = int(time.time())
        l_raw, b_raw = signed_pair_bytes([D1], issued_at=now - 100)
        expected = hashlib.sha256(l_raw).hexdigest()

        snapshot_path = self.root / "dispatch_snapshot.json"
        hook = self.root / "publish_on_dispatch.py"
        hook.write_text(
            textwrap.dedent(
                f"""\
                import json, pathlib
                curl_calls = [json.loads(line) for line in pathlib.Path({str(self.curl_log)!r}).read_text().splitlines() if line.strip()]
                sleep_calls = [json.loads(line) for line in pathlib.Path({str(self.sleep_log)!r}).read_text().splitlines() if line.strip()]
                pathlib.Path({str(snapshot_path)!r}).write_text(json.dumps({{"curl": curl_calls, "sleep": sleep_calls}}))
                for host in ("trust.trustedrouter.com", "trust.quill.lorehex.co"):
                    d = pathlib.Path({str(self.served_dir)!r}) / host / "gcp"
                    d.mkdir(parents=True, exist_ok=True)
                    (d / "custody-accepted.json").write_bytes({l_raw!r})
                    (d / "custody-accepted.json.bundle").write_bytes({b_raw!r})
                """
            ),
            encoding="utf-8",
        )
        self.sleep_log.write_text("", encoding="utf-8")
        # Also set the old environment variable names to prove they have no effect.
        res = self.run_step(
            "confirm",
            expected,
            extra_env={
                "CUSTODY_CONFIRM_PHASE1_LOOKS": "1",
                "CUSTODY_CONFIRM_PHASE1_SLEEP_SECONDS": "0",
                "CUSTODY_CONFIRM_PHASE2_LOOKS": "1",
                "CUSTODY_CONFIRM_PHASE2_SLEEP_SECONDS": "0",
                "GH_DISPATCH_HOOK": str(hook),
            },
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        gh_calls = [json.loads(line) for line in self.gh_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(gh_calls, [["workflow", "run", "publish-trust-page.yml", "--ref", "main"]])
        snap = json.loads(snapshot_path.read_text(encoding="utf-8"))
        # Exactly 10 phase-1 looks (2 hosts * 1 list fetch each when 404 = 20 curls) and 9 pauses of 20s before dispatch.
        self.assertEqual(len(snap["curl"]), 20)
        urls_at_dispatch = [call[-1] for call in snap["curl"]]
        for look in range(1, 11):
            for host in ("trust.trustedrouter.com", "trust.quill.lorehex.co"):
                self.assertTrue(
                    any(host in u and f"-p1-{look}-list" in u for u in urls_at_dispatch),
                    f"missing phase-1 look {look} for {host} before publisher dispatch",
                )
        self.assertFalse(any("-p2-" in u for u in urls_at_dispatch))
        self.assertEqual(snap["sleep"], [["20"]] * 9)
        self.assertEqual(self.read_sleep_args(), [["20"]] * 9)
        self._assert_all_curl_calls_carry_both_time_limits()

    def test_confirm_failure_modes_and_single_dispatch(self) -> None:
        now = int(time.time())
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        other_l, other_b = signed_pair_bytes([D2], issued_at=now - 100)
        bad_sig_l, bad_sig_b = signed_pair_bytes(
            [D1],
            issued_at=now - 100,
            identity="https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/other.yml@refs/heads/main",
        )
        expired_l, expired_b = signed_pair_bytes([D1], issued_at=now - cl.VALIDITY_SECONDS - 10)
        bad_log_l, bad_log_b = signed_pair_bytes([D1], issued_at=now - 100, integrated_time=now - 500)
        expected = hashlib.sha256(good_l).hexdigest()

        snapshot_path = self.root / "fail_dispatch_snapshot.json"
        hook = self.root / "record_on_dispatch.py"
        hook.write_text(
            textwrap.dedent(
                f"""\
                import json, pathlib
                curl_calls = [json.loads(line) for line in pathlib.Path({str(self.curl_log)!r}).read_text().splitlines() if line.strip()]
                sleep_calls = [json.loads(line) for line in pathlib.Path({str(self.sleep_log)!r}).read_text().splitlines() if line.strip()]
                pathlib.Path({str(snapshot_path)!r}).write_text(json.dumps({{"curl": curl_calls, "sleep": sleep_calls}}))
                """
            ),
            encoding="utf-8",
        )

        cases = {
            "one host only": (expected, (good_l, good_b), (None, None), "trust.quill.lorehex.co"),
            "wrong bytes": (expected, (good_l, good_b), (other_l, other_b), "trust.quill.lorehex.co"),
            "pair fails verification": (expected, (bad_sig_l, bad_sig_b), (good_l, good_b), "trust.trustedrouter.com"),
            "expired pair": (hashlib.sha256(expired_l).hexdigest(), (expired_l, expired_b), (expired_l, expired_b), "trust.trustedrouter.com"),
            "bad log time": (hashlib.sha256(bad_log_l).hexdigest(), (bad_log_l, bad_log_b), (bad_log_l, bad_log_b), "trust.trustedrouter.com"),
        }
        for label, exp_sha, h1, h2, expect_host in ((k, *v) for k, v in cases.items()):
            with self.subTest(case=label):
                self.gh_log.write_text("", encoding="utf-8")
                self.curl_log.write_text("", encoding="utf-8")
                self.sleep_log.write_text("", encoding="utf-8")
                snapshot_path.unlink(missing_ok=True)
                self.serve_pair("trust.trustedrouter.com", *h1)
                self.serve_pair("trust.quill.lorehex.co", *h2)
                res = self.run_step(
                    "confirm",
                    exp_sha,
                    extra_env={"GH_DISPATCH_HOOK": str(hook)},
                    timeout=90,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(expect_host, res.stderr)
                gh_calls = [json.loads(line) for line in self.gh_log.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(gh_calls, [["workflow", "run", "publish-trust-page.yml", "--ref", "main"]])
                snap = json.loads(snapshot_path.read_text(encoding="utf-8"))
                self.assertEqual(snap["sleep"], [["20"]] * 9)
                urls_at_dispatch = [call[-1] for call in snap["curl"]]
                self.assertTrue(any("-p1-10-list" in u for u in urls_at_dispatch))
                self.assertFalse(any("-p2-" in u for u in urls_at_dispatch))
                self.assertEqual(self.read_sleep_args(), [["20"]] * 9 + [["30"]] * 16)
                self._assert_all_curl_calls_carry_both_time_limits()


class HealthAndReportTests(StepHarness):
    def test_health_no_branch_and_healthy(self) -> None:
        # No custody branch -> exit 0.
        res = self.run_step("health")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("nothing to check", res.stdout)

        # Valid, fresh, matching both hosts -> exit 0.
        now = int(time.time())
        l_raw, b_raw = signed_pair_bytes([D1], issued_at=now - 100)
        self.write_custody_branch(l_raw, b_raw)
        for host in ("trust.trustedrouter.com", "trust.quill.lorehex.co"):
            self.serve_pair(host, l_raw, b_raw)
        res = self.run_step("health")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_health_fails_on_each_reason_alone(self) -> None:
        now = int(time.time())
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        seventeen = [f"sha256:{i:064x}" for i in range(17)]

        cases = [
            ("expired", signed_pair_bytes([D1], issued_at=now - cl.VALIDITY_SECONDS - 10), None, None, None),
            ("older than 3 days", signed_pair_bytes([D1], issued_at=now - cl.MAX_AGE_SECONDS - 10), None, None, None),
            ("future issued_at", signed_pair_bytes([D1], issued_at=now + 600, integrated_time=now + 600), None, None, None),
            ("bad log time on branch", signed_pair_bytes([D1], issued_at=now - 100, integrated_time=now - 500), None, None, None),
            ("more than 16 digests", signed_pair_bytes(seventeen, issued_at=now - 100), None, None, None),
            (
                "invalid branch signature",
                signed_pair_bytes([D1], issued_at=now - 100, identity="https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/other.yml@refs/heads/main"),
                None,
                None,
                None,
            ),
            ("extra file in branch tree", (good_l, good_b), {"extra.txt": ("100644", b"x")}, None, None),
            ("primary host missing list", (good_l, good_b), None, (None, good_b), (good_l, good_b)),
            ("primary host missing bundle", (good_l, good_b), None, (good_l, None), (good_l, good_b)),
            ("primary host list differs", (good_l, good_b), None, (good_l + b"\n", good_b), (good_l, good_b)),
            ("primary host bundle differs", (good_l, good_b), None, (good_l, good_b + b"\n"), (good_l, good_b)),
            ("mirror host missing list", (good_l, good_b), None, (good_l, good_b), (None, good_b)),
            ("mirror host missing bundle", (good_l, good_b), None, (good_l, good_b), (good_l, None)),
            ("mirror host list differs", (good_l, good_b), None, (good_l, good_b), (good_l + b"\n", good_b)),
            ("mirror host bundle differs", (good_l, good_b), None, (good_l, good_b), (good_l, good_b + b"\n")),
        ]
        for label, (l_raw, b_raw), extra_files, h1_override, h2_override in cases:
            with self.subTest(reason=label):
                self.write_custody_branch(l_raw, b_raw, extra_files=extra_files)
                self.serve_pair("trust.trustedrouter.com", *(h1_override if h1_override is not None else (l_raw, b_raw)))
                self.serve_pair("trust.quill.lorehex.co", *(h2_override if h2_override is not None else (l_raw, b_raw)))
                res = self.run_step("health")
                self.assertNotEqual(res.returncode, 0, f"health unexpectedly passed for {label}")

        # Unreadable origin (ls-remote exits != 0, 2) also fails health.
        real_git = shutil.which("git")
        assert real_git is not None
        git_double = self.bin_dir / "git"
        git_double.write_text(
            f"#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = ls-remote ]; then exit 128; fi; done\nexec {real_git} \"$@\"\n",
            encoding="utf-8",
        )
        git_double.chmod(0o755)
        try:
            res = self.run_step("health")
            self.assertNotEqual(res.returncode, 0)
        finally:
            git_double.unlink(missing_ok=True)

    def test_report_creates_or_comments_exact_title_without_label_and_fails(self) -> None:
        action_log = self.root / "issue-actions.jsonl"
        issues_file = self.root / "open-issues.json"

        # 1. No existing issue -> creates one with exact title and no --label, then exits 1.
        issues_file.write_text("[]", encoding="utf-8")
        res = self.run_step(
            "report",
            extra_env={
                "GH_ISSUES_FILE": str(issues_file),
                "GH_ISSUE_ACTION_LOG": str(action_log),
                "ISSUE_RESULT": "success",
                "CONFIRM_RESULT": "failure",
                "CUSTODY_DEGRADED": "true",
                "CUSTODY_UNHEALTHY": "true",
                "CUSTODY_LIST_SHA256": "a" * 64,
            },
        )
        self.assertNotEqual(res.returncode, 0)
        actions = [json.loads(line) for line in action_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["args"][:2], ["issue", "create"])
        self.assertIn("Custody list (gcp) needs attention", actions[0]["args"])
        self.assertNotIn("--label", actions[0]["args"])
        self.assertIn("https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/12345", actions[0]["body"])
        self.assertIn("a" * 64, actions[0]["body"])

        # 2. Existing open issue with exact title -> comments on it, ignores near-match title and unvalidated hash.
        action_log.write_text("", encoding="utf-8")
        issues_file.write_text(
            json.dumps(
                [
                    {"number": 41, "title": "Custody list (gcp) needs attention extra"},
                    {"number": 42, "title": "Custody list (gcp) needs attention"},
                ]
            ),
            encoding="utf-8",
        )
        res = self.run_step(
            "report",
            extra_env={
                "GH_ISSUES_FILE": str(issues_file),
                "GH_ISSUE_ACTION_LOG": str(action_log),
                "ISSUE_RESULT": "failure",
                "CONFIRM_RESULT": "skipped",
                "CUSTODY_DEGRADED": "false",
                "CUSTODY_UNHEALTHY": "false",
                "CUSTODY_LIST_SHA256": "not-a-valid-sha; rm -rf /",
            },
        )
        self.assertNotEqual(res.returncode, 0)
        actions = [json.loads(line) for line in action_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["args"][:3], ["issue", "comment", "42"])
        self.assertNotIn("not-a-valid-sha", actions[0]["body"])


if __name__ == "__main__":
    unittest.main()
