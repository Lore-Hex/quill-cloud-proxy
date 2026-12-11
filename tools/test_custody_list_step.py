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
import stat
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
    #!{sys.executable} -S
    import base64, hashlib, json, os, pathlib, signal, subprocess, sys, time
    args = sys.argv[1:]
    log_path = os.environ.get("COSIGN_LOG")
    if log_path:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(args) + "\\n")
    if os.environ.get("COSIGN_HANG") == "1":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        pgid_path = os.environ.get("HANG_PGID_FILE")
        if pgid_path:
            fd = os.open(pgid_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, f"{{os.getpgrp()}}\\n".encode("ascii"))
            finally:
                os.close(fd)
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
        vclock = os.environ.get("VIRTUAL_CLOCK_FILE")
        vlat = int(os.environ.get("COSIGN_LATENCY_SECONDS", "0"))
        if vclock and vlat > 0:
            cur = int(pathlib.Path(vclock).read_text(encoding="utf-8").strip())
            ev = os.environ.get("COSIGN_EVENT_LOG")
            if ev:
                with open(ev, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({{"t": cur, "args": args}}) + "\\n")
            pathlib.Path(vclock).write_text(str(cur + vlat), encoding="utf-8")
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
      exec {sys.executable} -S -c 'import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); p = os.environ.get("HANG_PGID_FILE"); p and os.close((lambda fd: (os.write(fd, f"{{os.getpgrp()}}\\n".encode("ascii")), fd)[1])(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600))); time.sleep(60)'
    fi
    out_path=""
    is_head=0
    url=""
    max_time="15"
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -o) out_path="$2"; shift 2 ;;
        --max-time) max_time="$2"; shift 2 ;;
        --connect-timeout|--max-filesize|-w) shift 2 ;;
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
    if [ -n "${{VIRTUAL_CLOCK_FILE:-}}" ]; then
      cur="$(cat "${{VIRTUAL_CLOCK_FILE}}")"
      lat="${{CURL_LATENCY_SECONDS:-0}}"
      step=0
      if [ "${{lat}}" -gt 0 ]; then
        if [ "${{lat}}" -le "${{max_time}}" ]; then
          step="${{lat}}"
        else
          step="${{max_time}}"
        fi
      fi
      if [ -n "${{CURL_EVENT_LOG:-}}" ]; then
        printf '{{"t":%s,"max_time":%s,"step":%s,"url":"%s"}}\\n' "${{cur}}" "${{max_time}}" "${{step}}" "${{url}}" >> "${{CURL_EVENT_LOG}}"
      fi
      if [ "${{step}}" -gt 0 ]; then
        printf '%s\\n' $((cur + step)) > "${{VIRTUAL_CLOCK_FILE}}"
      fi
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
    #!{sys.executable} -S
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
        dispatch_time_log = os.environ.get("GH_DISPATCH_TIME_LOG")
        vclock = os.environ.get("VIRTUAL_CLOCK_FILE")
        if dispatch_time_log and vclock:
            cur = int(pathlib.Path(vclock).read_text(encoding="utf-8").strip())
            with open(dispatch_time_log, "a", encoding="utf-8") as fh:
                fh.write(str(cur) + "\\n")
        hook = os.environ.get("GH_DISPATCH_HOOK")
        if hook:
            # The hook is told which workflow was started.
            subprocess.run([sys.executable, hook, *args[2:3]], check=True)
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
    if [ -n "${VIRTUAL_CLOCK_FILE:-}" ] && [ "$#" -eq 1 ]; then
      cur="$(cat "${VIRTUAL_CLOCK_FILE}")"
      printf '%s\\n' $((cur + $1)) > "${VIRTUAL_CLOCK_FILE}"
    fi
    exit 0
    """
)

FAKE_TIMEOUT = textwrap.dedent(
    f"""\
    #!{sys.executable} -S
    import os, signal, subprocess, sys, time
    args = sys.argv[1:]
    grace = 0.0
    i = 0
    if i < len(args) and args[i] == "-k":
        grace = float(args[i + 1])
        i += 2
    duration = float(args[i])
    cmd = args[i + 1:]
    proc = subprocess.Popen(cmd, start_new_session=True)
    pgid = proc.pid
    def alive():
        try:
            os.killpg(pgid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
    try:
        sys.exit(proc.wait(timeout=duration))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + grace
        while True:
            rem = deadline - time.monotonic()
            if proc.poll() is None:
                if rem <= 0:
                    break
                try:
                    proc.wait(timeout=min(0.05, rem))
                except subprocess.TimeoutExpired:
                    continue
            else:
                if not alive():
                    sys.exit(124)
                if rem <= 0:
                    break
                time.sleep(min(0.05, rem))
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        while proc.poll() is None:
            try:
                proc.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                pass
        settle = time.monotonic() + 2.0
        while alive() and time.monotonic() < settle:
            time.sleep(0.02)
        sys.exit(137)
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
        # Ensure `python3` resolves to the active interpreter (stdlib-only scripts, so -S skips venv site scan).
        py_wrapper = self.bin_dir / "python3"
        py_wrapper.write_text(f"#!/bin/sh\nexec {sys.executable} -S \"$@\"\n", encoding="utf-8")
        py_wrapper.chmod(0o755)
        # Provide a faithful process-group `timeout -k` shim when system GNU timeout is absent.
        if shutil.which("timeout") is None:
            t_path = self.bin_dir / "timeout"
            t_path.write_text(FAKE_TIMEOUT, encoding="utf-8")
            t_path.chmod(0o755)
        # Virtual-clock-aware `date` wrapper in pure sh (delegates to real date unless VIRTUAL_CLOCK_FILE is set).
        real_date = shutil.which("date")
        assert real_date is not None
        date_wrapper = self.bin_dir / "date"
        date_wrapper.write_text(
            textwrap.dedent(
                f"""\
                #!/bin/sh
                if [ -n "${{VIRTUAL_CLOCK_FILE:-}}" ]; then
                  case "$*" in
                    *+%s*)
                      cur="$(cat "${{VIRTUAL_CLOCK_FILE}}")"
                      if [ -n "${{VIRTUAL_CLOCK_BACKWARD_FILE:-}}" ] && [ -f "${{VIRTUAL_CLOCK_BACKWARD_FILE}}" ]; then
                        read -r trigger skips jump < "${{VIRTUAL_CLOCK_BACKWARD_FILE}}"
                        if [ "${{cur}}" -ge "${{trigger}}" ]; then
                          if [ "${{skips}}" -gt 0 ]; then
                            printf '%s %s %s\n' "${{trigger}}" $((skips - 1)) "${{jump}}" > "${{VIRTUAL_CLOCK_BACKWARD_FILE}}"
                            echo "${{cur}}"
                            exit 0
                          fi
                          rm -f "${{VIRTUAL_CLOCK_BACKWARD_FILE}}"
                          echo $((cur - jump))
                          exit 0
                        fi
                      fi
                      echo "${{cur}}"
                      exit 0
                      ;;
                  esac
                fi
                exec {real_date} "$@"
                """
            ),
            encoding="utf-8",
        )
        date_wrapper.chmod(0o755)

        self._git(self.root, "init", "--bare", "--initial-branch=main", str(self.origin))
        self._git(self.root, "clone", "--quiet", str(self.origin), str(self.checkout))
        self._git(self.checkout, "config", "user.name", "Test User")
        self._git(self.checkout, "config", "user.email", "test@example.invalid")

        # Copy only the tools this script runs into the checkout (no .git from real repo).
        tools_dst = self.checkout / "tools"
        tools_dst.mkdir()
        for src in (STEP_SCRIPT, TOOL_SCRIPT, STAGE_D_SCRIPT, TOOLS_DIR / "cosign-sign-blob-retry.sh"):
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
                        "referenced_workflows": [
                            {
                                "path": f"{cl.QUALIFY_WORKFLOW_PATH_PREFIX}{head_sha}",
                                "ref": cl.EXPECTED_MAIN_REF,
                                "sha": head_sha,
                            }
                        ],
                    }
                ]
            },
            f"repos/{cl.REPO_SLUG}/actions/runs/{run_id}/artifacts?per_page=100": {
                "total_count": 2,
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

    def run_stage_with_limits(
        self,
        site_dir: Path,
        base_url: str,
        work_timeout: int,
        work_grace: int,
        cmd_timeout: int,
        *,
        extra_env: dict[str, str] | None = None,
        timeout: int = 15,
    ) -> subprocess.CompletedProcess[str]:
        before_main = self.main_sha()
        proc = subprocess.run(
            [
                "bash",
                "-c",
                'source tools/custody-list-step.sh && stage_with_limits "$1" "$2" "$3" "$4" "$5"',
                "_",
                str(site_dir),
                base_url,
                str(work_timeout),
                str(work_grace),
                str(cmd_timeout),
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
        bad_log_list, bad_log_bundle = signed_pair_bytes([D1], issued_at=now - 100, integrated_time=now - 500)
        cases = {
            "wrong signer identity": (bad_id_list, bad_id_bundle, None, "100644"),
            "bad log time on prior": (bad_log_list, bad_log_bundle, None, "100644"),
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

    def test_max_size_escape_heavy_invalid_policy_and_64_digest_overflow_renew_degraded(self) -> None:
        now = int(time.time())
        sixty_four = [f"sha256:{i:064x}" for i in range(64)]
        extra_digest = f"sha256:{64:064x}"
        prior_l, prior_b = signed_pair_bytes(sixty_four, issued_at=now - 500)
        self.write_custody_branch(prior_l, prior_b)

        # 1. Max-size escape-heavy invalid Stage D policy on main (reviewer R01):
        #    issue must still renew the 64 accepted digests unchanged (degraded=true).
        target = self.checkout / "trust-page/gcp/stage-d-accepted.json"
        raw = json.dumps({"\x80" * 8000: 0}, ensure_ascii=False).encode("utf-8")
        self.assertLess(len(raw), cl.MAX_POLICY_BYTES)
        target.write_bytes(raw)
        self._git(self.checkout, "add", "trust-page/gcp/stage-d-accepted.json")
        self._git(self.checkout, "commit", "-qm", "escape-heavy invalid stage-d policy")
        self._git(self.checkout, "push", "-q", "origin", "main")
        self.github_output.write_text("", encoding="utf-8")
        res = self.run_step("issue")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        _, renewed_raw, _ = self.branch_tree_and_files()
        renewed = json.loads(renewed_raw)
        self.assertEqual(renewed["image_digests"], sixty_four)
        self.assertGreater(renewed["issued_at"], now - 500)
        self.assertEqual(self.parse_outputs()["degraded"], "true")

        # 2. 64 accepted digests + transitional policy adding a 65th verified digest (reviewer R06):
        #    re-issues the 64 accepted digests unchanged and marks degraded instead of stopping.
        head2 = self.commit_stage_d(kind="transitional", sequence=202, digests=[sixty_four[0], extra_digest])
        self.set_gh_build_record(run_number=101, head_sha=head2, digest=extra_digest, run_id=9002)
        time.sleep(1.1)
        self.github_output.write_text("", encoding="utf-8")
        res2 = self.run_step("issue")
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        _, renewed_raw2, _ = self.branch_tree_and_files()
        renewed2 = json.loads(renewed_raw2)
        self.assertEqual(renewed2["image_digests"], sixty_four)
        self.assertGreater(renewed2["issued_at"], renewed["issued_at"])
        self.assertEqual(self.parse_outputs()["degraded"], "true")

        # 3. Final policy still collapses the 64-digest list down to the verified digest.
        head3 = self.commit_stage_d(kind="final", sequence=203, digests=[extra_digest])
        self.set_gh_build_record(run_number=101, head_sha=head3, digest=extra_digest, run_id=9002)
        time.sleep(1.1)
        self.github_output.write_text("", encoding="utf-8")
        res3 = self.run_step("issue")
        self.assertEqual(res3.returncode, 0, res3.stdout + res3.stderr)
        _, collapsed_raw, _ = self.branch_tree_and_files()
        self.assertEqual(json.loads(collapsed_raw)["image_digests"], [extra_digest])
        self.assertEqual(self.parse_outputs()["degraded"], "false")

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

    def test_included_git_config_extraheader_is_copied_to_both_private_repos(self) -> None:
        placeholder = "AUTHORIZATION: basic cGxhY2Vob2xkZXItdG9rZW4="
        extra_cfg = self.root / "included.gitconfig"
        extra_cfg.write_text(
            f'[http "https://example.invalid/"]\n\textraheader = "{placeholder}"\n',
            encoding="utf-8",
        )
        self._git(self.checkout, "config", "--local", "include.path", str(extra_cfg))

        # Wrap git to record every command's argv and verify the header never appears there.
        real_git = shutil.which("git")
        assert real_git is not None
        git_argv_log = self.root / "git-argv.jsonl"
        git_double = self.bin_dir / "git"
        git_double.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import json, os, sys
                with open({str(git_argv_log)!r}, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(sys.argv[1:]) + "\\n")
                os.execv({real_git!r}, [{real_git!r}, *sys.argv[1:]])
                """
            ),
            encoding="utf-8",
        )
        git_double.chmod(0o755)
        self.addCleanup(git_double.unlink, missing_ok=True)

        # Call init_private_repo (which calls copy_checkout_git_auth) through the script
        # for two private repositories (main-repo and custody-repo).
        repo1 = self.root / "priv-main"
        repo2 = self.root / "priv-custody"
        res = subprocess.run(
            [
                "bash",
                "-c",
                'source tools/custody-list-step.sh && init_private_repo "$1" && init_private_repo "$2"',
                "_",
                str(repo1),
                str(repo2),
            ],
            cwd=self.checkout,
            env=self.make_env(),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn(placeholder, res.stdout)
        self.assertNotIn(placeholder, res.stderr)
        logged_argvs = git_argv_log.read_text(encoding="utf-8")
        self.assertNotIn(placeholder, logged_argvs)

        for repo in (repo1, repo2):
            cfg = repo / ".git/config"
            self.assertEqual(cfg.stat().st_mode & 0o777, 0o600, f"{cfg} mode must be 0600")
            val = subprocess.check_output(
                [real_git, "-C", str(repo), "config", "--local", "--no-includes", "--get", "http.https://example.invalid/.extraheader"],
                text=True,
            ).strip()
            self.assertEqual(val, placeholder)

    def test_unusable_stage_d_policy_on_main_degrades_with_p_and_refuses_without_p(self) -> None:
        now = int(time.time())
        prior_l, prior_b = signed_pair_bytes([D1], issued_at=now - 500)

        def commit_raw_stage_d(case: str) -> None:
            target = self.checkout / "trust-page/gcp/stage-d-accepted.json"
            if target.is_symlink() or target.exists():
                target.unlink()
            if case == "missing":
                self._git(self.checkout, "rm", "-f", "--ignore-unmatch", "trust-page/gcp/stage-d-accepted.json")
            elif case == "not a regular file":
                target.parent.mkdir(parents=True, exist_ok=True)
                target.symlink_to("other-target.json")
                self._git(self.checkout, "add", "trust-page/gcp/stage-d-accepted.json")
            elif case == "too large":
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"{" + b" " * (cl.MAX_POLICY_BYTES + 10) + b"}\n")
                self._git(self.checkout, "add", "trust-page/gcp/stage-d-accepted.json")
            elif case == "not valid":
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("{invalid json", encoding="utf-8")
                self._git(self.checkout, "add", "trust-page/gcp/stage-d-accepted.json")
            else:
                raise AssertionError(case)
            self._git(self.checkout, "commit", "-qm", f"stage-d {case}")
            self._git(self.checkout, "push", "-q", "origin", "main")

        for case in ("missing", "not a regular file", "too large", "not valid"):
            commit_raw_stage_d(case)
            # With accepted prior P: re-issues P's digests unchanged and marks degraded.
            with self.subTest(case=case, has_prior=True):
                subprocess.run(["git", "update-ref", "-d", "refs/heads/custody-list-gcp"], cwd=self.origin, check=False)
                self.write_custody_branch(prior_l, prior_b)
                self.github_output.write_text("", encoding="utf-8")
                res = self.run_step("issue")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                _, new_raw, _ = self.branch_tree_and_files()
                self.assertEqual(json.loads(new_raw)["image_digests"], [D1])
                self.assertEqual(self.parse_outputs()["degraded"], "true")

            # Without P: stops and signs nothing.
            with self.subTest(case=case, has_prior=False):
                subprocess.run(["git", "update-ref", "-d", "refs/heads/custody-list-gcp"], cwd=self.origin, check=False)
                self.cosign_log.write_text("", encoding="utf-8")
                self.github_output.write_text("", encoding="utf-8")
                res = self.run_step("issue")
                self.assertNotEqual(res.returncode, 0)
                self.assertIsNone(self.custody_sha())
                self.assertEqual(self.github_output.read_text(encoding="utf-8"), "")
                signed = [
                    json.loads(line)
                    for line in self.cosign_log.read_text(encoding="utf-8").splitlines()
                    if json.loads(line)[0] == "sign-blob"
                ]
                self.assertEqual(signed, [])


class StageTests(StepHarness):
    def _site_snapshot(self, site: Path, *, include_custody: bool = False) -> dict[str, str]:
        snap: dict[str, str] = {}
        for path in sorted(site.rglob("*")):
            if path.is_file():
                rel = path.relative_to(site).as_posix()
                if include_custody or rel not in ("gcp/custody-accepted.json", "gcp/custody-accepted.json.bundle"):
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
        before_non_custody = self._site_snapshot(site)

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
                # Start each case from a clean site tree (no custody files).
                (site / "gcp/custody-accepted.json").unlink(missing_ok=True)
                (site / "gcp/custody-accepted.json.bundle").unlink(missing_ok=True)
                full_before = self._site_snapshot(site, include_custody=True)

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

                res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertEqual(len(res.stdout.strip().splitlines()), 1)
                self.assertEqual(self._site_snapshot(site), before_non_custody)
                dst_l = site / "gcp/custody-accepted.json"
                dst_b = site / "gcp/custody-accepted.json.bundle"
                if expected is None:
                    self.assertFalse(dst_l.exists())
                    self.assertFalse(dst_b.exists())
                    self.assertEqual(self._site_snapshot(site, include_custody=True), full_before)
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
                #!{sys.executable} -S
                import os, pathlib, subprocess, sys, time
                subprocess.check_call([{real_mv!r}, *sys.argv[1:]])
                if any(arg.endswith("/custody-accepted.json") for arg in sys.argv[1:]):
                    marker = pathlib.Path({str(moved_marker)!r})
                    tmp_m = marker.with_suffix(".tmp")
                    tmp_m.write_text("done", encoding="utf-8")
                    os.replace(tmp_m, marker)
                    deadline = time.monotonic() + 15.0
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
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not moved_marker.exists():
            time.sleep(0.02)
        self.assertTrue(moved_marker.exists(), "mv double never reached the window between the two moves")
        # Confirm we actually caught the window where destination 1 exists and destination 2 does not.
        self.assertTrue((site / "gcp/custody-accepted.json").exists())
        self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())

        proc.terminate()
        release_marker.write_text("go", encoding="utf-8")
        proc.communicate(timeout=15)

        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse((site / "gcp/custody-accepted.json").exists())
        self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())
        leftover_temps = list((site / "gcp").glob(".custody-accepted*"))
        self.assertEqual(leftover_temps, [])
        self.assertFalse(os.path.lexists(site / "gcp/.custody-stage"))
        self.assertEqual(self._site_snapshot(site), before_snap)
        self.assertEqual(self.main_sha(), before_main, "refs/heads/main must never change")

    def test_worker_ended_at_every_last_step_and_mismatched_marker_installs_nothing(self) -> None:
        now = int(time.time())
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        site = self.checkout / "trust-page"
        (site / "gcp/custody-accepted.json").unlink(missing_ok=True)
        (site / "gcp/custody-accepted.json.bundle").unlink(missing_ok=True)
        full_before = self._site_snapshot(site, include_custody=True)

        def run_install(out_dir: Path) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [
                    "bash",
                    "-c",
                    'source tools/custody-list-step.sh && install_staged_pair "$1" "$2"',
                    "_",
                    str(out_dir),
                    str(site),
                ],
                cwd=self.checkout,
                env=self.make_env(),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )

        # Build each incomplete or mismatched private output directory.
        marker_good = json.dumps(
            {
                "list_sha256": hashlib.sha256(good_l).hexdigest(),
                "bundle_sha256": hashlib.sha256(good_b).hexdigest(),
                "winner": "branch",
                "issued_at": now - 100,
            },
            sort_keys=True,
        )
        cases = (
            "after first file only",
            "after second file without marker",
            "in the middle of marker",
            "marker list hash mismatch",
            "marker bundle hash mismatch",
        )
        for label in cases:
            with self.subTest(state=label):
                out_dir = self.root / f"stage-state-{label.replace(' ', '-')}"
                out_dir.mkdir()
                if label == "after first file only":
                    (out_dir / "custody-accepted.json").write_bytes(good_l)
                elif label == "after second file without marker":
                    (out_dir / "custody-accepted.json").write_bytes(good_l)
                    (out_dir / "custody-accepted.json.bundle").write_bytes(good_b)
                elif label == "in the middle of marker":
                    (out_dir / "custody-accepted.json").write_bytes(good_l)
                    (out_dir / "custody-accepted.json.bundle").write_bytes(good_b)
                    (out_dir / cl.STAGE_MARKER_NAME).write_text(marker_good[: len(marker_good) // 2], encoding="utf-8")
                elif label == "marker list hash mismatch":
                    (out_dir / "custody-accepted.json").write_bytes(good_l + b"\n")
                    (out_dir / "custody-accepted.json.bundle").write_bytes(good_b)
                    (out_dir / cl.STAGE_MARKER_NAME).write_text(marker_good + "\n", encoding="utf-8")
                elif label == "marker bundle hash mismatch":
                    (out_dir / "custody-accepted.json").write_bytes(good_l)
                    (out_dir / "custody-accepted.json.bundle").write_bytes(good_b + b"\n")
                    (out_dir / cl.STAGE_MARKER_NAME).write_text(marker_good + "\n", encoding="utf-8")
                res = run_install(out_dir)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertEqual(self._site_snapshot(site, include_custody=True), full_before)
                self.assertFalse((site / "gcp/custody-accepted.json").exists())
                self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())

        # Also end stage-work end-to-end right before writing the marker: site stays untouched.
        self.write_custody_branch(good_l, good_b)
        self.serve_pair("trust.trustedrouter.com", None, None)
        real_py = sys.executable
        py_stop_marker = self.bin_dir / "python3"
        orig_py_content = py_stop_marker.read_text(encoding="utf-8")
        py_stop_marker.write_text(
            f"#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = write-stage-marker ]; then exit 137; fi; done\nexec {real_py} \"$@\"\n",
            encoding="utf-8",
        )
        py_stop_marker.chmod(0o755)
        try:
            res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(self._site_snapshot(site, include_custody=True), full_before)
            self.assertFalse((site / "gcp/custody-accepted.json").exists())
            self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())
        finally:
            py_stop_marker.write_text(orig_py_content, encoding="utf-8")
            py_stop_marker.chmod(0o755)

    def test_hanging_term_ignoring_git_curl_or_cosign_ends_within_limits_and_leaves_no_process(self) -> None:
        now = int(time.time())
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        site = self.checkout / "trust-page"
        (site / "gcp/custody-accepted.json").unlink(missing_ok=True)
        (site / "gcp/custody-accepted.json.bundle").unlink(missing_ok=True)
        full_before = self._site_snapshot(site, include_custody=True)
        pgid_file = self.root / "hang.pgid"

        def run_hang_case(
            work_timeout: int,
            work_grace: int,
            cmd_timeout: int,
            *,
            extra_env: dict[str, str],
            max_after_start: float,
            comm_timeout: int = 25,
        ) -> None:
            before_main = self.main_sha()
            pgid_file.unlink(missing_ok=True)
            proc = subprocess.Popen(
                [
                    "bash",
                    "-c",
                    'source tools/custody-list-step.sh && stage_with_limits "$1" "$2" "$3" "$4" "$5"',
                    "_",
                    str(site),
                    "https://trust.trustedrouter.com",
                    str(work_timeout),
                    str(work_grace),
                    str(cmd_timeout),
                ],
                cwd=self.checkout,
                env=self.make_env(extra_env),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            # Wait for the hanging child to write its pgid marker before timing the bound.
            marker_deadline = time.monotonic() + 15.0
            marker_ready = False
            while time.monotonic() < marker_deadline:
                if pgid_file.exists() and "\n" in pgid_file.read_text(encoding="utf-8"):
                    marker_ready = True
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.02)
            t_started = time.monotonic()
            out, err = proc.communicate(timeout=comm_timeout)
            after_start = time.monotonic() - t_started
            self.assertEqual(self.main_sha(), before_main, "refs/heads/main must never change")
            self.assertEqual(proc.returncode, 0, out + err)
            self.assertTrue(marker_ready, f"hanging child did not write pgid marker before stage returned: {out + err}")
            self.assertLess(after_start, max_after_start)
            pgids = [int(line.strip()) for line in pgid_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertTrue(pgids)
            for pgid in pgids:
                self.assertFalse(cl._group_alive(pgid), f"process group {pgid} survived stage")
            self.assertEqual(self._site_snapshot(site, include_custody=True), full_before)

        # 1. TERM-ignoring curl (inner run-bounded limit of 3s, well below outer 15s).
        subprocess.run(["git", "update-ref", "-d", "refs/heads/custody-list-gcp"], cwd=self.origin, check=False)
        run_hang_case(
            15, 5, 3,
            extra_env={"CURL_HANG": "1", "HANG_PGID_FILE": str(pgid_file)},
            max_after_start=10.0,
        )

        # 2. TERM-ignoring curl stopped by outer timeout -k (6s + 5s grace > STOP_OVERHEAD_SECONDS)
        #    while cmd_timeout is 20s.
        run_hang_case(
            6, 5, 20,
            extra_env={"CURL_HANG": "1", "HANG_PGID_FILE": str(pgid_file)},
            max_after_start=14.0,
        )

        # 3. TERM-ignoring cosign with valid branch and live (inner 3s limit per candidate, outer 18s).
        self.write_custody_branch(good_l, good_b)
        self.serve_pair("trust.trustedrouter.com", good_l, good_b)
        run_hang_case(
            18, 5, 3,
            extra_env={"COSIGN_HANG": "1", "HANG_PGID_FILE": str(pgid_file)},
            max_after_start=15.0,
            comm_timeout=30,
        )

        # 4. TERM-ignoring git fetch with absent live (inner 3s limit, outer 15s).
        self.serve_pair("trust.trustedrouter.com", None, None)
        real_git = shutil.which("git")
        assert real_git is not None
        git_double = self.bin_dir / "git"
        git_double.write_text(
            f"#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = fetch ]; then exec {sys.executable} -S -c 'import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); p = os.environ.get(\"HANG_PGID_FILE\"); p and os.close((lambda fd: (os.write(fd, f\"{{os.getpgrp()}}\\n\".encode(\"ascii\")), fd)[1])(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600))); time.sleep(60)'; fi; done\nexec {real_git} \"$@\"\n",
            encoding="utf-8",
        )
        git_double.chmod(0o755)
        try:
            run_hang_case(
                15, 5, 3,
                extra_env={"HANG_PGID_FILE": str(pgid_file)},
                max_after_start=10.0,
            )
        finally:
            git_double.unlink(missing_ok=True)

    def test_stage_real_constants_hold_for_term_ignoring_command(self) -> None:
        # End-to-end test using the real constants (75s/5s/20s, no shortened limits),
        # confirming a TERM-ignoring curl ends within 20s + 2s grace, leaves no process,
        # and keeps the site tree byte-identical.
        site = self.checkout / "trust-page"
        (site / "gcp/custody-accepted.json").unlink(missing_ok=True)
        (site / "gcp/custody-accepted.json.bundle").unlink(missing_ok=True)
        full_before = self._site_snapshot(site, include_custody=True)
        pgid_file = self.root / "real-hang.pgid"
        subprocess.run(["git", "update-ref", "-d", "refs/heads/custody-list-gcp"], cwd=self.origin, check=False)
        t0 = time.monotonic()
        res = self.run_step(
            "stage", str(site), "https://trust.trustedrouter.com",
            extra_env={
                "CURL_HANG": "1",
                "HANG_PGID_FILE": str(pgid_file),
                "CUSTODY_STAGE_CMD_TIMEOUT": "1",
            },
            timeout=45,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertGreaterEqual(elapsed, 20.0)
        self.assertLess(elapsed, 35.0)
        pgids = [int(line.strip()) for line in pgid_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertTrue(pgids)
        for pgid in pgids:
            self.assertFalse(cl._group_alive(pgid), f"process group {pgid} survived real-limit stage")
        self.assertEqual(self._site_snapshot(site, include_custody=True), full_before)

    def test_preexisting_site_custody_files_are_removed_and_copies_hashed_before_rename(self) -> None:
        now = int(time.time())
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        site = self.checkout / "trust-page"
        dst_l = site / "gcp/custody-accepted.json"
        dst_b = site / "gcp/custody-accepted.json.bundle"
        before_non_custody = self._site_snapshot(site)

        def seed_site(kind: str) -> None:
            dst_l.unlink(missing_ok=True)
            dst_b.unlink(missing_ok=True)
            if kind in ("lone list", "both"):
                dst_l.write_bytes(b"unchecked list bytes from main\n")
            if kind in ("lone bundle", "both"):
                dst_b.write_bytes(b"unchecked bundle bytes from main\n")

        # Every pre-existing shape (lone list, lone bundle, both) x (no candidate,
        # valid candidate, worker ended before marker, missing timeout tool).
        for seed in ("lone list", "lone bundle", "both"):
            # 1. No candidate -> both paths removed.
            with self.subTest(seed=seed, outcome="no candidate"):
                seed_site(seed)
                subprocess.run(["git", "update-ref", "-d", "refs/heads/custody-list-gcp"], cwd=self.origin, check=False)
                self.serve_pair("trust.trustedrouter.com", None, None)
                res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertFalse(dst_l.exists())
                self.assertFalse(dst_b.exists())
                self.assertEqual(self._site_snapshot(site), before_non_custody)

            # 2. Valid candidate -> replaced with exact verified pair.
            with self.subTest(seed=seed, outcome="valid candidate"):
                seed_site(seed)
                self.write_custody_branch(good_l, good_b)
                self.serve_pair("trust.trustedrouter.com", None, None)
                res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertEqual(dst_l.read_bytes(), good_l)
                self.assertEqual(dst_b.read_bytes(), good_b)
                self.assertEqual(self._site_snapshot(site), before_non_custody)

            # 3. Worker ended before writing marker -> both paths removed.
            with self.subTest(seed=seed, outcome="worker ended"):
                seed_site(seed)
                self.write_custody_branch(good_l, good_b)
                self.serve_pair("trust.trustedrouter.com", None, None)
                py_path = self.bin_dir / "python3"
                orig_py = py_path.read_text(encoding="utf-8")
                py_path.write_text(
                    f"#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = write-stage-marker ]; then exit 137; fi; done\nexec {sys.executable} -S \"$@\"\n",
                    encoding="utf-8",
                )
                py_path.chmod(0o755)
                try:
                    res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                finally:
                    py_path.write_text(orig_py, encoding="utf-8")
                    py_path.chmod(0o755)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertFalse(dst_l.exists())
                self.assertFalse(dst_b.exists())
                self.assertEqual(self._site_snapshot(site), before_non_custody)

        # 4. Missing timeout binary -> pre-existing custody files are STILL removed.
        # Build an explicit minimal PATH containing every outside tool stage needs,
        # prove completeness with a positive control (timeout present -> pair installed),
        # then remove ONLY timeout and verify pre-existing files are gone and nothing installs.
        self.write_custody_branch(good_l, good_b)
        self.serve_pair("trust.trustedrouter.com", None, None)
        no_timeout_bin = self.root / "no-timeout-bin"
        no_timeout_bin.mkdir()
        stage_path_env = f"{self.bin_dir}:{os.environ['PATH']}"
        for tool in (
            "bash",
            "rm",
            "mktemp",
            "chmod",
            "mkdir",
            "cp",
            "mv",
            "head",
            "wc",
            "tr",
            "date",
            "git",
            "openssl",
            "python3",
            "cosign",
            "curl",
            "timeout",
        ):
            found = shutil.which(tool, path=stage_path_env)
            if found:
                (no_timeout_bin / tool).symlink_to(found)

        # Positive control: with timeout linked in this minimal PATH, stage installs the pair
        # (and works across absolute path, relative path, and `bash custody-list-step.sh` from another dir).
        for call_label, call_cwd, call_script in (
            ("relative path", self.checkout, "tools/custody-list-step.sh"),
            ("absolute path", self.checkout, str(self.checkout / "tools/custody-list-step.sh")),
            ("bare filename from tools dir", self.checkout / "tools", "custody-list-step.sh"),
            ("relative path from another dir", self.checkout / "trust-page", "../tools/custody-list-step.sh"),
        ):
            with self.subTest(control=call_label):
                seed_site("both")
                ctl = subprocess.run(
                    ["bash", call_script, "stage", str(site), "https://trust.trustedrouter.com"],
                    cwd=call_cwd,
                    env=self.make_env({"PATH": str(no_timeout_bin)}),
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(ctl.returncode, 0, ctl.stdout + ctl.stderr)
                self.assertEqual(ctl.stderr, "", ctl.stderr)
                self.assertEqual(dst_l.read_bytes(), good_l)
                self.assertEqual(dst_b.read_bytes(), good_b)
                self.assertEqual(self._site_snapshot(site), before_non_custody)

        # Now remove ONLY timeout from the same directory: stage still removes pre-existing files.
        (no_timeout_bin / "timeout").unlink()
        seed_site("both")
        res = self.run_step(
            "stage",
            str(site),
            "https://trust.trustedrouter.com",
            extra_env={"PATH": str(no_timeout_bin)},
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stderr, "", res.stderr)
        self.assertFalse(dst_l.exists())
        self.assertFalse(dst_b.exists())
        self.assertEqual(self._site_snapshot(site), before_non_custody)

        # 5. Copy, then hash, then rename. Each of the two copies in the private
        #    staging directory is hashed on its own: with only the list's copy
        #    changed, and with only the bundle's copy changed (the worker's own
        #    files and the other copy untouched), the pair is refused, the copies
        #    are removed and nothing is installed. With neither changed, the same
        #    stand-in installs the pair.
        real_cp = shutil.which("cp")
        assert real_cp is not None
        for changed_copy in ("custody-accepted.json", "custody-accepted.json.bundle", None):
            with self.subTest(changed_copy=changed_copy):
                seed_site("lone list")
                self.write_custody_branch(good_l, good_b)
                self.serve_pair("trust.trustedrouter.com", None, None)
                copies_log = self.root / "copies.log"
                copies_log.write_text("", encoding="utf-8")
                cp_double = self.bin_dir / "cp"
                cp_double.write_text(
                    textwrap.dedent(
                        f"""\
                        #!{sys.executable} -S
                        import pathlib, subprocess, sys
                        subprocess.check_call([{real_cp!r}, *sys.argv[1:]])
                        dst = sys.argv[-1]
                        if "/.custody-stage/" in dst:
                            with open({str(copies_log)!r}, "a", encoding="utf-8") as log:
                                log.write(dst.rsplit("/", 1)[1] + "\\n")
                            if dst.rsplit("/", 1)[1] == {changed_copy!r}:
                                p = pathlib.Path(dst)
                                p.write_bytes(p.read_bytes() + b"\\n")
                        """
                    ),
                    encoding="utf-8",
                )
                cp_double.chmod(0o755)
                try:
                    res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                finally:
                    cp_double.unlink(missing_ok=True)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                # Both copies were made, in this order, whatever was changed.
                self.assertEqual(
                    copies_log.read_text(encoding="utf-8").splitlines(),
                    ["custody-accepted.json", "custody-accepted.json.bundle"],
                )
                if changed_copy is None:
                    self.assertIn("stage: staged branch custody list", res.stdout)
                    self.assertEqual(dst_l.read_bytes(), good_l)
                    self.assertEqual(dst_b.read_bytes(), good_b)
                else:
                    self.assertIn("stage: nothing staged (staged copies did not match marker)", res.stdout)
                    self.assertFalse(os.path.lexists(dst_l))
                    self.assertFalse(os.path.lexists(dst_b))
                self.assertEqual(list((site / "gcp").glob(".custody-accepted*")), [])
                self.assertFalse(os.path.lexists(site / "gcp/.custody-stage"))
                self.assertEqual(self._site_snapshot(site), before_non_custody)

    def test_stage_stages_nothing_while_a_destination_is_occupied(self) -> None:
        # The seventh review's second case. The removal at the start of stage is
        # best effort. If something is still at one of the two destinations after
        # it (a directory that could not be emptied, a link that was left),
        # nothing is staged: no file is moved into or over what is there, the
        # other destination stays absent, and the line says why.
        now = int(time.time())
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        site = self.checkout / "trust-page"
        gcp = site / "gcp"
        gcp.mkdir(parents=True, exist_ok=True)
        destinations = {
            "list": gcp / "custody-accepted.json",
            "bundle": gcp / "custody-accepted.json.bundle",
        }
        private = gcp / ".custody-stage"
        occupied_line = "stage: nothing staged (a custody path is occupied and could not be cleared)"

        def unlock(path: Path) -> None:
            for directory, _subdirs, _files in os.walk(path):
                os.chmod(directory, 0o700)

        def clear() -> None:
            for path in (*destinations.values(), private):
                if path.is_symlink() or path.is_file():
                    path.unlink()
                elif path.is_dir():
                    unlock(path)
                    shutil.rmtree(path)

        self.addCleanup(clear)

        def stage() -> subprocess.CompletedProcess[str]:
            self.write_custody_branch(good_l, good_b)
            self.serve_pair("trust.trustedrouter.com", None, None)
            return self.run_step("stage", str(site), "https://trust.trustedrouter.com")

        def tree(path: Path) -> list[tuple[str, int, bytes]]:
            entries = []
            for found in sorted(path.rglob("*")):
                content = found.read_bytes() if found.is_file() and not found.is_symlink() else b""
                entries.append((str(found.relative_to(path)), found.lstat().st_mode, content))
            return entries

        # A directory that the real rm cannot empty, at each destination in turn.
        # (A user who may write anywhere would empty it: then this part shows
        # nothing, and the stand-in below still does.)
        if os.geteuid() != 0:
            for which, occupied in destinations.items():
                with self.subTest(real_rm_cannot_empty=which):
                    clear()
                    (occupied / "locked").mkdir(parents=True)
                    (occupied / "locked/keep").write_bytes(b"not this run's\n")
                    os.chmod(occupied / "locked", 0o500)
                    before = tree(occupied)
                    res = stage()
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    self.assertIn(occupied_line, res.stdout)
                    self.assertNotIn("stage: staged", res.stdout)
                    self.assertTrue(occupied.is_dir())
                    self.assertEqual(tree(occupied), before)
                    other = destinations["bundle" if which == "list" else "list"]
                    self.assertFalse(os.path.lexists(other))
                    self.assertFalse(os.path.lexists(private))

        # Whatever kind of thing is left at a destination by a first removal
        # that leaves that one name alone. Only stage's first removal (the one
        # that names the private directory) is changed: every later `rm`, the
        # exit handler's among them, is the real one. So what is still at the
        # destination afterwards was left there by stage itself: it did not
        # write into it, and its exit handler did not remove it either.
        real_rm = shutil.which("rm")
        assert real_rm is not None
        for which, occupied in destinations.items():
            for kind in ("file", "directory", "link to a file", "dangling link"):
                with self.subTest(removal_leaves=which, kind=kind):
                    clear()
                    outside = self.root / "outside-target.txt"
                    outside.write_bytes(b"outside stays\n")
                    if kind == "file":
                        occupied.write_bytes(b"left here\n")
                    elif kind == "directory":
                        occupied.mkdir()
                        (occupied / "keep").write_bytes(b"not this run's\n")
                    elif kind == "link to a file":
                        occupied.symlink_to(outside)
                    else:
                        occupied.symlink_to(self.root / "does-not-exist")
                    before_mode = occupied.lstat().st_mode
                    before_tree = tree(occupied) if kind == "directory" else None
                    rm_double = self.bin_dir / "rm"
                    rm_double.write_text(
                        "\n".join(
                            [
                                f"#!{sys.executable} -S",
                                "import subprocess, sys",
                                "args = sys.argv[1:]",
                                'if any(arg.endswith("/gcp/.custody-stage") for arg in args):',
                                f"    args = [arg for arg in args if not arg.endswith({'/gcp/' + occupied.name!r})]",
                                f"sys.exit(subprocess.call([{real_rm!r}, *args]))",
                                "",
                            ]
                        ),
                        encoding="utf-8",
                    )
                    rm_double.chmod(0o755)
                    try:
                        res = stage()
                    finally:
                        rm_double.unlink(missing_ok=True)
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    self.assertIn(occupied_line, res.stdout)
                    self.assertNotIn("stage: staged", res.stdout)
                    self.assertTrue(os.path.lexists(occupied))
                    self.assertEqual(occupied.lstat().st_mode, before_mode)
                    if kind == "file":
                        self.assertEqual(occupied.read_bytes(), b"left here\n")
                    elif kind == "directory":
                        self.assertEqual(tree(occupied), before_tree)
                    else:
                        self.assertTrue(occupied.is_symlink())
                    self.assertEqual(outside.read_bytes(), b"outside stays\n")
                    other = destinations["bundle" if which == "list" else "list"]
                    self.assertFalse(os.path.lexists(other))
                    self.assertFalse(os.path.lexists(private))

        # With both destinations free the same candidate is staged.
        clear()
        res = stage()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("stage: staged branch custody list", res.stdout)
        self.assertEqual(destinations["list"].read_bytes(), good_l)
        self.assertEqual(destinations["bundle"].read_bytes(), good_b)
        self.assertFalse(os.path.lexists(private))

    def _workflow_step_script(self, step_name: str) -> str:
        # The `run: |` block of one step of publish-trust-page.yml, taken from the
        # workflow file itself so that the test runs what the workflow runs.
        lines = (TOOLS_DIR.parent / ".github/workflows/publish-trust-page.yml").read_text(encoding="utf-8").splitlines()
        start = lines.index(f"      - name: {step_name}")
        self.assertEqual(lines[start + 1], "        run: |")
        block: list[str] = []
        for line in lines[start + 2 :]:
            if line.strip() and not line.startswith("          "):
                break
            block.append(line[10:])
        script = "\n".join(block).strip() + "\n"
        self.assertIn("custody-stage", script)
        return script

    def test_stage_works_in_one_private_directory_and_touches_nothing_it_did_not_create(self) -> None:
        # The sixth review's first case, and its relatives. Names beside the
        # destinations that a commit can put on main are ordinary files: stage
        # neither writes into them nor changes their mode. Whatever is at the
        # private directory's own name is removed first; if it cannot be removed,
        # nothing is staged and it is left as it was.
        now = int(time.time())
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        site = self.checkout / "trust-page"
        gcp = site / "gcp"
        gcp.mkdir(parents=True, exist_ok=True)
        dst_l = gcp / "custody-accepted.json"
        dst_b = gcp / "custody-accepted.json.bundle"
        private = gcp / ".custody-stage"

        def fresh_candidate() -> None:
            self.write_custody_branch(good_l, good_b)
            self.serve_pair("trust.trustedrouter.com", None, None)

        def clear() -> None:
            for path in (dst_l, dst_b):
                if os.path.lexists(path):
                    path.unlink()
            if private.is_dir() and not private.is_symlink():
                shutil.rmtree(private)
            elif os.path.lexists(private):
                private.unlink()

        # A directory at each of the old temporary names for many process ids, and
        # many files matching the old patterns: untouched, and the pair is staged.
        planted_dirs = []
        for pid in range(1, 400):
            planted = gcp / f".custody-accepted.json.stage.{pid}"
            planted.mkdir()
            (planted / "innocent.txt").write_bytes(b"ordinary content\n")
            planted_dirs.append(planted)
        for index in range(300):
            (gcp / f".custody-accepted.json.bundle.stage.x{index}").write_bytes(b"ordinary\n")
        fresh_candidate()
        res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("stage: staged branch custody list", res.stdout)
        self.assertEqual(dst_l.read_bytes(), good_l)
        self.assertEqual(dst_b.read_bytes(), good_b)
        self.assertFalse(os.path.lexists(private))
        for planted in planted_dirs:
            self.assertEqual(planted.stat().st_mode & 0o777, 0o755)
            self.assertEqual(sorted(child.name for child in planted.iterdir()), ["innocent.txt"])
        self.assertEqual(len(list(gcp.glob(".custody-accepted.json.bundle.stage.x*"))), 300)
        for planted in planted_dirs:
            shutil.rmtree(planted)
        for leftover in gcp.glob(".custody-accepted.json.bundle.stage.x*"):
            leftover.unlink()

        # Something at the private directory's own name: removed first, then staged.
        for kind in ("file", "directory with content", "link to a file", "dangling link"):
            with self.subTest(at_private_directory=kind):
                clear()
                outside = self.root / "outside-target.txt"
                outside.write_bytes(b"outside stays\n")
                if kind == "file":
                    private.write_bytes(b"main put a file here\n")
                elif kind == "directory with content":
                    (private / "deep").mkdir(parents=True)
                    (private / "deep/custody-accepted.json").write_bytes(b"main bytes\n")
                elif kind == "link to a file":
                    private.symlink_to(outside)
                else:
                    private.symlink_to(self.root / "does-not-exist")
                fresh_candidate()
                res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("stage: staged branch custody list", res.stdout)
                self.assertEqual(dst_l.read_bytes(), good_l)
                self.assertEqual(dst_b.read_bytes(), good_b)
                self.assertFalse(os.path.lexists(private))
                self.assertEqual(outside.read_bytes(), b"outside stays\n")

        # The private directory's name is taken and stage's first removal leaves it
        # there: mkdir fails, nothing is staged, and what was there is left as it
        # was. Only that first removal (the one call that names both destinations)
        # is changed: every later `rm`, the exit handler's among them, is the real
        # one. So what is still at the name afterwards was left there by stage
        # itself: it did not take it for this run's directory, and its exit
        # handler did not remove it either.
        real_rm = shutil.which("rm")
        assert real_rm is not None
        outside = self.root / "outside-target.txt"
        outside_dir = self.root / "outside-directory"
        outside_dir.mkdir()
        (outside_dir / "inside.txt").write_bytes(b"outside stays too\n")
        for kind in (
            "directory with content",
            "file",
            "link to a file",
            "link to a directory",
            "dangling link",
            "named pipe",
        ):
            with self.subTest(first_removal_leaves=kind):
                clear()
                outside.write_bytes(b"outside stays\n")
                if kind == "directory with content":
                    (private / "kept").mkdir(parents=True)
                    (private / "kept/file.txt").write_bytes(b"not ours\n")
                elif kind == "file":
                    private.write_bytes(b"not ours\n")
                elif kind == "link to a file":
                    private.symlink_to(outside)
                elif kind == "link to a directory":
                    private.symlink_to(outside_dir, target_is_directory=True)
                elif kind == "dangling link":
                    private.symlink_to(self.root / "does-not-exist")
                else:
                    os.mkfifo(private)
                before_mode = private.lstat().st_mode
                rm_double = self.bin_dir / "rm"
                rm_double.write_text(
                    "\n".join(
                        [
                            f"#!{sys.executable} -S",
                            "import subprocess, sys",
                            "args = sys.argv[1:]",
                            f"names_both = all(any(arg.endswith('/gcp/' + name) for arg in args) for name in ({dst_l.name!r}, {dst_b.name!r}))",
                            "if names_both:",
                            f"    args = [arg for arg in args if not arg.endswith({'/gcp/' + private.name!r})]",
                            f"sys.exit(subprocess.call([{real_rm!r}, *args]))",
                            "",
                        ]
                    ),
                    encoding="utf-8",
                )
                rm_double.chmod(0o755)
                fresh_candidate()
                try:
                    res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
                finally:
                    rm_double.unlink(missing_ok=True)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("nothing staged (private staging directory could not be created)", res.stdout)
                self.assertNotIn("stage: staged", res.stdout)
                self.assertFalse(os.path.lexists(dst_l))
                self.assertFalse(os.path.lexists(dst_b))
                self.assertTrue(os.path.lexists(private))
                self.assertEqual(private.lstat().st_mode, before_mode)
                if kind == "directory with content":
                    self.assertEqual((private / "kept/file.txt").read_bytes(), b"not ours\n")
                    self.assertEqual(sorted(child.name for child in private.iterdir()), ["kept"])
                elif kind == "file":
                    self.assertEqual(private.read_bytes(), b"not ours\n")
                elif kind == "named pipe":
                    self.assertTrue(stat.S_ISFIFO(private.lstat().st_mode))
                else:
                    self.assertTrue(private.is_symlink())
                self.assertEqual(outside.read_bytes(), b"outside stays\n")
                self.assertEqual(sorted(child.name for child in outside_dir.iterdir()), ["inside.txt"])
                self.assertEqual((outside_dir / "inside.txt").read_bytes(), b"outside stays too\n")
        clear()

    def test_stage_ended_by_force_at_each_step_then_mandatory_step_leaves_pair_or_nothing(self) -> None:
        # Stage is ended with signal 9 after each of its own steps. Whatever it
        # leaves, the workflow's mandatory step after staging (run here from the
        # workflow file) leaves both files of the verified pair or neither custody
        # path, and no private directory.
        now = int(time.time())
        good_l, good_b = signed_pair_bytes([D1], issued_at=now - 100)
        site = self.checkout / "trust-page"
        gcp = site / "gcp"
        gcp.mkdir(parents=True, exist_ok=True)
        dst_l = gcp / "custody-accepted.json"
        dst_b = gcp / "custody-accepted.json.bundle"
        private = gcp / ".custody-stage"
        pre_script = self._workflow_step_script("Clear custody paths before staging")
        post_script = self._workflow_step_script("Verify custody staging output")
        before_main = self.main_sha()

        # name: (the tool whose stand-in ends the caller, before or after doing its
        # own work, the end of the last argument that marks the step)
        stop_points = {
            "after mkdir": ("chmod", "before", "/.custody-stage"),
            "after the first copy": ("cp", "after", "/.custody-stage/custody-accepted.json"),
            "after the second copy": ("cp", "after", "/.custody-stage/custody-accepted.json.bundle"),
            "after the hash check": ("mv", "before", "/gcp/custody-accepted.json"),
            "after the first rename": ("mv", "after", "/gcp/custody-accepted.json"),
            "after the second rename": ("mv", "after", "/gcp/custody-accepted.json.bundle"),
        }

        for name, (tool, when, suffix) in stop_points.items():
            with self.subTest(stop=name):
                for path in (dst_l, dst_b):
                    if os.path.lexists(path):
                        path.unlink()
                if os.path.lexists(private):
                    shutil.rmtree(private)
                self.write_custody_branch(good_l, good_b)
                self.serve_pair("trust.trustedrouter.com", None, None)
                real_tool = shutil.which(tool)
                assert real_tool is not None
                double = self.bin_dir / tool
                double.write_text(
                    "\n".join(
                        [
                            f"#!{sys.executable} -S",
                            "import os, subprocess, sys",
                            f"hit = sys.argv[-1].endswith({suffix!r})",
                            f"if hit and {when!r} == 'before':",
                            "    os.kill(os.getppid(), 9)",
                            "    sys.exit(0)",
                            f"rc = subprocess.call([{real_tool!r}, *sys.argv[1:]])",
                            f"if hit and {when!r} == 'after':",
                            "    os.kill(os.getppid(), 9)",
                            "sys.exit(rc)",
                            "",
                        ]
                    ),
                    encoding="utf-8",
                )
                double.chmod(0o755)
                try:
                    r_pre = subprocess.run(
                        ["bash", "-c", pre_script], cwd=self.checkout, capture_output=True, text=True, timeout=15, check=False
                    )
                    self.assertEqual(r_pre.returncode, 0, r_pre.stdout + r_pre.stderr)
                    stage = subprocess.run(
                        ["bash", "tools/custody-list-step.sh", "stage", "trust-page", "https://trust.trustedrouter.com"],
                        cwd=self.checkout,
                        env=self.make_env(),
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                finally:
                    double.unlink(missing_ok=True)
                self.assertEqual(stage.returncode, -9, stage.stdout + stage.stderr)
                # Stage was ended where the test meant it to be: the private
                # directory is still there, since only its last step removes it.
                self.assertTrue(private.is_dir(), name)

                r_post = subprocess.run(
                    ["bash", "-c", post_script], cwd=self.checkout, capture_output=True, text=True, timeout=15, check=False
                )
                self.assertEqual(r_post.returncode, 0, r_post.stdout + r_post.stderr)
                self.assertFalse(os.path.lexists(private))
                if name == "after the second rename":
                    self.assertEqual(dst_l.read_bytes(), good_l)
                    self.assertEqual(dst_b.read_bytes(), good_b)
                else:
                    self.assertFalse(os.path.lexists(dst_l))
                    self.assertFalse(os.path.lexists(dst_b))
        self.assertEqual(self.main_sha(), before_main, "refs/heads/main must never change")

    def test_real_mandatory_checks_plus_stage_never_publish_lone_main_custody_file(self) -> None:
        # Reproduce the full Pages boundary (mandatory checkers + stage): a lone
        # custody file on main passes the unchanged mandatory copy/signature checkers,
        # and stage removes it before upload even with no custody candidate.
        repo_trust_page = TOOLS_DIR.parent / "trust-page"
        site = self.checkout / "trust-page"
        shutil.rmtree(site)
        shutil.copytree(repo_trust_page, site)

        spec_sigs = importlib.util.spec_from_file_location(
            "test_check_trust_sigs", TOOLS_DIR / "check-trust-signatures.py"
        )
        assert spec_sigs is not None and spec_sigs.loader is not None
        check_sigs = importlib.util.module_from_spec(spec_sigs)
        spec_sigs.loader.exec_module(check_sigs)

        spec_copies = importlib.util.spec_from_file_location(
            "test_check_trust_copies", TOOLS_DIR / "check-trust-copies.py"
        )
        assert spec_copies is not None and spec_copies.loader is not None
        check_copies = importlib.util.module_from_spec(spec_copies)
        spec_copies.loader.exec_module(check_copies)

        lone = site / "gcp/custody-accepted.json"
        lone.parent.mkdir(parents=True, exist_ok=True)
        lone.write_bytes(b"unchecked main custody bytes\n")

        self.assertIsNone(check_sigs.plane_of("gcp/custody-accepted.json"))
        pass_cosign = self.root / "pass-cosign"
        pass_cosign.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        pass_cosign.chmod(0o755)
        self.assertEqual(check_sigs.problems(site, cosign=str(pass_cosign)), [])
        self.assertEqual(check_copies.problems(site), [])

        subprocess.run(["git", "update-ref", "-d", "refs/heads/custody-list-gcp"], cwd=self.origin, check=False)
        self.serve_pair("trust.trustedrouter.com", None, None)
        res = self.run_step("stage", str(site), "https://trust.trustedrouter.com")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(lone.exists())
        self.assertFalse((site / "gcp/custody-accepted.json.bundle").exists())

    def test_stage_stops_background_survivor_of_exited_command(self) -> None:
        # Reviewer R07 / R1: a command that spawns a background child in its process
        # group and exits (non-zero or zero) must have the survivor stopped before
        # stage returns.
        site = self.checkout / "trust-page"
        subprocess.run(["git", "update-ref", "-d", "refs/heads/custody-list-gcp"], cwd=self.origin, check=False)
        for exit_code in (22, 0):
            with self.subTest(exit_code=exit_code):
                pid_file = self.root / f"stage-survivor-{exit_code}.pid"
                child_code = (
                    "import os, time\n"
                    f"p = {str(pid_file)!r}\n"
                    "tmp_p = p + '.tmp'\n"
                    "open(tmp_p, 'w', encoding='utf-8').write(str(os.getpid()))\n"
                    "os.replace(tmp_p, p)\n"
                    "time.sleep(120)\n"
                )
                curl_path = self.bin_dir / "curl"
                orig_curl = curl_path.read_text(encoding="utf-8")
                curl_path.write_text(
                    f"#!{sys.executable} -S\n"
                    "import pathlib, subprocess, sys, time\n"
                    f"subprocess.Popen([sys.executable, '-S', '-c', {child_code!r}])\n"
                    f"p = pathlib.Path({str(pid_file)!r})\n"
                    "while not p.exists(): time.sleep(0.01)\n"
                    f"sys.exit({exit_code})\n",
                    encoding="utf-8",
                )
                curl_path.chmod(0o755)
                try:
                    res = self.run_step("stage", str(site), "https://trust.trustedrouter.com", timeout=30)
                finally:
                    curl_path.write_text(orig_curl, encoding="utf-8")
                    curl_path.chmod(0o755)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                pid = int(pid_file.read_text(encoding="utf-8").strip())
                alive = False
                try:
                    os.kill(pid, 0)
                    alive = True
                except ProcessLookupError:
                    alive = False
                if alive:
                    try:
                        os.kill(pid, 9)
                    except OSError:
                        pass
                self.assertFalse(alive, f"background child {pid} survived stage (exit {exit_code})")


class ConfirmTests(StepHarness):
    def _assert_all_curl_calls_carry_both_time_limits(self, *, exact_fast: bool = True) -> None:
        calls = [json.loads(line) for line in self.curl_log.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(calls)
        for call in calls:
            self.assertIn("--connect-timeout", call)
            self.assertIn("--max-time", call)
            self.assertIn("--max-filesize", call)
            conn = int(call[call.index("--connect-timeout") + 1])
            max_t = int(call[call.index("--max-time") + 1])
            if exact_fast:
                self.assertEqual(conn, 5)
                self.assertEqual(max_t, 15)
            else:
                self.assertGreaterEqual(conn, 1)
                self.assertLessEqual(conn, 5)
                self.assertGreaterEqual(max_t, 1)
                self.assertLessEqual(max_t, 15)
                self.assertLessEqual(conn, max_t)

    def test_good_at_first_look_does_not_start_publisher(self) -> None:
        now = int(time.time())
        l_raw, b_raw = signed_pair_bytes([D1], issued_at=now - 100)
        expected = hashlib.sha256(l_raw).hexdigest()
        for host in ("trust.trustedrouter.com", "trust.quill.lorehex.co"):
            self.serve_pair(host, l_raw, b_raw)

        res = self.run_step("confirm", expected)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("phase 1 look 1", res.stdout)
        self.assertEqual(self.gh_log.read_text(encoding="utf-8"), "")
        self._assert_all_curl_calls_carry_both_time_limits()

    def test_confirm_refuses_bad_sha_and_missing_tool_before_dispatch(self) -> None:
        res = self.run_step("confirm", "not-a-sha256")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(self.gh_log.read_text(encoding="utf-8"), "")

        # Explicit minimal PATH for confirm: prove completeness with a positive control,
        # then remove each required tool alone and verify refusal before dispatch.
        now = int(time.time())
        l_raw, b_raw = signed_pair_bytes([D1], issued_at=now - 100)
        expected = hashlib.sha256(l_raw).hexdigest()
        for host in ("trust.trustedrouter.com", "trust.quill.lorehex.co"):
            self.serve_pair(host, l_raw, b_raw)

        confirm_bin = self.root / "confirm-bin"
        confirm_bin.mkdir()
        confirm_path_env = f"{self.bin_dir}:{os.environ['PATH']}"
        required_tools = ("cosign", "openssl", "curl", "gh")
        for tool in ("bash", "python3", "cp", *required_tools):
            found = shutil.which(tool, path=confirm_path_env)
            assert found is not None, f"missing test tool {tool}"
            (confirm_bin / tool).symlink_to(found)

        # Positive control: with every tool present, confirm succeeds on first look.
        ctl = self.run_step("confirm", expected, extra_env={"PATH": str(confirm_bin)})
        self.assertEqual(ctl.returncode, 0, ctl.stdout + ctl.stderr)
        self.assertEqual(self.gh_log.read_text(encoding="utf-8"), "")

        for missing in required_tools:
            with self.subTest(missing_tool=missing):
                link = confirm_bin / missing
                target = link.resolve()
                link.unlink()
                try:
                    res2 = self.run_step("confirm", expected, extra_env={"PATH": str(confirm_bin)})
                finally:
                    link.symlink_to(target)
                self.assertNotEqual(res2.returncode, 0)
                self.assertIn(f"{missing} is not installed", res2.stderr)
                self.assertEqual(self.gh_log.read_text(encoding="utf-8"), "")

    def test_confirm_end_to_end_dispatch_recovery_and_failure_modes(self) -> None:
        # Real subprocess execution of curl, openssl, cosign and gh doubles through
        # confirm_publication with short phase windows so the step suite stays fast
        # while verifying the full subprocess integration.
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

        def run_confirm_subproc(
            exp_sha: str, *, extra_env: dict[str, str] | None = None, phase2_sleep: float = 30.0
        ) -> tuple[bool, str]:
            env = self.make_env(extra_env)
            old_env = os.environ.copy()
            os.environ.clear()
            os.environ.update(env)
            mono_t = [0.0]
            try:
                cl.confirm_publication(
                    exp_sha,
                    cache_key="step-test",
                    mono_clock=lambda: mono_t[0],
                    sleep_fn=lambda d: mono_t.__setitem__(0, mono_t[0] + d),
                    phase1_seconds=25.0,
                    phase2_seconds=30.0,
                    phase1_sleep=25.0,
                    phase2_sleep=phase2_sleep,
                )
                return True, ""
            except ValueError as exc:
                return False, str(exc)
            finally:
                os.environ.clear()
                os.environ.update(old_env)

        # 1. Not served in phase 1 -> single dispatch -> served on dispatch -> phase 2 succeeds.
        hook = self.root / "publish_on_dispatch.py"
        hook.write_text(
            textwrap.dedent(
                f"""\
                import pathlib
                for host in ("trust.trustedrouter.com", "trust.quill.lorehex.co"):
                    d = pathlib.Path({str(self.served_dir)!r}) / host / "gcp"
                    d.mkdir(parents=True, exist_ok=True)
                    (d / "custody-accepted.json").write_bytes({good_l!r})
                    (d / "custody-accepted.json.bundle").write_bytes({good_b!r})
                """
            ),
            encoding="utf-8",
        )
        self.serve_pair("trust.trustedrouter.com", None, None)
        self.serve_pair("trust.quill.lorehex.co", None, None)
        self.gh_log.write_text("", encoding="utf-8")
        self.curl_log.write_text("", encoding="utf-8")
        ok, err = run_confirm_subproc(expected, extra_env={"GH_DISPATCH_HOOK": str(hook)})
        self.assertTrue(ok, err)
        gh_calls = [json.loads(line) for line in self.gh_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(gh_calls, [["workflow", "run", "publish-trust-page.yml", "--ref", "main"]])
        self._assert_all_curl_calls_carry_both_time_limits(exact_fast=False)

        page_start = ["workflow", "run", "publish-trust-page.yml", "--ref", "main"]
        mirror_start = ["workflow", "run", "publish-trust-s3.yml", "--ref", "main"]

        # 1b. What the first real run met: the trust page publisher that confirm
        # starts publishes the first host only, and no mirror publication follows
        # by itself. Confirm starts the mirror publisher itself, once the first
        # host has the list, and then finds the list on both hosts.
        hook = self.root / "publish_each_host_by_its_own_publisher.py"
        hook.write_text(
            textwrap.dedent(
                f"""\
                import pathlib, sys
                host = {{"publish-trust-page.yml": "trust.trustedrouter.com", "publish-trust-s3.yml": "trust.quill.lorehex.co"}}[sys.argv[1]]
                d = pathlib.Path({str(self.served_dir)!r}) / host / "gcp"
                d.mkdir(parents=True, exist_ok=True)
                (d / "custody-accepted.json").write_bytes({good_l!r})
                (d / "custody-accepted.json.bundle").write_bytes({good_b!r})
                """
            ),
            encoding="utf-8",
        )
        self.serve_pair("trust.trustedrouter.com", None, None)
        self.serve_pair("trust.quill.lorehex.co", None, None)
        self.gh_log.write_text("", encoding="utf-8")
        self.curl_log.write_text("", encoding="utf-8")
        ok, err = run_confirm_subproc(expected, extra_env={"GH_DISPATCH_HOOK": str(hook)}, phase2_sleep=10.0)
        self.assertTrue(ok, err)
        gh_calls = [json.loads(line) for line in self.gh_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(gh_calls, [page_start, mirror_start])
        self._assert_all_curl_calls_carry_both_time_limits(exact_fast=False)

        # 2. Failure modes: each names the failing host. The trust page publisher
        # is started exactly once in each. The mirror publisher is started once
        # where the first host has the expected list and the second has not, and
        # never where the first host has not.
        cases = {
            "one host only": (expected, (good_l, good_b), (None, None), "trust.quill.lorehex.co", [page_start, mirror_start]),
            "wrong bytes": (expected, (good_l, good_b), (other_l, other_b), "trust.quill.lorehex.co", [page_start, mirror_start]),
            "pair fails verification": (expected, (bad_sig_l, bad_sig_b), (good_l, good_b), "trust.trustedrouter.com", [page_start]),
            # The first host serves bytes with the expected hash whose signature
            # does not verify, and the second host has nothing: the first host
            # does not have the list, so the mirror publisher is not started.
            "pair fails verification, second host empty": (expected, (bad_sig_l, bad_sig_b), (None, None), "trust.trustedrouter.com", [page_start]),
            "expired pair": (hashlib.sha256(expired_l).hexdigest(), (expired_l, expired_b), (expired_l, expired_b), "trust.trustedrouter.com", [page_start]),
            "bad log time": (hashlib.sha256(bad_log_l).hexdigest(), (bad_log_l, bad_log_b), (bad_log_l, bad_log_b), "trust.trustedrouter.com", [page_start]),
        }
        for label, (exp_sha, h1, h2, expect_host, expect_starts) in cases.items():
            with self.subTest(case=label):
                self.gh_log.write_text("", encoding="utf-8")
                self.curl_log.write_text("", encoding="utf-8")
                self.serve_pair("trust.trustedrouter.com", *h1)
                self.serve_pair("trust.quill.lorehex.co", *h2)
                ok, err = run_confirm_subproc(exp_sha)
                self.assertFalse(ok)
                self.assertIn(expect_host, err)
                gh_calls = [json.loads(line) for line in self.gh_log.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(gh_calls, expect_starts)
                self._assert_all_curl_calls_carry_both_time_limits(exact_fast=False)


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
