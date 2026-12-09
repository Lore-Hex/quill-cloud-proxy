#!/usr/bin/env python3
"""Build, decide and validate the signed GCP custody list.

The custody list names the gateway images that may be handed a sealing key
(docs/design/sealed-batches.md, "The custody list"). It lives on its own
branch (`custody-list-gcp`) and is signed by `.github/workflows/custody-list-gcp.yml`
under an identity that signs nothing else.

Which digests enter a list (the rule):
  - Inputs: the prior accepted custody list P from `custody-list-gcp` (or none)
    and the Stage D policy S from a fresh fetch of `main` (validated with
    `tools/write-stage-d-policy.py`'s `validate_policy`).
  - S's digest set is never copied into the custody list.
  - Step A: when P exists and S asks for no change (transitional with every
    digest of S already in P, or final with S's digests equal to P's), re-issue
    P's digests without calling the GitHub API.
  - Step B: otherwise look up run N = S.sequence // 2 of deploy-enclave-gcp.yml
    (refusing a parity mismatch), verify the run metadata, ancestry on main,
    its `oci-record-gcp-1` and `oci-record-gcp-2` artifacts, their zip and
    `record.json` contents, agreement on one digest D, and D in S.
    For transitional the new set is P union {D} (just {D} without P);
    for final it is {D} alone.
    If Step B fails: with P, re-issue P's digests unchanged and mark degraded;
    without P, refuse and sign nothing.

Exit status: 0 done, 1 refused (reason on stderr), 2 wrong usage.
"""

from __future__ import annotations

import argparse
import base64
import binascii
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Iterable
import zipfile


SCHEMA = "tr.custody-accepted/1"
PLANE = "gcp"
REPO_SLUG = "Lore-Hex/quill-cloud-proxy"
DEPLOY_WORKFLOW_FILE = "deploy-enclave-gcp.yml"
DEPLOY_WORKFLOW_PATH = f".github/workflows/{DEPLOY_WORKFLOW_FILE}"
QUALIFY_WORKFLOW_FILE = "qualify-release-oci.yml"
QUALIFY_WORKFLOW_PATH_PREFIX = f"{REPO_SLUG}/.github/workflows/{QUALIFY_WORKFLOW_FILE}@"
EXPECTED_MAIN_REF = "refs/heads/main"
SIGNER_IDENTITY = (
    "https://github.com/Lore-Hex/quill-cloud-proxy/"
    ".github/workflows/custody-list-gcp.yml@refs/heads/main"
)
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
TRUST_HOSTS = ("https://trust.trustedrouter.com", "https://trust.quill.lorehex.co")
# In the order they are written.
LIST_KEYS = ("schema", "plane", "issued_at", "expires_at", "image_digests")
RECORD_KEYS = ("digest", "plane", "source")
STAGE_MARKER_NAME = "stage-ready.json"
STAGE_MARKER_KEYS = ("list_sha256", "bundle_sha256", "winner", "issued_at")
STAGE_LIST_NAME = "custody-accepted.json"
STAGE_BUNDLE_NAME = "custody-accepted.json.bundle"
RECORD_ARTIFACT_NAMES = ("oci-record-gcp-1", "oci-record-gcp-2")
RECORD_ZIP_MEMBER = "record.json"
ALLOWED_RUN_EVENTS = ("push", "workflow_dispatch")

DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}")
MAX_DIGESTS = 64
VALIDITY_SECONDS = 14 * 24 * 3600
MAX_VALIDITY_SECONDS = 15 * 24 * 3600
# Integers in these documents are whole numbers from 0 to 2^53.
MAX_TIME = 2**53
# The sizes a gateway accepts (the design's Appendix A).
MAX_LIST_BYTES = 16 * 1024
MAX_POLICY_BYTES = 16 * 1024
MAX_BUNDLE_BYTES = 64 * 1024
MAX_STAGE_MARKER_BYTES = 1024
MAX_ARTIFACT_ZIP_BYTES = 16 * 1024
MAX_RECORD_JSON_BYTES = 1024
MAX_PLAN_REASON_CHARS = 200
MAX_API_JSON_BYTES = 16 * 1024 * 1024
MAX_RUN_PAGES = 3
RUNS_PER_PAGE = 100
ARTIFACTS_PER_PAGE = 100
API_RETRIES = 3
API_RETRY_SLEEP_SECONDS = 5
STOP_GRACE_SECONDS = 2.0
STOP_SETTLE_SECONDS = 2.0
STOP_OVERHEAD_SECONDS = STOP_GRACE_SECONDS + STOP_SETTLE_SECONDS
CONFIRM_PHASE1_SECONDS = 180.0
CONFIRM_PHASE1_SLEEP_SECONDS = 20.0
# Phase two has to outlast publisher runs that first wait for a hosted
# runner. With 600 seconds the first runs after the mirror start was added
# still failed: on 2026-12-09 the list was on the second host 27 minutes
# after phase two began. It is not longer than this because a confirm that is
# still looking keeps the workflow's next run, which issues the next list,
# waiting. docs/design/sealed-batches.md has the numbers.
CONFIRM_PHASE2_SECONDS = 2700.0
CONFIRM_PHASE2_SLEEP_SECONDS = 30.0
CONFIRM_CURL_CONNECT_SECONDS = 5
CONFIRM_CURL_MAX_SECONDS = 15.0
CONFIRM_VERIFY_MAX_SECONDS = 20.0
CONFIRM_DISPATCH_MAX_SECONDS = 30.0
BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
# A list may not claim an issue time further ahead of its signature's log time.
MAX_ISSUE_LEAD_SECONDS = 300
# Health check limits.
MAX_AGE_SECONDS = 3 * 24 * 3600
MAX_HEALTH_DIGESTS = 16
# A list is written only by a clock this close to an outside one.
MAX_CLOCK_SKEW_SECONDS = 60
MAX_HEADER_BYTES = 64 * 1024
# An HTTP Date header as servers write it (RFC 9110, IMF-fixdate).
HTTP_DATE_RE = re.compile(
    r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) "
    r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([0-9]{4}) "
    r"([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT"
)
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

_STAGE_D_VALIDATOR: Callable[[object], dict[str, Any]] | None = None


def load_stage_d_validator() -> Callable[[object], dict[str, Any]]:
    """Load validate_policy from tools/write-stage-d-policy.py without copying its rules."""
    global _STAGE_D_VALIDATOR
    if _STAGE_D_VALIDATOR is None:
        script = Path(__file__).with_name("write-stage-d-policy.py")
        spec = importlib.util.spec_from_file_location("write_stage_d_policy", script)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"could not load {script}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _STAGE_D_VALIDATOR = module.validate_policy
    return _STAGE_D_VALIDATOR


def validate_digest(value: object) -> str:
    if not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None:
        raise ValueError(f"invalid OCI image digest: {value!r}")
    return value


def _is_time(value: object) -> bool:
    # bool is a subclass of int; a float or a string is not a time either.
    return type(value) is int and 0 <= value <= MAX_TIME


def validate_list(payload: object) -> dict[str, Any]:
    if type(payload) is not dict:
        raise ValueError("custody list must be a JSON object")
    unknown = set(payload) - set(LIST_KEYS)
    missing = set(LIST_KEYS) - set(payload)
    if unknown:
        raise ValueError(f"unknown custody list keys: {sorted(map(str, unknown))!r}")
    if missing:
        raise ValueError(f"missing custody list keys: {sorted(missing)!r}")
    if payload["schema"] != SCHEMA or payload["plane"] != PLANE:
        raise ValueError("custody list schema or plane is invalid")
    issued_at = payload["issued_at"]
    expires_at = payload["expires_at"]
    if not _is_time(issued_at):
        raise ValueError("custody list issued_at must be integer Unix seconds")
    if not _is_time(expires_at):
        raise ValueError("custody list expires_at must be integer Unix seconds")
    if not 1 <= expires_at - issued_at <= MAX_VALIDITY_SECONDS:
        raise ValueError("custody list must be valid for 1 second up to 15 days")
    digests = payload["image_digests"]
    if type(digests) is not list or not digests:
        raise ValueError("custody list image_digests must be a non-empty array")
    if len(digests) > MAX_DIGESTS:
        raise ValueError(f"custody list holds more than {MAX_DIGESTS} digests")
    normalized = [validate_digest(value) for value in digests]
    if normalized != sorted(set(normalized)):
        raise ValueError("custody list image_digests must be sorted and unique")
    return payload


def _read_limited(path: Path, limit: int, what: str) -> bytes:
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{what} {path} is not a regular file")
        with path.open("rb") as handle:
            raw = handle.read(limit + 1)
    except OSError as exc:
        raise ValueError(f"could not read {what} {path}: {exc}") from exc
    if len(raw) > limit:
        raise ValueError(f"{what} {path} is larger than {limit} bytes")
    return raw


def _strict_json(raw: bytes, what: str) -> object:
    """One JSON value: UTF-8, no duplicate key, no NaN or Infinity, nothing after it."""

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        keys = [key for key, _ in items]
        if len(keys) != len(set(keys)):
            raise ValueError(f"{what} repeats a JSON key")
        return dict(items)

    def constant(name: str) -> object:
        raise ValueError(f"{what} holds the non-finite number {name}")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except RecursionError as exc:
        raise ValueError(f"{what} is nested too deeply") from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"{what} is not UTF-8: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{what} is not one JSON value: {exc}") from exc


def read_list(path: Path) -> dict[str, Any]:
    raw = _read_limited(path, MAX_LIST_BYTES, "custody list")
    return validate_list(_strict_json(raw, f"custody list {path}"))


def parse_stage_d_policy(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_POLICY_BYTES:
        raise ValueError(f"Stage D policy is larger than {MAX_POLICY_BYTES} bytes")
    parsed = _strict_json(raw, "Stage D policy")
    return load_stage_d_validator()(parsed)


def read_stage_d_policy(path: Path) -> dict[str, Any]:
    raw = _read_limited(path, MAX_POLICY_BYTES, "Stage D policy")
    return parse_stage_d_policy(raw)


def encoded_list(payload: dict[str, Any]) -> bytes:
    validate_list(payload)
    ordered = {key: payload[key] for key in LIST_KEYS}
    data = (json.dumps(ordered, indent=2) + "\n").encode("utf-8")
    if len(data) > MAX_LIST_BYTES:
        raise ValueError(f"custody list is larger than {MAX_LIST_BYTES} bytes")
    return data


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def write_list(path: Path, payload: dict[str, Any]) -> None:
    """Write the whole list or nothing: a refusal or a failed write never
    leaves part of a list at `path`."""
    _write_atomic(path, encoded_list(payload))


def build_custody_list(
    digests: Iterable[str],
    *,
    now: int,
    prior: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a valid 14-day custody list from `digests` and `now`, requiring
    `now` to be strictly later than `prior['issued_at']` when `prior` exists."""
    if type(now) is not int or not 1 <= now <= MAX_TIME - VALIDITY_SECONDS:
        raise ValueError("--now must be whole Unix seconds")
    if prior is not None:
        prior = validate_list(prior)
        if now <= prior["issued_at"]:
            raise ValueError(
                f"the issue time {now} is not later than the previous custody list's "
                f"({prior['issued_at']}); the time is never adjusted"
            )
    normalized = sorted({validate_digest(value) for value in digests})
    if not normalized:
        raise ValueError("custody list must name at least one digest")
    if len(normalized) > MAX_DIGESTS:
        raise ValueError(
            f"the custody list would hold {len(normalized)} digests, more than {MAX_DIGESTS}"
        )
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "plane": PLANE,
        "issued_at": now,
        "expires_at": now + VALIDITY_SECONDS,
        "image_digests": normalized,
    }
    return validate_list(payload)


def needs_build_record(policy: dict[str, Any], prior: dict[str, Any] | None) -> bool:
    """Step A: return whether `policy` asks for a change relative to `prior`."""
    policy = load_stage_d_validator()(policy)
    if prior is None:
        return True
    prior = validate_list(prior)
    policy_digests = set(policy["image_digests"])
    prior_digests = set(prior["image_digests"])
    if policy["kind"] == "transitional" and policy_digests.issubset(prior_digests):
        return False
    if policy["kind"] == "final" and policy_digests == prior_digests:
        return False
    return True


def expected_run_number(policy: dict[str, Any]) -> int:
    """N = S.sequence // 2, refusing a parity that does not match S.kind."""
    policy = load_stage_d_validator()(policy)
    sequence = policy["sequence"]
    kind = policy["kind"]
    want_parity = 1 if kind == "final" else 0
    if sequence % 2 != want_parity:
        raise ValueError(
            f"Stage D policy sequence {sequence} has wrong parity for kind {kind!r}"
        )
    run_number = sequence // 2
    if run_number < 1:
        raise ValueError(
            f"Stage D policy sequence {sequence} does not name a positive release run number"
        )
    return run_number


def find_run_in_pages(
    fetch_page: Callable[[int], object],
    expected_number: int,
) -> dict[str, Any]:
    """Find the workflow run with `run_number == expected_number` across at most
    three pages of 100 runs, newest first, stopping at the first run below it."""
    if type(expected_number) is not int or expected_number < 1:
        raise ValueError(f"invalid expected run number: {expected_number!r}")
    for page in range(1, MAX_RUN_PAGES + 1):
        data = fetch_page(page)
        if type(data) is not dict or type(data.get("workflow_runs")) is not list:
            raise ValueError(f"workflow runs page {page} is not a valid response object")
        runs = data["workflow_runs"]
        for run in runs:
            if type(run) is not dict:
                raise ValueError(f"workflow runs page {page} holds a non-object entry")
            num = run.get("run_number")
            if type(num) is not int or num < 1:
                raise ValueError(f"workflow runs page {page} holds an invalid run_number: {num!r}")
            if num == expected_number:
                return run
            if num < expected_number:
                raise ValueError(
                    f"release run #{expected_number} not found (reached older run #{num})"
                )
        if len(runs) < RUNS_PER_PAGE:
            raise ValueError(f"release run #{expected_number} not found")
    raise ValueError(
        f"release run #{expected_number} not found within {MAX_RUN_PAGES} pages"
    )


def validate_release_run(
    run: object,
    expected_number: int,
    *,
    is_ancestor: Callable[[str], bool],
) -> tuple[int, str]:
    """Step B.2: validate the workflow run object and verify its head_sha is an
    ancestor of fetched main. Status and conclusion are intentionally ignored."""
    if type(run) is not dict:
        raise ValueError("release run is not a JSON object")
    if type(run.get("run_number")) is not int or run["run_number"] != expected_number:
        raise ValueError(f"release run_number does not equal {expected_number}")
    run_id = run.get("id")
    if type(run_id) is not int or run_id < 1:
        raise ValueError(f"release run id is invalid: {run_id!r}")
    if run.get("path") != DEPLOY_WORKFLOW_PATH:
        raise ValueError(f"release run path is {run.get('path')!r}, not {DEPLOY_WORKFLOW_PATH!r}")
    if run.get("head_branch") != "main":
        raise ValueError(f"release run head_branch is {run.get('head_branch')!r}, not 'main'")
    if run.get("event") not in ALLOWED_RUN_EVENTS:
        raise ValueError(f"release run event {run.get('event')!r} is not allowed")
    repo = run.get("repository")
    if type(repo) is not dict or repo.get("full_name") != REPO_SLUG:
        raise ValueError(f"release run repository is not {REPO_SLUG}")
    head_repo = run.get("head_repository")
    if type(head_repo) is not dict or head_repo.get("full_name") != REPO_SLUG:
        raise ValueError(f"release run head_repository is not {REPO_SLUG}")
    head_sha = run.get("head_sha")
    if type(head_sha) is not str or COMMIT_SHA_RE.fullmatch(head_sha) is None:
        raise ValueError(f"release run head_sha is invalid: {head_sha!r}")
    ref_workflows = run.get("referenced_workflows")
    if type(ref_workflows) is not list:
        raise ValueError("release run referenced_workflows must be a list")
    expected_qualify_path = f"{QUALIFY_WORKFLOW_PATH_PREFIX}{head_sha}"
    qualify_entries: list[dict[str, Any]] = []
    for entry in ref_workflows:
        if type(entry) is not dict:
            raise ValueError("release run referenced_workflows holds a non-object entry")
        entry_path = entry.get("path")
        if type(entry_path) is str and QUALIFY_WORKFLOW_FILE in entry_path:
            qualify_entries.append(entry)
    if len(qualify_entries) != 1:
        raise ValueError(
            f"release run must hold exactly one {QUALIFY_WORKFLOW_FILE} entry, "
            f"found {len(qualify_entries)}"
        )
    qualify = qualify_entries[0]
    if qualify.get("path") != expected_qualify_path:
        raise ValueError(
            f"qualification workflow path is {qualify.get('path')!r}, not {expected_qualify_path!r}"
        )
    if qualify.get("sha") != head_sha:
        raise ValueError(
            f"qualification workflow sha is {qualify.get('sha')!r}, not {head_sha!r}"
        )
    if qualify.get("ref") != EXPECTED_MAIN_REF:
        raise ValueError(
            f"qualification workflow ref is {qualify.get('ref')!r}, not {EXPECTED_MAIN_REF!r}"
        )
    if not is_ancestor(head_sha):
        raise ValueError(f"release run head_sha {head_sha} is not an ancestor of fetched main")
    return run_id, head_sha


def select_record_artifacts(
    payload: object,
    *,
    run_id: int,
    head_sha: str,
) -> list[int]:
    """Step B.3 (metadata): validate all `oci-record-gcp-1` and `oci-record-gcp-2`
    artifacts of the run and return their integer IDs."""
    if type(payload) is not dict or type(payload.get("artifacts")) is not list:
        raise ValueError("run artifacts response is not a valid object")
    artifacts = payload["artifacts"]
    total_count = payload.get("total_count")
    if type(total_count) is not int or total_count != len(artifacts):
        raise ValueError(
            f"run artifacts listing is incomplete: total_count={total_count!r}, "
            f"returned={len(artifacts)}"
        )
    matched: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for entry in artifacts:
        if type(entry) is not dict:
            raise ValueError("run artifacts response holds a non-object entry")
        name = entry.get("name")
        if type(name) is str and name in RECORD_ARTIFACT_NAMES:
            matched.append(entry)
            seen_names.add(name)
    missing_names = [name for name in RECORD_ARTIFACT_NAMES if name not in seen_names]
    if missing_names:
        raise ValueError(f"run {run_id} is missing build record artifact(s): {missing_names!r}")
    artifact_ids: list[int] = []
    for artifact in matched:
        aid = artifact.get("id")
        if type(aid) is not int or aid < 1:
            raise ValueError(f"build record artifact has invalid id: {aid!r}")
        if artifact.get("expired") is not False:
            raise ValueError(f"build record artifact {aid} is marked expired")
        size = artifact.get("size_in_bytes")
        if type(size) is not int or not 1 <= size <= MAX_ARTIFACT_ZIP_BYTES:
            raise ValueError(
                f"build record artifact {aid} size_in_bytes {size!r} is outside 1..{MAX_ARTIFACT_ZIP_BYTES}"
            )
        wrun = artifact.get("workflow_run")
        if type(wrun) is not dict:
            raise ValueError(f"build record artifact {aid} has no workflow_run object")
        if type(wrun.get("id")) is not int or wrun["id"] != run_id:
            raise ValueError(
                f"build record artifact {aid} belongs to run {wrun.get('id')!r}, not {run_id}"
            )
        if wrun.get("head_sha") != head_sha:
            raise ValueError(
                f"build record artifact {aid} has head_sha {wrun.get('head_sha')!r}, not {head_sha!r}"
            )
        artifact_ids.append(aid)
    if len(artifact_ids) != len(set(artifact_ids)):
        raise ValueError("run artifacts response repeated an artifact id")
    return artifact_ids


def parse_record_zip(zip_bytes: bytes, *, expected_source: str) -> str:
    """Step B.3 (archive and record): read `record.json` from `zip_bytes` in
    memory without extracting to disk, validate strictly, and return its digest."""
    if not 1 <= len(zip_bytes) <= MAX_ARTIFACT_ZIP_BYTES:
        raise ValueError(
            f"build record archive size {len(zip_bytes)} is outside 1..{MAX_ARTIFACT_ZIP_BYTES}"
        )
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as archive:
            infos = archive.infolist()
            if len(infos) != 1:
                raise ValueError(
                    f"build record archive must hold exactly one member, found {len(infos)}"
                )
            info = infos[0]
            if info.filename != RECORD_ZIP_MEMBER or info.is_dir():
                raise ValueError(
                    f"build record archive member must be {RECORD_ZIP_MEMBER!r}, got {info.filename!r}"
                )
            if info.file_size > MAX_RECORD_JSON_BYTES:
                raise ValueError(
                    f"build record {RECORD_ZIP_MEMBER} declared size {info.file_size} exceeds {MAX_RECORD_JSON_BYTES}"
                )
            with archive.open(RECORD_ZIP_MEMBER, "r") as member:
                raw = member.read(MAX_RECORD_JSON_BYTES + 1)
    except zipfile.BadZipFile as exc:
        raise ValueError(f"build record archive is not a valid zip: {exc}") from exc
    except (OSError, RuntimeError, zlib_error()) as exc:
        raise ValueError(f"could not read build record archive: {exc}") from exc
    if not 1 <= len(raw) <= MAX_RECORD_JSON_BYTES:
        raise ValueError(
            f"build record {RECORD_ZIP_MEMBER} size {len(raw)} is outside 1..{MAX_RECORD_JSON_BYTES}"
        )
    record = _strict_json(raw, "build record")
    if type(record) is not dict:
        raise ValueError("build record must be a JSON object")
    unknown = set(record) - set(RECORD_KEYS)
    missing = set(RECORD_KEYS) - set(record)
    if unknown:
        raise ValueError(f"unknown build record keys: {sorted(map(str, unknown))!r}")
    if missing:
        raise ValueError(f"missing build record keys: {sorted(missing)!r}")
    if record["plane"] != PLANE:
        raise ValueError(f"build record plane is {record['plane']!r}, not {PLANE!r}")
    if record["source"] != expected_source:
        raise ValueError(
            f"build record source {record['source']!r} does not equal run head_sha {expected_source!r}"
        )
    return validate_digest(record["digest"])


def zlib_error() -> type[BaseException]:
    import zlib

    return zlib.error


def resolve_build_digest(
    *,
    policy: dict[str, Any],
    fetch_runs_page: Callable[[int], object],
    is_ancestor: Callable[[str], bool],
    fetch_artifacts: Callable[[int], object],
    download_artifact_zip: Callable[[int], bytes],
) -> str:
    """Run Step B (build record lookup and verification) and return digest D."""
    run_number = expected_run_number(policy)
    run = find_run_in_pages(fetch_runs_page, run_number)
    run_id, head_sha = validate_release_run(run, run_number, is_ancestor=is_ancestor)
    artifacts_payload = fetch_artifacts(run_id)
    artifact_ids = select_record_artifacts(artifacts_payload, run_id=run_id, head_sha=head_sha)
    digests = {
        parse_record_zip(download_artifact_zip(aid), expected_source=head_sha)
        for aid in artifact_ids
    }
    if len(digests) != 1:
        raise ValueError(f"build record artifacts disagree on digest: {sorted(digests)!r}")
    (digest,) = digests
    if digest not in policy["image_digests"]:
        raise ValueError(
            f"build record digest {digest} is not among the Stage D policy's digests"
        )
    return digest


def sanitize_plan_reason(reason: str) -> str:
    """Keep a plan diagnostic within MAX_PLAN_REASON_CHARS printable ASCII characters."""
    cleaned = "".join(ch if 0x20 <= ord(ch) <= 0x7E else "?" for ch in reason)
    if len(cleaned) > MAX_PLAN_REASON_CHARS:
        return cleaned[:MAX_PLAN_REASON_CHARS]
    return cleaned


def decide_next_digests(
    policy: object,
    prior: dict[str, Any] | None,
    *,
    fetch_runs_page: Callable[[int], object],
    is_ancestor: Callable[[str], bool],
    fetch_artifacts: Callable[[int], object],
    download_artifact_zip: Callable[[int], bytes],
) -> tuple[list[str], bool, str]:
    """Execute Section 3 (Steps A and B). Returns (digests, degraded, reason).

    When Step A says no change is asked for, none of the callbacks are called.
    When Stage D policy is invalid, Step B fails, or a transitional addition
    would exceed MAX_DIGESTS:
      - with a prior list P: returns (P's digests, True, bounded ASCII reason);
      - without a prior list P: raises ValueError (sign nothing).
    """
    if prior is not None:
        prior = validate_list(prior)
    try:
        valid_policy = load_stage_d_validator()(policy)
    except (ValueError, TypeError) as exc:
        if prior is not None:
            return (
                list(prior["image_digests"]),
                True,
                sanitize_plan_reason(f"Stage D policy invalid: {exc}"),
            )
        raise ValueError(f"cannot issue first custody list: Stage D policy invalid: {exc}") from exc
    if not needs_build_record(valid_policy, prior):
        assert prior is not None
        return (
            list(prior["image_digests"]),
            False,
            sanitize_plan_reason("no change asked for; re-issuing prior digests"),
        )
    try:
        digest = resolve_build_digest(
            policy=valid_policy,
            fetch_runs_page=fetch_runs_page,
            is_ancestor=is_ancestor,
            fetch_artifacts=fetch_artifacts,
            download_artifact_zip=download_artifact_zip,
        )
    except (ValueError, OSError, RuntimeError) as exc:
        if prior is not None:
            return (
                list(prior["image_digests"]),
                True,
                sanitize_plan_reason(f"build record check failed: {exc}"),
            )
        raise ValueError(f"cannot issue first custody list: {exc}") from exc
    if valid_policy["kind"] == "transitional":
        new_set = {digest}
        if prior is not None:
            new_set.update(prior["image_digests"])
        if len(new_set) > MAX_DIGESTS:
            assert prior is not None
            return (
                list(prior["image_digests"]),
                True,
                sanitize_plan_reason(
                    f"transitional release would exceed {MAX_DIGESTS} digests; "
                    "re-issuing prior digests unchanged"
                ),
            )
        return (
            sorted(new_set),
            False,
            sanitize_plan_reason(f"transitional release verified digest {digest}"),
        )
    return [digest], False, sanitize_plan_reason(f"final release verified digest {digest}")


def decide_from_stage_d_file(
    stage_d_path: Path | None,
    prior: dict[str, Any] | None,
    *,
    stage_d_error: str | None = None,
    fetch_runs_page: Callable[[int], object],
    is_ancestor: Callable[[str], bool],
    fetch_artifacts: Callable[[int], object],
    download_artifact_zip: Callable[[int], bytes],
) -> tuple[list[str], bool, str]:
    """Read Stage D policy from `stage_d_path` (or handle `stage_d_error`) and decide.

    A missing, non-regular, oversized or invalid Stage D policy is treated like a
    missing build record: with a verified prior list P, P's digests are re-issued
    unchanged and the run is degraded; without P, ValueError is raised.
    """
    if prior is not None:
        prior = validate_list(prior)
    if stage_d_error:
        if prior is not None:
            return (
                list(prior["image_digests"]),
                True,
                sanitize_plan_reason(f"Stage D policy unusable: {stage_d_error}"),
            )
        raise ValueError(
            f"cannot issue first custody list: Stage D policy unusable: {stage_d_error}"
        )
    if stage_d_path is None:
        if prior is not None:
            return list(prior["image_digests"]), True, sanitize_plan_reason("Stage D policy missing")
        raise ValueError("cannot issue first custody list: Stage D policy missing")
    try:
        policy = read_stage_d_policy(stage_d_path)
    except (ValueError, OSError) as exc:
        if prior is not None:
            return (
                list(prior["image_digests"]),
                True,
                sanitize_plan_reason(f"Stage D policy unusable: {exc}"),
            )
        raise ValueError(
            f"cannot issue first custody list: Stage D policy unusable: {exc}"
        ) from exc
    return decide_next_digests(
        policy,
        prior,
        fetch_runs_page=fetch_runs_page,
        is_ancestor=is_ancestor,
        fetch_artifacts=fetch_artifacts,
        download_artifact_zip=download_artifact_zip,
    )


def bundle_certificate_der(bundle_raw: bytes) -> bytes:
    """The DER signing certificate of a new-format message-signature bundle
    that carries one transparency log entry, one certificate, and no bare public key."""
    if len(bundle_raw) > MAX_BUNDLE_BYTES:
        raise ValueError(f"bundle is larger than {MAX_BUNDLE_BYTES} bytes")
    integrated_time(bundle_raw)
    bundle = _strict_json(bundle_raw, "bundle")
    assert type(bundle) is dict
    material = bundle.get("verificationMaterial")
    if type(material) is not dict or "publicKey" in material:
        raise ValueError("the bundle carries no signing certificate")
    has_cert = "certificate" in material
    has_chain = "x509CertificateChain" in material
    if has_cert and has_chain:
        raise ValueError("the bundle carries both certificate and x509CertificateChain")
    raw_cert: object = None
    if type(material.get("certificate")) is dict:
        raw_cert = material["certificate"].get("rawBytes")
    elif type(material.get("x509CertificateChain")) is dict:
        chain = material["x509CertificateChain"].get("certificates")
        if type(chain) is list and len(chain) == 1 and type(chain[0]) is dict:
            raw_cert = chain[0].get("rawBytes")
    if type(raw_cert) is not str:
        raise ValueError("the bundle does not carry exactly one signing certificate")
    try:
        der = base64.b64decode(raw_cert, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"the bundle certificate is not valid base64: {exc}") from exc
    if not der:
        raise ValueError("the bundle carries an empty signing certificate")
    return der


def integrated_time(bundle_raw: bytes) -> int:
    """The transparency log's integrated time in a new-format bundle that
    holds a message signature and exactly one log entry."""
    if len(bundle_raw) > MAX_BUNDLE_BYTES:
        raise ValueError(f"bundle is larger than {MAX_BUNDLE_BYTES} bytes")
    bundle = _strict_json(bundle_raw, "bundle")
    if type(bundle) is not dict or bundle.get("mediaType") != BUNDLE_MEDIA_TYPE:
        raise ValueError(f"the bundle is not a {BUNDLE_MEDIA_TYPE} bundle")
    if type(bundle.get("messageSignature")) is not dict:
        raise ValueError("the bundle holds no message signature")
    material = bundle.get("verificationMaterial")
    entries = material.get("tlogEntries") if type(material) is dict else None
    if type(entries) is not list or len(entries) != 1 or type(entries[0]) is not dict:
        raise ValueError("the bundle does not hold exactly one transparency log entry")
    value = entries[0].get("integratedTime")
    # protobuf JSON writes an int64 as a string of decimal digits.
    if type(value) is str and re.fullmatch(r"[0-9]{1,16}", value) is not None:
        value = int(value)
    if type(value) is not int or not 1 <= value <= MAX_TIME:
        raise ValueError("the bundle's log entry has no integrated time")
    return value


def check_log_time(payload: dict[str, Any], bundle_raw: bytes) -> int:
    validate_list(payload)
    logged = integrated_time(bundle_raw)
    if payload["issued_at"] > logged + MAX_ISSUE_LEAD_SECONDS:
        raise ValueError(
            f"the custody list claims the issue time {payload['issued_at']}, more than "
            f"{MAX_ISSUE_LEAD_SECONDS} seconds after the transparency log's integrated time "
            f"{logged} of its signature: the clock that issued it is wrong"
        )
    return logged


def check_candidate(payload: dict[str, Any], bundle_raw: bytes, now: int) -> int:
    """Check list validity, bundle form, log time and non-expiry at `now`.
    Returns `issued_at`. Caller still verifies the certificate and signature."""
    validate_list(payload)
    if type(now) is not int or not 1 <= now <= MAX_TIME:
        raise ValueError("--now must be whole Unix seconds")
    bundle_certificate_der(bundle_raw)
    check_log_time(payload, bundle_raw)
    if now >= payload["expires_at"]:
        raise ValueError(
            f"the custody list expired {now - payload['expires_at']} seconds ago"
        )
    return payload["issued_at"]


def choose_candidate(
    branch_payload: dict[str, Any] | None,
    live_payload: dict[str, Any] | None,
) -> str | None:
    """Choose the winning candidate between 'branch' and 'live' (branch wins on a tie)."""
    if branch_payload is None and live_payload is None:
        return None
    if branch_payload is None:
        return "live"
    if live_payload is None:
        return "branch"
    if branch_payload["issued_at"] >= live_payload["issued_at"]:
        return "branch"
    return "live"


def freshness_problems(payload: dict[str, Any], now: int) -> list[str]:
    validate_list(payload)
    if type(now) is not int or not 1 <= now <= MAX_TIME:
        raise ValueError("--now must be whole Unix seconds")
    problems = []
    age = now - payload["issued_at"]
    if age > MAX_AGE_SECONDS:
        problems.append(
            f"the custody list was issued {age} seconds ago, more than three days: "
            "custody-list-gcp.yml is not renewing"
        )
    if age < -MAX_ISSUE_LEAD_SECONDS:
        problems.append(
            f"the custody list claims an issue time {-age} seconds ahead of the clock"
        )
    if now >= payload["expires_at"]:
        problems.append(
            f"the custody list expired {now - payload['expires_at']} seconds ago: "
            "a gateway hands out nothing under it"
        )
    count = len(payload["image_digests"])
    if count > MAX_HEALTH_DIGESTS:
        problems.append(
            f"the custody list names {count} digests, more than {MAX_HEALTH_DIGESTS} "
            f"(it holds at most {MAX_DIGESTS})"
        )
    return problems


def parse_http_date(value: str) -> int:
    """Unix seconds of an HTTP Date header value in the one form servers write."""
    match = HTTP_DATE_RE.fullmatch(value.strip(" \t"))
    if match is None:
        raise ValueError(f"not an HTTP date: {value!r}")
    weekday, day, month, year, hour, minute, second = match.groups()
    try:
        moment = datetime(
            int(year),
            MONTHS.index(month) + 1,
            int(day),
            int(hour),
            int(minute),
            int(second),
            tzinfo=timezone.utc,
        )
    except ValueError as exc:
        raise ValueError(f"not a real HTTP date: {value!r}") from exc
    if WEEKDAYS[moment.weekday()] != weekday:
        raise ValueError(f"not a real HTTP date (wrong weekday): {value!r}")
    return int(moment.timestamp())


def outside_time(headers_raw: bytes) -> int:
    """The time in the one Date header of a block of HTTP response headers."""
    lines = headers_raw.decode("iso-8859-1").splitlines()
    dates = [line.split(":", 1)[1] for line in lines if line.lower().startswith("date:")]
    if len(dates) != 1:
        raise ValueError(f"the response carries {len(dates)} Date headers, not one; no outside clock")
    return parse_http_date(dates[0])


def check_clock(now: int, outside: int) -> int:
    """Refuse a clock that is not within MAX_CLOCK_SKEW_SECONDS of the outside one."""
    for value in (now, outside):
        if type(value) is not int or not 1 <= value <= MAX_TIME:
            raise ValueError("a clock reading must be whole Unix seconds")
    skew = now - outside
    if abs(skew) > MAX_CLOCK_SKEW_SECONDS:
        raise ValueError(
            f"this clock reads {now} and the outside clock {outside}: {abs(skew)} seconds apart, "
            f"more than {MAX_CLOCK_SKEW_SECONDS}; a list is written only by a right clock"
        )
    return skew


def write_stage_marker(out_dir: Path, *, winner: str, issued_at: int) -> dict[str, Any]:
    """Write the staging marker holding SHA-256 hashes of both files in `out_dir`."""
    if winner not in ("branch", "live"):
        raise ValueError(f"invalid stage winner: {winner!r}")
    if not _is_time(issued_at):
        raise ValueError("stage issued_at must be whole Unix seconds")
    list_raw = _read_limited(out_dir / STAGE_LIST_NAME, MAX_LIST_BYTES, "staged custody list")
    bundle_raw = _read_limited(out_dir / STAGE_BUNDLE_NAME, MAX_BUNDLE_BYTES, "staged custody bundle")
    if not list_raw or not bundle_raw:
        raise ValueError("staged custody files must be non-empty")
    marker: dict[str, Any] = {
        "list_sha256": hashlib.sha256(list_raw).hexdigest(),
        "bundle_sha256": hashlib.sha256(bundle_raw).hexdigest(),
        "winner": winner,
        "issued_at": issued_at,
    }
    _write_atomic(
        out_dir / STAGE_MARKER_NAME,
        (json.dumps(marker, sort_keys=True, indent=2) + "\n").encode("utf-8"),
    )
    return marker


def check_stage_marker(
    out_dir: Path,
    *,
    list_path: Path | None = None,
    bundle_path: Path | None = None,
) -> dict[str, Any]:
    """Verify the staging marker in `out_dir` and re-hash both files."""
    marker_raw = _read_limited(
        out_dir / STAGE_MARKER_NAME, MAX_STAGE_MARKER_BYTES, "stage marker"
    )
    marker = _strict_json(marker_raw, "stage marker")
    if type(marker) is not dict:
        raise ValueError("stage marker must be a JSON object")
    unknown = set(marker) - set(STAGE_MARKER_KEYS)
    missing = set(STAGE_MARKER_KEYS) - set(marker)
    if unknown or missing:
        raise ValueError("stage marker has unexpected or missing keys")
    list_sha = marker["list_sha256"]
    bundle_sha = marker["bundle_sha256"]
    winner = marker["winner"]
    issued_at = marker["issued_at"]
    if type(list_sha) is not str or SHA256_HEX_RE.fullmatch(list_sha) is None:
        raise ValueError("stage marker list_sha256 is invalid")
    if type(bundle_sha) is not str or SHA256_HEX_RE.fullmatch(bundle_sha) is None:
        raise ValueError("stage marker bundle_sha256 is invalid")
    if winner not in ("branch", "live"):
        raise ValueError("stage marker winner is invalid")
    if not _is_time(issued_at):
        raise ValueError("stage marker issued_at is invalid")
    target_list = out_dir / STAGE_LIST_NAME if list_path is None else list_path
    target_bundle = out_dir / STAGE_BUNDLE_NAME if bundle_path is None else bundle_path
    list_raw = _read_limited(target_list, MAX_LIST_BYTES, "staged custody list")
    bundle_raw = _read_limited(target_bundle, MAX_BUNDLE_BYTES, "staged custody bundle")
    if not list_raw or not bundle_raw:
        raise ValueError("staged custody files must be non-empty")
    if hashlib.sha256(list_raw).hexdigest() != list_sha:
        raise ValueError("staged custody list hash does not match marker")
    if hashlib.sha256(bundle_raw).hexdigest() != bundle_sha:
        raise ValueError("staged custody bundle hash does not match marker")
    return marker


_HELD_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
_POLL_SECONDS = 0.05


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _stop_process_group(
    proc: subprocess.Popen[bytes],
    pgid: int,
    *,
    grace: float = STOP_GRACE_SECONDS,
    settle: float = STOP_SETTLE_SECONDS,
) -> None:
    """Stop every remaining process in `pgid` (TERM, then signal 9 after `grace`) and reap `proc`."""
    if proc.poll() is not None and not _group_alive(pgid):
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + grace
    while True:
        remaining = deadline - time.monotonic()
        if proc.poll() is None:
            if remaining <= 0:
                break
            try:
                proc.wait(timeout=min(0.05, remaining))
            except subprocess.TimeoutExpired:
                continue
        else:
            if not _group_alive(pgid):
                return
            if remaining <= 0:
                break
            time.sleep(min(0.05, remaining))
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    settle_deadline = time.monotonic() + settle
    while time.monotonic() < settle_deadline:
        rem = settle_deadline - time.monotonic()
        if proc.poll() is None:
            try:
                proc.wait(timeout=min(0.05, max(0.0, rem)))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        elif not _group_alive(pgid):
            return
        else:
            time.sleep(min(0.02, max(0.0, rem)))


def _copy_file_snapshot(path: Path, dst: Any) -> None:
    """Copy up to the file's current byte length so an open writer cannot block EOF."""
    try:
        target_size = path.stat().st_size
    except OSError:
        return
    if target_size <= 0:
        return
    remaining = target_size
    with path.open("rb") as src:
        while remaining > 0:
            chunk = src.read(min(65536, remaining))
            if not chunk:
                break
            dst.write(chunk)
            remaining -= len(chunk)
    dst.flush()


def _signals_to_hold() -> frozenset[int]:
    """TERM, INT and HUP, less any that this program ignores.

    A signal is held with the calling thread's signal mask. That holds it back
    only in a program with one thread, which this tool is: where another
    thread exists the system may hand the signal to that thread. So outside
    the main thread nothing is held. A signal the program ignores is left as
    it is and stays ignored.
    """
    if threading.current_thread() is not threading.main_thread():
        return frozenset()
    return frozenset(int(sig) for sig in _HELD_SIGNALS if signal.getsignal(sig) is not signal.SIG_IGN)


def _held_signal_that_came(held: frozenset[int]) -> int | None:
    """The first of TERM, INT and HUP that is held and pending, if any."""
    if not held:
        return None
    pending = {int(sig) for sig in signal.sigpending()}
    for sig in _HELD_SIGNALS:
        if int(sig) in held and int(sig) in pending:
            return int(sig)
    return None


def _start_wait_end(
    command: list[str],
    *,
    stdout: Any,
    stderr: Any,
    limit: float,
    too_big: Callable[[], bool] | None,
    held: frozenset[int],
    child_mask: Iterable[int],
) -> tuple[str, int] | None:
    """Start `command` in its own process group, wait for it and end the group once.

    Returns the outcome, or None when a held signal ended the wait. Once the
    child exists, its group is ended exactly once on every way out of this
    function, an error included.
    """
    release = None
    if held:

        def release() -> None:
            # Runs in the child before the command is executed, so that the
            # command does not start with the hold.
            signal.pthread_sigmask(signal.SIG_SETMASK, child_mask)

    try:
        proc = subprocess.Popen(
            command,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
            preexec_fn=release,
        )
    except subprocess.SubprocessError as exc:
        # The child could not release its signals: no command was executed.
        raise OSError("the command's signal mask could not be set") from exc
    outcome: tuple[str, int] | None = None
    try:
        deadline = time.monotonic() + limit
        while _held_signal_that_came(held) is None:
            if too_big is not None and too_big():
                outcome = ("oversized", 0)
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                outcome = ("limit", 0)
                break
            try:
                outcome = ("exit", proc.wait(timeout=min(_POLL_SECONDS, remaining)))
                break
            except subprocess.TimeoutExpired:
                continue
    finally:
        _stop_process_group(proc, proc.pid)
    if outcome is not None and outcome[0] == "exit" and too_big is not None and too_big():
        # Look once more now that nothing of the group can write any longer.
        outcome = ("oversized", 0)
    return outcome


def _supervise(
    command: list[str],
    *,
    stdout: Any,
    stderr: Any,
    limit: float,
    too_big: Callable[[], bool] | None = None,
) -> tuple[str, int]:
    """Start `command` in its own process group, wait for it, end the group once.

    This is the one place that starts a child process for a bounded command and
    the one place that ends its process group. It returns what happened:
    `("exit", return code)`; `("limit", 0)` when `limit` seconds passed;
    `("oversized", 0)` when `too_big()` said so; or `("signal", number)` when
    one of the call's looks found TERM, INT or HUP pending. `OSError` is
    raised when the command cannot be started.

    TERM, INT and HUP are held for the length of the call: the system keeps
    such a signal pending instead of delivering it. So no handler runs and
    nothing is raised by one of them while the child is being started, while
    it is waited for, or while its group is being ended. The wait looks for a
    held signal every 50 milliseconds, and one that is pending ends the wait.
    On every way out of the call after a child exists, its group is ended
    exactly once (TERM, then signal 9 after `STOP_GRACE_SECONDS`, then up to
    `STOP_SETTLE_SECONDS` for it to disappear). After that the call looks one
    last time: if a held signal is pending then, the outcome is
    `("signal", number)`, whatever else happened, an error included. A look
    does not tell when a pending signal came. One that the program had
    blocked before the call may have been pending when the call began: it is
    found at the call's first look and reported like any other.

    Then comes the release: the signal mask that the program had when the
    call began is put back. A pending signal that this mask does not block
    takes effect at that moment, as it would have at any other: by default
    TERM and HUP end this program and INT raises KeyboardInterrupt; a handler
    the program installed is called, and what it raises is raised from this
    call in place of what the call would have returned or raised. A signal
    that the program had blocked before the call stays blocked, and pending
    once it has come: no handler is called for it, and the call returns its
    outcome, which is `("signal", number)` when a look found that signal. The
    call takes no signal away from the program and installs no handler of its
    own, so there is none to put back. A signal that comes after the last
    look is not in the outcome; the release treats it in the same way.

    The child does not inherit the hold: it is started with the signal mask
    this program had before the call, less the held signals. What is said
    here holds for a program with one thread, called from that thread, which
    is how this tool runs. A signal the program ignores stays ignored.

    These limits end commands that stay in their process group while this
    supervising process lives; a program that leaves its group, or a
    supervisor ended from outside by a signal it cannot hold, is not covered.
    The tools involved (`git`, `curl`, `openssl`, `cosign`, `gh`, `aws`) are
    trusted programs and the limits exist to bound a hang, not to contain
    untrusted code.
    """
    held = _signals_to_hold()
    # The mask as it is. Nothing changes here, so nothing has to be undone if
    # a handler of a signal that came earlier raises from this call.
    before = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    try:
        signal.pthread_sigmask(signal.SIG_BLOCK, held)
        try:
            outcome = _start_wait_end(
                command,
                stdout=stdout,
                stderr=stderr,
                limit=limit,
                too_big=too_big,
                held=held,
                child_mask=frozenset(int(sig) for sig in before) - held,
            )
        except Exception:
            came = _held_signal_that_came(held)
            if came is None:
                raise
            return ("signal", came)
        came = _held_signal_that_came(held)
        if came is not None:
            return ("signal", came)
        if outcome is None:
            raise RuntimeError("supervised command ended without an outcome")
        return outcome
    finally:
        # Release: the mask the program had when the call began. A pending
        # signal that it does not block takes effect here.
        signal.pthread_sigmask(signal.SIG_SETMASK, before)


def _gh_api_bytes(
    endpoint: str,
    *,
    max_bytes: int,
    retries: int = API_RETRIES,
    cmd_timeout: float = 30.0,
) -> bytes:
    """Call `gh api <endpoint>` with file-backed output, a time limit and retries.

    Each try runs through `_supervise`: its process group is ended exactly
    once, whatever happens. When `_supervise` returns a signal as the outcome
    (one of its looks found TERM, INT or HUP pending), no further try is made
    and this raises SystemExit with status 128 plus the signal's number.

    `_supervise` returns an outcome only if its release neither ends the
    program nor raises. For a signal that it reports this means: the
    program's handler for it returns, or the program had blocked it before
    the call, so that it stays blocked and pending. This tool installs no
    handler, and apart from the hold itself it blocks no signal. Unless it
    was started with the signal blocked, TERM and HUP end it, and INT raises
    KeyboardInterrupt, when `_supervise` releases the signal, which is before
    any further try.

    What `_supervise` does not report is not known here. A signal that came
    after its last look is treated by the release as `_supervise` says, and
    the try's own outcome stands unless that ends the program or raises. What
    a handler of the program raises at the release is treated like any other
    error of a try: an OSError is retried.
    """
    last_error = "unknown error"
    for attempt in range(1, retries + 1):
        try:
            with tempfile.TemporaryDirectory(prefix="custody-gh-") as tmp_dir:
                os.chmod(tmp_dir, 0o700)
                out_path = Path(tmp_dir) / "stdout.bin"
                err_path = Path(tmp_dir) / "stderr.bin"
                with out_path.open("wb") as out_f, err_path.open("wb") as err_f:
                    kind, value = _supervise(
                        ["gh", "api", endpoint],
                        stdout=out_f,
                        stderr=err_f,
                        limit=cmd_timeout,
                        too_big=lambda: os.fstat(out_f.fileno()).st_size > max_bytes,
                    )
                if kind == "signal":
                    raise SystemExit(128 + value)
                if kind == "oversized":
                    raise ValueError(f"gh api {endpoint} returned more than {max_bytes} bytes")
                if kind == "limit":
                    raise subprocess.TimeoutExpired(["gh", "api", endpoint], cmd_timeout)
                returncode = value
                data = _read_limited(out_path, max_bytes, f"gh api {endpoint}")
                with err_path.open("rb") as err_r:
                    stderr_bytes = err_r.read(4096)
            if returncode == 0:
                return data
            err_line = (
                stderr_bytes.decode("utf-8", errors="replace").strip().splitlines() or ["no output"]
            )[-1]
            last_error = f"exit {returncode}: {err_line}"
        except ValueError:
            raise
        except (OSError, subprocess.TimeoutExpired) as exc:
            last_error = str(exc)
        if attempt < retries:
            subprocess.run(["sleep", str(API_RETRY_SLEEP_SECONDS)], check=True)
    raise RuntimeError(f"gh api {endpoint} failed after {retries} tries: {last_error}")


def _git_is_ancestor(main_repo: Path, commit_sha: str) -> bool:
    if COMMIT_SHA_RE.fullmatch(commit_sha) is None:
        return False
    result = subprocess.run(
        ["git", "-C", str(main_repo), "merge-base", "--is-ancestor", f"{commit_sha}^{{commit}}", "FETCH_HEAD"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return result.returncode == 0


def _run_bounded(
    timeout_seconds: float,
    command: list[str],
    *,
    suppress_output: bool = False,
) -> int:
    """Run `command` under a time limit with file-backed output.

    The command runs through `_supervise`, which says what a limit covers and
    ends the command's process group exactly once on every way out. Returns
    the command's own status, 124 when the limit was reached, 127 when it
    could not be started, and 128 plus the signal's number when `_supervise`
    returns a signal as the outcome (one of its looks found TERM, INT or HUP
    pending).

    `_supervise` returns an outcome only if its release neither ends the
    program nor raises. For a signal that it reports this means: the
    program's handler for it returns, or the program had blocked it before
    the call, so that it stays blocked and pending. This tool installs no
    handler, and apart from the hold itself it blocks no signal. Unless it
    was started with the signal blocked, TERM and HUP end it, and INT raises
    KeyboardInterrupt, when `_supervise` releases the signal.

    A signal that came after the last look is not reported. This then
    returns what it would have returned without that signal, unless what the
    release does with the signal ends the program or raises. An OSError that
    a handler of the program raises at the release is returned as 127, like a
    command that could not be started; anything else a handler raises there
    is not caught here.
    """
    if not command:
        raise ValueError("run-bounded requires a command")
    with tempfile.TemporaryDirectory(prefix="custody-run-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        out_path = Path(tmp_dir) / "stdout.bin"
        err_path = Path(tmp_dir) / "stderr.bin"
        with out_path.open("wb") as out_f, err_path.open("wb") as err_f:
            try:
                kind, value = _supervise(command, stdout=out_f, stderr=err_f, limit=timeout_seconds)
            except OSError as exc:
                if not suppress_output:
                    print(
                        f"write-custody-list: could not start {command[0]}: {exc}",
                        file=sys.stderr,
                    )
                return 127
        if kind == "signal":
            return 128 + value
        if kind == "limit":
            return 124
        if not suppress_output:
            _copy_file_snapshot(out_path, sys.stdout.buffer)
            _copy_file_snapshot(err_path, sys.stderr.buffer)
        return value


def confirm_publication(
    expected_sha256: str,
    *,
    hosts: tuple[str, ...] = TRUST_HOSTS,
    cache_key: str = "local",
    mono_clock: Callable[[], float] = time.monotonic,
    wall_clock: Callable[[], int] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    run_cmd: Callable[[float, list[str]], int] | None = None,
    work_dir: Path | None = None,
    phase1_seconds: float = CONFIRM_PHASE1_SECONDS,
    phase2_seconds: float = CONFIRM_PHASE2_SECONDS,
    phase1_sleep: float = CONFIRM_PHASE1_SLEEP_SECONDS,
    phase2_sleep: float = CONFIRM_PHASE2_SLEEP_SECONDS,
    stop_overhead: float = STOP_OVERHEAD_SECONDS,
    note_fn: Callable[[str], None] | None = None,
) -> tuple[int, int]:
    """Confirm both trust hosts serve `expected_sha256` on a monotonic clock.

    Phase one lasts `phase1_seconds` from entry. If no look completes with both
    hosts verified before phase one ends, `publish-trust-page.yml` is started
    once (30-second limit; failure fails immediately; never a second start).
    Phase two lasts `phase2_seconds` from the moment the dispatch command
    returns. Unix wall time (`wall_clock`) is used only to check list expiry.

    The mirror publisher is not relied on to follow that publisher run by
    itself: on the first real run (2026-12-09) the trust page was published
    and no mirror run was seen to begin, so the second host never had the
    list. So in phase two, at the first look that finds the expected list
    verified on the first host and not on another, `publish-trust-s3.yml` is
    started, once (the same 30-second limit, clipped to the phase's end like
    every child; failure fails immediately; never a second start). It is not
    started before the first host serves the list.

    That start does not wait for a trust page publisher run to end, as the
    mirror publisher's own trigger does; it waits only for the list on the
    first host. The mirror publisher's own trigger may fire as well. The
    design text says what follows from both.
    """
    if type(expected_sha256) is not str or SHA256_HEX_RE.fullmatch(expected_sha256) is None:
        raise ValueError("confirm needs the 64-hex SHA-256 of the expected custody list")
    wall_now: Callable[[], int] = (lambda: int(time.time())) if wall_clock is None else wall_clock
    if run_cmd is None:
        for tool in ("cosign", "openssl", "curl", "gh"):
            if shutil.which(tool) is None:
                raise ValueError(f"{tool} is not installed")
        runner: Callable[[float, list[str]], int] = (
            lambda limit, cmd: _run_bounded(limit, cmd, suppress_output=True)
        )
    else:
        runner = run_cmd

    def _child_limit(own_limit: float, phase_end: float) -> float | None:
        remaining = phase_end - mono_clock()
        budget = min(own_limit, remaining - stop_overhead)
        if budget < 1.0:
            return None
        return budget

    def _run_with_dir(base_dir: Path) -> tuple[int, int]:
        def _look(tag: str, phase_end: float) -> tuple[bool, list[str], bool, set[int]]:
            failures: list[str] = []
            phase_exhausted = False
            # The hosts, by their place in `hosts` counted from 1, on which
            # this look verified the expected list.
            good: set[int] = set()
            for index, host in enumerate(hosts, start=1):
                host_dir = base_dir / f"confirm-{tag}-{index}"
                host_dir.mkdir(parents=True, exist_ok=True)
                list_file = host_dir / STAGE_LIST_NAME
                bundle_file = host_dir / STAGE_BUNDLE_NAME
                cert_file = host_dir / "cert.der"

                limit = _child_limit(CONFIRM_CURL_MAX_SECONDS, phase_end)
                if limit is None:
                    failures.append(f"{host}: phase time limit reached")
                    phase_exhausted = True
                    break
                max_t = int(limit)
                conn_t = min(CONFIRM_CURL_CONNECT_SECONDS, max_t)
                rc = runner(
                    limit,
                    [
                        "curl",
                        "-fsS",
                        "--connect-timeout",
                        str(conn_t),
                        "--max-time",
                        str(max_t),
                        "--max-filesize",
                        str(MAX_LIST_BYTES),
                        "-o",
                        str(list_file),
                        f"{host}/gcp/{STAGE_LIST_NAME}?nocache={cache_key}-{tag}-list",
                    ],
                )
                if rc != 0:
                    failures.append(f"{host}: failed to fetch /gcp/{STAGE_LIST_NAME}")
                    continue

                limit = _child_limit(CONFIRM_CURL_MAX_SECONDS, phase_end)
                if limit is None:
                    failures.append(f"{host}: phase time limit reached")
                    phase_exhausted = True
                    break
                max_t = int(limit)
                conn_t = min(CONFIRM_CURL_CONNECT_SECONDS, max_t)
                rc = runner(
                    limit,
                    [
                        "curl",
                        "-fsS",
                        "--connect-timeout",
                        str(conn_t),
                        "--max-time",
                        str(max_t),
                        "--max-filesize",
                        str(MAX_BUNDLE_BYTES),
                        "-o",
                        str(bundle_file),
                        f"{host}/gcp/{STAGE_BUNDLE_NAME}?nocache={cache_key}-{tag}-bundle",
                    ],
                )
                if rc != 0:
                    failures.append(f"{host}: failed to fetch /gcp/{STAGE_BUNDLE_NAME}")
                    continue

                try:
                    list_raw = _read_limited(list_file, MAX_LIST_BYTES, "custody list")
                    bundle_raw = _read_limited(bundle_file, MAX_BUNDLE_BYTES, "bundle")
                except ValueError as exc:
                    failures.append(f"{host}: {exc}")
                    continue
                if not list_raw or not bundle_raw:
                    failures.append(f"{host}: served file size outside limits")
                    continue
                actual_sha = hashlib.sha256(list_raw).hexdigest()
                if actual_sha != expected_sha256:
                    failures.append(
                        f"{host}: served list sha256 {actual_sha} does not match expected {expected_sha256}"
                    )
                    continue
                try:
                    payload = validate_list(_strict_json(list_raw, "custody list"))
                    der = bundle_certificate_der(bundle_raw)
                    check_candidate(payload, bundle_raw, wall_now())
                except ValueError as exc:
                    failures.append(f"{host}: {exc}")
                    continue
                _write_atomic(cert_file, der)

                limit = _child_limit(CONFIRM_VERIFY_MAX_SECONDS, phase_end)
                if limit is None:
                    failures.append(f"{host}: phase time limit reached")
                    phase_exhausted = True
                    break
                rc = runner(
                    limit,
                    ["openssl", "x509", "-inform", "DER", "-noout", "-in", str(cert_file)],
                )
                if rc != 0:
                    failures.append(f"{host}: openssl verification failed (exit {rc})")
                    continue

                limit = _child_limit(CONFIRM_VERIFY_MAX_SECONDS, phase_end)
                if limit is None:
                    failures.append(f"{host}: phase time limit reached")
                    phase_exhausted = True
                    break
                rc = runner(
                    limit,
                    [
                        "cosign",
                        "verify-blob",
                        "--new-bundle-format",
                        "--bundle",
                        str(bundle_file),
                        "--certificate-identity",
                        SIGNER_IDENTITY,
                        "--certificate-oidc-issuer",
                        OIDC_ISSUER,
                        str(list_file),
                    ],
                )
                if rc != 0:
                    failures.append(f"{host}: cosign verification failed (exit {rc})")
                    continue
                good.add(index)

            if not failures:
                if mono_clock() < phase_end:
                    return True, [], False, good
                return False, ["look completed after phase time limit"], True, good
            return False, failures, phase_exhausted, good

        # Phase 1: lasts `phase1_seconds` from the start of confirm.
        phase1_end = mono_clock() + phase1_seconds
        last_failures: list[str] = []
        look = 0
        while True:
            remaining = phase1_end - mono_clock()
            if remaining <= 0:
                break
            if remaining - stop_overhead < 1.0:
                sleep_fn(remaining)
                break
            look += 1
            ok, failures, exhausted, _ = _look(f"p1-{look}", phase1_end)
            if ok:
                if note_fn is not None:
                    note_fn(f"confirmed {expected_sha256} on both trust hosts (phase 1 look {look})")
                return (1, look)
            last_failures = failures
            remaining = phase1_end - mono_clock()
            if remaining <= 0:
                break
            if exhausted:
                sleep_fn(remaining)
                break
            sleep_fn(min(phase1_sleep, remaining))

        # Start the trust page publisher at most once, when phase 1 ends without a good look.
        if note_fn is not None:
            note_fn(
                f"expected list {expected_sha256} not yet served on both hosts after phase 1; "
                "starting publish-trust-page.yml"
            )
        dispatch_rc = runner(
            CONFIRM_DISPATCH_MAX_SECONDS,
            ["gh", "workflow", "run", "publish-trust-page.yml", "--ref", "main"],
        )
        if dispatch_rc != 0:
            raise ValueError(f"could not start publish-trust-page.yml (exit {dispatch_rc})")

        # Phase 2: lasts `phase2_seconds` from the moment the dispatch command returned.
        phase2_end = mono_clock() + phase2_seconds
        look = 0
        mirror_started = False
        while True:
            remaining = phase2_end - mono_clock()
            if remaining <= 0 or remaining - stop_overhead < 1.0:
                break
            look += 1
            ok, failures, exhausted, good = _look(f"p2-{look}", phase2_end)
            if ok:
                if note_fn is not None:
                    note_fn(f"confirmed {expected_sha256} on both trust hosts (phase 2 look {look})")
                return (2, look)
            last_failures = failures
            # Start the mirror publisher at most once: when the first host has
            # the expected list and another host has not. Nothing here relies
            # on the mirror's own trigger following the run started above.
            if not mirror_started and 1 in good and len(good) < len(hosts):
                limit = _child_limit(CONFIRM_DISPATCH_MAX_SECONDS, phase2_end)
                if limit is not None:
                    mirror_started = True
                    if note_fn is not None:
                        note_fn(
                            f"expected list {expected_sha256} is served on the first host and not on "
                            "every host; starting publish-trust-s3.yml"
                        )
                    mirror_rc = runner(limit, ["gh", "workflow", "run", "publish-trust-s3.yml", "--ref", "main"])
                    if mirror_rc != 0:
                        raise ValueError(f"could not start publish-trust-s3.yml (exit {mirror_rc})")
            remaining = phase2_end - mono_clock()
            if remaining <= 0 or exhausted:
                break
            sleep_fn(min(phase2_sleep, remaining))

        detail = "; ".join(last_failures) if last_failures else "phase time limit reached"
        raise ValueError(
            f"expected custody list {expected_sha256} was not confirmed on both trust hosts: {detail}"
        )

    if work_dir is not None:
        return _run_with_dir(work_dir)
    with tempfile.TemporaryDirectory(prefix="custody-confirm-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        return _run_with_dir(Path(tmp_dir))


def _seconds_argument(value: str) -> int:
    if re.fullmatch(r"[0-9]{1,16}", value) is None:
        raise argparse.ArgumentTypeError(f"not whole Unix seconds: {value!r}")
    return int(value)


def _nonneg_float_argument(value: str) -> float:
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value) is None:
        raise argparse.ArgumentTypeError(f"not a non-negative number: {value!r}")
    return float(value)


class _Once(argparse.Action):
    """An option that may be given once: a second value never replaces the first."""

    def __call__(self, parser, namespace, values, option_string=None):  # type: ignore[no-untyped-def]
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} may be given once")
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build, decide and validate the signed GCP custody list.",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command", required=True)

    decide = commands.add_parser("decide", allow_abbrev=False)
    decide.add_argument("--stage-d", type=Path, action=_Once)
    decide.add_argument("--stage-d-error", type=str, action=_Once)
    decide.add_argument("--prior", type=Path, action=_Once)
    decide.add_argument("--main-repo", type=Path, required=True, action=_Once)
    decide.add_argument("--out", type=Path, required=True, action=_Once)

    write = commands.add_parser("write", allow_abbrev=False)
    write.add_argument("--plan", type=Path, required=True, action=_Once)
    write.add_argument("--prior", type=Path, action=_Once)
    write.add_argument("--now", type=_seconds_argument, required=True, action=_Once)
    write.add_argument("--out", type=Path, required=True, action=_Once)

    validate = commands.add_parser("validate", allow_abbrev=False)
    validate.add_argument("file", type=Path)

    check_bundle = commands.add_parser("check-bundle", allow_abbrev=False)
    check_bundle.add_argument("--bundle", type=Path, required=True, action=_Once)
    check_bundle.add_argument("--cert-out", type=Path, action=_Once)

    log_time = commands.add_parser("check-log-time", allow_abbrev=False)
    log_time.add_argument("--bundle", type=Path, required=True, action=_Once)
    log_time.add_argument("file", type=Path)

    candidate = commands.add_parser("check-candidate", allow_abbrev=False)
    candidate.add_argument("--bundle", type=Path, required=True, action=_Once)
    candidate.add_argument("--now", type=_seconds_argument, required=True, action=_Once)
    candidate.add_argument("file", type=Path)

    pair = commands.add_parser("check-pair", allow_abbrev=False)
    pair.add_argument("--bundle", type=Path, required=True, action=_Once)
    pair.add_argument("--cert-out", type=Path, required=True, action=_Once)
    pair.add_argument("--log-time", action="store_true")
    pair.add_argument("--now", type=_seconds_argument, action=_Once)
    pair.add_argument("--verify", action="store_true")
    pair.add_argument("--timeout", type=_nonneg_float_argument, action=_Once)
    pair.add_argument("file", type=Path)

    fresh = commands.add_parser("check-fresh", allow_abbrev=False)
    fresh.add_argument("--now", type=_seconds_argument, required=True, action=_Once)
    fresh.add_argument("file", type=Path)

    clock = commands.add_parser("check-clock", allow_abbrev=False)
    clock.add_argument("--now", type=_seconds_argument, required=True, action=_Once)
    clock.add_argument("--headers", type=Path, required=True, action=_Once)

    bounded = commands.add_parser("run-bounded", allow_abbrev=False)
    bounded.add_argument("--timeout", type=_nonneg_float_argument, required=True, action=_Once)
    bounded.add_argument("cmd", nargs=argparse.REMAINDER)

    wmarker = commands.add_parser("write-stage-marker", allow_abbrev=False)
    wmarker.add_argument("--winner", choices=("branch", "live"), required=True, action=_Once)
    wmarker.add_argument("--issued-at", type=_seconds_argument, required=True, action=_Once)
    wmarker.add_argument("out_dir", type=Path)

    cmarker = commands.add_parser("check-stage-marker", allow_abbrev=False)
    cmarker.add_argument("--list-file", type=Path, action=_Once)
    cmarker.add_argument("--bundle-file", type=Path, action=_Once)
    cmarker.add_argument("out_dir", type=Path)

    confirm_p = commands.add_parser("confirm", allow_abbrev=False)
    confirm_p.add_argument("--run-id", type=str, action=_Once)
    confirm_p.add_argument("expected_sha256", type=str)

    return parser


def run(args: argparse.Namespace) -> int:
    if args.command == "validate":
        read_list(args.file)
        return 0
    if args.command == "check-bundle":
        der = bundle_certificate_der(_read_limited(args.bundle, MAX_BUNDLE_BYTES, "bundle"))
        if getattr(args, "cert_out", None) is not None:
            _write_atomic(args.cert_out, der)
        return 0
    if args.command == "check-log-time":
        payload = read_list(args.file)
        logged = check_log_time(payload, _read_limited(args.bundle, MAX_BUNDLE_BYTES, "bundle"))
        print(f"custody list issued_at={payload['issued_at']} log_integrated_time={logged}")
        return 0
    if args.command == "check-candidate":
        payload = read_list(args.file)
        issued_at = check_candidate(
            payload, _read_limited(args.bundle, MAX_BUNDLE_BYTES, "bundle"), args.now
        )
        print(issued_at)
        return 0
    if args.command == "check-pair":
        payload = read_list(args.file)
        bundle_raw = _read_limited(args.bundle, MAX_BUNDLE_BYTES, "bundle")
        der = bundle_certificate_der(bundle_raw)
        check_log_time(payload, bundle_raw)
        if args.now is not None:
            if type(args.now) is not int or not 1 <= args.now <= MAX_TIME:
                raise ValueError("--now must be whole Unix seconds")
            if args.now >= payload["expires_at"]:
                raise ValueError(
                    f"the custody list expired {args.now - payload['expires_at']} seconds ago"
                )
        _write_atomic(args.cert_out, der)
        if args.verify:
            timeout = args.timeout if args.timeout is not None else 0.0
            openssl_cmd = ["openssl", "x509", "-inform", "DER", "-noout", "-in", str(args.cert_out)]
            cosign_cmd = [
                "cosign",
                "verify-blob",
                "--new-bundle-format",
                "--bundle",
                str(args.bundle),
                "--certificate-identity",
                SIGNER_IDENTITY,
                "--certificate-oidc-issuer",
                OIDC_ISSUER,
                str(args.file),
            ]
            deadline = time.monotonic() + timeout if timeout > 0 else None
            for cmd in (openssl_cmd, cosign_cmd):
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ValueError(f"{cmd[0]} verification exceeded time limit")
                    rc = _run_bounded(remaining, cmd, suppress_output=True)
                else:
                    try:
                        rc = subprocess.run(
                            cmd,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            check=False,
                        ).returncode
                    except OSError:
                        rc = 127
                if rc != 0:
                    raise ValueError(f"{cmd[0]} verification failed (exit {rc})")
            if deadline is not None and time.monotonic() > deadline:
                raise ValueError("pair verification exceeded time limit")
        print(payload["issued_at"])
        return 0
    if args.command == "check-fresh":
        payload = read_list(args.file)
        problems = freshness_problems(payload, args.now)
        if problems:
            raise ValueError("; ".join(problems))
        print(
            f"custody list issued_at={payload['issued_at']} age_seconds={args.now - payload['issued_at']} "
            f"digests={len(payload['image_digests'])}"
        )
        return 0
    if args.command == "check-clock":
        outside = outside_time(_read_limited(args.headers, MAX_HEADER_BYTES, "response headers"))
        skew = check_clock(args.now, outside)
        print(f"clock {args.now} is {skew} seconds from the outside clock {outside}")
        return 0
    if args.command == "run-bounded":
        cmd = list(args.cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            raise ValueError("run-bounded needs a command after --")
        return _run_bounded(args.timeout, cmd)
    if args.command == "write-stage-marker":
        marker = write_stage_marker(args.out_dir, winner=args.winner, issued_at=args.issued_at)
        print(f"{marker['winner']} {marker['issued_at']} {marker['list_sha256']}")
        return 0
    if args.command == "check-stage-marker":
        marker = check_stage_marker(
            args.out_dir,
            list_path=getattr(args, "list_file", None),
            bundle_path=getattr(args, "bundle_file", None),
        )
        print(f"{marker['winner']} {marker['issued_at']} {marker['list_sha256']}")
        return 0
    if args.command == "confirm":
        raw_run_id = getattr(args, "run_id", None) or "local"
        safe_run_id = raw_run_id if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", raw_run_id) else "local"
        confirm_publication(
            args.expected_sha256,
            cache_key=f"{safe_run_id}-{os.getpid()}",
            note_fn=lambda msg: print(f"custody list: {msg}", flush=True),
        )
        return 0
    if args.command == "decide":
        stage_d_path = getattr(args, "stage_d", None)
        stage_d_error = getattr(args, "stage_d_error", None)
        if stage_d_path is None and stage_d_error is None:
            raise ValueError("decide requires --stage-d or --stage-d-error")
        prior_path = getattr(args, "prior", None)
        prior = read_list(prior_path) if prior_path is not None else None
        def fetch_runs_page(page: int) -> object:
            endpoint = (
                f"repos/{REPO_SLUG}/actions/workflows/{DEPLOY_WORKFLOW_FILE}/runs"
                f"?branch=main&per_page={RUNS_PER_PAGE}&page={page}"
            )
            raw = _gh_api_bytes(endpoint, max_bytes=MAX_API_JSON_BYTES)
            return _strict_json(raw, f"workflow runs page {page}")

        def fetch_artifacts(run_id: int) -> object:
            endpoint = (
                f"repos/{REPO_SLUG}/actions/runs/{run_id}/artifacts"
                f"?per_page={ARTIFACTS_PER_PAGE}"
            )
            raw = _gh_api_bytes(endpoint, max_bytes=MAX_API_JSON_BYTES)
            return _strict_json(raw, f"run {run_id} artifacts")

        def download_artifact_zip(artifact_id: int) -> bytes:
            endpoint = f"repos/{REPO_SLUG}/actions/artifacts/{artifact_id}/zip"
            return _gh_api_bytes(endpoint, max_bytes=MAX_ARTIFACT_ZIP_BYTES)

        digests, degraded, reason = decide_from_stage_d_file(
            stage_d_path,
            prior,
            stage_d_error=stage_d_error,
            fetch_runs_page=fetch_runs_page,
            is_ancestor=lambda sha: _git_is_ancestor(args.main_repo, sha),
            fetch_artifacts=fetch_artifacts,
            download_artifact_zip=download_artifact_zip,
        )
        plan = {
            "digests": digests,
            "degraded": degraded,
            "reason": sanitize_plan_reason(reason),
        }
        _write_atomic(args.out, (json.dumps(plan, sort_keys=True, indent=2) + "\n").encode("utf-8"))
        print(f"custody plan: digests={len(digests)} degraded={str(degraded).lower()} ({plan['reason']})")
        return 0
    if args.command == "write":
        raw_plan = _read_limited(args.plan, MAX_LIST_BYTES * 2, "custody plan")
        plan = _strict_json(raw_plan, "custody plan")
        if type(plan) is not dict or type(plan.get("digests")) is not list:
            raise ValueError("custody plan is invalid")
        prior_path = getattr(args, "prior", None)
        prior = read_list(prior_path) if prior_path is not None else None
        payload = build_custody_list(plan["digests"], now=args.now, prior=prior)
        write_list(args.out, payload)
        print(
            f"custody list written: issued_at={payload['issued_at']} "
            f"expires_at={payload['expires_at']} digests={len(payload['image_digests'])}"
        )
        return 0
    raise ValueError(f"unknown command: {args.command!r}")


def main(argv: Iterable[str] | None = None) -> int:
    args = _parser().parse_args(None if argv is None else list(argv))
    try:
        return run(args)
    except ValueError as exc:
        print(f"write-custody-list: refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
