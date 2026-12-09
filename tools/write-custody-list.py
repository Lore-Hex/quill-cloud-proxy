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
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Iterable
import zipfile


SCHEMA = "tr.custody-accepted/1"
PLANE = "gcp"
REPO_SLUG = "Lore-Hex/quill-cloud-proxy"
DEPLOY_WORKFLOW_FILE = "deploy-enclave-gcp.yml"
DEPLOY_WORKFLOW_PATH = f".github/workflows/{DEPLOY_WORKFLOW_FILE}"
SIGNER_IDENTITY = (
    "https://github.com/Lore-Hex/quill-cloud-proxy/"
    ".github/workflows/custody-list-gcp.yml@refs/heads/main"
)
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
# In the order they are written.
LIST_KEYS = ("schema", "plane", "issued_at", "expires_at", "image_digests")
RECORD_KEYS = ("digest", "plane", "source")
RECORD_ARTIFACT_NAMES = ("oci-record-gcp-1", "oci-record-gcp-2")
RECORD_ZIP_MEMBER = "record.json"
ALLOWED_RUN_EVENTS = ("push", "workflow_dispatch")

DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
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
MAX_ARTIFACT_ZIP_BYTES = 16 * 1024
MAX_RECORD_JSON_BYTES = 1024
MAX_API_JSON_BYTES = 16 * 1024 * 1024
MAX_RUN_PAGES = 3
RUNS_PER_PAGE = 100
ARTIFACTS_PER_PAGE = 100
API_RETRIES = 3
API_RETRY_SLEEP_SECONDS = 5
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
    matched: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for entry in payload["artifacts"]:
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


def decide_next_digests(
    policy: dict[str, Any],
    prior: dict[str, Any] | None,
    *,
    fetch_runs_page: Callable[[int], object],
    is_ancestor: Callable[[str], bool],
    fetch_artifacts: Callable[[int], object],
    download_artifact_zip: Callable[[int], bytes],
) -> tuple[list[str], bool, str]:
    """Execute Section 3 (Steps A and B). Returns (digests, degraded, reason).

    When Step A says no change is asked for, none of the callbacks are called.
    When Step B fails:
      - with a prior list P: returns (P's digests, True, reason);
      - without a prior list P: raises ValueError (sign nothing).
    """
    policy = load_stage_d_validator()(policy)
    if prior is not None:
        prior = validate_list(prior)
    if not needs_build_record(policy, prior):
        assert prior is not None
        return list(prior["image_digests"]), False, "no change asked for; re-issuing prior digests"
    try:
        digest = resolve_build_digest(
            policy=policy,
            fetch_runs_page=fetch_runs_page,
            is_ancestor=is_ancestor,
            fetch_artifacts=fetch_artifacts,
            download_artifact_zip=download_artifact_zip,
        )
    except (ValueError, OSError, RuntimeError) as exc:
        if prior is not None:
            return list(prior["image_digests"]), True, f"build record check failed: {exc}"
        raise ValueError(f"cannot issue first custody list: {exc}") from exc
    if policy["kind"] == "transitional":
        new_set = {digest}
        if prior is not None:
            new_set.update(prior["image_digests"])
        return sorted(new_set), False, f"transitional release verified digest {digest}"
    return [digest], False, f"final release verified digest {digest}"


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


def _gh_api_bytes(
    endpoint: str,
    *,
    max_bytes: int,
    retries: int = API_RETRIES,
    retry_sleep: float = API_RETRY_SLEEP_SECONDS,
    cmd_timeout: float = 30.0,
) -> bytes:
    """Call `gh api <endpoint>` with bounded stdout read and retries."""
    last_error = "unknown error"
    for attempt in range(1, retries + 1):
        try:
            proc = subprocess.Popen(
                ["gh", "api", endpoint],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert proc.stdout is not None and proc.stderr is not None
            chunks: list[bytes] = []
            stderr_chunks: list[bytes] = []
            total = 0
            stderr_total = 0
            oversized = False
            deadline = time.monotonic() + cmd_timeout
            sel = selectors.DefaultSelector()
            try:
                sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
                sel.register(proc.stderr, selectors.EVENT_READ, "stderr")
                while sel.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        proc.terminate()
                        try:
                            proc.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            pass
                        raise subprocess.TimeoutExpired(["gh", "api", endpoint], cmd_timeout)
                    events = sel.select(timeout=remaining)
                    if not events:
                        proc.terminate()
                        try:
                            proc.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            pass
                        raise subprocess.TimeoutExpired(["gh", "api", endpoint], cmd_timeout)
                    for key, _ in events:
                        fd = key.fileobj.fileno()
                        if key.data == "stdout":
                            chunk = os.read(fd, min(4096, max_bytes + 1 - total))
                            if not chunk:
                                sel.unregister(key.fileobj)
                                continue
                            chunks.append(chunk)
                            total += len(chunk)
                            if total > max_bytes:
                                oversized = True
                                proc.terminate()
                                sel.unregister(key.fileobj)
                                break
                        else:
                            chunk = os.read(fd, 4096)
                            if not chunk:
                                sel.unregister(key.fileobj)
                                continue
                            if stderr_total < 4096:
                                take = chunk[: 4096 - stderr_total]
                                stderr_chunks.append(take)
                                stderr_total += len(take)
                    if oversized:
                        break
            finally:
                sel.close()
                proc.stdout.close()
                proc.stderr.close()
            stderr_bytes = b"".join(stderr_chunks)
            try:
                returncode = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
                raise
            if oversized:
                raise ValueError(
                    f"gh api {endpoint} returned more than {max_bytes} bytes"
                )
            if returncode == 0:
                return b"".join(chunks)
            err_line = (stderr_bytes.decode("utf-8", errors="replace").strip().splitlines() or ["no output"])[-1]
            last_error = f"exit {returncode}: {err_line}"
        except ValueError:
            raise
        except (OSError, subprocess.TimeoutExpired) as exc:
            last_error = str(exc)
        if attempt < retries and retry_sleep > 0:
            time.sleep(retry_sleep)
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


def _run_bounded(timeout_seconds: float, command: list[str]) -> int:
    """Run `command` with a strict wall-clock limit and clean signal forwarding."""
    if not command:
        raise ValueError("run-bounded requires a command")
    proc: subprocess.Popen[bytes] | None = None

    def _forward_signal(signum: int, _frame: object) -> None:
        if proc is not None and proc.poll() is None:
            proc.terminate()
        sys.exit(128 + signum)

    signal.signal(signal.SIGTERM, _forward_signal)
    signal.signal(signal.SIGINT, _forward_signal)
    try:
        proc = subprocess.Popen(command)
    except OSError as exc:
        print(f"write-custody-list: could not start {command[0]}: {exc}", file=sys.stderr)
        return 127
    try:
        return proc.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        return 124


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
    decide.add_argument("--stage-d", type=Path, required=True, action=_Once)
    decide.add_argument("--prior", type=Path, action=_Once)
    decide.add_argument("--main-repo", type=Path, required=True, action=_Once)
    decide.add_argument("--out", type=Path, required=True, action=_Once)
    decide.add_argument(
        "--retry-sleep",
        type=_nonneg_float_argument,
        default=None,
        action=_Once,
    )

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
        if args.log_time or args.now is not None:
            check_log_time(payload, bundle_raw)
        if args.now is not None:
            if type(args.now) is not int or not 1 <= args.now <= MAX_TIME:
                raise ValueError("--now must be whole Unix seconds")
            if args.now >= payload["expires_at"]:
                raise ValueError(
                    f"the custody list expired {args.now - payload['expires_at']} seconds ago"
                )
        _write_atomic(args.cert_out, der)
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
    if args.command == "decide":
        policy = read_stage_d_policy(args.stage_d)
        prior_path = getattr(args, "prior", None)
        prior = read_list(prior_path) if prior_path is not None else None
        retry_sleep = float(API_RETRY_SLEEP_SECONDS) if args.retry_sleep is None else float(args.retry_sleep)

        def fetch_runs_page(page: int) -> object:
            endpoint = (
                f"repos/{REPO_SLUG}/actions/workflows/{DEPLOY_WORKFLOW_FILE}/runs"
                f"?branch=main&per_page={RUNS_PER_PAGE}&page={page}"
            )
            raw = _gh_api_bytes(endpoint, max_bytes=MAX_API_JSON_BYTES, retry_sleep=retry_sleep)
            return _strict_json(raw, f"workflow runs page {page}")

        def fetch_artifacts(run_id: int) -> object:
            endpoint = (
                f"repos/{REPO_SLUG}/actions/runs/{run_id}/artifacts"
                f"?per_page={ARTIFACTS_PER_PAGE}"
            )
            raw = _gh_api_bytes(endpoint, max_bytes=MAX_API_JSON_BYTES, retry_sleep=retry_sleep)
            return _strict_json(raw, f"run {run_id} artifacts")

        def download_artifact_zip(artifact_id: int) -> bytes:
            endpoint = f"repos/{REPO_SLUG}/actions/artifacts/{artifact_id}/zip"
            return _gh_api_bytes(
                endpoint, max_bytes=MAX_ARTIFACT_ZIP_BYTES, retry_sleep=retry_sleep
            )

        digests, degraded, reason = decide_next_digests(
            policy,
            prior,
            fetch_runs_page=fetch_runs_page,
            is_ancestor=lambda sha: _git_is_ancestor(args.main_repo, sha),
            fetch_artifacts=fetch_artifacts,
            download_artifact_zip=download_artifact_zip,
        )
        plan = {"digests": digests, "degraded": degraded, "reason": reason}
        _write_atomic(args.out, (json.dumps(plan, sort_keys=True, indent=2) + "\n").encode("utf-8"))
        print(f"custody plan: digests={len(digests)} degraded={str(degraded).lower()} ({reason})")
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
