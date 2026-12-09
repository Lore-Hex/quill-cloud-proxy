#!/usr/bin/env python3
"""Build and validate the signed GCP custody list.

The custody list names the gateway images that may be handed a sealing key
(docs/design/sealed-batches.md, "The custody list"). It is published at
trust-page/gcp/custody-accepted.json and signed by publish-trust-gcp.yml.

A list is built from two inputs and nothing else: the digest of the image the
release pipeline built from the commit it runs on, and the previous custody
list. Nothing observed in the cloud project is an input. There is no option
that takes a running digest, a digest file or a Stage D policy; every option
but --keep may be given once; and a previous list that is not a strictly valid
custody list is refused. (The Stage D policy is a different document: a
transitional one also holds every digest a deploy finds running, which is read
from the cloud project. tools/write-stage-d-policy.py writes that one.)

    transitional --incoming D (--prior FILE | --first) --out FILE --now N
        Before a rollout: D and the digests of the previous list. --first
        says there is no previous list.
    final --incoming D --prior FILE --out FILE --now N
        After a rollout succeeded: D alone. The previous list must name D:
        it is the transitional list of the same release.
    reissue --prior FILE --out FILE --now N
        The daily re-issue: the digests of the previous list, unchanged.
    prune --prior FILE --keep D [--keep D ...] --out FILE --now N
        Drop abandoned candidates: exactly the kept digests, each of which
        the previous list must name.
    validate FILE
        Strict parse and schema check of a file of at most 16 KiB; the exit
        status tells.
    statement --kind K [--incoming D] (--prior FILE | --first) --list FILE
              --source-commit SHA --run-id R --now N --out FILE
        Write a proposal statement (tr.custody-proposal/1, sorted keys,
        at most 4 KiB) binding a proposed list to its prior list, kind,
        source commit, run id and creation time.
    validate-statement FILE
        Strict parse and schema check of a proposal statement of at most
        4 KiB; the exit status tells.
    check-proposal --statement FILE --list FILE (--prior FILE | --first)
        Check that the proposed list satisfies the rule for the statement's
        kind against the prior list, its hashes match the statement, its
        issue time rises and its validity is 14 days.
    check-proposal-time --statement FILE --list FILE --now N
        Refuse a statement older than an hour or ahead of N, or a proposed
        list that has expired at N or claims an issue time more than 300
        seconds ahead of N.
    decode-b64 --limit N --out FILE
        Decode strict single-line standard base64 from stdin, refusing any
        line break, non-base64 character, non-canonical padding or decoded
        length outside 1..N bytes, and write the decoded bytes atomically.
    check-bundle --bundle BUNDLE [--cert-out FILE]
        Check that BUNDLE (at most 64 KiB) is a protobuf bundle with a
        message signature, one transparency log entry and a signing
        certificate (no bare public key), optionally writing the
        certificate DER to FILE.
    check-log-time --bundle BUNDLE FILE
        Refuse a list whose issue time is more than 300 seconds later than
        the transparency log's integrated time of its signature, and a
        bundle of more than 64 KiB. Run it only on a bundle
        tools/check-trust-signatures.py has verified for FILE: this command
        reads the time and verifies nothing.
    check-fresh FILE --now N
        Refuse a list issued more than three days before N, one that has
        expired at N, one that claims an issue time more than 300 seconds
        after N, or one that names more than 16 digests.
    check-clock --now N --headers FILE
        Refuse when N differs by more than 60 seconds from the Date header
        of the HTTP response headers in FILE (an outside clock, fetched by
        the caller). The workflows run this before they write any list, so
        that a runner with a wrong clock writes none.

Every writing command stamps the list with --now (Unix seconds; the workflows
pass the `date -u +%s` they have just compared with an outside clock), makes
it valid for 14 days, and refuses a --now that is not later than the previous
list's issue time. The time is never adjusted: two different lists never carry
one issue time, and a list never claims a time the caller did not give.

A previous list that has expired is accepted by every writing command. A
release must be able to follow a lapse, and the re-issue issues the same
digests it would have issued on each day of the lapse, so refusing there
would add no check and only keep the fleet without a valid list for longer.
Which list is the previous one is the caller's rule, not this tool's: the
workflows read it from main (tools/custody-list-step.sh).

Exit status: 0 done, 1 refused (the reason is on stderr), 2 wrong usage.
"""

from __future__ import annotations

import argparse
import base64
import binascii
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Iterable, Sequence


SCHEMA = "tr.custody-accepted/1"
STATEMENT_SCHEMA = "tr.custody-proposal/1"
PLANE = "gcp"
# In the order they are written.
LIST_KEYS = ("schema", "plane", "issued_at", "expires_at", "image_digests")
STATEMENT_BASE_KEYS = (
    "schema",
    "plane",
    "kind",
    "prior_sha256",
    "list_sha256",
    "source_commit",
    "run_id",
    "created_at",
)
PROPOSAL_KINDS = ("transitional", "final", "reissue", "prune")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}")
RUN_ID_RE = re.compile(r"[0-9]{1,32}")
B64_RE = re.compile(rb"[A-Za-z0-9+/]+={0,2}")
MAX_DIGESTS = 64
VALIDITY_SECONDS = 14 * 24 * 3600
MAX_VALIDITY_SECONDS = 15 * 24 * 3600
# Integers in these documents are whole numbers from 0 to 2^53.
MAX_TIME = 2**53
# The sizes a gateway accepts (the design's Appendix A). Nothing here passes a
# list or a bundle that a gateway would refuse for its size; the longest list
# this tool can write, 64 digests, is about 5 KiB.
MAX_LIST_BYTES = 16 * 1024
MAX_STATEMENT_BYTES = 4 * 1024
MAX_BUNDLE_BYTES = 64 * 1024
BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
# A list may not claim an issue time further ahead of its signature's log time.
MAX_ISSUE_LEAD_SECONDS = 300
# A proposal statement is promoted only within an hour of its creation.
MAX_STATEMENT_AGE_SECONDS = 3600
# The freshness check: the daily re-issue keeps the newest list younger.
MAX_AGE_SECONDS = 3 * 24 * 3600
# The freshness check: failed releases leave their candidates listed, and a
# list holds at most MAX_DIGESTS.
PRUNE_ABOVE = 16
# A list is written only by a clock this close to an outside one.
MAX_CLOCK_SKEW_SECONDS = 60
MAX_HEADER_BYTES = 64 * 1024
WRITING_COMMANDS = ("transitional", "final", "reissue", "prune")
# An HTTP Date header as servers write it (RFC 9110, IMF-fixdate).
HTTP_DATE_RE = re.compile(
    r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) "
    r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([0-9]{4}) "
    r"([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT"
)
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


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
        if not path.is_file():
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


def validate_statement(payload: object) -> dict[str, Any]:
    if type(payload) is not dict:
        raise ValueError("custody proposal statement must be a JSON object")
    all_allowed = set(STATEMENT_BASE_KEYS) | {"incoming"}
    unknown = set(payload) - all_allowed
    if unknown:
        raise ValueError(f"unknown custody proposal statement keys: {sorted(map(str, unknown))!r}")
    kind = payload.get("kind")
    if type(kind) is not str or kind not in PROPOSAL_KINDS:
        raise ValueError("custody proposal statement kind is invalid")
    expected = set(STATEMENT_BASE_KEYS) | ({"incoming"} if kind in ("transitional", "final") else set())
    extra = set(payload) - expected
    missing = expected - set(payload)
    if extra:
        raise ValueError(f"custody proposal statement of kind {kind} may not carry {sorted(extra)!r}")
    if missing:
        raise ValueError(f"missing custody proposal statement keys: {sorted(missing)!r}")
    if payload["schema"] != STATEMENT_SCHEMA or payload["plane"] != PLANE:
        raise ValueError("custody proposal statement schema or plane is invalid")
    if kind in ("transitional", "final"):
        validate_digest(payload["incoming"])
    prior_sha = payload["prior_sha256"]
    if type(prior_sha) is not str:
        raise ValueError("custody proposal statement prior_sha256 must be a string")
    if prior_sha == "none":
        if kind != "transitional":
            raise ValueError(f"custody proposal statement of kind {kind} may not use prior_sha256 'none'")
    elif SHA256_HEX_RE.fullmatch(prior_sha) is None:
        raise ValueError(f"invalid custody proposal statement prior_sha256: {prior_sha!r}")
    list_sha = payload["list_sha256"]
    if type(list_sha) is not str or SHA256_HEX_RE.fullmatch(list_sha) is None:
        raise ValueError(f"invalid custody proposal statement list_sha256: {list_sha!r}")
    source_commit = payload["source_commit"]
    if type(source_commit) is not str or COMMIT_SHA_RE.fullmatch(source_commit) is None:
        raise ValueError(f"invalid custody proposal statement source_commit: {source_commit!r}")
    run_id = payload["run_id"]
    if type(run_id) is not str or RUN_ID_RE.fullmatch(run_id) is None:
        raise ValueError(f"invalid custody proposal statement run_id: {run_id!r}")
    created_at = payload["created_at"]
    if not _is_time(created_at) or created_at < 1:
        raise ValueError("custody proposal statement created_at must be positive integer Unix seconds")
    return payload


def read_statement(path: Path) -> dict[str, Any]:
    raw = _read_limited(path, MAX_STATEMENT_BYTES, "custody proposal statement")
    return validate_statement(_strict_json(raw, f"custody proposal statement {path}"))


def encoded_statement(payload: dict[str, Any]) -> bytes:
    validate_statement(payload)
    data = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(data) > MAX_STATEMENT_BYTES:
        raise ValueError(f"custody proposal statement is larger than {MAX_STATEMENT_BYTES} bytes")
    return data


def check_proposal(
    statement: dict[str, Any],
    *,
    list_raw: bytes,
    prior_raw: bytes | None,
) -> dict[str, Any]:
    """Verify that `list_raw` satisfies the rule for `statement['kind']`
    against `prior_raw` (None when main holds no accepted list)."""
    statement = validate_statement(statement)
    if len(list_raw) > MAX_LIST_BYTES:
        raise ValueError(f"proposed custody list is larger than {MAX_LIST_BYTES} bytes")
    actual_list_sha = hashlib.sha256(list_raw).hexdigest()
    if actual_list_sha != statement["list_sha256"]:
        raise ValueError(
            f"proposed custody list sha256 {actual_list_sha} does not match statement {statement['list_sha256']}"
        )
    proposed = validate_list(_strict_json(list_raw, "proposed custody list"))
    if proposed["issued_at"] < 1:
        raise ValueError("proposed custody list issued_at must be positive Unix seconds")
    if proposed["expires_at"] - proposed["issued_at"] != VALIDITY_SECONDS:
        raise ValueError(
            f"proposed custody list must be valid for {VALIDITY_SECONDS} seconds (14 days)"
        )
    kind = statement["kind"]
    prior: dict[str, Any] | None
    if prior_raw is None:
        if statement["prior_sha256"] != "none":
            raise ValueError("statement names a prior custody list, but none was given")
        if kind != "transitional":
            raise ValueError(f"{kind} proposal requires a prior custody list")
        prior = None
    else:
        if len(prior_raw) > MAX_LIST_BYTES:
            raise ValueError(f"prior custody list is larger than {MAX_LIST_BYTES} bytes")
        actual_prior_sha = hashlib.sha256(prior_raw).hexdigest()
        if actual_prior_sha != statement["prior_sha256"]:
            raise ValueError(
                f"prior custody list sha256 {actual_prior_sha} does not match statement {statement['prior_sha256']}"
            )
        prior = validate_list(_strict_json(prior_raw, "prior custody list"))
        if proposed["issued_at"] <= prior["issued_at"]:
            raise ValueError(
                f"proposed custody list issued_at {proposed['issued_at']} is not later than "
                f"the prior custody list's ({prior['issued_at']})"
            )
    if kind == "transitional":
        expected = {statement["incoming"]}
        if prior is not None:
            expected.update(prior["image_digests"])
        if proposed["image_digests"] != sorted(expected):
            raise ValueError(
                "transitional proposal image_digests must be exactly the prior list plus the incoming digest"
            )
    elif kind == "final":
        assert prior is not None
        if statement["incoming"] not in prior["image_digests"]:
            raise ValueError(
                f"the prior custody list does not name {statement['incoming']}: "
                "the transitional list of this release is not accepted"
            )
        if proposed["image_digests"] != [statement["incoming"]]:
            raise ValueError("final proposal image_digests must be exactly the incoming digest alone")
    elif kind == "reissue":
        assert prior is not None
        if proposed["image_digests"] != prior["image_digests"]:
            raise ValueError("reissue proposal image_digests must equal the prior list's unchanged")
    else:
        assert prior is not None
        if not set(proposed["image_digests"]).issubset(set(prior["image_digests"])):
            raise ValueError("prune proposal image_digests must be a subset of the prior list's")
    return proposed


def build_statement(
    *,
    kind: str,
    list_raw: bytes,
    source_commit: str,
    run_id: str,
    created_at: int,
    incoming: str | None = None,
    prior_raw: bytes | None = None,
) -> dict[str, Any]:
    if len(list_raw) > MAX_LIST_BYTES:
        raise ValueError(f"proposed custody list is larger than {MAX_LIST_BYTES} bytes")
    prior_sha = "none" if prior_raw is None else hashlib.sha256(prior_raw).hexdigest()
    payload: dict[str, Any] = {
        "schema": STATEMENT_SCHEMA,
        "plane": PLANE,
        "kind": kind,
        "prior_sha256": prior_sha,
        "list_sha256": hashlib.sha256(list_raw).hexdigest(),
        "source_commit": source_commit,
        "run_id": run_id,
        "created_at": created_at,
    }
    if incoming is not None:
        payload["incoming"] = incoming
    validate_statement(payload)
    check_proposal(payload, list_raw=list_raw, prior_raw=prior_raw)
    return payload


def check_proposal_time(statement: dict[str, Any], payload: dict[str, Any], now: int) -> None:
    validate_statement(statement)
    validate_list(payload)
    if type(now) is not int or not 1 <= now <= MAX_TIME:
        raise ValueError("--now must be whole Unix seconds")
    age = now - statement["created_at"]
    if age < 0:
        raise ValueError(
            f"custody proposal statement created_at {statement['created_at']} is ahead of the clock {now}"
        )
    if age > MAX_STATEMENT_AGE_SECONDS:
        raise ValueError(
            f"custody proposal statement created_at {statement['created_at']} is {age} seconds old, "
            f"more than {MAX_STATEMENT_AGE_SECONDS}"
        )
    if now >= payload["expires_at"]:
        raise ValueError(
            f"proposed custody list expired {now - payload['expires_at']} seconds ago"
        )
    if payload["issued_at"] > now + MAX_ISSUE_LEAD_SECONDS:
        raise ValueError(
            f"proposed custody list issued_at {payload['issued_at']} is more than "
            f"{MAX_ISSUE_LEAD_SECONDS} seconds ahead of the clock {now}"
        )


def decode_strict_base64(raw: bytes, limit: int, what: str) -> bytes:
    """Decode single-line standard base64 with an exact decoded byte limit."""
    if type(limit) is not int or limit < 1:
        raise ValueError("base64 limit must be a positive integer")
    max_encoded = ((limit + 2) // 3) * 4
    if not raw:
        raise ValueError(f"{what} is empty")
    if len(raw) > max_encoded:
        raise ValueError(f"{what} is larger than the {limit}-byte limit")
    if len(raw) % 4 != 0 or B64_RE.fullmatch(raw) is None:
        raise ValueError(f"{what} is not strict single-line standard base64")
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{what} is not valid base64: {exc}") from exc
    if not 1 <= len(decoded) <= limit:
        raise ValueError(f"{what} decoded to {len(decoded)} bytes, outside 1..{limit}")
    if base64.b64encode(decoded) != raw:
        raise ValueError(f"{what} is not canonical standard base64")
    return decoded


def build_list(
    command: str,
    *,
    now: int,
    incoming: str | None = None,
    prior: dict[str, Any] | None = None,
    keep: Sequence[str] | None = None,
) -> dict[str, Any]:
    """The list a writing command issues. Its digests come from `incoming`
    and `prior` alone; `keep` can only name digests `prior` already holds."""
    if command not in WRITING_COMMANDS:
        raise ValueError(f"invalid custody list command: {command!r}")
    if type(now) is not int or not 1 <= now <= MAX_TIME - VALIDITY_SECONDS:
        raise ValueError("--now must be whole Unix seconds")
    if (incoming is not None) != (command in ("transitional", "final")):
        raise ValueError(f"{command} takes an incoming digest exactly when it is transitional or final")
    if (keep is not None) != (command == "prune"):
        raise ValueError("only prune takes digests to keep")
    if prior is None and command != "transitional":
        raise ValueError(f"{command} needs the previous custody list")
    if prior is not None:
        prior = validate_list(prior)
        if now <= prior["issued_at"]:
            raise ValueError(
                f"the issue time {now} is not later than the previous custody list's "
                f"({prior['issued_at']}); the time is never adjusted"
            )
    if command == "transitional":
        digests = {validate_digest(incoming)}
        if prior is not None:
            digests.update(prior["image_digests"])
    elif command == "final":
        assert prior is not None
        if validate_digest(incoming) not in prior["image_digests"]:
            raise ValueError(
                f"the previous custody list does not name {incoming}: the transitional "
                "list of this release was not published"
            )
        digests = {incoming}
    elif command == "reissue":
        assert prior is not None
        digests = set(prior["image_digests"])
    else:
        assert prior is not None and keep is not None
        kept = [validate_digest(value) for value in keep]
        if not kept:
            raise ValueError("prune must keep at least one digest")
        if len(kept) != len(set(kept)):
            raise ValueError("prune was given a digest to keep more than once")
        absent = sorted(set(kept) - set(prior["image_digests"]))
        if absent:
            raise ValueError(f"the previous custody list does not name {absent!r}; prune only removes")
        digests = set(kept)
    if len(digests) > MAX_DIGESTS:
        raise ValueError(
            f"the custody list would hold {len(digests)} digests, more than {MAX_DIGESTS}; "
            "prune abandoned candidates first"
        )
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "plane": PLANE,
        "issued_at": now,
        "expires_at": now + VALIDITY_SECONDS,
        "image_digests": sorted(digests),
    }
    return validate_list(payload)


def encoded_list(payload: dict[str, Any]) -> bytes:
    validate_list(payload)
    ordered = {key: payload[key] for key in LIST_KEYS}
    return (json.dumps(ordered, indent=2) + "\n").encode("utf-8")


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


def write_statement(path: Path, payload: dict[str, Any]) -> None:
    """Write the whole proposal statement or nothing."""
    _write_atomic(path, encoded_statement(payload))


def bundle_certificate_der(bundle_raw: bytes) -> bytes:
    """The DER signing certificate of a new-format message-signature bundle
    that carries one transparency log entry and no bare public key."""
    integrated_time(bundle_raw)
    bundle = _strict_json(bundle_raw, "bundle")
    assert type(bundle) is dict
    material = bundle.get("verificationMaterial")
    if type(material) is not dict or "publicKey" in material:
        raise ValueError("the bundle carries no signing certificate")
    raw_cert: object = None
    if type(material.get("certificate")) is dict:
        raw_cert = material["certificate"].get("rawBytes")
    elif type(material.get("x509CertificateChain")) is dict:
        chain = material["x509CertificateChain"].get("certificates")
        if type(chain) is list and chain and type(chain[0]) is dict:
            raw_cert = chain[0].get("rawBytes")
    if type(raw_cert) is not str:
        raise ValueError("the bundle carries no signing certificate")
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


def freshness_problems(payload: dict[str, Any], now: int) -> list[str]:
    validate_list(payload)
    if type(now) is not int or not 1 <= now <= MAX_TIME:
        raise ValueError("--now must be whole Unix seconds")
    problems = []
    age = now - payload["issued_at"]
    if age > MAX_AGE_SECONDS:
        problems.append(
            f"the newest custody list was issued {age} seconds ago, more than three days: "
            "the daily re-issue (reissue-custody-list.yml) is not publishing"
        )
    if age < -MAX_ISSUE_LEAD_SECONDS:
        problems.append(
            f"the newest custody list claims an issue time {-age} seconds ahead of the clock"
        )
    # The three-day rule fires long before a 14-day list runs out. This is
    # for a list that was given a shorter life: young, and of no use.
    if now >= payload["expires_at"]:
        problems.append(
            f"the newest custody list expired {now - payload['expires_at']} seconds ago: "
            "a gateway hands out nothing under it"
        )
    count = len(payload["image_digests"])
    if count > PRUNE_ABOVE:
        problems.append(
            f"the custody list names {count} digests, more than {PRUNE_ABOVE} (it holds at most "
            f"{MAX_DIGESTS}): drop abandoned candidates with the 'Prune custody list' workflow "
            "(prune-custody-list.yml)"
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
            int(year), MONTHS.index(month) + 1, int(day), int(hour), int(minute), int(second),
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
    """Refuse a clock that is not within MAX_CLOCK_SKEW_SECONDS of the outside
    one. Both are Unix seconds; the outside time is passed in, so nothing here
    reads a network."""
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


def _digest_argument(value: str) -> str:
    if DIGEST_RE.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(f"not an OCI image digest: {value!r}")
    return value


def _seconds_argument(value: str) -> int:
    # int() alone would take a sign, spaces, underscores and other scripts' digits.
    if re.fullmatch(r"[0-9]{1,16}", value) is None:
        raise argparse.ArgumentTypeError(f"not whole Unix seconds: {value!r}")
    return int(value)


def _commit_argument(value: str) -> str:
    if COMMIT_SHA_RE.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(f"not a 40-hex commit sha: {value!r}")
    return value


def _run_id_argument(value: str) -> str:
    if RUN_ID_RE.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(f"not a decimal run id: {value!r}")
    return value


def _positive_limit_argument(value: str) -> int:
    if re.fullmatch(r"[1-9][0-9]{0,7}", value) is None:
        raise argparse.ArgumentTypeError(f"not a positive byte limit: {value!r}")
    return int(value)


class _Once(argparse.Action):
    """An option that may be given once: a second value never replaces the first."""

    def __call__(self, parser, namespace, values, option_string=None):  # type: ignore[no-untyped-def]
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} may be given once")
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build and validate the signed GCP custody list.", allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)

    def writing(name: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument("--out", type=Path, required=True, action=_Once)
        command.add_argument("--now", type=_seconds_argument, required=True, action=_Once)
        return command

    transitional = writing("transitional")
    transitional.add_argument("--incoming", type=_digest_argument, required=True, action=_Once)
    previous = transitional.add_mutually_exclusive_group(required=True)
    previous.add_argument("--prior", type=Path, action=_Once)
    previous.add_argument("--first", nargs=0, action=_Once)

    final = writing("final")
    final.add_argument("--incoming", type=_digest_argument, required=True, action=_Once)
    final.add_argument("--prior", type=Path, required=True, action=_Once)

    reissue = writing("reissue")
    reissue.add_argument("--prior", type=Path, required=True, action=_Once)

    prune = writing("prune")
    prune.add_argument("--prior", type=Path, required=True, action=_Once)
    prune.add_argument("--keep", type=_digest_argument, required=True, action="append")

    validate = commands.add_parser("validate", allow_abbrev=False)
    validate.add_argument("file", type=Path)

    statement = commands.add_parser("statement", allow_abbrev=False)
    statement.add_argument("--kind", choices=PROPOSAL_KINDS, required=True, action=_Once)
    statement.add_argument("--incoming", type=_digest_argument, action=_Once)
    stmt_prior = statement.add_mutually_exclusive_group(required=True)
    stmt_prior.add_argument("--prior", type=Path, action=_Once)
    stmt_prior.add_argument("--first", nargs=0, action=_Once)
    statement.add_argument("--list", dest="list_file", type=Path, required=True, action=_Once)
    statement.add_argument("--source-commit", type=_commit_argument, required=True, action=_Once)
    statement.add_argument("--run-id", type=_run_id_argument, required=True, action=_Once)
    statement.add_argument("--now", type=_seconds_argument, required=True, action=_Once)
    statement.add_argument("--out", type=Path, required=True, action=_Once)

    validate_stmt = commands.add_parser("validate-statement", allow_abbrev=False)
    validate_stmt.add_argument("file", type=Path)

    proposal = commands.add_parser("check-proposal", allow_abbrev=False)
    proposal.add_argument("--statement", type=Path, required=True, action=_Once)
    proposal.add_argument("--list", dest="list_file", type=Path, required=True, action=_Once)
    prop_prior = proposal.add_mutually_exclusive_group(required=True)
    prop_prior.add_argument("--prior", type=Path, action=_Once)
    prop_prior.add_argument("--first", nargs=0, action=_Once)

    proposal_time = commands.add_parser("check-proposal-time", allow_abbrev=False)
    proposal_time.add_argument("--statement", type=Path, required=True, action=_Once)
    proposal_time.add_argument("--list", dest="list_file", type=Path, required=True, action=_Once)
    proposal_time.add_argument("--now", type=_seconds_argument, required=True, action=_Once)

    decode = commands.add_parser("decode-b64", allow_abbrev=False)
    decode.add_argument("--limit", type=_positive_limit_argument, required=True, action=_Once)
    decode.add_argument("--name", action=_Once)
    decode.add_argument("--out", type=Path, required=True, action=_Once)

    check_bundle = commands.add_parser("check-bundle", allow_abbrev=False)
    check_bundle.add_argument("--bundle", type=Path, required=True, action=_Once)
    check_bundle.add_argument("--cert-out", type=Path, action=_Once)

    log_time = commands.add_parser("check-log-time", allow_abbrev=False)
    log_time.add_argument("--bundle", type=Path, required=True, action=_Once)
    log_time.add_argument("file", type=Path)

    fresh = commands.add_parser("check-fresh", allow_abbrev=False)
    fresh.add_argument("--now", type=_seconds_argument, required=True, action=_Once)
    fresh.add_argument("file", type=Path)

    clock = commands.add_parser("check-clock", allow_abbrev=False)
    clock.add_argument("--now", type=_seconds_argument, required=True, action=_Once)
    clock.add_argument("--headers", type=Path, required=True, action=_Once)
    return parser


def run(args: argparse.Namespace) -> int:
    if args.command == "validate":
        read_list(args.file)
        return 0
    if args.command == "validate-statement":
        read_statement(args.file)
        return 0
    if args.command == "statement":
        prior_path = getattr(args, "prior", None)
        if (prior_path is None) != bool(getattr(args, "first", None)):
            raise ValueError("statement takes exactly one of --prior and --first")
        list_raw = _read_limited(args.list_file, MAX_LIST_BYTES, "proposed custody list")
        prior_raw = _read_limited(prior_path, MAX_LIST_BYTES, "prior custody list") if prior_path is not None else None
        payload = build_statement(
            kind=args.kind,
            list_raw=list_raw,
            source_commit=args.source_commit,
            run_id=args.run_id,
            created_at=args.now,
            incoming=getattr(args, "incoming", None),
            prior_raw=prior_raw,
        )
        write_statement(args.out, payload)
        print(
            f"custody proposal statement {payload['kind']}: list_sha256={payload['list_sha256']} "
            f"prior_sha256={payload['prior_sha256']}"
        )
        return 0
    if args.command == "check-proposal":
        prior_path = getattr(args, "prior", None)
        if (prior_path is None) != bool(getattr(args, "first", None)):
            raise ValueError("check-proposal takes exactly one of --prior and --first")
        stmt = read_statement(args.statement)
        list_raw = _read_limited(args.list_file, MAX_LIST_BYTES, "proposed custody list")
        prior_raw = _read_limited(prior_path, MAX_LIST_BYTES, "prior custody list") if prior_path is not None else None
        proposed = check_proposal(stmt, list_raw=list_raw, prior_raw=prior_raw)
        print(
            f"custody proposal {stmt['kind']}: verified {len(proposed['image_digests'])} digests "
            f"issued_at={proposed['issued_at']}"
        )
        return 0
    if args.command == "check-proposal-time":
        stmt = read_statement(args.statement)
        proposed = read_list(args.list_file)
        check_proposal_time(stmt, proposed, args.now)
        print(
            f"custody proposal times ok: created_at={stmt['created_at']} "
            f"issued_at={proposed['issued_at']} now={args.now}"
        )
        return 0
    if args.command == "decode-b64":
        max_encoded = ((args.limit + 2) // 3) * 4
        raw = sys.stdin.buffer.read(max_encoded + 1)
        decoded = decode_strict_base64(raw, args.limit, args.name or "input")
        _write_atomic(args.out, decoded)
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
    prior_path = getattr(args, "prior", None)
    if args.command == "transitional" and (prior_path is None) != bool(getattr(args, "first", None)):
        raise ValueError("transitional takes exactly one of --prior and --first")
    payload = build_list(
        args.command,
        now=args.now,
        incoming=getattr(args, "incoming", None),
        prior=read_list(prior_path) if prior_path is not None else None,
        keep=getattr(args, "keep", None),
    )
    write_list(args.out, payload)
    print(
        f"custody list {args.command}: issued_at={payload['issued_at']} "
        f"expires_at={payload['expires_at']} digests={len(payload['image_digests'])}"
    )
    for digest in payload["image_digests"]:
        print(f"  {digest}")
    return 0


def main(argv: Iterable[str] | None = None) -> int:
    args = _parser().parse_args(None if argv is None else list(argv))
    try:
        return run(args)
    except ValueError as exc:
        print(f"write-custody-list: refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
