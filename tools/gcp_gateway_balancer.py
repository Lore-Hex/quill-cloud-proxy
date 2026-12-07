#!/usr/bin/env python3
"""The gateway load balancer, as the deploy tooling and the DNS reconciler see it.

A Google Cloud proxy Network Load Balancer stands in front of the four GCP
gateway groups (quill-router infra/gateway_lb.tf; the design note is
quill-router docs/design/gateway-load-balancer.md). It relays TCP: TLS still
ends inside the measured workload and the balancer holds no key. Whether any
API name resolves to it is the DNS reconciler's setting
(tools/reconcile-enclave-dns.py), which is `off` unless an operator changes
it. With `off` no name points at the balancer, and a reconcile run calls
nothing here but address, so that it can redact it, the handover file's
functions, instances_leaving for its membership records, and below the
floor the reads that finish the way back (the reconciler's
canonical_below_the_floor).

This module holds every read of the balancer (its health check included), the
one read of the gateway groups a pass needs beside it (what each group is
doing to each of its instances), the two probes of its path, the one change
the tooling makes to it (a backend's capacity), and the file a reconcile pass
hands the Route 53 copy after it. Standard library only, beside
cloud_dns_records of this directory: the reconciler's image carries both
(tools/Dockerfile.reconciler).

THE ADDRESS IS NEVER PRINTED. It is read at run time by resource name and
handed to callers as a value; no function here logs it, and callers pass
everything they print through redact().
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import queue
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Iterable, Mapping, NamedTuple

from cloud_dns_records import identity, listed_record, members, one_of, record_ips, unique

PROJECT = os.environ.get("QUILL_PROJECT", "quill-cloud-proxy")
ADDRESS = "tr-gateway-lb"
BACKEND_SERVICE = "tr-gateway-backend"
TARGET_PROXY = "tr-gateway-tcp-proxy"
WRITES_THE_LINE = "PROXY_V1"
# quill-router writes this into the backend service's description in the same
# change that makes its Terraform ignore the backends (ignore_changes =
# [backend]). Without that change an apply of that root during a roll would
# put a drained region's capacity back to 1, so the balancer is never
# published unless the live description carries the marker.
CAPACITY_OWNER_MARKER = "[gateway-rollout-owns-capacity]"
# The persistent drain record every production writer uses, and which carries
# the setting (reconcile-enclave-dns.py DRAIN_RECORD with
# QUILL_API_HOST=api.trustedrouter.com). Fixed here for the callers that take
# no reconciler environment (deploy-gcp-mig.sh, sync-route53-api-aliases.py).
STATE_ZONE = "trustedrouter-com"
STATE_RECORD = "_rollout-drain.api.trustedrouter.com."
# The canonical name and its mirror as production publishes them
# (reconcile-enclave-dns.py RECORD and CANONICAL_MIRRORS with the same
# QUILL_API_HOST): where a pass can have left the balancer's address.
CANONICAL_RECORDS = (("trustedrouter-com", "api.trustedrouter.com."),
                     ("quillrouter-com", "api.quillrouter.com."),
                     # The plain NYTE name takes the balancer's address under
                     # `mixed` and `only` too (reconcile_nyte), and a pass can
                     # fail to take it out after the way back.
                     ("exchange-nytokenexchange-com", "api.nytokenexchange.com."))
MODES = ("off", "mixed", "only")
PUBLISHED_VERSION = "v3"
# The gateway requires and reads the balancer's PROXY line from this commit on
# (#977). An image from before it closes every connection from the balancer
# while its liveness check stays green.
FLOOR_COMMIT = "2e4f4d10d236c92e495a78475bf3d9d0f2a4a17c"
AR_IMAGE = os.environ.get(
    "QUILL_AR_IMAGE",
    "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi",
)
# The deploy's build job adds this tag to a release image whose commit descends
# from FLOOR_COMMIT (tools/tag-proxy-line-image.sh).
CAPABILITY_TAG = "gcp-proxy-line-"
# Pages of capability tags read at most (1000 tags a page). One tag is added
# per release, so this is a bound on a runaway answer, not a window.
CAPABLE_LISTING_MAX_PAGES = 10
ARTIFACT_REGISTRY_API = "https://artifactregistry.googleapis.com/v1"
# What the probe claims as its caller: documentation addresses (RFC 5737).
SPOOF_LINE = b"PROXY TCP4 192.0.2.1 192.0.2.2 12345 443\r\n"
PROBE_TIMEOUT_SECONDS = 8.0
READ_ATTEMPTS = 3
# The wait before a read's n-th retry is n times this (a capacity change's, twice that).
RETRY_SECONDS = 1.0
READ_TIMEOUT_SECONDS = 15.0
_NAME = r"[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?"
_GROUP_URL = re.compile(
    r"/regions/(?P<region>" + _NAME + r")/instanceGroups/(?P<group>" + _NAME + r")$"
)
_INSTANCE_URL = re.compile(r"/instances/(?P<name>" + _NAME + r")$")
_HEALTH_CHECK_URL = re.compile(r"/global/healthChecks/(?P<name>" + _NAME + r")$")
# The gateway's health port (deploy-gcp-mig.sh HEALTH_PORT). Every path but
# READINESS_PATH answers liveness: 200 "ok" from the moment the workload
# accepts work. READINESS_PATH answers 200 with READINESS_RESPONSE in the body
# only after the workload has served an attestation over its TLS listener
# (enclave-go cmd/enclave/shutdown.go), and 503 before that and while
# draining. An image from before readiness answers READINESS_PATH as
# liveness, "ok", which a check that requires READINESS_RESPONSE refuses.
HEALTH_PORT = 8081
READINESS_PATH = "/ready"
READINESS_RESPONSE = "ready"
# A managed instance group's actions under which an instance leaves the
# group: the balancer gives it no new connection (the group drains it first,
# or with draining 0 removes it at once), and it is about to stop answering
# on its own address, or to stop being a gateway the group answers for.
LEAVING_ACTIONS = frozenset({"DELETING", "ABANDONING"})
# The actions under which an instance stays in its group on its own address:
# none, the check of a new instance, and a change of its configuration made
# without stopping it. An instance that attested is a member that stands in
# for the balancer, or survives below the floor, only if its group lists it
# under one of these: one the group restarts, recreates, stops or suspends is
# about to stop answering, and one it no longer lists at all may already be
# gone.
STAYING_ACTIONS = frozenset({"NONE", "VERIFYING", "REFRESHING"})
# Every action the Compute API names for a managed instance
# (ManagedInstance.currentAction). An action outside these is one this does
# not know: whether it leaves or stays cannot be said, and the group cannot
# be read.
KNOWN_ACTIONS = LEAVING_ACTIONS | STAYING_ACTIONS | frozenset({
    "CREATING", "CREATING_WITHOUT_RETRIES", "RECREATING", "RESTARTING", "RESUMING", "STARTING",
    "STOPPING", "SUSPENDING"})
# Every health state the Compute API names for a backend instance
# (HealthStatus.healthState).
HEALTH_STATES = frozenset({"HEALTHY", "UNHEALTHY"})
# A drained region, and who drained it, as the drain record writes them
# (state_drains).
REGION_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
DRAIN_ORIGIN_RE = re.compile(r"^(?:operator|rollout:[1-9][0-9]*)$")
LEGACY_DRAIN_VERSION = "v1"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_REDACTED = "<balancer>"


class Unreadable(Exception):
    """A fact about the balancer could not be read. Never taken as good news."""


class DeadlineReached(Unreadable):
    """A read given a deadline (gcloud_json) could not finish before it."""


class Refused(Exception):
    """A fact about the balancer was read and does not allow what was asked."""


class Backend(NamedTuple):
    region: str
    group: str
    # None when the API's answer names no capacity for this backend: unknown,
    # which is neither "drained" nor "serving".
    capacity: float | None


def redact(text: str, address: str | None) -> str:
    """`text` with the balancer's address replaced, for anything printed."""
    if not address:
        return text
    return text.replace(address, _REDACTED)


def _monotonic() -> float:
    return time.monotonic()


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _run(command: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command, capture_output=True, text=True, check=False, timeout=timeout
    )


def gcloud_json(
    args: list[str], *, attempts: int = READ_ATTEMPTS, deadline: float | None = None
) -> object:
    """One read-only gcloud command, with bounded retries, as parsed JSON.

    The error never carries gcloud's output: an answer about the address
    resource would carry the address. gcloud answers a listing of nothing
    with [] and a describe with an object, never with nothing: an empty
    answer is a read that failed, and is tried again. With `deadline`
    (_monotonic), no attempt starts after it, and neither an attempt nor a
    backoff runs past it: the read then fails with DeadlineReached, an
    Unreadable that says the deadline cut it short.
    """
    command = ["gcloud", *args, "--project", PROJECT, "--format=json"]
    described = "gcloud " + " ".join(args[:3])
    last = "no attempt was made"
    cut = False
    for attempt in range(1, attempts + 1):
        cut = False
        timeout = READ_TIMEOUT_SECONDS
        if deadline is not None:
            left = deadline - _monotonic()
            if left <= 0:
                raise DeadlineReached(f"{described} reached its deadline after {attempt - 1} attempts ({last})")
            timeout = min(timeout, left)
        try:
            result = _run(command, timeout)
        except (OSError, subprocess.SubprocessError) as exc:
            last = type(exc).__name__
            # Ended by the deadline, not by the attempt's own timeout.
            cut = isinstance(exc, subprocess.TimeoutExpired) and timeout < READ_TIMEOUT_SECONDS
        else:
            if result.returncode != 0:
                last = f"exit status {result.returncode}"
            elif not (result.stdout and result.stdout.strip()):
                last = "the answer was empty"
            else:
                try:
                    return json.loads(result.stdout)
                except ValueError:
                    last = "the answer was not JSON"
        if attempt < attempts:
            if deadline is not None and _monotonic() + RETRY_SECONDS * attempt >= deadline:
                raise DeadlineReached(f"{described} reached its deadline after {attempt} attempts ({last})")
            _sleep(RETRY_SECONDS * attempt)
    if cut:
        # The last attempt: there is no backoff after it to say so.
        raise DeadlineReached(f"{described} reached its deadline after {attempts} attempts ({last})")
    raise Unreadable(f"{described} failed after {attempts} attempts ({last})")


# The setting -------------------------------------------------------------


def split_state_payload(payload: str) -> tuple[str, list[str]]:
    """(balancer mode, drain entries) of one drain-record payload.

    `v1` and `v2` are the payloads from before the balancer and mean `off`.
    `v3` names a mode that publishes the balancer:
    `v3;balancer=<mixed|only>;<region>=<origin>;...`. `off` is never written
    as `v3`, so code from before `v3` existed keeps reading every `off` record
    and refuses every other one.
    """
    parts = payload.split(";")
    version = parts[0]
    if version in {"v1", "v2"}:
        return "off", parts[1:]
    if version == PUBLISHED_VERSION and len(parts) >= 2:
        key, separator, mode = parts[1].partition("=")
        if key == "balancer" and separator and mode in {"mixed", "only"}:
            return mode, parts[2:]
    # Not said: what a record holds is not echoed (it could be anything).
    raise ValueError("unsupported drain record payload")


def state_drains(payload: str) -> tuple[str, dict[str, str]]:
    """(balancer mode, region -> origin) of one drain-record payload: the one
    rule every tool here reads the drain record by.

    Version 1 carried only region names: each is an operator drain, so that
    reading it can never re-enable one. Later versions carry
    `<region>=<origin>` entries. A payload of neither kind
    (split_state_payload), an entry that is not `<region>=<origin>`, a
    region that is not a region name, an origin that is not `operator` or
    `rollout:<n>`, and a region listed twice raise ValueError, which never
    says what the payload held (it could be anything). An empty entry
    (`v2;`) names nothing and is not read.
    """
    mode, entries = split_state_payload(payload)
    regions: list[str] = []
    origins: list[str] = []
    legacy = payload.split(";")[0] == LEGACY_DRAIN_VERSION
    for entry in entries:
        if not entry:
            continue
        region, separator, origin = (entry, "=", "operator") if legacy else entry.partition("=")
        if not separator:
            raise ValueError("invalid drain entry (not shown)")
        if not REGION_RE.fullmatch(region):
            raise ValueError("invalid region (not shown)")
        if not DRAIN_ORIGIN_RE.fullmatch(origin):
            raise ValueError("invalid drain origin (not shown)")
        regions.append(region)
        origins.append(origin)
    try:
        unique(regions)
    except ValueError:
        raise ValueError("invalid drain entry: a region is drained twice") from None
    return mode, dict(zip(regions, origins))


def state_version(mode: str) -> list[str]:
    """The leading token(s) of a payload that carries `mode`."""
    if mode == "off":
        return ["v2"]
    if mode in {"mixed", "only"}:
        return [PUBLISHED_VERSION, f"balancer={mode}"]
    raise ValueError(f"invalid balancer mode: {mode!r}")


def listed(zone: str, record: str, record_type: str) -> dict | None:
    """The record set `record` of `record_type`; None only if gcloud lists none.

    Read by the one rule every tool here reads a record set by
    (cloud_dns_records.listed_record): an answer that is empty, not a list
    of record sets, names the record twice, or gives it no values raises
    Unreadable, never "absent". What it held is not said.
    """
    rows = gcloud_json(["dns", "record-sets", "list", "--zone", zone, "--name", record, "--type", record_type])
    try:
        return listed_record(rows, record, record_type)
    except ValueError as exc:
        raise Unreadable(f"the {record_type} record {record} could not be read: {exc}") from None


def current_mode() -> str:
    """The setting, read from the production drain record."""
    row = listed(STATE_ZONE, STATE_RECORD, "TXT")
    if row is None:
        return "off"
    values: list[str] = row["rrdatas"]
    if len(values) != 1:
        raise Unreadable("the drain record holds more than one value")
    try:
        return state_drains(values[0].strip().strip('"'))[0]
    except ValueError as exc:
        raise Unreadable(str(exc)) from exc


# What a pass handed to the Route 53 copy -----------------------------------
#
# The copy (tools/sync-route53-api-aliases.py) has no verifier of its own, and
# reads no drains of its own for what it copies: what it copies is bound to
# the drains it was published under. The reconcile pass run before the copy,
# in the same job, writes this file (write_membership): the drains it
# computed every record under (the snapshot it pinned), what it published,
# or found already published, in each record it reconciled (`published`), and
# with the setting on the attested membership (`addresses`) that a backup
# name copied from a record that is the balancer's address alone gets
# instead: the canonical instances (running, attested, not in an excluded or
# drained region) that their group lists as staying (STAYING_ACTIONS). The
# copy copies from a source record only what this pass published in it, and
# only while the drains are still the ones it was published under. It also
# says which setting the pass ran under (`mode`): under `off` a pass publishes
# only attested instances, never the balancer's address, so a copy of what it
# published holds none whether the copy could read that address or not.
#
# Every caller names a new file for every pass (QUILL_MEMBERSHIP_FILE, made
# by tools/enclave-rollout-drain-lib.sh, new_pass_handover), so a copy never
# reads what an earlier pass wrote: not even a file that pass could not
# remove. A pass also removes the file before it reads anything, and writes
# it once its records are published, below the floor included; a pass that
# fails before that, or whose drains changed under it, leaves none.

MEMBERSHIP_VERSION = 3
MEMBERSHIP_MAX_AGE_SECONDS = 600.0
# Some hundreds of addresses at most; anything larger is not one.
MEMBERSHIP_MAX_BYTES = 65536


class Membership(NamedTuple):
    # The attested membership that stands in for the balancer's address, or
    # None when the pass handed over none (the setting off, or too few
    # instances confirmed as staying).
    addresses: list[str] | None
    drained: frozenset[str]
    # The setting the pass ran under (MODES). A pass whose setting changed
    # under it hands nothing over: each of its writes checks the setting
    # again, as it checks the drains.
    mode: str
    # (zone, record, addresses): what the pass published in each record it
    # reconciled, under `drained`. A record it did not reconcile is absent.
    published: tuple[tuple[str, str, tuple[str, ...]], ...] = ()

    def published_in(self, zone: str, record: str) -> frozenset[str] | None:
        """What the pass published in `record`, or None if it did not reconcile it."""
        for found_zone, found_record, addresses in self.published:
            if (found_zone, found_record) == (zone, record):
                return frozenset(addresses)
        return None


class MembershipAbsent(ValueError):
    """No pass in this job handed anything over that is still current: there
    is no file, or it is older than MEMBERSHIP_MAX_AGE_SECONDS. Every other
    refusal of a file is a ValueError of its own: something is wrong."""


def membership_file() -> Path | None:
    """QUILL_MEMBERSHIP_FILE: a file of the caller's own, new for each pass.
    None when it is not set: nothing is handed over then, and a copy has
    nothing to copy."""
    explicit = os.environ.get("QUILL_MEMBERSHIP_FILE", "").strip()
    return Path(explicit) if explicit else None


def clear_membership() -> None:
    path = membership_file()
    if path is not None:
        path.unlink(missing_ok=True)


def write_membership(
    addresses: Iterable[str] | None,
    drained: Iterable[str],
    *,
    mode: str,
    published: Mapping[tuple[str, str], Iterable[str]] | None = None,
    now: float | None = None,
) -> None:
    if mode not in MODES:
        raise ValueError("a pass runs under one of the settings (MODES)")
    path = membership_file()
    if path is None:
        return
    document = {
        "version": MEMBERSHIP_VERSION,
        "written_at": time.time() if now is None else now,
        "mode": mode,
        "drained": sorted(drained),
        "published": [
            {"zone": zone, "record": record, "addresses": sorted(set(values))}
            for (zone, record), values in sorted((published or {}).items())
        ],
        "addresses": None if addresses is None else sorted(addresses),
    }
    # A new file of this process's own (mkstemp: created exclusively, mode
    # 0600, never through a link someone left), renamed over the old one.
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _strings(value: object) -> bool:
    """A list of names or addresses, each text that is not blank, none twice
    (cloud_dns_records' value rule). It may be empty."""
    if not isinstance(value, list):
        return False
    try:
        unique(identity(item) for item in value)
    except ValueError:
        return False
    return True


def read_membership(*, now: float | None = None) -> Membership:
    """What a reconcile pass handed over. Raises MembershipAbsent when there is
    nothing current (no file, or one too old), and ValueError, saying why,
    for anything else but a fresh, well-formed file of this user's that no
    other user can write. Says nothing of the addresses it holds."""
    path = membership_file()
    if path is None:
        raise ValueError("no handover file is configured (QUILL_MEMBERSHIP_FILE); a copy runs only "
                         "after a pass that hands over to it (enclave-rollout-drain-lib.sh)")
    try:
        found = os.lstat(path)
        if stat.S_ISLNK(found.st_mode):
            raise ValueError("the attested membership file is a link")
        # Before it is opened: a pipe or a device would block the read or
        # never end it.
        if not stat.S_ISREG(found.st_mode):
            raise ValueError("the attested membership file is not a plain file")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as handle:
            status = os.fstat(handle.fileno())
            # Before a byte is read: whose it is, and who else can write it.
            if not stat.S_ISREG(status.st_mode) or status.st_uid != os.getuid() or status.st_mode & 0o022:
                raise ValueError("the attested membership file is not a plain file of this user's that "
                                 "no one else can write")
            raw = handle.read(MEMBERSHIP_MAX_BYTES + 1)
        if len(raw) > MEMBERSHIP_MAX_BYTES:
            raise ValueError(f"the attested membership is larger than {MEMBERSHIP_MAX_BYTES} bytes")
        text = raw.decode("utf-8")
    except FileNotFoundError:
        raise MembershipAbsent("no reconcile pass in this job handed anything over (it failed before "
                               "its records were published, its drains changed under it, or it did "
                               "not run)") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"the attested membership could not be read ({type(exc).__name__})") from None
    try:
        document = json.loads(text)
    except ValueError:
        raise ValueError("the attested membership is not JSON") from None
    version = document.get("version") if isinstance(document, dict) else None
    if isinstance(version, bool) or version != MEMBERSHIP_VERSION:
        raise ValueError("the attested membership is not of a version this reads")
    written = document.get("written_at")
    # json reads NaN and Infinity as numbers; neither is a time, and NaN
    # would pass both age checks below. Nor is an integer too large for a
    # float (math.isfinite and float() raise OverflowError on one).
    try:
        timed = not isinstance(written, bool) and isinstance(written, (int, float)) and math.isfinite(written)
    except OverflowError:
        timed = False
    if not timed:
        raise ValueError("the attested membership has no time")
    age = (time.time() if now is None else now) - float(written)
    if age < -60.0:
        raise ValueError(f"the attested membership is {age:.0f} s old: written after now")
    if age > MEMBERSHIP_MAX_AGE_SECONDS:
        raise MembershipAbsent(f"the attested membership is {age:.0f} s old (at most "
                               f"{MEMBERSHIP_MAX_AGE_SECONDS:.0f} s)")
    addresses, drained, listed = document.get("addresses"), document.get("drained"), document.get("published")
    mode = document.get("mode")
    if not ((addresses is None or (_strings(addresses) and addresses)) and _strings(drained)
            and isinstance(listed, list) and mode in MODES):
        raise ValueError("the attested membership cannot be understood")
    published: list[tuple[str, str, tuple[str, ...]]] = []
    for entry in listed:
        if not (isinstance(entry, dict) and set(entry) == {"zone", "record", "addresses"}
                and _strings([entry["zone"]]) and _strings([entry["record"]])
                and _strings(entry["addresses"])):
            raise ValueError("the attested membership cannot be understood")
        # A record published empty (a policy name whose backup names are
        # deleted) lists no addresses.
        published.append((entry["zone"], entry["record"], tuple(entry["addresses"])))
    try:
        unique((zone, record) for zone, record, _ in published)
    except ValueError:
        raise ValueError("the attested membership names a record twice") from None
    return Membership(None if addresses is None else list(addresses), frozenset(drained), mode, tuple(published))


# Reads -------------------------------------------------------------------


def _ipv4(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise Unreadable(f"{what} has no address")
    try:
        socket.inet_aton(value)
    except OSError as exc:
        raise Unreadable(f"{what} is not an IPv4 address") from exc
    if value.count(".") != 3:
        raise Unreadable(f"{what} is not an IPv4 address")
    return value


def address(*, attempts: int = READ_ATTEMPTS, deadline: float | None = None) -> str:
    """The balancer's address, by resource name. Never print the result.

    `attempts` and `deadline` bound the read as in gcloud_json."""
    described = gcloud_json(
        ["compute", "addresses", "describe", ADDRESS, "--global"],
        attempts=attempts, deadline=deadline,
    )
    return _ipv4(described.get("address") if isinstance(described, dict) else None,
                 f"address resource {ADDRESS}")


def records_holding(address_value: str, records: tuple[tuple[str, str], ...] = CANONICAL_RECORDS) -> list[str]:
    """The records of `records` (zone, name) whose A record holds `address_value`.

    Raises Unreadable if one cannot be read or understood: an empty answer
    is not an absent record. Never print `address_value`.
    """
    held: list[str] = []
    for zone, record in records:
        row = listed(zone, record, "A")
        if row is not None and address_value in record_ips(row):
            held.append(record)
    return held


def backend_service() -> dict:
    described = gcloud_json(
        ["compute", "backend-services", "describe", BACKEND_SERVICE, "--global"]
    )
    if not isinstance(described, dict) or described.get("name") != BACKEND_SERVICE:
        raise Unreadable(f"backend service {BACKEND_SERVICE} could not be read")
    return described


def backends(service: dict) -> list[Backend]:
    """The service's backends. Anything not a regional instance group is unreadable."""
    # The API leaves out a service's backends when it has none; it never
    # lists them empty.
    try:
        listed = members(service["backends"]) if "backends" in service else []
    except ValueError:
        raise Unreadable("the backend service's backends could not be understood") from None
    found: list[Backend] = []
    for entry in listed:
        url = entry.get("group") if isinstance(entry, dict) else None
        match = _GROUP_URL.search(url) if isinstance(url, str) else None
        if match is None:
            raise Unreadable("a backend is not a regional instance group")
        raw = entry.get("capacityScaler")
        capacity: float | None
        # A capacity is a share of the group, from 0 to 1. Anything else (not
        # a number, NaN, an infinity, below 0 or above 1) is no capacity this
        # can read: never one above 0, and never 0, out of the balancer. The
        # range alone refuses NaN and the infinities (no comparison with NaN
        # holds), and an integer too large for a float raises nothing.
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not 0 <= raw <= 1:
            capacity = None
        else:
            capacity = float(raw)
        found.append(Backend(match.group("region"), match.group("group"), capacity))
    try:
        unique(backend.region for backend in found)
    except ValueError:
        raise Unreadable("two backends share a region") from None
    return found


def capacity_is_owned_by_the_rollout(service: dict) -> bool:
    """Has quill-router's Terraform been told to leave the backends alone?"""
    description = service.get("description")
    return isinstance(description, str) and CAPACITY_OWNER_MARKER in description


def health() -> dict[str, list[tuple[str, str]]]:
    """region -> [(instance name, health state)] for every backend the balancer has.

    This is the balancer's own list of what it may select, which is why the
    reconciler takes membership from here and not from its instance listing.
    """
    listed = gcloud_json(
        ["compute", "backend-services", "get-health", BACKEND_SERVICE, "--global"]
    )
    if not isinstance(listed, list):
        raise Unreadable("the health listing was not a list")
    regions: list[str] = []
    listings: list[list[tuple[str, str]]] = []
    for entry in listed:
        url = entry.get("backend") if isinstance(entry, dict) else None
        match = _GROUP_URL.search(url) if isinstance(url, str) else None
        if match is None:
            raise Unreadable("a health entry names no regional instance group")
        # A group with no instances lists no healthStatus; the API never
        # lists it empty.
        status = entry.get("status")
        if not isinstance(status, dict):
            raise Unreadable("a health entry cannot be understood")
        try:
            rows = members(status["healthStatus"]) if "healthStatus" in status else []
        except ValueError:
            raise Unreadable("a health entry cannot be understood") from None
        instances: list[str] = []
        states: list[str] = []
        for row in rows:
            instance = row.get("instance") if isinstance(row, dict) else None
            named = _INSTANCE_URL.search(instance) if isinstance(instance, str) else None
            if named is None:
                raise Unreadable("a health entry names no instance or state")
            try:
                states.append(one_of(row.get("healthState"), HEALTH_STATES))
            except ValueError:
                raise Unreadable("a health entry names no instance or state") from None
            instances.append(named.group("name"))
        try:
            unique(instances)
        except ValueError:
            raise Unreadable("a health entry names an instance twice") from None
        regions.append(match.group("region"))
        listings.append(list(zip(instances, states)))
    try:
        unique(regions)
    except ValueError:
        raise Unreadable("two health entries share a region") from None
    return dict(zip(regions, listings))


def health_check_requires_readiness(service: dict) -> bool:
    """Does the balancer send to an instance only once it can attest?

    True only when the backend service names exactly one health check, and
    that check is HTTP on HEALTH_PORT, asks READINESS_PATH, requires
    READINESS_RESPONSE in the body and sends no PROXY header. Anything else,
    the liveness check of today included, is False: under it a new instance
    is reported healthy, and sent connections, before it can attest. What
    cannot be read raises.
    """
    checks = service.get("healthChecks")
    if not isinstance(checks, list) or len(checks) != 1 or not isinstance(checks[0], str):
        raise Unreadable("the backend service does not name exactly one health check")
    match = _HEALTH_CHECK_URL.search(checks[0])
    if match is None:
        raise Unreadable("the backend service's health check is not a global health check")
    name = match.group("name")
    described = gcloud_json(["compute", "health-checks", "describe", name, "--global"])
    if not isinstance(described, dict) or described.get("name") != name:
        raise Unreadable(f"health check {name} could not be read")
    http = described.get("httpHealthCheck")
    if described.get("type") != "HTTP" or not isinstance(http, dict):
        return False
    return (
        http.get("port") == HEALTH_PORT
        and http.get("portSpecification", "USE_FIXED_PORT") == "USE_FIXED_PORT"
        and http.get("requestPath") == READINESS_PATH
        and http.get("response") == READINESS_RESPONSE
        and http.get("proxyHeader", "NONE") == "NONE"
    )


def group_members(region: str, group: str, *, deadline: float | None = None) -> dict[str, str]:
    """name -> current action of every instance the regional group `group`
    lists. Raises Unreadable if it cannot be read, or names an instance or
    an action it cannot be understood to (one not in KNOWN_ACTIONS), or an
    instance twice: an empty answer is not an empty group (gcloud lists one
    as []). With `deadline`, the read is bounded by
    it (gcloud_json), and one it cuts short raises DeadlineReached."""
    listed = gcloud_json(
        ["compute", "instance-groups", "managed", "list-instances", group, "--region", region],
        deadline=deadline,
    )
    if not isinstance(listed, list):
        raise Unreadable(f"the instances of {group} could not be listed")
    names: list[str] = []
    actions: list[str] = []
    for entry in listed:
        url = entry.get("instance") if isinstance(entry, dict) else None
        named = _INSTANCE_URL.search(url) if isinstance(url, str) else None
        if named is None:
            raise Unreadable(f"an instance of {group} names no instance or action")
        try:
            actions.append(one_of(entry.get("currentAction"), KNOWN_ACTIONS))
        except ValueError:
            raise Unreadable(f"an instance of {group} names no instance or action") from None
        names.append(named.group("name"))
    # One instance listed twice (deleting, then not) is not one instance
    # under one action.
    try:
        unique(names)
    except ValueError:
        raise Unreadable(f"{group} lists an instance twice") from None
    return dict(zip(names, actions))


def instances_leaving(groups: dict[str, str], *, deadline: float | None = None) -> set[str]:
    """Names of the instances that these groups are deleting or abandoning.

    `groups` is region -> managed instance group. One read per group
    (group_members). An instance under one of LEAVING_ACTIONS takes no new
    balancer connection and is about to stop answering on its own address.
    Raises Unreadable if a group cannot be read, or names an instance or an
    action it cannot be understood to: no answer, an empty one included, is
    taken as "nothing is leaving". With `deadline`, every read is bounded by
    it, and one it cuts short raises DeadlineReached.
    """
    leaving: set[str] = set()
    for region, group in sorted(groups.items()):
        members = group_members(region, group, deadline=deadline)
        leaving.update(name for name, action in members.items() if action in LEAVING_ACTIONS)
    return leaving


def require_proxies_write_the_line() -> None:
    """Every target TCP proxy writes the PROXY line, and ours fronts our service.

    The first half is the deploy's own preflight
    (tools/check_gcp_balancer_proxy_header.py), run again here. It makes one
    attempt per call, so it is tried again before a refusal stands.
    """
    import check_gcp_balancer_proxy_header as gate

    refusal = "unknown"
    for attempt in range(1, READ_ATTEMPTS + 1):
        try:
            gate.check()
            break
        except gate.Refused as exc:
            refusal = str(exc)
            if attempt < READ_ATTEMPTS:
                _sleep(RETRY_SECONDS * attempt)
    else:
        raise Refused(f"a target TCP proxy does not write the PROXY line, or could not be read: {refusal}")
    proxy = gcloud_json(["compute", "target-tcp-proxies", "describe", TARGET_PROXY, "--global"])
    if not isinstance(proxy, dict) or proxy.get("name") != TARGET_PROXY:
        raise Unreadable(f"target TCP proxy {TARGET_PROXY} could not be read")
    if proxy.get("proxyHeader") != WRITES_THE_LINE:
        raise Refused(f"target TCP proxy {TARGET_PROXY} does not write the PROXY line")
    service = proxy.get("service")
    if not isinstance(service, str) or not service.endswith(f"/global/backendServices/{BACKEND_SERVICE}"):
        raise Refused(f"target TCP proxy {TARGET_PROXY} does not front {BACKEND_SERVICE}")


def _ar_package_tags_path(image: str) -> str:
    """The Artifact Registry tags collection of a Docker image path.

    `<location>-docker.pkg.dev/<project>/<repository>/<package...>` becomes
    `projects/<project>/locations/<location>/repositories/<repository>/packages/<package>/tags`,
    with any `/` inside the package name escaped, as the API names it.
    """
    host, _, rest = image.partition("/")
    location = host.removesuffix("-docker.pkg.dev")
    parts = rest.split("/")
    if location == host or not location or len(parts) < 3 or not all(parts):
        raise Unreadable(f"cannot name the Artifact Registry package of {image}")
    project, repository, package = parts[0], parts[1], "/".join(parts[2:])
    return (f"projects/{project}/locations/{location}/repositories/{repository}"
            f"/packages/{urllib.parse.quote(package, safe='')}/tags")


def _access_token() -> str:
    result = _run(["gcloud", "auth", "print-access-token", "--project", PROJECT], READ_TIMEOUT_SECONDS)
    token = result.stdout.strip() if result.returncode == 0 else ""
    if not token:
        raise subprocess.SubprocessError(f"no access token (exit status {result.returncode})")
    return token


CAPABLE_LISTING_READ_BYTES = 65536
# The most one answer of the tag listing may hold. A page of 1000 tags is a
# few hundred kilobytes, so this bounds a runaway answer, not a real one.
CAPABLE_LISTING_MAX_BYTES = 4 * 1024 * 1024


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect is an HTTPError, never followed: the listing is read from
    the API's own address or not at all."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "a redirect is refused", headers, fp)


def _read_answer(url: str, token: str, deadline: float, timeout: float) -> bytes:
    """The body of one GET, at most CAPABLE_LISTING_MAX_BYTES, on the worker
    thread of _get_json.

    The body is read one receive at a time (read1), and both the size and
    the deadline are checked between receives: a body past the cap is a
    ValueError, and one cut short of its Content-Length an IncompleteRead.
    A redirect is an HTTPError. The token is an unredirected header as well.
    """
    request = urllib.request.Request(url)
    request.add_unredirected_header("Authorization", f"Bearer {token}")
    opener = urllib.request.build_opener(_RefuseRedirects)
    try:
        with opener.open(request, timeout=timeout) as response:
            body = bytearray()
            while chunk := response.read1(CAPABLE_LISTING_READ_BYTES):
                body += chunk
                if len(body) > CAPABLE_LISTING_MAX_BYTES:
                    raise ValueError(f"the tag listing's answer is over {CAPABLE_LISTING_MAX_BYTES} bytes")
                if _monotonic() >= deadline:
                    raise TimeoutError("the tag listing ran past its deadline")
            # read1, unlike read, ends quietly where a body stops short of
            # its Content-Length; what is still owed says it did.
            if response.length:
                raise http.client.IncompleteRead(bytes(body), response.length)
    except urllib.error.HTTPError as exc:
        exc.close()  # an error status's body is not read
        raise
    return bytes(body)


def _get_json(url: str, token: str, deadline: float) -> object:
    """GET a JSON answer: returned, or raised, by `deadline` (a _monotonic time).

    urlopen's timeout bounds each socket operation, not the request: a
    status line or headers sent a little at a time hold it as long as the
    server likes. So the request runs on a worker thread (_read_answer) and
    this call waits for it only until the deadline, then raises TimeoutError
    whatever the request is doing: resolving the name, connecting, the TLS
    handshake, sending, or reading the status line, the headers or the body.
    The worker is left behind, not stopped: it changes nothing, its answer
    is dropped, and it is a daemon thread, so it never keeps the process
    alive. It ends when a socket operation times out (every operation is
    given the time that was left when the request began), at its next check
    between body receives, or when the answer ends; a server that goes on
    sending its status line or headers, or a name that does not resolve,
    keeps it longer. The JSON is decoded here, on the caller's thread.
    """
    left = deadline - _monotonic()
    if left <= 0:
        raise TimeoutError("the tag listing ran past its deadline")
    outcome: queue.SimpleQueue[tuple[bool, object]] = queue.SimpleQueue()

    def fetch() -> None:
        try:
            outcome.put((True, _read_answer(url, token, deadline, left)))
        except BaseException as exc:  # noqa: BLE001 - handed to the caller, which raises it
            outcome.put((False, exc))

    threading.Thread(target=fetch, name="capability-tag-listing", daemon=True).start()
    try:
        ok, value = outcome.get(timeout=left)
    except queue.Empty:
        raise TimeoutError("the tag listing ran past its deadline") from None
    if not ok:
        assert isinstance(value, BaseException)
        raise value
    assert isinstance(value, bytes)
    return json.loads(value)


def _capability_tag_digests() -> set[str]:
    """Every capability tag's digest, filtered by the API, not on this side.

    The tag listing of `gcloud artifacts docker images list --filter` reads
    the whole repository and filters here; with a few thousand release images
    that alone takes longer than a read may. The API's own `filter` on the tag
    name (a trailing `*`) answers with only the capability tags.

    The whole listing, every page, must be read within READ_TIMEOUT_SECONDS
    of the token, as one read must (_get_json returns or raises by then). A
    tag whose version is not a digest of this very package is left out, as
    is one whose name matches the filter only when case is ignored (the
    API's filter ignores case): either can only make fewer images capable,
    which refuses, never admits. A name the filter should never have
    answered means the filter was not applied, and the listing is not
    trusted.
    """
    tags = _ar_package_tags_path(AR_IMAGE)
    prefix = f"{tags}/{CAPABILITY_TAG}"
    versions_of = f"{tags.removesuffix('/tags')}/versions/"
    query = {"filter": f'name="{prefix}*"', "pageSize": "1000"}
    token = _access_token()
    deadline = _monotonic() + READ_TIMEOUT_SECONDS
    digests: set[str] = set()
    names: list[str] = []
    for _page in range(CAPABLE_LISTING_MAX_PAGES):
        url = f"{ARTIFACT_REGISTRY_API}/{tags}?{urllib.parse.urlencode(query)}"
        answer = _get_json(url, token, deadline)
        if not isinstance(answer, dict):
            raise TypeError("the tag listing was not an object")
        # A page with no tags lists none: the API leaves the field out, and
        # never lists it empty.
        for tag in members(answer["tags"]) if "tags" in answer else []:
            if not isinstance(tag, dict):
                raise TypeError("the tag listing holds an entry that is not a tag")
            name, version = tag.get("name"), identity(tag.get("version"))
            # Text that starts with the filter's prefix, which no blank name does.
            if not isinstance(name, str) or not name.lower().startswith(prefix.lower()):
                raise ValueError("the tag listing named a tag outside the filter")
            names.append(name)
            if (name.startswith(prefix) and version.startswith(versions_of)
                    and _DIGEST.fullmatch(version.removeprefix(versions_of))):
                digests.add(version.removeprefix(versions_of))
        # A tag listed twice, on one page or two, is not one tag.
        unique(names)
        # The last page names no next one (an empty token is the API's
        # default); anything else must be a token.
        page_token = answer.get("nextPageToken")
        if page_token is None or page_token == "":
            return digests
        query["pageToken"] = identity(page_token)
    raise ValueError(f"the tag listing ran past {CAPABLE_LISTING_MAX_PAGES} pages")


def capable_digests() -> set[str]:
    """Digests of release images that CI marked as reading the PROXY line."""
    last = "no attempt was made"
    for attempt in range(1, READ_ATTEMPTS + 1):
        try:
            return _capability_tag_digests()
        except (OSError, http.client.HTTPException, subprocess.SubprocessError, TypeError, ValueError,
                RuntimeError) as exc:
            # urllib's transport errors (URLError, HTTPError, a timeout) are
            # OSErrors; a truncated or garbled answer (IncompleteRead,
            # BadStatusLine) is an http.client.HTTPException, which is not;
            # JSON nested past the recursion limit is a RecursionError, a
            # RuntimeError. Each must be Unreadable: a reconcile pass under
            # mixed catches only that. Only the class name is kept: a message
            # can carry the URL.
            last = type(exc).__name__
        if attempt < READ_ATTEMPTS:
            _sleep(RETRY_SECONDS * attempt)
    raise Unreadable(f"the capability tags could not be listed ({last})")


def digest_is_capable(reference: str, capable: set[str]) -> bool:
    """Does an image reference (by digest) name a digest CI marked capable?"""
    found = _DIGEST.search(reference)
    return found is not None and found.group(0) in capable


# Probes ------------------------------------------------------------------


def control_handshake(
    target: str,
    host: str,
    *,
    port: int = 443,
    timeout: float = PROBE_TIMEOUT_SECONDS,
    context: ssl.SSLContext | None = None,
) -> bool:
    """Does an ordinary TLS handshake for `host` complete at `target`, with a valid certificate?"""
    context = context or ssl.create_default_context()
    try:
        with socket.create_connection((target, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host):
                return True
    except (OSError, ssl.SSLError, ValueError):
        return False


def spoof_handshake(
    target: str,
    host: str,
    *,
    port: int = 443,
    timeout: float = PROBE_TIMEOUT_SECONDS,
) -> bool:
    """Send a PROXY line of our own, then try TLS. True means the handshake COMPLETED.

    The balancer writes its own line ahead of ours, so a gateway reads ours as
    a bad TLS record and closes. A completed handshake means our bytes were
    taken for the balancer's: the balancer is not writing the line, and a
    caller could name any address. The certificate is not checked: any
    completed handshake after our line is the finding.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((target, port), timeout=timeout) as raw:
            raw.sendall(SPOOF_LINE)
            with context.wrap_socket(raw, server_hostname=host):
                return True
    except (OSError, ssl.SSLError, ValueError):
        return False


# The one change ----------------------------------------------------------


def _capacity_argument(value: float) -> str:
    if value == 0:
        return "0"
    if value == 1:
        return "1"
    raise ValueError(f"the tooling sets a backend's capacity to 0 or 1, not {value!r}")


def set_capacity(region: str, value: float, *, attempts: int = 3) -> str:
    """Set one region's backend to capacity `value` (0 or 1) and read it back.

    Returns "absent" (the region's group is not a backend), "unchanged" or
    "changed". A conflicting writer (another region's drain, a Terraform
    apply) makes the update fail on the service's fingerprint; it is retried
    from a fresh read.
    """
    argument = _capacity_argument(value)
    last = "no attempt was made"
    for attempt in range(1, attempts + 1):
        found = [backend for backend in backends(backend_service()) if backend.region == region]
        if not found:
            return "absent"
        backend = found[0]
        if backend.capacity is not None and backend.capacity == value:
            return "unchanged" if attempt == 1 else "changed"
        try:
            result = _run(
                ["gcloud", "compute", "backend-services", "update-backend", BACKEND_SERVICE,
                 "--global", f"--instance-group={backend.group}",
                 f"--instance-group-region={region}", f"--capacity-scaler={argument}",
                 "--project", PROJECT, "--quiet"],
                120.0,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            last = type(exc).__name__
        else:
            if result.returncode == 0:
                after = [b for b in backends(backend_service()) if b.region == region]
                if after and after[0].capacity is not None and after[0].capacity == value:
                    return "changed"
                last = "the capacity did not read back"
            else:
                last = f"exit status {result.returncode}"
        if attempt < attempts:
            _sleep(2 * RETRY_SECONDS * attempt)
    raise Unreadable(f"could not set the capacity of {region}'s backend to {argument} ({last})")


# Command line ------------------------------------------------------------

# What the standing probe prints when it finds the balancer taking a caller's
# line. Deliberately says nothing more: the job log is public.
GENERIC_FAILURE = "gateway path check failed; see docs/runbooks/gateway-balancer.md"


def standing_probe(host: str) -> int:
    """The probe as a scheduled step runs it, in every mode. Prints no address."""
    try:
        target = address()
    except Unreadable:
        print("inconclusive: the balancer's address could not be read")
        return 0
    if spoof_handshake(target, host):
        print(GENERIC_FAILURE)
        return 1
    if not control_handshake(target, host):
        print("inconclusive: a plain handshake through the balancer did not complete, "
              "so a refused probe proves nothing")
        return 0
    print("ok: a plain handshake completes through the balancer and one that follows "
          "a caller's PROXY line does not")
    return 0


def preroll(region: str) -> int:
    """Refuse to roll a region the balancer is still sending callers to.

    With the setting `off` this reads the setting, the balancer's address and
    the canonical records, and nothing else once no record holds the
    address: until then (the way back is not finished, reconcile-enclave-dns.py
    canonical_below_the_floor) callers still reach the balancer, and the
    drains still follow it (balancer_engaged there).
    """
    try:
        mode = current_mode()
        published = mode
        if mode == "off":
            held = records_holding(address())
            if not held:
                return 0
            published = f"off, but {', '.join(held)} still hold its address"
        found = [backend for backend in backends(backend_service()) if backend.region == region]
    except Unreadable as exc:
        print(f"balancer preroll check could not read production: {exc}", file=sys.stderr)
        return 1
    if not found:
        return 0
    if found[0].capacity is None or found[0].capacity != 0:
        print(
            f"the balancer is published ({published}) and {region}'s backend is not at capacity 0: "
            "a new instance would take callers before any gate. Drain the region first "
            "(tools/reconcile-enclave-dns.py --set-drain-region); see "
            "docs/runbooks/gateway-balancer.md",
            file=sys.stderr,
        )
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    probe = commands.add_parser("spoof-probe", help="the standing PROXY line probe")
    probe.add_argument("--host", default="api.trustedrouter.com")
    commands.add_parser("mode", help="print the reconciler's balancer setting")
    pre = commands.add_parser("preroll", help="refuse to roll a region that still takes balancer traffic")
    pre.add_argument("region")
    args = parser.parse_args(argv)
    if args.command == "spoof-probe":
        return standing_probe(args.host)
    if args.command == "mode":
        try:
            print(current_mode())
        except Unreadable as exc:
            print(f"the balancer setting could not be read: {exc}", file=sys.stderr)
            return 1
        return 0
    return preroll(args.region)


if __name__ == "__main__":
    sys.exit(main())
