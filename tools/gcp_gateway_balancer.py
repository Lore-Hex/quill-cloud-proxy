#!/usr/bin/env python3
"""The gateway load balancer, as the deploy tooling and the DNS reconciler see it.

A Google Cloud proxy Network Load Balancer stands in front of the four GCP
gateway groups (quill-router infra/gateway_lb.tf; the design note is
quill-router docs/design/gateway-load-balancer.md). It relays TCP: TLS still
ends inside the measured workload and the balancer holds no key. Whether any
API name resolves to it is the DNS reconciler's setting
(tools/reconcile-enclave-dns.py), which is `off` unless an operator changes
it. With `off` no name points at the balancer and nothing here is called by a
reconcile pass.

This module holds every read of the balancer (its health check included), the
one read of the gateway groups a pass needs beside it (which instances a group is removing), the two
probes of its path, the read of each region's test listener (the rollout's
dark-path check), and the one change the tooling makes to it (a backend's
capacity). Standard library only: the reconciler's image carries it
(tools/Dockerfile.reconciler).

THE ADDRESS IS NEVER PRINTED. It is read at run time by resource name and
handed to callers as a value; no function here logs it, and callers pass
everything they print through redact().
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import queue
import re
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Iterable, NamedTuple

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
                     ("quillrouter-com", "api.quillrouter.com."))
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
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_REDACTED = "<balancer>"


class Unreadable(Exception):
    """A fact about the balancer could not be read. Never taken as good news."""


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


def gcloud_json(args: list[str], *, attempts: int = READ_ATTEMPTS) -> object:
    """One read-only gcloud command, with bounded retries, as parsed JSON.

    The error never carries gcloud's output: an answer about the address
    resource would carry the address.
    """
    command = ["gcloud", *args, "--project", PROJECT, "--format=json"]
    described = "gcloud " + " ".join(args[:3])
    last = "no attempt was made"
    for attempt in range(1, attempts + 1):
        try:
            result = _run(command, READ_TIMEOUT_SECONDS)
        except (OSError, subprocess.SubprocessError) as exc:
            last = type(exc).__name__
        else:
            if result.returncode == 0:
                try:
                    return json.loads(result.stdout or "null")
                except ValueError:
                    last = "the answer was not JSON"
            else:
                last = f"exit status {result.returncode}"
        if attempt < attempts:
            _sleep(float(attempt))
    raise Unreadable(f"{described} failed after {attempts} attempts ({last})")


def describe_or_none(args: list[str], resource: str, *, attempts: int = READ_ATTEMPTS) -> dict | None:
    """One gcloud describe of the global resource `resource` (for example
    `forwardingRules/<name>`): its JSON, or None when gcloud says it does not
    exist.

    Only that answer is absence: a failing exit status with gcloud's own
    not-found line for exactly this resource in this project. Anything else
    that fails (a permission refusal, a quota, a timeout, an answer that is
    not a JSON object) raises Unreadable after the retries, as gcloud_json
    does. A filtered list cannot be used for this: with gcloud's default
    handling of partial errors it can exit 0 with an empty answer and the
    refusal only on standard error, which would read as "absent".
    """
    command = ["gcloud", *args, "--project", PROJECT, "--format=json"]
    described = "gcloud " + " ".join(args[:3])
    not_found = f"The resource 'projects/{PROJECT}/global/{resource}' was not found"
    last = "no attempt was made"
    for attempt in range(1, attempts + 1):
        try:
            result = _run(command, READ_TIMEOUT_SECONDS)
        except (OSError, subprocess.SubprocessError) as exc:
            last = type(exc).__name__
        else:
            if result.returncode != 0:
                if not_found in (result.stderr or ""):
                    return None
                last = f"exit status {result.returncode}"
            else:
                try:
                    answer = json.loads(result.stdout or "null")
                except ValueError:
                    answer = None
                if isinstance(answer, dict):
                    return answer
                last = "the answer was not a JSON object"
        if attempt < attempts:
            _sleep(float(attempt))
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
    raise ValueError(f"unsupported drain record payload {payload!r}")


def state_version(mode: str) -> list[str]:
    """The leading token(s) of a payload that carries `mode`."""
    if mode == "off":
        return ["v2"]
    if mode in {"mixed", "only"}:
        return [PUBLISHED_VERSION, f"balancer={mode}"]
    raise ValueError(f"invalid balancer mode: {mode!r}")


def current_mode() -> str:
    """The setting, read from the production drain record."""
    rows = gcloud_json(
        ["dns", "record-sets", "list", "--zone", STATE_ZONE,
         "--name", STATE_RECORD, "--type", "TXT"]
    )
    if not isinstance(rows, list):
        raise Unreadable("the drain record listing was not a list")
    values: list[str] = []
    for row in rows:
        if isinstance(row, dict) and row.get("name") == STATE_RECORD and row.get("type") == "TXT":
            values = [str(value) for value in row.get("rrdatas", [])]
    if not values:
        return "off"
    if len(values) != 1:
        raise Unreadable("the drain record holds more than one value")
    try:
        return split_state_payload(values[0].strip().strip('"'))[0]
    except ValueError as exc:
        raise Unreadable(str(exc)) from exc


# The attested membership, handed to the Route 53 copy ----------------------
#
# The copy (tools/sync-route53-api-aliases.py) has no verifier of its own, and
# under `only` the canonical record is the balancer's address alone, which a
# backup name never holds. What the backup names get instead is what the
# reconcile pass run before the copy, in the same job, found in that pass:
# the canonical instances (running, attested, not in an excluded or drained
# region, and not being removed by their group), handed over in this file.
# A pass removes it before it reads anything, and writes it, with the
# setting on (where the instances a group is removing are known), only once
# it has published the canonical record above the floor; so a pass that
# fails before that, or stops below the floor, leaves none. The copy takes
# it only while it is fresh and the drains it was computed under are still
# the drains (read_membership, and the copy's own check before each write).

MEMBERSHIP_VERSION = 1
MEMBERSHIP_MAX_AGE_SECONDS = 600.0


class Membership(NamedTuple):
    addresses: list[str]
    drained: frozenset[str]


def membership_file() -> Path | None:
    """QUILL_MEMBERSHIP_FILE, or a file in the workflow job's own RUNNER_TEMP;
    None outside a workflow run when the variable is not set (nothing is
    handed over then)."""
    explicit = os.environ.get("QUILL_MEMBERSHIP_FILE", "").strip()
    if explicit:
        return Path(explicit)
    runner_temp = os.environ.get("RUNNER_TEMP", "").strip()
    return Path(runner_temp) / "quill-canonical-membership.json" if runner_temp else None


def clear_membership() -> None:
    path = membership_file()
    if path is not None:
        path.unlink(missing_ok=True)


def write_membership(addresses: Iterable[str], drained: Iterable[str], *, now: float | None = None) -> None:
    path = membership_file()
    if path is None:
        return
    document = {
        "version": MEMBERSHIP_VERSION,
        "written_at": time.time() if now is None else now,
        "drained": sorted(drained),
        "addresses": sorted(addresses),
    }
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        json.dump(document, handle)
    os.replace(temporary, path)


def read_membership(*, now: float | None = None) -> Membership:
    """The membership a reconcile pass handed over. Raises ValueError, saying
    why, for anything but a fresh, well-formed file of this user's that no
    other user can write. Says nothing of the addresses it holds."""
    path = membership_file()
    if path is None:
        raise ValueError("no membership file is configured (QUILL_MEMBERSHIP_FILE, or RUNNER_TEMP in a "
                         "workflow run)")
    try:
        if stat.S_ISLNK(os.lstat(path).st_mode):
            raise ValueError("the attested membership file is a link")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, encoding="utf-8") as handle:
            status = os.fstat(handle.fileno())
            text = handle.read()
    except FileNotFoundError:
        raise ValueError("no reconcile pass in this job handed over its attested membership "
                         "(it failed, stopped below the floor, ran with the setting off, or did "
                         "not run)") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"the attested membership could not be read ({type(exc).__name__})") from None
    if not stat.S_ISREG(status.st_mode) or status.st_uid != os.getuid() or status.st_mode & 0o022:
        raise ValueError("the attested membership file is not a plain file of this user's that "
                         "no one else can write")
    try:
        document = json.loads(text)
    except ValueError:
        raise ValueError("the attested membership is not JSON") from None
    if not isinstance(document, dict) or document.get("version") != MEMBERSHIP_VERSION:
        raise ValueError("the attested membership is not of a version this reads")
    written = document.get("written_at")
    if isinstance(written, bool) or not isinstance(written, (int, float)):
        raise ValueError("the attested membership has no time")
    age = (time.time() if now is None else now) - float(written)
    if not -60.0 <= age <= MEMBERSHIP_MAX_AGE_SECONDS:
        raise ValueError(f"the attested membership is {age:.0f} s old (at most "
                         f"{MEMBERSHIP_MAX_AGE_SECONDS:.0f} s)")
    addresses, drained = document.get("addresses"), document.get("drained")
    if not (isinstance(addresses, list) and all(isinstance(item, str) for item in addresses)
            and isinstance(drained, list) and all(isinstance(item, str) for item in drained)):
        raise ValueError("the attested membership cannot be understood")
    return Membership(list(addresses), frozenset(drained))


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


def address() -> str:
    """The balancer's address, by resource name. Never print the result."""
    described = gcloud_json(["compute", "addresses", "describe", ADDRESS, "--global"])
    return _ipv4(described.get("address") if isinstance(described, dict) else None,
                 f"address resource {ADDRESS}")


def _rrdatas(value: object) -> list[str]:
    """Every value of every `rrdatas` list in a record set, its routing policy's included."""
    if isinstance(value, list):
        return [item for inner in value for item in _rrdatas(inner)]
    if not isinstance(value, dict):
        return []
    found: list[str] = []
    for key, inner in value.items():
        if key == "rrdatas" and isinstance(inner, list):
            found += [str(item).strip() for item in inner]
        else:
            found += _rrdatas(inner)
    return found


def records_holding(address_value: str, records: tuple[tuple[str, str], ...] = CANONICAL_RECORDS) -> list[str]:
    """The records of `records` (zone, name) whose A record holds `address_value`.

    Raises Unreadable if one cannot be read. Never print `address_value`.
    """
    held: list[str] = []
    for zone, record in records:
        rows = gcloud_json(["dns", "record-sets", "list", "--zone", zone, "--name", record, "--type", "A"])
        if rows is None:
            rows = []
        if not isinstance(rows, list):
            raise Unreadable(f"the A record {record} could not be listed")
        for row in rows:
            if isinstance(row, dict) and row.get("name") == record and row.get("type") == "A" \
                    and address_value in _rrdatas(row):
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
    listed = service.get("backends", [])
    if not isinstance(listed, list):
        raise Unreadable("the backend service's backends could not be understood")
    found: list[Backend] = []
    for entry in listed:
        url = entry.get("group") if isinstance(entry, dict) else None
        match = _GROUP_URL.search(url) if isinstance(url, str) else None
        if match is None:
            raise Unreadable("a backend is not a regional instance group")
        raw = entry.get("capacityScaler")
        capacity: float | None
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            capacity = None
        else:
            capacity = float(raw)
        found.append(Backend(match.group("region"), match.group("group"), capacity))
    regions = [backend.region for backend in found]
    if len(regions) != len(set(regions)):
        raise Unreadable("two backends share a region")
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
    if listed is None:
        listed = []
    if not isinstance(listed, list):
        raise Unreadable("the health listing was not a list")
    by_region: dict[str, list[tuple[str, str]]] = {}
    for entry in listed:
        url = entry.get("backend") if isinstance(entry, dict) else None
        match = _GROUP_URL.search(url) if isinstance(url, str) else None
        if match is None:
            raise Unreadable("a health entry names no regional instance group")
        status = entry.get("status") or {}
        members: list[tuple[str, str]] = []
        for row in status.get("healthStatus", []) or []:
            instance = row.get("instance") if isinstance(row, dict) else None
            named = _INSTANCE_URL.search(instance) if isinstance(instance, str) else None
            state = row.get("healthState") if isinstance(row, dict) else None
            if named is None or not isinstance(state, str):
                raise Unreadable("a health entry names no instance or state")
            members.append((named.group("name"), state))
        by_region[match.group("region")] = members
    return by_region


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


def instances_leaving(groups: dict[str, str]) -> set[str]:
    """Names of the instances that these groups are deleting or abandoning.

    `groups` is region -> managed instance group. One read per group. An
    instance under one of LEAVING_ACTIONS takes no new balancer connection
    and is about to stop answering on its own address. Raises Unreadable if
    a group cannot be read, or names an instance or an action it cannot be
    understood to: no answer is taken as "nothing is leaving".
    """
    leaving: set[str] = set()
    for region, group in sorted(groups.items()):
        listed = gcloud_json(
            ["compute", "instance-groups", "managed", "list-instances", group, "--region", region]
        )
        if listed is None:
            listed = []
        if not isinstance(listed, list):
            raise Unreadable(f"the instances of {group} could not be listed")
        for entry in listed:
            url = entry.get("instance") if isinstance(entry, dict) else None
            named = _INSTANCE_URL.search(url) if isinstance(url, str) else None
            action = entry.get("currentAction") if isinstance(entry, dict) else None
            if named is None or not isinstance(action, str) or not action:
                raise Unreadable(f"an instance of {group} names no instance or action")
            if action in LEAVING_ACTIONS:
                leaving.add(named.group("name"))
    return leaving


# A test listener per gateway region (quill-router): a global forwarding rule
# and a global address, both named TEST_LISTENER_PREFIX + the region's key,
# leading through a target TCP proxy to a backend service that holds only
# that region's group. No API name resolves to it.
TEST_LISTENER_PREFIX = "tr-gateway-test-"
GROUP_PREFIX = "quill-enclave-mig-"
# The port both checks through a test listener connect to (spoof_handshake,
# and the verifier's default).
TLS_PORT = 443
_TCP_PROXY_URL = re.compile(r"/global/targetTcpProxies/(?P<name>" + _NAME + r")$")
_SERVICE_URL = re.compile(r"/global/backendServices/(?P<name>" + _NAME + r")$")


def dark_listener_name(group: str) -> str:
    """`tr-gateway-test-<key>` for a gateway group `quill-enclave-mig-<key>`."""
    key = group[len(GROUP_PREFIX):] if group.startswith(GROUP_PREFIX) else ""
    if not re.fullmatch(_NAME, TEST_LISTENER_PREFIX + key) or not key:
        raise Refused(f"cannot name the test listener of {group}")
    return TEST_LISTENER_PREFIX + key


def _covers_port(port_range: object, port: int) -> bool:
    """Does a forwarding rule's `portRange` ("443-443", or "443") include `port`?"""
    if not isinstance(port_range, str):
        return False
    low, _, high = port_range.partition("-")
    try:
        return int(low) <= port <= int(high or low)
    except ValueError:
        return False


def dark_listener(region: str, group: str) -> str | None:
    """The address of `region`'s test listener, or None if it does not exist yet.

    Read by name, never configured: the forwarding rule `tr-gateway-test-<key>`
    must be TCP on a port range that includes TLS_PORT (the port both checks
    use), sit on the global address of the same name, and lead, through a
    target TCP proxy that writes the PROXY line, to a backend service whose
    only backend is `group` in `region`. Anything else raises Refused, and
    what cannot be read raises Unreadable: a check through a listener that may
    lead elsewhere proves nothing about the region. None only when gcloud
    says the forwarding rule does not exist (describe_or_none). Never print
    the result.
    """
    name = dark_listener_name(group)
    rule = describe_or_none(["compute", "forwarding-rules", "describe", name, "--global"],
                            f"forwardingRules/{name}")
    if rule is None:
        return None
    if rule.get("name") != name:
        raise Unreadable(f"forwarding rule {name} could not be read")
    if rule.get("IPProtocol") != "TCP" or not _covers_port(rule.get("portRange"), TLS_PORT):
        raise Refused(f"forwarding rule {name} does not listen on TCP port {TLS_PORT}")
    described = gcloud_json(["compute", "addresses", "describe", name, "--global"])
    address_value = _ipv4(described.get("address") if isinstance(described, dict) else None,
                          f"address resource {name}")
    if rule.get("IPAddress") != address_value:
        raise Refused(f"forwarding rule {name} is not on the address {name}")
    target = rule.get("target")
    proxy_match = _TCP_PROXY_URL.search(target) if isinstance(target, str) else None
    if proxy_match is None:
        raise Refused(f"forwarding rule {name} does not lead to a target TCP proxy")
    proxy_name = proxy_match.group("name")
    proxy = gcloud_json(["compute", "target-tcp-proxies", "describe", proxy_name, "--global"])
    if not isinstance(proxy, dict) or proxy.get("name") != proxy_name:
        raise Unreadable(f"target TCP proxy {proxy_name} could not be read")
    if proxy.get("proxyHeader") != WRITES_THE_LINE:
        raise Refused(f"target TCP proxy {proxy_name} does not write the PROXY line")
    service_url = proxy.get("service")
    service_match = _SERVICE_URL.search(service_url) if isinstance(service_url, str) else None
    if service_match is None:
        raise Refused(f"target TCP proxy {proxy_name} does not front a global backend service")
    service_name = service_match.group("name")
    if service_name == BACKEND_SERVICE:
        raise Refused(f"test listener {name} leads to the balancer's own backend service")
    service = gcloud_json(["compute", "backend-services", "describe", service_name, "--global"])
    if not isinstance(service, dict) or service.get("name") != service_name:
        raise Unreadable(f"backend service {service_name} could not be read")
    held = [(backend.region, backend.group) for backend in backends(service)]
    if held != [(region, group)]:
        raise Refused(f"backend service {service_name} does not hold {group} in {region} alone")
    return address_value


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
                _sleep(float(attempt))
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
    for _page in range(CAPABLE_LISTING_MAX_PAGES):
        url = f"{ARTIFACT_REGISTRY_API}/{tags}?{urllib.parse.urlencode(query)}"
        answer = _get_json(url, token, deadline)
        if not isinstance(answer, dict):
            raise TypeError("the tag listing was not an object")
        listed = answer.get("tags", [])
        if not isinstance(listed, list):
            raise TypeError("the tag listing's tags were not a list")
        for tag in listed:
            name = str(tag.get("name", "")) if isinstance(tag, dict) else ""
            if not name.lower().startswith(prefix.lower()):
                raise ValueError("the tag listing named a tag outside the filter")
            version = str(tag.get("version", ""))
            if (name.startswith(prefix) and version.startswith(versions_of)
                    and _DIGEST.fullmatch(version.removeprefix(versions_of))):
                digests.add(version.removeprefix(versions_of))
        page_token = answer.get("nextPageToken")
        if not page_token:
            return digests
        query["pageToken"] = str(page_token)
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
            _sleep(float(attempt))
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
            _sleep(float(2 * attempt))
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
