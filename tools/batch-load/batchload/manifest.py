"""The run manifest: one strict, versioned JSON document that every process
of the harness reads (stub, driver, controller, helper).

Every value is the owner's input (the load-test design's L6 and L7). None
has a default: a missing field, an unknown field or a value of the wrong
type is refused, and so is a manifest whose values disagree with each other
or with the gateway (a schedule beyond its limits, a create body beyond the
gateway's request limit, deadlines out of order). Each process records the
sha256 of the bytes it read, so the records of one run bind to one manifest.
The manifest is immutable once the run starts: the driver refuses a journal
written under another manifest.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import ipaddress
import json
import os
import re
from urllib.parse import urlsplit

from . import fixtures

SCHEMA = "tr-batch-load/manifest/v1"
KINDS = ("managed", "pool")
CASES = ("stop", "rewrite", "finishing")
ENDPOINT = "/v1/chat/completions"
# enclave-go/cmd/enclave/main.go, maxRequestBodyBytes: enforced on the whole
# HTTP body before the batch route runs.
GATEWAY_BODY_LIMIT = 10 << 20
# enclave-go/internal/batch/validate.go, maxBatchRequests.
GATEWAY_MAX_ITEMS = 50_000
MAX_MANIFEST_BYTES = 1 << 20
# Case jobs are numbered c1, c2, ...; body sizes are checked for this many.
MAX_CASE_JOBS = 999
THRESHOLDS = ("serving_p99_ms", "serving_error_bps", "control_plane_p99_ms", "control_plane_error_bps",
              "store_operations")


class ManifestError(ValueError):
    pass


def _fail(path: str, message: str):
    raise ManifestError(f"{path}: {message}")


def _int(low: int, high: int):
    def check(value, path):
        if type(value) is not int or not low <= value <= high:
            _fail(path, f"expected an integer from {low} to {high}")
        return value
    return check


def _str(pattern: str):
    compiled = re.compile(pattern)

    def check(value, path):
        if type(value) is not str or not compiled.fullmatch(value):
            _fail(path, f"expected a string matching {pattern}")
        return value
    return check


def _const(expected: str):
    def check(value, path):
        if value != expected or type(value) is not str:
            _fail(path, f"expected {expected!r}")
        return value
    return check


def _bool(value, path):
    if type(value) is not bool:
        _fail(path, "expected true or false")
    return value


def _enum(*allowed: str):
    def check(value, path):
        if type(value) is not str or value not in allowed:
            _fail(path, f"expected one of {', '.join(allowed)}")
        return value
    return check


def _utc(value, path):
    if type(value) is not str or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
        _fail(path, "expected a UTC time like 2026-01-02T03:04:05Z")
    try:
        moment = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        _fail(path, "expected a valid UTC time")
    return moment.timestamp()


def _path(value, path):
    if type(value) is not str or not value.startswith("/") or "\x00" in value or len(value) > 4096 \
            or os.path.normpath(value) != value:
        _fail(path, "expected an absolute, normalized file path")
    return value


def loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _url(base_path: bool):
    """https, or http only to a loopback address literal. No credentials,
    query or fragment in a URL."""
    def check(value, path):
        if type(value) is not str or len(value) > 2048:
            _fail(path, "expected a URL")
        parts = urlsplit(value)
        try:
            port = parts.port
        except ValueError:
            _fail(path, "invalid port")
        if parts.scheme not in ("https", "http") or not parts.hostname or parts.username is not None \
                or parts.password is not None or parts.query or parts.fragment or "\\" in value:
            _fail(path, "expected an https URL without credentials, query or fragment")
        if parts.scheme == "http" and not loopback(parts.hostname):
            _fail(path, "plain http is allowed only to a loopback address")
        if port == 0:
            _fail(path, "invalid port")
        if not base_path and parts.path not in ("", "/"):
            _fail(path, "expected a URL without a path")
        if base_path and (parts.path.endswith("/") or "//" in parts.path or "/../" in parts.path + "/"
                          or "/./" in parts.path + "/"):
            _fail(path, "expected a base path without a trailing slash")
        return value
    return check


def _nullable(inner):
    def check(value, path):
        return None if value is None else inner(value, path)
    return check


def _obj(fields: dict):
    def check(value, path):
        if type(value) is not dict:
            _fail(path, "expected an object")
        for name in value:
            if name not in fields:
                _fail(path, f"unknown field {name!r}")
        for name in fields:
            if name not in value:
                _fail(path, f"missing field {name!r}")
        return {name: inner(value[name], f"{path}.{name}") for name, inner in fields.items()}
    return check


def _list(inner, low: int, high: int):
    def check(value, path):
        if type(value) is not list or not low <= len(value) <= high:
            _fail(path, f"expected a list of {low} to {high} entries")
        return [inner(entry, f"{path}[{index}]") for index, entry in enumerate(value)]
    return check


def _range(low: int, high: int):
    def check(value, path):
        pair = _list(_int(low, high), 2, 2)(value, path)
        if pair[0] > pair[1]:
            _fail(path, "expected [minimum, maximum]")
        return tuple(pair)
    return check


def _cidr(value, path):
    if type(value) is not str:
        _fail(path, "expected a CIDR")
    try:
        return ipaddress.ip_network(value, strict=True)
    except ValueError:
        _fail(path, "expected a CIDR with no host bits")


def _host(value, path):
    if type(value) is not str:
        _fail(path, "expected an IP address literal")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        _fail(path, "expected an IP address literal")


def _per_kind(inner):
    return _obj({kind: inner for kind in KINDS})


NAME = r"[a-z0-9][a-z0-9-]{0,31}"
MODEL = r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}"
LISTEN = _obj({"host": _host, "port": _int(1, 65535),
               "tls": _nullable(_obj({"cert_file": _path, "key_file": _path}))})
CLIENT = _obj({"url": _url(True), "credential_file": _path, "ca_file": _nullable(_path),
               "timeout_seconds": _int(1, 600)})
PROFILE = _obj({
    "first_byte_ms": _range(0, 3_600_000),
    "chunk_ms": _range(0, 600_000),
    "total_ms": _range(0, 3_600_000),
    "output_tokens": _range(2, 1_000_000),
    "tokens_per_chunk": _int(1, 1_000_000),
    "errors_bps": _obj({str(status): _int(0, 10_000) for status in fixtures.ERROR_STATUSES}),
    "retry_after_seconds": _int(0, 3600),
    "end_before_headers_bps": _int(0, 10_000),
    "end_mid_body_bps": _int(0, 10_000),
})
SHAPE = {"text_bytes": _int(64, 1 << 20), "max_tokens": _int(2, 1_000_000), "profile": _str(NAME)}
PHASE = _obj({
    "name": _str(NAME),
    # The clean capacity plateau: its profile schedules no errors or endings.
    "capacity": _bool,
    "minutes": _int(1, 24 * 60),
    "items_per_minute": _int(1, 100_000_000),
    "mix_bps": _per_kind(_int(0, 10_000)),
    "job_items": _per_kind(_int(1, GATEWAY_MAX_ITEMS)),
    **SHAPE,
})
CASE = _obj({"items": _per_kind(_int(1, GATEWAY_MAX_ITEMS)), **SHAPE})
TOP = _obj({
    "schema": _const(SCHEMA),
    "run": _obj({
        "name": _str(r"[a-z0-9][a-z0-9-]{0,39}"),
        # A qualifying run needs a fleet-freshness gate before the first
        # create and an attestation check on the direct path to one
        # instance. This harness has neither, so it refuses to start one.
        "qualifying": _bool,
        "seed": _int(0, 2 ** 63 - 1),
        "start_not_before": _utc,
        "start_not_after": _utc,
        "submit_deadline": _utc,
        "work_deadline": _utc,
    }),
    "harness": _obj({"state_dir": _path}),
    "target": _obj({
        "url": _url(False),
        # The test key, which the secret service writes to an owner-only file
        # on a memory-backed file system of the driver's host.
        "key_file": _path,
        "ca_file": _nullable(_path),
        "connect_timeout_seconds": _int(1, 120),
        "create_timeout_seconds": _int(1, 900),
        "read_timeout_seconds": _int(1, 900),
    }),
    "jobs": _obj({
        "endpoint": _const(ENDPOINT),
        "managed_model": _str(MODEL),
        "pool_model": _str(r"(trustedrouter/)?(advanced|professional|efficient)"),
        "pool": _obj({
            "max_price": _str(r"(0|[1-9][0-9]{0,4})(\.[0-9]{1,2})?%"),
            "finish_within": _str(r"instant|[1-9][0-9]{0,6}[smhd]"),
            "on_deadline": _enum("spot", "cancel"),
            # The design's L4: Pool runs as open, never as confidential.
            "min_privacy": _enum("open"),
        }),
        "max_create_body_bytes": _int(1024, GATEWAY_BODY_LIMIT),
    }),
    "phases": _list(PHASE, 1, 64),
    "cases": _obj({case: CASE for case in CASES}),
    "polling": _obj({
        "interval_seconds": _int(1, 3600),
        "jitter_seconds": _int(0, 3600),
        "max_calls_per_second": _int(1, 100_000),
        "max_inflight_polls": _int(1, 4096),
    }),
    "verifier": _obj({"max_stream_bytes": _int(1024, 1 << 36), "max_item_bytes": _int(256, 1 << 26)}),
    "limits": _obj({
        "max_elapsed_seconds": _int(60, 7 * 24 * 3600),
        "max_accepted_items": _int(1, 1 << 40),
        "max_outstanding_jobs": _int(1, 1 << 30),
        "max_outstanding_bytes": _int(1, 1 << 50),
        "max_inflight_calls": _int(2, 8192),
        "max_ambiguous_creates": _int(0, 1 << 30),
        "max_refused_creates": _int(0, 1 << 30),
        "max_cost_microdollars": _int(1, 1 << 50),
        "cost_per_item_microdollars": _int(0, 1 << 40),
        "cleanup_reserve_microdollars": _int(0, 1 << 50),
    }),
    "stop": _obj({
        "check_interval_seconds": _int(1, 3600),
        "observations_file": _path,
        "max_observation_age_seconds": _int(1, 86400),
        "max_failed_checks": _int(1, 1000),
        "thresholds": _obj({name: _int(0, 1 << 50) for name in THRESHOLDS}),
    }),
    "control_plane": CLIENT,
    "stub_admin": CLIENT,
    "stub": _obj({
        "provider_listen": LISTEN,
        "admin_listen": LISTEN,
        "provider_credential_file": _path,
        "admin_credential_file": _path,
        "ledger_file": _path,
        "models": _list(_str(MODEL), 1, 16),
        "allowed_clients": _list(_cidr, 0, 4096),
        "expires_at": _utc,
        "max_request_bytes": _int(1024, 1 << 24),
        "max_concurrent": _int(1, 100_000),
        "max_requests": _int(1, 1 << 40),
        "max_attempts_per_item": _int(1, 100),
        "max_barrier_seconds": _int(1, 86400),
        "max_held": _int(1, 100_000),
        "handshake_timeout_seconds": _int(1, 120),
        "read_timeout_seconds": _int(1, 3600),
        "fsync_interval_ms": _int(10, 60_000),
    }),
    "schedule": _obj({
        "version": _int(1, 2 ** 31 - 1),
        "profiles": lambda value, path: _profiles(value, path),
    }),
    "helper": _obj({
        "storage_url": _url(False),
        "bucket": _str(r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]"),
        "token_file": _path,
        "ca_file": _nullable(_path),
        "max_attempts": _int(1, 10),
        "max_object_bytes": _int(1, 1 << 24),
        "timeout_seconds": _int(1, 300),
    }),
})


def _profiles(value, path):
    if type(value) is not dict or not 1 <= len(value) <= 32:
        _fail(path, "expected an object of 1 to 32 profiles")
    profiles = {}
    for name, profile in value.items():
        _str(NAME)(name, f"{path} name")
        profiles[name] = PROFILE(profile, f"{path}.{name}")
        errors = sum(profiles[name]["errors_bps"].values())
        if errors + profiles[name]["end_before_headers_bps"] + profiles[name]["end_mid_body_bps"] > 10_000:
            _fail(f"{path}.{name}", "errors and endings exceed 10000 basis points")
    return profiles


@dataclass(frozen=True)
class Slot:
    """One scheduled create."""
    job: str
    phase: str
    kind: str
    minute: int
    offset: float  # seconds from the schedule's epoch
    items: int


def _strict_json(raw: bytes):
    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise ManifestError(f"duplicate key {key!r}")
            result[key] = value
        return result

    def constant(name):
        raise ManifestError(f"non-finite number {name}")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except UnicodeDecodeError:
        raise ManifestError("manifest is not UTF-8") from None
    except json.JSONDecodeError as error:
        raise ManifestError(f"manifest is not valid JSON: {error.msg} at line {error.lineno}") from None


class Manifest:
    def __init__(self, raw: bytes):
        if len(raw) > MAX_MANIFEST_BYTES:
            raise ManifestError("manifest is larger than 1 MiB")
        self.sha256 = hashlib.sha256(raw).hexdigest()
        self.data = TOP(_strict_json(raw), "manifest")
        self.slots = self._schedule()
        self._check()

    @classmethod
    def load(cls, path: str) -> "Manifest":
        with open(path, "rb") as source:
            raw = source.read(MAX_MANIFEST_BYTES + 1)
        return cls(raw)

    def __getitem__(self, name):
        return self.data[name]

    @property
    def run(self) -> str:
        return self.data["run"]["name"]

    @property
    def seed(self) -> int:
        return self.data["run"]["seed"]

    @property
    def version(self) -> int:
        return self.data["schedule"]["version"]

    def shape(self, phase: str) -> dict:
        """The phase or case named phase: text size, token cap and profile."""
        for entry in self.data["phases"]:
            if entry["name"] == phase:
                return entry
        if phase in self.data["cases"]:
            return self.data["cases"][phase]
        raise KeyError(phase)

    def profile(self, phase: str) -> tuple[str, dict]:
        name = self.shape(phase)["profile"]
        return name, self.data["schedule"]["profiles"][name]

    def model(self, kind: str) -> str:
        return self.data["jobs"]["managed_model" if kind == "managed" else "pool_model"]

    def body(self, phase: str, kind: str, job: str, items: int) -> bytes:
        jobs, shape = self.data["jobs"], self.shape(phase)
        return fixtures.create_body(jobs["endpoint"], self.model(kind), jobs["pool"] if kind == "pool" else None,
                                    self.run, phase, kind, job, items, shape["text_bytes"], shape["max_tokens"])

    def body_limit(self) -> int:
        return min(self.data["jobs"]["max_create_body_bytes"], GATEWAY_BODY_LIMIT)

    def creates_per_minute(self, phase: dict, kind: str) -> int:
        """R * f[k] / B[k] of the design, which must be a whole number."""
        rate = Fraction(phase["items_per_minute"] * phase["mix_bps"][kind], 10_000 * phase["job_items"][kind])
        if rate.denominator != 1:
            _fail(f"phases.{phase['name']}", f"{kind} creates per minute is not a whole number ({rate})")
        return int(rate)

    def _schedule(self) -> list[Slot]:
        names = [phase["name"] for phase in self.data["phases"]]
        if len(set(names)) != len(names) or set(names) & set(CASES):
            _fail("phases", "phase names must be unique and differ from case names")
        timed = []
        start_minute = 0
        for phase in self.data["phases"]:
            if sum(phase["mix_bps"].values()) != 10_000:
                _fail(f"phases.{phase['name']}.mix_bps", "fractions must sum to 10000")
            for minute in range(phase["minutes"]):
                for kind in KINDS:
                    count = self.creates_per_minute(phase, kind)
                    if count == 0:
                        continue
                    shift = fixtures.draw(self.seed, "slot", self.version, phase["name"], minute, kind)
                    for index in range(count):
                        offset = (start_minute + minute) * 60.0 + (shift + index) * 60.0 / count
                        timed.append((offset, KINDS.index(kind), phase["name"], kind, start_minute + minute,
                                      phase["job_items"][kind]))
            start_minute += phase["minutes"]
        timed.sort()
        return [Slot(f"s{number}", phase, kind, minute, offset, items)
                for number, (offset, _, phase, kind, minute, items) in enumerate(timed, 1)]

    def schedule_minutes(self) -> int:
        return sum(phase["minutes"] for phase in self.data["phases"])

    def phase_minutes(self) -> list[dict]:
        """Each phase's place in the schedule, in schedule minutes."""
        placed, first = [], 0
        for phase in self.data["phases"]:
            placed.append({"name": phase["name"], "capacity": phase["capacity"], "first_minute": first,
                           "minutes": phase["minutes"], "profile": phase["profile"]})
            first += phase["minutes"]
        return placed

    def scheduled_items(self) -> int:
        return sum(slot.items for slot in self.slots)

    def _check(self):
        data, run, limits = self.data, self.data["run"], self.data["limits"]
        if not run["start_not_before"] < run["start_not_after"] <= run["submit_deadline"] \
                < run["work_deadline"] <= data["stub"]["expires_at"]:
            _fail("run", "expected start_not_before < start_not_after <= submit_deadline < work_deadline"
                         " <= stub.expires_at")
        profiles = data["schedule"]["profiles"]
        for name in [phase["name"] for phase in data["phases"]] + list(CASES):
            if self.shape(name)["profile"] not in profiles:
                _fail(f"{name}.profile", "no such profile")
        for phase in data["phases"]:
            profile = profiles[phase["profile"]]
            if phase["capacity"] and (sum(profile["errors_bps"].values()) or profile["end_before_headers_bps"]
                                      or profile["end_mid_body_bps"]):
                _fail(f"phases.{phase['name']}", "a capacity phase's profile must schedule no errors or endings")
        minutes = self.schedule_minutes()
        if minutes * 60 > limits["max_elapsed_seconds"]:
            _fail("limits.max_elapsed_seconds", "shorter than the schedule")
        if run["start_not_after"] + minutes * 60 > run["submit_deadline"]:
            _fail("run.submit_deadline", "before the end of a schedule that starts at start_not_after")
        if self.scheduled_items() > limits["max_accepted_items"]:
            _fail("limits.max_accepted_items", "smaller than the scheduled items")
        cost = limits["max_accepted_items"] * limits["cost_per_item_microdollars"] \
            + limits["cleanup_reserve_microdollars"]
        if cost > limits["max_cost_microdollars"]:
            _fail("limits.max_cost_microdollars", "below the worst-case estimate plus the cleanup reserve")
        polling = data["polling"]
        if polling["max_inflight_polls"] >= limits["max_inflight_calls"]:
            _fail("polling.max_inflight_polls", "must leave calls for creates under limits.max_inflight_calls")
        if polling["jitter_seconds"] >= polling["interval_seconds"]:
            _fail("polling.jitter_seconds", "must be shorter than the interval")
        if data["verifier"]["max_item_bytes"] > data["verifier"]["max_stream_bytes"]:
            _fail("verifier.max_item_bytes", "larger than max_stream_bytes")
        stub = data["stub"]
        for name in ("provider_listen", "admin_listen"):
            if stub[name]["tls"] is None and not loopback(stub[name]["host"]):
                _fail(f"stub.{name}.tls", "required unless the listener is on a loopback address")
        if (stub["provider_listen"]["host"], stub["provider_listen"]["port"]) == \
                (stub["admin_listen"]["host"], stub["admin_listen"]["port"]):
            _fail("stub.admin_listen", "must differ from provider_listen")
        self._check_bodies()

    def _check_bodies(self):
        limit = self.body_limit()
        largest: dict[tuple[str, str], Slot] = {}
        for slot in self.slots:
            largest[(slot.phase, slot.kind)] = slot  # slots are in job order
        checks = [(slot.phase, slot.kind, slot.job, slot.items) for slot in largest.values()]
        for case, entry in self.data["cases"].items():
            checks += [(case, kind, f"c{MAX_CASE_JOBS}", entry["items"][kind]) for kind in KINDS]
        for phase, kind, job, items in checks:
            shape = self.shape(phase)
            head = fixtures.base_text(self.run, phase, kind, job, items - 1)
            if len(head) >= shape["text_bytes"]:
                _fail(f"{phase}.text_bytes", f"shorter than the item marker ({len(head) + 1} bytes)")
            size = len(self.body(phase, kind, job, items))
            if size > limit:
                _fail(f"{phase}.{kind}", f"a create body of {size} bytes exceeds the {limit}-byte limit")
