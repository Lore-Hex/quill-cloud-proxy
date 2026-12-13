"""Conditional drain callbacks for one reserved replacement. No live transport.

request(method, path, body, seconds, limit) is a single authenticated request
to https://compute.googleapis.com, returning (status, bytes). Its caller must
bound connection, response size and total time and prohibit redirects, automatic
retries and logging of headers, metadata or responses.

fenced(attempt, seconds) must confirm an enforceable hold on this exact name
and identity, including automatic replacement, through resolution of any
pending write. A rollout reservation alone is insufficient. The caller holds
the fence. This module never releases it or clears a drain.

record(attempt, seconds) must durably append private state before acknowledging
and atomically refuse another attempt on a target with an unfinished write. A failed recorder
or an unfinished write prohibits cleanup. Records belong to the caller's
action, including the reservation, and must survive the process. Check the
journal before starting and again before dispatch. A pre-existing marker
does not prove that a previous attempt completed.

Every callback must obey its time bound. Only the caller can reconcile a lost
acknowledgment. Never send a fresh write to resolve an uncertain one.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import json
import re
import threading
import time
import uuid

from tools import release_possession as gate
from tools import replacement_drain as drain
from tools import replacement_proof as proof


@dataclass(frozen=True, repr=False)
class Attempt:
    zone: str
    name: str
    instance_id: str
    owner: str
    request_id: str
    state: str = "pending"
    operation: str = ""
    operation_id: str = ""


def _numeric(value):
    return (isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value)
            and int(value) < 1 << 64)


def _zone(member):
    return f"/compute/v1/projects/{gate.release.PROJECT}/zones/{member.vm.zone}"


def _instance(member):
    return _zone(member) + "/instances/" + member.vm.name


def _matches(value, path):
    return value in ("https://www.googleapis.com" + path, "https://compute.googleapis.com" + path)


def _time_left(deadline):
    left = deadline - time.monotonic()
    if not 0 < left <= gate.GATE_SECONDS:
        raise proof.Refused("metadata deadline")
    return min(gate.READ_SECONDS, left)


def _retry_read(read, deadline):
    while True:
        try:
            return read()
        except drain.Retry:
            time.sleep(min(1, _time_left(deadline)))


def _require(callback, attempt, deadline, reason):
    seconds = _time_left(deadline)
    try:
        acknowledged = callback(attempt, seconds)
    except Exception:
        raise proof.Refused(reason) from None
    _time_left(deadline)
    if acknowledged is not True:
        raise proof.Refused(reason)


def _conflict(row):
    error = row.get("error")
    if (set(row) != {"error"} or not isinstance(error, dict)
            or type(error.get("code")) is not int or error["code"] != 412):
        return False
    errors = error.get("errors")
    return (isinstance(errors, list) and len(errors) == 1 and isinstance(errors[0], dict)
            and errors[0].get("reason") == "conditionNotMet")


class ConditionalMetadata:
    """Supply read and update to replacement_drain.prepare_and_prove once."""

    def __init__(self, action, before, keep, replacing, owner, started, *, request, fenced, record):
        if (not isinstance(owner, str) or not re.fullmatch(r"release:[1-9][0-9]*", owner)
                or type(started) not in (int, float)
                or not started <= time.monotonic() < started + gate.GATE_SECONDS
                or not all(map(callable, (request, fenced, record)))):
            raise proof.Refused("metadata prerequisites unavailable")
        self._selected = proof.outgoing(action, before, keep, replacing)
        self._owner = owner
        self._end = started + gate.GATE_SECONDS
        self._request, self._fenced, self._record = request, fenced, record
        self._lock = threading.Lock()
        self._pending = {}

    @property
    def unresolved(self):
        """Local unfinished attempts. An empty view never authorizes cleanup."""
        with self._lock:
            return tuple(self._pending.values())

    def _deadline(self, member, seconds):
        vm = member.vm
        if (self._selected.get(member.key) != member or member.region not in gate.REGIONS
                or not re.fullmatch(re.escape(member.region) + "-[a-z]", vm.zone)
                or not isinstance(vm.name, str) or len(vm.name) > 63
                or not re.fullmatch(r"quill-enclave-mig-[a-z0-9-]*[a-z0-9]", vm.name)
                or not _numeric(vm.instance_id)):
            raise proof.Refused("invalid metadata target")
        if type(seconds) not in (int, float) or not 0 < seconds <= gate.READ_SECONDS:
            raise proof.Refused("invalid metadata budget")
        return min(self._end, time.monotonic() + seconds)

    def _call(self, method, path, body, deadline):
        seconds = _time_left(deadline)
        try:
            status, raw = self._request(method, path, body, seconds, gate.MAX_BYTES)
        except OSError:
            if method == "GET":
                raise drain.Retry from None
            raise proof.Refused("metadata write unconfirmed") from None
        except Exception:
            raise proof.Refused("metadata transport failure") from None
        _time_left(deadline)
        if type(status) is not int or not isinstance(raw, bytes) or len(raw) > gate.MAX_BYTES:
            raise proof.Refused("invalid metadata response")
        if method == "GET" and status in (408, 429, 500, 502, 503, 504):
            raise drain.Retry
        if status != 200 and not (method == "POST" and status == 412):
            raise proof.Refused("metadata request unconfirmed")
        try:
            row = gate.check._loads_strict_object(raw, max_bytes=gate.MAX_BYTES,
                                                  too_large_reason="response_size")
        except Exception:
            raise proof.Refused("invalid metadata response") from None
        _time_left(deadline)
        return status, row

    def read(self, member, seconds):
        with self._lock:
            if member.key in self._pending:
                raise proof.Refused("prior metadata write unresolved")
        return self._read_instance(member, seconds)

    def _read_instance(self, member, seconds):
        deadline = self._deadline(member, seconds)
        _, row = self._call("GET", _instance(member) + "?fields=id,name,zone,metadata", None, deadline)
        if (row.get("id") != member.vm.instance_id or row.get("name") != member.vm.name
                or not _matches(row.get("zone"), _zone(member))):
            raise proof.Refused("metadata target changed")
        try:
            gate.check._decode_standard_b64(row["metadata"]["fingerprint"], field="fingerprint",
                                            reason="metadata")
        except Exception:
            raise proof.Refused("invalid metadata fingerprint") from None
        return row

    def _note(self, member, attempt, deadline):
        with self._lock:
            if attempt.state == "pending" and member.key in self._pending:
                raise proof.Refused("prior metadata write unresolved")
            if attempt.state in ("pending", "tracking"):
                self._pending[member.key] = attempt
        _require(self._record, attempt, deadline, "metadata record unconfirmed")
        if attempt.state in ("applied", "conflict"):
            with self._lock:
                del self._pending[member.key]

    def _finish(self, member, attempt, row, deadline):
        while True:
            name, number = row.get("name"), row.get("id")
            if (row.get("kind") != "compute#operation" or row.get("operationType") != "setMetadata"
                    or row.get("targetId") != attempt.instance_id
                    or row.get("clientOperationId") != attempt.request_id
                    or not _matches(row.get("targetLink"), _instance(member))
                    or not _matches(row.get("zone"), _zone(member))
                    or not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,127}", name)
                    or not _numeric(number)
                    or (attempt.operation and (name, number) != (attempt.operation, attempt.operation_id))):
                raise proof.Refused("metadata operation identity changed")
            if (row.get("status") not in ("PENDING", "RUNNING", "DONE")
                    or any(k in row for k in ("error", "httpErrorStatusCode", "httpErrorMessage"))):
                raise proof.Refused("metadata operation unsuccessful")
            if not attempt.operation:
                attempt = replace(attempt, state="tracking", operation=name, operation_id=number)
                self._note(member, attempt, deadline)
            if row["status"] == "DONE":
                return attempt
            time.sleep(min(1, _time_left(deadline)))
            path = _zone(member) + "/operations/" + name
            _, row = _retry_read(lambda: self._call("GET", path, None, deadline), deadline)

    def update(self, member, fingerprint, items, seconds):
        deadline = self._deadline(member, seconds)
        if member.drain is not None:
            raise proof.Refused("existing metadata drain")
        attempt = Attempt(member.vm.zone, member.vm.name, member.vm.instance_id, self._owner,
                          str(uuid.uuid4()))
        _require(self._fenced, attempt, deadline, "metadata identity not fenced")
        current, prior, observed = drain._read(member, self.read, deadline)
        if current != fingerprint or observed is not None:
            raise drain.Retry
        proposal = [*prior, {"key": gate.DRAIN, "value": self._owner}]
        if items != proposal:
            raise proof.Refused("metadata proposal changed")
        try:
            data = json.dumps(dict(fingerprint=current, items=proposal), ensure_ascii=False,
                              separators=(",", ":")).encode()
        except UnicodeEncodeError:
            raise proof.Refused("invalid metadata text") from None
        if len(data) > gate.MAX_BYTES:
            raise proof.Refused("metadata update too large")
        self._note(member, attempt, deadline)
        _require(self._fenced, attempt, deadline, "metadata identity not fenced")
        path = _instance(member) + "/setMetadata?requestId=" + attempt.request_id
        status, row = self._call("POST", path, data, deadline)
        if status == 412:
            if not _conflict(row):
                raise proof.Refused("metadata conflict unconfirmed")
            self._note(member, replace(attempt, state="conflict"), deadline)
            raise drain.Retry
        tracking = self._finish(member, attempt, row, deadline)
        _, actual, marker = _retry_read(lambda: drain._read(member, self._read_instance, deadline), deadline)
        attrs = {item["key"]: item.get("value", "") for item in actual}
        if marker != self._owner or any(attrs.get(i["key"]) != i.get("value", "") for i in prior):
            raise proof.Refused("metadata readback unconfirmed")
        self._note(member, replace(tracking, state="applied"), deadline)
        return tracking.instance_id
