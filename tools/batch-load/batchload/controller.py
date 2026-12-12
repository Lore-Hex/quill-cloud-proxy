"""The independent stop controller ("Driver, rates and limits", L7).

A separate process from the driver, with its own deadline. Every
stop.check_interval_seconds it looks, without the driver's help, at:

* the time: the work deadline, and the elapsed-time maximum from the
  run's first create;
* the driver's journal, read only: a stop the driver recorded, and its own
  recount of the items the run has charged;
* the stub's administration status: whether it answers for this manifest,
  whether a request that was not the harness's reached it, and whether its
  provider requests exceed what the run could cause;
* the observations file that the run's monitoring writes (piece 5): serving
  and control-plane latency and errors, store operations and spend against
  the owner's thresholds, and any real-provider route or nonzero charge,
  which must be zero. A missing, malformed or stale file is missing
  evidence.

On any reason it writes the stop file, which the driver obeys before every
create, closes the stub to new work, and asks the control plane to stop
the run's new authorizations and grants. Accepted replies continue along
with settlement and cleanup. At the work deadline it also
expires the stub, which ends the remaining responses. It retries what fails
on the next check. A stop file it finds (its own from before a restart, or
the driver's) is a reason too, so a control-plane stop that failed before a
restart is sent again; only the cleanup's stop file, which stops creates
and not authorizations, is not. It never stops a serving VM: it holds no cloud credential
and calls nothing but the stub's administration and the control plane.

The observations file is one JSON object, all fields required:
{"schema": OBSERVATIONS_SCHEMA, "run": RUN, "observed_at": UNIX_SECONDS,
"serving_p99_ms": N, "serving_error_bps": N, "control_plane_p99_ms": N,
"control_plane_error_bps": N, "store_operations": N, "spend_microdollars": N,
"real_provider_routes": N, "nonzero_charges": N}, where N is a whole number
and store_operations and spend_microdollars count from the run's start.
"""
from __future__ import annotations

import fcntl
import json
import math
import os
import sys

from . import VERSION
from .clients import AnswerError, ControlPlane, StubAdmin
from .driver import Clock, read_stop, state_paths, write_stop
from .httpclient import CallError, strict_loads
from .journal import JournalError, fold, read_records
from .manifest import THRESHOLDS, Manifest
from .ownerfiles import CredentialError

OBSERVATIONS_SCHEMA = "tr-batch-load/observations/v1"
OBSERVED = THRESHOLDS + ("spend_microdollars", "real_provider_routes", "nonzero_charges")
MAX_OBSERVATION_BYTES = 65536
CLOCK_SKEW_SECONDS = 60


class Controller:
    def __init__(self, manifest: Manifest, clock: Clock | None = None, out=None):
        self.m = manifest
        self.clock = clock or Clock()
        self.out = out or sys.stdout
        self.paths = state_paths(manifest)
        self.admin = StubAdmin(manifest)
        self.control = ControlPlane(manifest)
        self.failed_checks = 0
        self.stop_reason: str | None = None
        self.admission_closed = False
        self.control_stopped = False
        self.stub_expired = False
        self._descriptor = None

    def _record(self, record: dict):
        record = {"t": self.clock.now(), **record}
        line = json.dumps(record, separators=(",", ":"), sort_keys=True).encode() + b"\n"
        view = memoryview(line)
        while view:
            view = view[os.write(self._descriptor, view):]
        os.fsync(self._descriptor)

    def open(self):
        path = self.paths["controller"]
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        self._descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(self._descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self._descriptor)
            raise JournalError("another controller is running for this state directory") from None
        self._record({"k": "open", "manifest_sha256": self.m.sha256, "version": VERSION, "pid": os.getpid()})

    def close(self):
        if self._descriptor is not None:
            os.close(self._descriptor)
            self._descriptor = None

    def run(self) -> int:
        """Require confirmed closure and expiry at the work deadline.
        The stub's configured expiry bounds retries for missing evidence."""
        self.open()
        try:
            while True:
                started = self.clock.now()
                if self.check():
                    return 0
                if self.clock.now() >= self.m["stub"]["expires_at"]:
                    self._record({"k": "give_up", "why": "stub.expires_at passed before the actions succeeded"})
                    return 1
                now = self.clock.now()
                wake = self.m["run"]["work_deadline"]
                if started >= wake:
                    wake = self.m["stub"]["expires_at"]
                self.clock.sleep(min(self.m["stop"]["check_interval_seconds"], max(0, wake - now)))
        except KeyboardInterrupt:
            self._record({"k": "interrupted"})
            return 130
        finally:
            self.close()

    def check(self) -> bool:
        """One check. True once the work deadline has passed and both actions
        have succeeded."""
        now = self.clock.now()
        found = read_stop(self.paths["stop"])
        reasons = self._time_and_journal(now) + self._stub() + self._observations(now)
        if found and not found.startswith("cleanup:"):
            reasons.insert(0, f"stop_file:{found}")
        deadline = max(now, self.clock.now()) >= self.m["run"]["work_deadline"]
        if deadline:
            reasons.insert(0, "work_deadline")
        actions = []
        if reasons and self.stop_reason is None:
            self.stop_reason = reasons[0]
        if self.stop_reason is not None and found is None:
            try:
                if write_stop(self.paths["stop"], self.stop_reason, "controller", now):
                    actions.append("stop_file")
            except OSError as error:  # the control plane is still asked to stop
                actions.append(f"stop_file_failed:{type(error).__name__}")
        if self.stop_reason is not None and not self.admission_closed:
            try:
                self.admin.halt()
                self.admission_closed = True
            except (CallError, AnswerError, OSError, CredentialError) as error:
                actions.append(f"stub_halt_failed:{type(error).__name__}")
        # Still halt issuance when the stub is unavailable. Require a new
        # confirmation after closing admission for this exact manifest.
        if self.stop_reason is not None and not self.control_stopped:
            try:
                self.control.stop(self.stop_reason)
                self.control_stopped = self.admission_closed
                actions.append("control_plane_stop" if self.control_stopped else "control_plane_unconfirmed")
            except (CallError, AnswerError, OSError, CredentialError) as error:
                actions.append(f"control_plane_stop_failed:{type(error).__name__}")
        if deadline and not self.stub_expired:
            try:
                self.admin.halt("work_deadline")
                self.admission_closed = True
                self.stub_expired = True
                actions.append("stub_expire")
            except (CallError, AnswerError, OSError, CredentialError) as error:
                actions.append(f"stub_expire_failed:{type(error).__name__}")
        self._record({"k": "check", "reasons": reasons, "actions": actions,
                      "admission_closed": self.admission_closed, "control_stopped": self.control_stopped})
        for action in actions:
            print(f"controller: {action} ({self.stop_reason})", file=self.out, flush=True)
        return deadline and self.control_stopped and self.stub_expired

    def _time_and_journal(self, now: float) -> list[str]:
        try:
            records, _, _ = read_records(self.paths["journal"])
        except (OSError, JournalError):
            return ["missing_evidence:journal"]
        for record in records:
            if record["k"] == "open" and record.get("manifest_sha256") != self.m.sha256:
                return ["journal_manifest"]
        try:
            state = fold(records)
        except JournalError:
            return ["missing_evidence:journal"]
        reasons = []
        limits = self.m["limits"]
        if state.stop is not None:
            if type(state.stop.get("why")) is not str:
                return ["missing_evidence:journal"]
            reasons.append("driver:" + state.stop["why"])
        if state.epoch is not None:
            if type(state.epoch) not in (int, float) or not 0 <= state.epoch < math.inf:
                return ["missing_evidence:journal"]
            if now >= state.epoch + limits["max_elapsed_seconds"]:
                reasons.append("max_elapsed_seconds")
        if state.charged_items() > limits["max_accepted_items"]:
            reasons.append("max_accepted_items")
        return reasons

    def _stub(self) -> list[str]:
        try:
            status = self.admin.status()
        except CredentialError:
            return ["missing_evidence:stub"]
        except (CallError, AnswerError, OSError):
            self.failed_checks += 1
            if self.failed_checks >= self.m["stop"]["max_failed_checks"]:
                return ["missing_evidence:stub"]
            return []
        self.failed_checks = 0
        reasons = []
        if status.get("manifest_sha256") != self.m.sha256 or status.get("run") != self.m.run:
            reasons.append("stub_manifest")
        elif (type(status.get("admission_closed")) is not bool or "expired" not in status
              or status["expired"] is not None and (type(status["expired"]) is not str or not status["expired"])
              or (self.admission_closed or status["expired"] is not None) and not status["admission_closed"]):
            reasons.append("stub_closure_lost")
        if reasons:
            self.admission_closed = self.control_stopped = self.stub_expired = False
        elif status.get("admission_closed") is True and not self.admission_closed:
            reasons.append("stub_admission_closed")
        if type(status.get("refused_bodies")) is not int or status["refused_bodies"] != 0:
            reasons.append("non_synthetic_request_at_stub")
        ceiling = self.m["limits"]["max_accepted_items"] * self.m["stub"]["max_attempts_per_item"]
        if type(status.get("requests")) is not int or not 0 <= status["requests"] <= ceiling:
            reasons.append("stub_requests")
        return reasons

    def _observations(self, now: float) -> list[str]:
        try:
            with open(self.m["stop"]["observations_file"], "rb") as source:
                raw = source.read(MAX_OBSERVATION_BYTES + 1)
            if len(raw) > MAX_OBSERVATION_BYTES:
                return ["missing_evidence:observations"]
            document = strict_loads(raw)
        except (OSError, ValueError):
            return ["missing_evidence:observations"]
        expected = {"schema", "run", "observed_at", *OBSERVED}
        if type(document) is not dict or set(document) != expected or document["schema"] != OBSERVATIONS_SCHEMA \
                or document["run"] != self.m.run or type(document["observed_at"]) not in (int, float) \
                or any(type(document[name]) is not int or document[name] < 0 for name in OBSERVED):
            return ["missing_evidence:observations"]
        try:
            age = now - document["observed_at"]
        except OverflowError:
            return ["missing_evidence:observations"]
        if age > self.m["stop"]["max_observation_age_seconds"] or age < -CLOCK_SKEW_SECONDS:
            return ["missing_evidence:stale_observations"]
        thresholds, limits = self.m["stop"]["thresholds"], self.m["limits"]
        reasons = [f"threshold:{name}" for name in THRESHOLDS if document[name] > thresholds[name]]
        if document["spend_microdollars"] >= limits["max_cost_microdollars"] - limits["cleanup_reserve_microdollars"]:
            reasons.append("spend_ceiling")
        if document["real_provider_routes"]:
            reasons.append("real_provider_route")
        if document["nonzero_charges"]:
            reasons.append("nonzero_charge")
        return reasons
