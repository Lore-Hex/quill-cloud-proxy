"""The driver's journal: append-only JSON lines, the only place the driver's
accounting lives.

Each record is written and fsynced before the step it describes may have
an effect: the intent of a create is durable before its request is sent, so
a driver that stops at any point leaves either no intent (nothing was sent)
or an intent without an outcome, which the next writer to open the journal
records as ambiguous. The accounting is a fold over the records, the same at
run time and after a restart, so counts after a timeout or a restart are
exact: every scheduled create is in exactly one state and none is ever sent
twice.

One driver writes a journal at a time (an exclusive lock), and a journal
belongs to one manifest: a different manifest hash is refused. Records are
written in order under one lock and made durable by a shared fsync outside
it, so one writer's fsync does not hold up another's next record.
"""
from __future__ import annotations

from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
import threading

from . import VERSION


class JournalError(Exception):
    pass


@dataclass
class Job:
    job: str
    kind: str
    phase: str
    case: str | None
    items: int
    bytes: int
    due: float
    intent_t: float | None = None
    outcome: str | None = None  # None while in flight; accepted, refused, ambiguous or missed
    outcome_t: float | None = None
    why: str | None = None
    batch_id: str | None = None
    order_id: str | None = None
    candidate: str | None = None
    resolution: str | None = None  # created, not_created or created_unidentified
    anomaly: str | None = None  # what the journal said of a job that was made: refused, missed, not_created
    absent_t: float | None = None  # when a read of the candidate first found nothing
    status: str | None = None
    completed: int = 0
    failed: int = 0
    terminal: bool = False
    terminal_t: float | None = None
    verdict: dict | None = None
    refusal: str | None = None
    refusal_verdict: dict | None = None

    @property
    def exists(self) -> bool:
        """Known to be a job at the gateway, or possibly one."""
        if self.outcome in (None, "accepted") or self.resolution == "created":
            return True
        return self.outcome == "ambiguous" and self.resolution != "not_created"

    @property
    def outstanding(self) -> bool:
        """Charged against the outstanding budget."""
        return self.exists and not self.terminal

    @property
    def pollable(self) -> bool:
        return self.batch_id is not None and not self.terminal and (
            self.outcome == "accepted" or self.resolution == "created")

    @property
    def unresolved(self) -> bool:
        return self.outcome == "ambiguous" and self.resolution in (None, "created_unidentified")


class State:
    """The accounting, folded from the records in order. Totals are kept as
    running sums, each job's share taken out before a record changes it and
    put back after, so a check costs the same at the end of a long run as at
    its start."""

    def __init__(self):
        self.jobs: dict[str, Job] = {}
        self.charged = 0
        self.outstanding_jobs = self.outstanding_items = self.outstanding_bytes = 0
        self.outcomes: dict[str | None, int] = {}
        self.by_batch: dict[str, str] = {}
        self.epoch: float | None = None
        self.stop: dict | None = None
        self.schedule_end = False
        self.foreign: list[str] = []
        self.unattributed: dict[str, dict] = {}
        self.anomalies: list[str] = []
        self.refusals: list[str] = []
        self.cancelled_orders: set[str] = set()
        self.certificate_failures = 0
        self.cases = 0

    def _share(self, job: Job, sign: int):
        if job.exists:
            self.charged += sign * job.items
        if job.outstanding:
            self.outstanding_jobs += sign
            self.outstanding_items += sign * job.items
            self.outstanding_bytes += sign * job.bytes
        self.outcomes[job.outcome] = self.outcomes.get(job.outcome, 0) + sign

    def apply(self, record: dict):
        job = self.jobs.get(record.get("job") or "")
        if job is not None:
            self._share(job, -1)
        try:
            self._apply(record, job)
        finally:
            job = self.jobs.get(record.get("job") or "")
            if job is not None:
                self._share(job, +1)

    def _record_refusal(self, job: Job, refusal: str, verdict: dict | None = None):
        if type(refusal) is not str or not refusal or refusal == "incomplete_stream":
            raise ValueError("verifier_refusal requires a definite refusal")
        if job.refusal is None:
            job.refusal = refusal
            job.refusal_verdict = verdict
            self.refusals.append(refusal)
        elif job.refusal_verdict is None and verdict is not None and verdict.get("refusal") == job.refusal:
            job.refusal_verdict = verdict

    def _apply(self, record: dict, job: Job | None):
        kind = record["k"]
        if kind == "start":
            if self.epoch is None:
                self.epoch = record["epoch"]
        elif kind in ("intent", "missed"):
            if job is not None:
                raise ValueError(f"job {record['job']} recorded twice")
            entry = Job(record["job"], record["kind"], record["phase"], record.get("case"), record["items"],
                        record["bytes"], record["due"])
            if kind == "missed":
                entry.outcome, entry.outcome_t, entry.why = "missed", record["t"], record["why"]
            else:
                entry.intent_t = record["t"]
                if entry.case is not None:
                    self.cases += 1
            self.jobs[entry.job] = entry
        elif kind == "accepted":
            job.outcome, job.outcome_t, job.status = "accepted", record["t"], record["status"]
            job.batch_id, job.order_id = record["batch_id"], record.get("order_id")
            self.by_batch[job.batch_id] = job.job
        elif kind == "refused":
            job.outcome, job.outcome_t, job.why = "refused", record["t"], record["why"]
            if record.get("certificate"):
                self.certificate_failures += 1
        elif kind == "ambiguous":
            job.outcome, job.outcome_t, job.why = "ambiguous", record["t"], record["why"]
            job.candidate = record.get("candidate")
        elif kind == "resolved":
            job.resolution = record["outcome"]
            if record.get("anomaly"):
                job.anomaly = record["anomaly"]
                self.anomalies.append(job.job)
            if record.get("batch_id"):
                job.batch_id = record["batch_id"]
                if record.get("refusal") is None:
                    job.order_id = record.get("order_id")
                self.by_batch[job.batch_id] = job.job
                self.unattributed.pop(job.batch_id, None)
            if record.get("refusal") is not None:
                self._record_refusal(job, record["refusal"])
        elif kind == "absent":
            if job.absent_t is None:
                job.absent_t = record["t"]
        elif kind == "unattributed":
            if record["batch_id"] not in self.by_batch:
                self.unattributed[record["batch_id"]] = record
        elif kind == "observe":
            job.status, job.completed, job.failed = record["status"], record["completed"], record["failed"]
            if job.order_id is None and record.get("order_id"):
                job.order_id = record["order_id"]
        elif kind == "verifier_refusal":
            verdict = record["verdict"]
            self._record_refusal(job, verdict["refusal"], verdict)
            if verdict.get("status") is not None and not job.terminal:
                job.status = verdict["status"]
            if job.order_id is None and verdict.get("order_id"):
                job.order_id = verdict["order_id"]
        elif kind == "terminal":
            verdict = record["verdict"]
            job.terminal, job.terminal_t, job.verdict = True, record["t"], verdict
            job.status = verdict["status"]
            job.completed, job.failed = verdict["completed"] or 0, verdict["failed"] or 0
            if verdict["refusal"] is not None:
                self._record_refusal(job, verdict["refusal"], verdict)
            if job.order_id is None and verdict.get("order_id"):
                job.order_id = verdict["order_id"]
        elif kind == "cancel_order":
            if record.get("result") in ("cancelled", "ended") and type(record.get("order_id")) is str:
                self.cancelled_orders.add(record["order_id"])
        elif kind == "stop":
            if self.stop is None:
                self.stop = record
        elif kind == "schedule_end":
            self.schedule_end = True
        elif kind == "foreign":
            self.foreign.append(record["batch_id"])

    # Derived counts.

    def charged_items(self) -> int:
        """Items counted against max_accepted_items: accepted, in flight, or
        possibly created."""
        return self.charged

    def outstanding(self) -> tuple[int, int, int]:
        return self.outstanding_jobs, self.outstanding_items, self.outstanding_bytes

    def count(self, outcome: str | None) -> int:
        return self.outcomes.get(outcome, 0)

    def unresolved(self) -> list[Job]:
        return [job for job in self.jobs.values() if job.unresolved]


def read_records(path: str) -> tuple[list[dict], int, bytes]:
    """The complete records, the length of the complete part, and a torn
    tail (a last line a crash cut short)."""
    records, good, torn = [], 0, b""
    try:
        source = open(path, "rb")
    except FileNotFoundError:
        return [], 0, b""
    with source:
        for number, line in enumerate(source, 1):
            if not line.endswith(b"\n"):
                torn = line
                break
            good += len(line)
            try:
                record = json.loads(line)
                if type(record) is not dict or type(record.get("k")) is not str:
                    raise ValueError
            except (ValueError, RecursionError):
                raise JournalError(f"journal line {number} is not a record") from None
            records.append(record)
    return records, good, torn


def fold(records: list[dict]) -> State:
    state = State()
    for number, record in enumerate(records, 1):
        try:
            state.apply(record)
        except (KeyError, TypeError, ValueError, AttributeError):
            raise JournalError(f"journal record {number} does not fit the records before it") from None
    return state


class Journal:
    def __init__(self, path: str, manifest_sha256: str, clock):
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        self.path = path
        self.clock = clock
        self.lock = threading.RLock()
        self._sync_lock = threading.Lock()
        self._written = self._synced = 0
        self._descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(self._descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self._descriptor)
            raise JournalError("another driver holds this journal") from None
        try:
            records, good, torn = read_records(path)
            for record in records:
                if record["k"] == "open" and record["manifest_sha256"] != manifest_sha256:
                    raise JournalError("the journal belongs to another manifest; the manifest is immutable"
                                       " once the run starts")
            self.state = fold(records)
            if torn:
                os.ftruncate(self._descriptor, good)
                self.append({"k": "torn", "bytes": len(torn), "sha256": hashlib.sha256(torn).hexdigest()})
            self.append({"k": "open", "manifest_sha256": manifest_sha256, "version": VERSION, "pid": os.getpid()})
        except BaseException:
            os.close(self._descriptor)
            raise

    def append(self, record: dict, durable: bool = True) -> dict:
        """Writes a record and folds it in. With durable, returns once an
        fsync covers it; otherwise the caller calls flush(record) before
        anything may act on it outside this process."""
        with self.lock:
            record = {"t": self.clock.now(), **record}
            line = json.dumps(record, separators=(",", ":"), sort_keys=True).encode() + b"\n"
            view = memoryview(line)
            while view:
                view = view[os.write(self._descriptor, view):]
            self._written += 1
            number = self._written
            self.state.apply(record)
        if durable:
            self._flush(number)
        return {**record, "_number": number}

    def flush(self, record: dict):
        self._flush(record["_number"])

    def _flush(self, number: int):
        """One fsync covers every record written before it began."""
        with self._sync_lock:
            if self._synced >= number:
                return
            covered = self._written
            os.fsync(self._descriptor)
            self._synced = max(self._synced, covered)

    def close(self):
        with self.lock:
            os.fsync(self._descriptor)
            os.close(self._descriptor)
