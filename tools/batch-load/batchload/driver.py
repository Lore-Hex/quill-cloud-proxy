"""The paced driver ("Driver, rates and limits" and "Record, decision and
cleanup" in the load-test design).

It submits batch jobs through the gateway's public routes, POST and GET
/api/beta/batches (enclave-go/cmd/enclave/batch.go), using only the test
key. The design has the key loaded from a secret service into memory: the
secret service writes it to target.key_file, an owner-only file on a
memory-backed file system of the driver's host, and the driver reads it
from there into memory and never shows it. It never sends DELETE: the batch
API has none.

Creates follow the manifest's open arrival schedule. A create that a bound
(outstanding jobs, outstanding bytes, calls in flight) would exceed is not
queued: it is recorded as a missed arrival. Every create is journaled, and
the record made durable, before it is sent; how late each was sent is
recorded too. An answer that does not settle whether a job was made (a
timeout, a dropped connection, a 408 or 5xx) is ambiguous: it is charged
against the outstanding budget, never sent again, and reconciled only from
the run's own records: the control plane's receipts for the run, the stub
ledger's markers, and a Pool answer that names its batch (see "Ambiguous
creates" below). A batch that no record can attribute is recorded as
unattributed, one made for a journal entry that said refused, missed or not
created as an anomaly, and one no journal entry made as foreign. Opening
the journal marks what an earlier process left in flight as ambiguous, so a
restart resumes polling and accounting and never replays a create.

Submission stops at the first limit reached: the submit deadline, the
elapsed-time maximum, the accepted-item maximum, the cost ceiling less its
cleanup reserve, the ambiguous or refused create maximum, a verifier
refusal, a certificate failure, a foreign batch, an anomaly, or a stop file.
Accepted work keeps being polled until it ends or the work deadline passes.

The forced cases' jobs are made here too (case, which can first arm the
job's stub barrier); the binding of held requests to one VM is read from the
stub ledger (the report). This harness cannot start a qualifying run
(run.qualifying): it has no fleet-freshness gate before the first create,
which the design requires ("No test work until the fleet is fresh"), and its
direct path to one instance (fetch --via) keeps the TLS name and certificate
checks but has no attestation check on the same connection. Both must exist
before a qualifying run.
"""
from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import heapq
import json
import os
import queue
import random
import re
import sys
import threading
import time

from . import VERSION
from .clients import AnswerError, ControlPlane, StubAdmin
from .ownerfiles import CredentialError, read_secret
from .httpclient import STREAM_DEADLINE_FACTOR, CallError, Endpoint, bearer, strict_loads
from .journal import Journal, Job, fold, read_records
from .manifest import CASES, KINDS, MAX_CASE_JOBS, Manifest
from .verifier import TERMINAL, Expectation, Limits, Refusal, verify

CREATE_PATH = "/api/beta/batches"
MAX_ANSWER_BYTES = 1 << 20
LEDGER_PAGE = 1 << 20
_BATCH_ID = {"managed": re.compile(r"batch_[0-9a-f]{32}"), "pool": re.compile(r"batch_pool_[0-9a-f]{32}")}
_POOL_ID = re.compile(r"batch_pool_[0-9a-f]{32}")
LATE_MS = 1000
MAX_CLEANUP_CANCEL_PASSES = 8
NATIVE = {"jobs": 0, "items": 0, "reason": "provider-native batches are excluded from the first qualifying"
                                           " harness (L5)"}


QUALIFYING = ("this harness cannot start a qualifying run: it has no fleet-freshness gate before the first"
              " create and no attestation check on the direct path to one instance (fetch --via)")


class Refused(Exception):
    """The driver refuses to start or to act."""


class Clock:
    def now(self) -> float:
        return time.time()

    def sleep(self, seconds: float):
        time.sleep(max(0.0, seconds))


class ScaledClock(Clock):
    """A clock that runs factor times faster than real time from origin, so
    tests can run a schedule of minutes in seconds. Every process that
    shares a journal must use the same origin and factor."""

    def __init__(self, factor: float, origin: float):
        self.factor = factor
        self.origin = origin

    def now(self) -> float:
        return self.origin + (time.time() - self.origin) * self.factor

    def sleep(self, seconds: float):
        time.sleep(max(0.0, seconds) / self.factor)


def state_paths(manifest: Manifest) -> dict:
    directory = manifest["harness"]["state_dir"]
    names = {"journal": "journal.jsonl", "stop": "stop.json", "ledger": "stub-ledger.jsonl",
             "report": "report.json", "cleanup": "cleanup.json", "controller": "controller.jsonl",
             "helper": "helper.jsonl"}
    return {name: os.path.join(directory, file) for name, file in names.items()}


def read_stop(path: str) -> str | None:
    """"source:reason" of the stop file, if one was written. An unreadable
    stop file is a stop too."""
    try:
        with open(path, "rb") as source:
            document = json.loads(source.read(65536))
        reason, origin = document["reason"], document["source"]
        if type(reason) is str and reason and type(origin) is str and origin:
            return f"{origin}:{reason}"
        return "unreadable"
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return "unreadable"


def write_stop(path: str, reason: str, source: str, now: float) -> bool:
    """Writes the stop file once; True if this call wrote it."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    data = json.dumps({"reason": reason, "source": source, "t": now}).encode()
    temporary = f"{path}.{os.getpid()}.{threading.get_ident()}"
    with open(temporary, "wb") as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())
    try:
        os.link(temporary, path)  # fails if a stop file exists: the first stop stands
        return True
    except FileExistsError:
        return False
    finally:
        os.unlink(temporary)


class Driver:
    def __init__(self, manifest: Manifest, clock: Clock | None = None, out=None):
        self.m = manifest
        self.clock = clock or Clock()
        self.out = out or sys.stdout
        self.paths = state_paths(manifest)
        target = manifest["target"]
        self.target = Endpoint(target["url"], target["ca_file"], target["connect_timeout_seconds"])
        self.admin = StubAdmin(manifest)
        self.control = ControlPlane(manifest)
        self.limits = Limits(manifest["verifier"]["max_stream_bytes"], manifest["verifier"]["max_item_bytes"])
        self.journal: Journal | None = None
        self.key = None
        self._random = random.Random(manifest.seed)
        self._finish = threading.Event()
        self._queued: set[str] = set()
        self._queue: queue.Queue = queue.Queue()
        self._ledger_jobs: dict[str, set[int]] = {}
        self._ledger_noted = 0
        self._resolve_lock = threading.Lock()

    # Opening and closing.

    @property
    def state(self):
        return self.journal.state

    def open(self):
        self.key = read_secret(self.m["target"]["key_file"])
        return self._open_journal()

    def _open_journal(self):
        self.journal = Journal(self.paths["journal"], self.m.sha256, self.clock)
        self._mark_in_flight()
        return self.journal.state

    def _close(self, why: str):
        if self.journal is not None:
            self.journal.append({"k": "close", "why": why})
            self.journal.close()
            self.journal = None

    def _say(self, line: str):
        print(line, file=self.out, flush=True)

    # Limits.

    def limit_reason(self, items: int) -> str | None:
        """The first limit that refuses items more (0: whether one is already
        reached)."""
        return self._limit_reason(items, reserved=False)

    def _limit_reason(self, items: int, *, reserved: bool) -> str | None:
        stop = read_stop(self.paths["stop"])
        if stop is not None:
            return stop
        now = self.clock.now()
        limits, run = self.m["limits"], self.m["run"]
        with self.journal.lock:
            state = self.state
            if state.stop is not None:
                return state.stop["why"]
            if now >= run["submit_deadline"]:
                return "submit_deadline"
            if state.epoch is not None and now >= state.epoch + limits["max_elapsed_seconds"]:
                return "max_elapsed_seconds"
            charged = state.charged_items()
            if charged + items > limits["max_accepted_items"] \
                    or (not reserved and charged >= limits["max_accepted_items"]):
                return "max_accepted_items"
            if (charged + items) * limits["cost_per_item_microdollars"] + limits["cleanup_reserve_microdollars"] \
                    > limits["max_cost_microdollars"]:
                return "max_cost_microdollars"
            if state.count("ambiguous") > limits["max_ambiguous_creates"]:
                return "max_ambiguous_creates"
            if state.count("refused") > limits["max_refused_creates"]:
                return "max_refused_creates"
            if state.refusals:
                return "verifier:" + state.refusals[0]
            if state.certificate_failures:
                return "certificate"
            if state.foreign:
                return "foreign_batch"
            if state.anomalies:
                return "anomalous_create"
            return None

    def _stop(self, why: str):
        with self.journal.lock:
            if self.state.stop is None:
                self.journal.append({"k": "stop", "why": why, "source": "driver"})
                self._say(f"stopped submitting: {why}")

    def preflight(self):
        """Refuses to start a qualifying run, or when a limit is reached or
        the stub is not the run's."""
        if self.m["run"]["qualifying"]:
            raise Refused(QUALIFYING)
        reason = self.limit_reason(0)
        if reason is not None:
            with self.journal.lock:
                first_refusal = "verifier:" + self.state.refusals[0] if self.state.refusals else None
            if first_refusal is not None and first_refusal != reason:
                raise Refused(f"a limit is reached: {reason} ({first_refusal})")
            raise Refused(f"a limit is reached: {reason}")
        try:
            status = self.admin.status()
        except (CallError, AnswerError) as error:
            raise Refused(f"the stub's administration is unreachable ({error})") from None
        if status.get("manifest_sha256") != self.m.sha256 or status.get("run") != self.m.run:
            raise Refused("the stub runs another manifest")
        if "expired" not in status or status["expired"] is not None:
            raise Refused("the stub has expired")
        if status.get("admission_closed") is not False:
            raise Refused("the stub is closed to new work")

    # Submitting.

    def submit(self) -> int:
        state = self.open()
        why = "error"
        try:
            if state.schedule_end:
                raise Refused("the schedule has ended; drain instead")
            self.preflight()
            first = state.epoch is None
            if first:
                run = self.m["run"]
                if self.clock.now() > run["start_not_after"]:
                    raise Refused("start_not_after has passed")
                while self.clock.now() < run["start_not_before"]:
                    if read_stop(self.paths["stop"]) is not None:
                        raise Refused("stopped before the start")
                    self.clock.sleep(min(1.0, run["start_not_before"] - self.clock.now()))
                self.journal.append({"k": "start", "epoch": self.clock.now()})
            why = self._run(schedule=True, resume=state.epoch if first else self.clock.now())
            return 0 if state.stop is None else 3
        except KeyboardInterrupt:
            why = "interrupted"
            return 130
        except Refused:
            why = "refused"
            raise
        finally:
            self._close(why)

    def drain(self) -> int:
        self.open()
        why = "error"
        try:
            why = self._run(schedule=False, resume=None)
            return 0
        except KeyboardInterrupt:
            why = "interrupted"
            return 130
        finally:
            self._close(why)

    def _run(self, schedule: bool, resume: float | None) -> str:
        try:
            if not schedule:
                with self.journal.lock:
                    outstanding = self.state.outstanding_jobs > 0
                if not outstanding:
                    return "drained"
                if self.clock.now() >= self.m["run"]["work_deadline"] \
                        or read_stop(self.paths["stop"]) == "controller:work_deadline":
                    self._say("the work deadline passed with work outstanding")
                    return "work_deadline"
            limits, polling = self.m["limits"], self.m["polling"]
            creates = limits["max_inflight_calls"] - polling["max_inflight_polls"]
            self._create_slots = threading.BoundedSemaphore(creates)
            self._poll_slots = threading.BoundedSemaphore(polling["max_inflight_polls"])
            self._creates = ThreadPoolExecutor(max_workers=creates, thread_name_prefix="create")
            self._polls = ThreadPoolExecutor(max_workers=polling["max_inflight_polls"], thread_name_prefix="poll")
            self._finish.clear()
            poller = threading.Thread(target=self._poll_loop, daemon=True)
            poller.start()
            for job in list(self.state.jobs.values()):
                if job.pollable:
                    self._enqueue(job.job, 0.0)
            try:
                if schedule:
                    self._schedule(resume)
                return self._drain()
            finally:
                self._creates.shutdown(wait=True)
                self._finish.set()
                poller.join()
                self._polls.shutdown(wait=True)
        finally:
            try:
                self.sync_ledger()  # the report reads the stub ledger from this copy
            except (CallError, AnswerError, OSError, ValueError) as error:
                self.journal.append({"k": "poll_error", "job": None, "why": f"ledger:{type(error).__name__}",
                                     "http": None})

    def _mark_in_flight(self):
        """Intents an earlier process left without an outcome may have made a
        job: they become ambiguous, and are never sent again. The journal's
        exclusive lock says that process has ended."""
        for job in list(self.state.jobs.values()):
            if job.outcome is None:
                self.journal.append({"k": "ambiguous", "job": job.job, "why": "restart", "http": None,
                                     "candidate": None})

    def _schedule(self, resume: float):
        epoch = self.state.epoch
        for slot in self.m.slots:
            if slot.job in self.state.jobs:
                continue
            due = epoch + slot.offset
            body = None
            if due < resume:
                body = self.m.body(slot.phase, slot.kind, slot.job, slot.items)
                self.journal.append({"k": "missed", "job": slot.job, "kind": slot.kind, "phase": slot.phase,
                                     "items": slot.items, "bytes": len(body), "due": due, "why": "driver_absent"})
                continue
            reason = self._wait_until(due)
            body = self.m.body(slot.phase, slot.kind, slot.job, slot.items)
            reason = reason or self.limit_reason(slot.items)
            if reason is not None:
                self._stop(reason)
                return
            if not self._dispatch(slot.job, slot.kind, slot.phase, None, slot.items, body, due):
                return
        self.journal.append({"k": "schedule_end"})
        self._say("schedule ended")

    def _wait_until(self, due: float) -> str | None:
        while True:
            reason = self.limit_reason(0)
            if reason is not None:
                return reason
            remaining = due - self.clock.now()
            if remaining <= 0:
                return None
            self.clock.sleep(min(remaining, 1.0))

    def _dispatch(self, job: str, kind: str, phase: str, case: str | None, items: int, body: bytes, due: float) -> bool:
        limits = self.m["limits"]
        if len(body) > self.m.body_limit():  # the manifest's check makes this unreachable
            raise Refused(f"{job}: a {len(body)}-byte create body exceeds the gateway's limit")
        record = {"job": job, "kind": kind, "phase": phase, "items": items, "bytes": len(body), "due": due}
        with self.journal.lock:
            reason = self.limit_reason(items)
            if reason is not None:
                self._stop(reason)
                return False
            jobs, _, size = self.state.outstanding()
            why = None
            if jobs + 1 > limits["max_outstanding_jobs"]:
                why = "outstanding_jobs"
            elif size + len(body) > limits["max_outstanding_bytes"]:
                why = "outstanding_bytes"
            elif not self._create_slots.acquire(blocking=False):
                why = "inflight_calls"
            if why is not None:
                if case is not None:
                    raise Refused(f"a bound refuses the case job: {why}")
                self.journal.append({"k": "missed", **record, "why": why})
                return True
            intent = self.journal.append({"k": "intent", **record, "case": case,
                                          "late": max(0.0, self.clock.now() - due),
                                          "sha256": hashlib.sha256(body).hexdigest()}, durable=False)
        try:
            self.journal.flush(intent)  # outside the lock: the next record need not wait for this fsync
        except BaseException:
            self._create_slots.release()
            raise
        self._creates.submit(self._create, job, kind, body)
        return True

    def _create(self, job: str, kind: str, body: bytes):
        try:
            self._send_create(job, kind, body)
        except Exception as error:  # an unexpected failure still settles the journal entry
            self.journal.append({"k": "ambiguous", "job": job, "why": "driver:" + type(error).__name__,
                                 "http": None, "candidate": None})
        finally:
            self._create_slots.release()

    def _check_create(self):
        # The durable intent already counts toward both item and spend limits.
        with self.journal.lock:
            reason = self._limit_reason(0, reserved=True)
            if reason is not None:
                self._stop(reason)
                raise CallError("stopped", sent=False)

    def _send_create(self, job: str, kind: str, body: bytes):
        target = self.m["target"]
        started = time.monotonic()
        try:
            self._check_create()
            headers = {**bearer(self.key), "Content-Type": "application/json"}
            with self.target.call("POST", CREATE_PATH, body, headers, timeout=target["create_timeout_seconds"],
                                  deadline=target["create_timeout_seconds"], before_send=self._check_create) as response:
                status, raw = response.status, response.body(MAX_ANSWER_BYTES)
        except CallError as error:
            took = time.monotonic() - started
            if not error.sent:
                self.journal.append({"k": "refused", "job": job, "why": "unsent:" + error.reason, "http": None,
                                     "code": None, "certificate": error.certificate, "took": took})
            else:
                self.journal.append({"k": "ambiguous", "job": job, "why": error.reason, "http": None,
                                     "candidate": None, "took": took})
            return
        took = time.monotonic() - started
        if 200 <= status < 300:
            accepted = _accepted(kind, raw)
            if accepted is None:
                self.journal.append({"k": "ambiguous", "job": job, "why": "malformed_answer", "http": status,
                                     "candidate": None, "took": took})
                return
            batch_id, order_id, batch_status = accepted
            self.journal.append({"k": "accepted", "job": job, "batch_id": batch_id, "order_id": order_id,
                                 "status": batch_status, "http": status, "took": took})
            self._enqueue(job, None)
        elif 400 <= status < 500 and status != 408:
            self.journal.append({"k": "refused", "job": job, "why": f"http_{status}", "http": status,
                                 "code": _error_code(raw), "certificate": False, "took": took})
        else:
            candidate = None
            if kind == "pool":
                found = _POOL_ID.findall(raw.decode("utf-8", "replace"))
                candidate = found[0] if len(set(found)) == 1 else None
            self.journal.append({"k": "ambiguous", "job": job, "why": f"http_{status}", "http": status,
                                 "candidate": candidate, "took": took})

    # Polling.

    def _enqueue(self, job: str, delay: float | None):
        self._queue.put((job, delay))

    def _interval(self) -> float:
        polling = self.m["polling"]
        return polling["interval_seconds"] + self._random.uniform(-polling["jitter_seconds"],
                                                                  polling["jitter_seconds"])

    def _poll_loop(self):
        rate = self.m["polling"]["max_calls_per_second"]
        heap: list[tuple[float, str]] = []
        tokens, last = float(rate), self.clock.now()
        while not self._finish.is_set():
            while True:
                try:
                    job, delay = self._queue.get_nowait()
                except queue.Empty:
                    break
                if job not in self._queued:
                    self._queued.add(job)
                    heapq.heappush(heap, (self.clock.now() + (self._interval() if delay is None else delay), job))
            now = self.clock.now()
            tokens, last = min(float(rate), tokens + (now - last) * rate), now
            while heap and heap[0][0] <= now and tokens >= 1 and self._poll_slots.acquire(blocking=False):
                _, job = heapq.heappop(heap)
                self._queued.discard(job)
                tokens -= 1
                self._polls.submit(self._poll, job)
            wait = 1.0 if not heap else heap[0][0] - now
            if tokens < 1:
                wait = max(wait, (1 - tokens) / rate)
            self.clock.sleep(min(max(wait, 0.01), 1.0))

    def _poll(self, name: str):
        try:
            job = self.state.jobs[name]
            if job.terminal or self._finish.is_set():
                return
            status, verdict, why = self.read(job.batch_id, self.expectation(job, job.batch_id))
            if verdict is None or verdict["refusal"] == "incomplete_stream":
                self.journal.append({"k": "poll_error", "job": name, "why": why or "incomplete_stream",
                                     "http": status})
            elif self._settle_verdict(name, verdict):
                return
            self._enqueue(name, None)
        except Exception as error:
            self.journal.append({"k": "poll_error", "job": name, "why": "driver:" + type(error).__name__,
                                 "http": None})
            self._enqueue(name, None)
        finally:
            self._poll_slots.release()

    def _observe(self, name: str, verdict: dict):
        record = None
        with self.journal.lock:
            job = self.state.jobs[name]
            if job.terminal:
                return
            new_order = verdict.get("order_id") if job.order_id is None else None
            if (verdict["status"], verdict["completed"], verdict["failed"]) != \
                    (job.status, job.completed, job.failed) or new_order is not None:
                payload = {"k": "observe", "job": name, "status": verdict["status"],
                           "completed": verdict["completed"], "failed": verdict["failed"]}
                if new_order is not None:
                    payload["order_id"] = new_order
                record = self.journal.append(payload, durable=False)
        if record is not None:
            self.journal.flush(record)

    def _refusal(self, name: str, verdict: dict):
        """Records a definite verifier refusal on a job whose batch is not
        known to be terminal, and stops new submissions immediately."""
        record = None
        with self.journal.lock:
            job = self.state.jobs[name]
            if job.refusal is None or (job.refusal_verdict is None and verdict["refusal"] == job.refusal):
                record = self.journal.append({"k": "verifier_refusal", "job": name, "verdict": verdict},
                                             durable=False)
            refusal = job.refusal or verdict["refusal"]
        if record is not None:
            self.journal.flush(record)
            self._say(f"{name} {verdict['status']} ok={verdict['items_ok']} failed={verdict['items_failed']}"
                      f" refusal={refusal}")
        self._stop("verifier:" + refusal)

    def _terminal(self, name: str, verdict: dict):
        with self.journal.lock:
            if self.state.jobs[name].terminal:
                return
            record = self.journal.append({"k": "terminal", "job": name, "verdict": verdict}, durable=False)
            job = self.state.jobs[name]
            refusal = job.refusal
        self.journal.flush(record)
        if verdict["refusal"] is not None or job.case is not None:
            self._say(f"{name} {verdict['status']} ok={verdict['items_ok']} failed={verdict['items_failed']}"
                      f" refusal={verdict['refusal']}")
        if refusal is not None:
            self._stop("verifier:" + refusal)

    def _settle_verdict(self, name: str, verdict: dict) -> bool:
        """Applies one definite (non-incomplete) verdict for a known job.
        Returns True if the job is now terminal."""
        if verdict["status"] in TERMINAL:
            self._terminal(name, verdict)
            return True
        if verdict["refusal"] is None:
            self._observe(name, verdict)
            return False
        self._refusal(name, verdict)
        return False

    def expectation(self, job: Job, batch_id: str) -> Expectation:
        profile_name, profile = self.m.profile(job.phase)
        shape = self.m.shape(job.phase)
        return Expectation(batch_id=batch_id, kind=job.kind, job=job.job, phase=job.phase, items=job.items,
                           order_id=job.order_id, run=self.m.run, seed=self.m.seed, version=self.m.version,
                           profile_name=profile_name, profile=profile, text_bytes=shape["text_bytes"],
                           max_tokens=shape["max_tokens"])

    def read(self, batch_id: str, expect: Expectation | None, resolve=None, via: str | None = None):
        """GETs one batch and verifies the answer: (http status, verdict or
        None, transport reason)."""
        target = self.m["target"]
        timeout = target["read_timeout_seconds"]
        try:
            response = self.target.call("GET", f"{CREATE_PATH}/{batch_id}", None, bearer(self.key),
                                        timeout=timeout, deadline=timeout * STREAM_DEADLINE_FACTOR, via=via)
        except CallError as error:
            return None, None, error.reason
        with response:
            if response.status != 200:
                return response.status, None, f"http_{response.status}"

            def reader(size: int) -> bytes:
                try:
                    return response.read(size)
                except CallError as error:
                    raise Refusal("incomplete_stream", error.reason) from None
            return 200, verify(reader, self.limits, expect, resolve), None

    # Ambiguous creates.
    #
    # The design settles an ambiguous create only from the run's own records:
    # the stub ledger's markers, the control plane's receipts and, with L2,
    # the synthetic namespace. This harness reads one more such record: a Pool
    # create answered 503 names the batch it may have made ("if it was
    # registered, the batch is ..."), and a GET of that id with the test key
    # reads only the test workspace's own batch (the gateway answers 404 for
    # another owner's). No customer record is read. A single empty read is not
    # taken as "not created", because a write the gateway could not confirm
    # may still land: two reads at least a poll interval apart must both find
    # nothing, and the control plane's receipts must not list the batch. The
    # design's follow-up list should name this source.

    def resolve_once(self):
        """Reconciles ambiguous creates from the run's own records only."""
        with self._resolve_lock:
            receipts = self._receipts()
            self._resolve_candidates(receipts)
            if receipts is not None:
                self._resolve_receipts(receipts)
            return receipts, self._resolve_markers()

    def _receipts(self):
        try:
            return self.control.receipts()
        except (CallError, AnswerError) as error:
            self.journal.append({"k": "poll_error", "job": None, "why": f"receipts:{error}", "http": None})
            return None

    def _resolve_candidates(self, receipts):
        listed = None if receipts is None else {entry["batch_id"] for entry in receipts["batches"]}
        for job in self.state.unresolved():
            if job.candidate is None or job.batch_id is not None or job.candidate in self.state.foreign:
                continue
            status, verdict, _ = self.read(job.candidate, self.expectation(job, job.candidate))
            if status == 200 and verdict is not None and verdict["refusal"] != "incomplete_stream":
                self._named(job, job.candidate, "gateway_read", verdict)
            elif status == 404 and job.absent_t is None:
                self.journal.append({"k": "absent", "job": job.job, "batch_id": job.candidate})
            elif status == 404 and listed is not None and job.candidate not in listed \
                    and self.clock.now() - job.absent_t >= self.m["polling"]["interval_seconds"]:
                self.journal.append({"k": "resolved", "job": job.job, "outcome": "not_created", "batch_id": None,
                                     "evidence": "gateway_not_found_twice_without_receipt"})
            # A transport failure or any other answer settles nothing.

    def _resolve_receipts(self, receipts):
        state = self.state
        candidates = {job.candidate: job for job in state.unresolved() if job.candidate and job.batch_id is None}
        for entry in receipts["batches"]:
            batch_id, kind = entry["batch_id"], entry["kind"]
            if batch_id in state.by_batch or batch_id in state.foreign:  # as of this entry, not of the pass
                continue
            job = candidates.get(batch_id)
            # The create's own answer named this batch, and no batch earlier in this pass was found to be
            # the create's: otherwise this one is a second batch for it, which the general path names.
            if job is not None and job.batch_id is None:
                status, verdict, _ = self.read(batch_id, self.expectation(job, batch_id))
                if status == 200 and verdict is not None and verdict["refusal"] != "incomplete_stream":
                    self._named(job, batch_id, "control_plane_receipt_and_answer", verdict)
                continue

            def expect(name: str, batch_id=batch_id, kind=kind):
                named = state.jobs.get(name)
                return self.expectation(named, batch_id) if named is not None and named.kind == kind else None
            status, verdict, _ = self.read(batch_id, None, expect)
            if status != 200 or verdict is None or verdict["refusal"] == "incomplete_stream":
                continue  # read again on a later pass
            named = state.jobs.get(verdict["job"]) if verdict["job"] else None
            if named is None:
                # "unattributed": it ended (completed or expired) with no result to name its job, as a
                # failed or cancelled batch, which streams none, ends too.
                if verdict["refusal"] not in (None, "unattributed"):
                    self._foreign(batch_id, verdict["job"], verdict["refusal"])
                elif verdict["status"] not in TERMINAL:
                    continue  # unfinished: its results will name its job
                elif any(other.kind == kind for other in state.unresolved()):
                    if batch_id not in state.unattributed:  # ended with no result to name a job
                        self.journal.append({"k": "unattributed", "batch_id": batch_id, "kind": kind,
                                             "status": verdict["status"]})
                else:
                    self._foreign(batch_id, None, "no_ambiguous_create_of_its_kind")
            elif verdict["refusal"] == "batch_id":
                self._foreign(batch_id, None, "batch_id")
            elif named.batch_id is not None:
                self._foreign(batch_id, named.job, "second_batch_for_one_job")
            elif named.unresolved:
                self._created(named, batch_id, "control_plane_receipt", verdict)
            elif named.outcome is not None:  # a create this process has in flight settles itself
                anomaly = named.outcome if named.outcome != "ambiguous" else named.resolution
                self._created(named, batch_id, "control_plane_receipt", verdict, anomaly=anomaly)

    def _named(self, job: Job, batch_id: str, evidence: str, verdict: dict):
        """The batch a create's own answer named is that create's, refused
        results and all, unless its results name another job or another
        batch: then it is foreign, and the create stays unresolved."""
        if verdict["refusal"] in ("unknown_item", "batch_id"):
            self._foreign(batch_id, None, verdict["refusal"])
        else:
            self._created(job, batch_id, evidence, verdict)

    def _created(self, job: Job, batch_id: str, evidence: str, verdict: dict, anomaly: str | None = None):
        refusal = verdict["refusal"]
        if refusal == "incomplete_stream":
            refusal = None
        record = {"k": "resolved", "job": job.job, "outcome": "created", "batch_id": batch_id,
                  "order_id": None if refusal is not None else verdict.get("order_id"), "evidence": evidence}
        if anomaly is not None:
            record["anomaly"] = anomaly  # the journal said refused, missed or not created
        if refusal is not None:
            record["refusal"] = refusal
        self.journal.append(record)
        if anomaly is not None:
            self._stop("anomalous_create")
        self._settle_read(job.job, verdict)

    def _foreign(self, batch_id: str, job: str | None, why: str | None):
        self.journal.append({"k": "foreign", "batch_id": batch_id, "job": job, "refusal": why})
        self._stop("foreign_batch")

    def _settle_read(self, name: str, verdict: dict):
        if not self._settle_verdict(name, verdict):
            self._enqueue(name, 0.0)

    def _resolve_markers(self):
        try:
            self.sync_ledger()
        except (CallError, AnswerError, OSError, ValueError) as error:
            self.journal.append({"k": "poll_error", "job": None, "why": f"ledger:{type(error).__name__}",
                                 "http": None})
            return False
        for job in self.state.unresolved():
            if job.resolution is None and job.job in self._ledger_jobs:
                self.journal.append({"k": "resolved", "job": job.job, "outcome": "created_unidentified",
                                     "batch_id": None, "evidence": "stub_ledger"})
        return True

    def unsettled(self) -> list[str]:
        """What keeps the accounting from being settled, one line each."""
        state = self.state
        lines = [f"{job.job} unresolved ({job.resolution or 'no evidence'})" for job in state.unresolved()]
        lines += [f"{job.job} in flight" for job in state.jobs.values() if job.outcome is None]
        lines += [f"{batch_id} unattributed ({record['status']})" for batch_id, record in state.unattributed.items()]
        lines += [f"{batch_id} foreign" for batch_id in state.foreign]
        lines += [f"{name} made a job its journal said was {state.jobs[name].anomaly}" for name in state.anomalies]
        return lines

    def resolve(self) -> int:
        """Exits 0 only when nothing is in flight, unresolved, unattributed,
        foreign or anomalous."""
        self.open()
        try:
            self.resolve_once()
            lines = self.unsettled()
            for line in lines:
                self._say(line)
            return 0 if not lines else 4
        finally:
            self._close("resolve")

    # The stub ledger copy.

    def sync_ledger(self):
        """Appends the stub ledger's new lines to the local copy. Several
        processes may sync one copy (a drain, an operator's admin
        sync-ledger): each holds an exclusive lock on the copy while it
        syncs and starts from the copy's own length, never from one it
        remembers, so the copy stays a byte copy of the stub's ledger."""
        path = self.paths["ledger"]
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            offset = _whole_lines(descriptor)
            while True:
                data, after, size = self.admin.ledger_page(offset, LEDGER_PAGE)
                for line in data.splitlines():
                    record = strict_loads(line)
                    if type(record) is not dict or "k" not in record or "seq" not in record:
                        raise ValueError("ledger line is not a record")
                view = memoryview(data)
                while view:
                    view = view[os.write(descriptor, view):]
                os.fsync(descriptor)
                offset = after
                if not data or after >= size:
                    break
        finally:
            os.close(descriptor)  # and with it the lock
        self._note_copy()

    def _note_copy(self):
        """Notes the copy's arrivals that this process has not read yet."""
        with open(self.paths["ledger"], "rb") as source:
            source.seek(self._ledger_noted)
            for line in source:
                if not line.endswith(b"\n"):
                    break
                record = strict_loads(line)
                if type(record) is not dict or "k" not in record or "seq" not in record:
                    raise ValueError("ledger line is not a record")
                if record["k"] == "arrive":
                    marker = record.get("marker")
                    if type(marker) is not dict or type(marker.get("job")) is not str or type(marker.get("item")) is not int:
                        raise ValueError("invalid arrival")
                    self._ledger_jobs.setdefault(marker["job"], set()).add(marker["item"])
                self._ledger_noted += len(line)

    # Draining.

    def _drain(self) -> str:
        interval = self.m["polling"]["interval_seconds"]
        last_resolve = None
        while True:
            with self.journal.lock:
                outstanding = self.state.outstanding_jobs > 0
                in_flight = self.state.count(None) > 0
                unresolved = outstanding and bool(self.state.unresolved())
            if not outstanding:
                return "drained"
            if self.clock.now() >= self.m["run"]["work_deadline"] \
                    or read_stop(self.paths["stop"]) == "controller:work_deadline":
                self._say("the work deadline passed with work outstanding")
                return "work_deadline"
            now = self.clock.now()
            if unresolved and not in_flight and (last_resolve is None or now - last_resolve >= interval):
                self.resolve_once()
                last_resolve = now
            self.clock.sleep(1.0)

    # Forced cases.

    def case(self, case: str, kinds: list[str], arm: dict | None = None) -> int:
        """Makes one forced-case job per kind. arm (name, pass_first,
        max_hold, max_held) first arms a stub barrier for the one job about
        to be made, so its name need not be guessed."""
        if case not in CASES or not kinds or any(kind not in KINDS for kind in kinds):
            raise Refused("unknown case or kind")
        if arm is not None and len(kinds) != 1:
            raise Refused("a barrier is armed for one job: give one kind")
        state = self.open()
        try:
            self.preflight()
            if state.epoch is None:
                raise Refused("the run has not started: case jobs run inside it")
            limits, polling = self.m["limits"], self.m["polling"]
            self._create_slots = threading.BoundedSemaphore(limits["max_inflight_calls"]
                                                            - polling["max_inflight_polls"])
            for kind in kinds:
                number = state.cases + 1
                if number > MAX_CASE_JOBS:
                    raise Refused("no case job numbers are left")
                job, items = f"c{number}", self.m["cases"][case]["items"][kind]
                reason = self.limit_reason(items)
                if reason is not None:
                    raise Refused(f"a limit refuses the case job: {reason}")
                body = self.m.body(case, kind, job, items)
                if len(body) > self.m.body_limit():
                    raise Refused(f"{job}: the create body exceeds the gateway's limit")
                self._room_for(body)  # before a barrier is armed for a job that may not be made
                if arm is not None:
                    try:
                        self.admin.arm(arm["name"], job, arm["pass_first"], arm["max_hold"], arm["max_held"])
                    except (CallError, AnswerError) as error:
                        raise Refused(f"the barrier for {job} was not armed ({error})") from None
                    self._say(f"armed {arm['name']} for {job}")
                self._dispatch_now(job, kind, case, items, body)
                entry = state.jobs[job]
                self._say(f"{job} {case} {kind} {entry.outcome} {entry.batch_id or ''}".rstrip())
                if state.stop is not None:
                    return 3
            return 0
        finally:
            self._close("case")

    def _room_for(self, body: bytes):
        limits = self.m["limits"]
        jobs, _, size = self.state.outstanding()
        if jobs + 1 > limits["max_outstanding_jobs"] or size + len(body) > limits["max_outstanding_bytes"]:
            raise Refused("an outstanding bound refuses the case job")

    def _dispatch_now(self, job, kind, case, items, body):
        with self.journal.lock:
            self._room_for(body)
            self._create_slots.acquire()
            self.journal.append({"k": "intent", "job": job, "kind": kind, "phase": case, "case": case,
                                 "items": items, "bytes": len(body), "due": self.clock.now(), "late": 0.0,
                                 "sha256": hashlib.sha256(body).hexdigest()})
        self._create(job, kind, body)  # an accepted case job is polled by a later drain

    def fetch(self, name: str, via: str | None) -> int:
        """Reads a finished job's results again, optionally through one chosen
        address, and compares them with the first read."""
        state = self.open()
        try:
            if via is not None and self.m["run"]["qualifying"]:
                raise Refused(QUALIFYING)
            job = state.jobs.get(name)
            if job is None or job.batch_id is None or not job.terminal:
                raise Refused("fetch needs a finished job with a known batch")
            status, verdict, why = self.read(job.batch_id, self.expectation(job, job.batch_id), via=via)
            first = (job.verdict or {}).get("result_sha256")
            same = job.refusal is None and verdict is not None and verdict["refusal"] is None \
                and verdict["result_sha256"] == first and first is not None
            self.journal.append({"k": "fetch", "job": name, "via": via, "attested": False, "http": status,
                                 "why": why, "verdict": verdict, "same_as_first": same})
            self._say(f"{name} fetched via {via or 'the public name'}: same_as_first={same}")
            return 0 if same else 5
        finally:
            self._close("fetch")

    # Cleanup.

    def _cancellable_pool_orders(self, attempted: set[str]) -> list[Job]:
        return [job for job in list(self.state.jobs.values())
                if job.kind == "pool" and job.order_id and not job.terminal
                and job.order_id not in self.state.cancelled_orders
                and job.order_id not in attempted]

    def _cancel_pool_orders(self, jobs: list[Job], cancelled: list, attempted: set[str], errors: dict) -> list[Job]:
        """Cancels each eligible live Pool order once; returns jobs whose
        cancellation succeeded."""
        succeeded = []
        for job in jobs:
            order_id = job.order_id
            if not order_id or order_id in self.state.cancelled_orders or order_id in attempted:
                continue
            attempted.add(order_id)
            try:
                answer = self.control.cancel_order(order_id)
                result = answer["status"]
            except (CallError, AnswerError, OSError, CredentialError) as error:
                result = f"failed:{type(error).__name__}"
                errors["cancel_order"] = result
            else:
                succeeded.append(job)
            self.journal.append({"k": "cancel_order", "job": job.job, "order_id": order_id, "result": result})
            cancelled.append({"job": job.job, "order_id": order_id, "result": result})
        return succeeded

    def _recheck_job(self, job: Job):
        if job.terminal or job.batch_id is None or self.key is None:
            return
        status, verdict, why = self.read(job.batch_id, self.expectation(job, job.batch_id))
        if verdict is None or verdict["refusal"] == "incomplete_stream":
            self.journal.append({"k": "poll_error", "job": job.job, "why": why or "incomplete_stream",
                                 "http": status})
            return
        self._settle_verdict(job.job, verdict)

    def _recheck_cancelled_live_orders(self, rechecked: set[str], errors: dict):
        """Rechecks live Pool jobs whose order cancellation already succeeded
        (from the initial pass, rediscovery, or an earlier cleanup) without
        issuing another cancellation."""
        if self.key is None:
            return
        for job in list(self.state.jobs.values()):
            if job.kind == "pool" and job.batch_id is not None and not job.terminal \
                    and job.order_id in self.state.cancelled_orders and job.job not in rechecked:
                rechecked.add(job.job)
                try:
                    self._recheck_job(job)
                except (CallError, AnswerError, OSError, CredentialError, ValueError) as error:
                    errors["recheck"] = type(error).__name__

    def _reconcile_cleanup(self, earlier: set, errors: dict):
        try:
            audit, copied = self.resolve_once()
        except (CallError, AnswerError, OSError, CredentialError, ValueError) as error:
            errors["reconcile"] = type(error).__name__
            return
        if not copied or audit is None:
            errors["reconcile"] = "unavailable"
        else:
            errors.pop("reconcile", None)
        if audit is not None:
            earlier.update((entry["batch_id"], entry["kind"]) for entry in audit["batches"])

    def cleanup(self) -> int:
        """The recorded cleanup phase: stop creates, drain until the work
        deadline, close dispatch, cancel open Pool orders through the
        control plane, reconcile, and write what remains for the owner."""
        state = self._open_journal()
        why = "error"
        errors = {}
        try:
            self.journal.append({"k": "cleanup", "phase": "start"})
            try:
                write_stop(self.paths["stop"], "cleanup", "cleanup", self.clock.now())
            except OSError as error:
                errors["stop_file"] = type(error).__name__
            # A failed drain must still leave both stop attempts, cancellation
            # and the final audit available under the exclusive journal lock.
            self.key = None
            try:
                self.key = read_secret(self.m["target"]["key_file"])
                self._run(schedule=False, resume=None)
            except (CallError, AnswerError, OSError, CredentialError, ValueError) as error:
                errors["drain"] = type(error).__name__
            try:
                self.admin.halt("cleanup")
                stub = "expired"
            except (CallError, AnswerError, OSError, CredentialError) as error:
                stub = f"expire failed: {type(error).__name__}"
            confirmed = False
            try:
                self.control.stop("cleanup")
                confirmed = stub == "expired"
            except (CallError, AnswerError, OSError, CredentialError) as error:
                errors["stop"] = type(error).__name__
            cancelled = []
            attempted: set[str] = set()
            rechecked_cancelled: set[str] = set()
            rechecked_missing_order: set[str] = set()
            self._cancel_pool_orders(self._cancellable_pool_orders(attempted), cancelled, attempted, errors)
            self._recheck_cancelled_live_orders(rechecked_cancelled, errors)
            earlier = set()
            if self.key is not None:
                for _ in range(MAX_CLEANUP_CANCEL_PASSES):
                    self._reconcile_cleanup(earlier, errors)
                    self._recheck_cancelled_live_orders(rechecked_cancelled, errors)
                    for job in list(state.jobs.values()):
                        if job.kind == "pool" and job.batch_id is not None and not job.terminal \
                                and job.order_id is None and job.job not in rechecked_missing_order:
                            rechecked_missing_order.add(job.job)
                            try:
                                self._recheck_job(job)
                            except (CallError, AnswerError, OSError, CredentialError, ValueError) as error:
                                errors["recheck"] = type(error).__name__
                    discovered = self._cancellable_pool_orders(attempted)
                    if not discovered:
                        break
                    succeeded = self._cancel_pool_orders(discovered, cancelled, attempted, errors)
                    if not succeeded:
                        break
                    self._recheck_cancelled_live_orders(rechecked_cancelled, errors)
                else:
                    self._reconcile_cleanup(earlier, errors)
                    self._recheck_cancelled_live_orders(rechecked_cancelled, errors)
                    if self._cancellable_pool_orders(attempted):
                        errors["cancel_order"] = "pass_limit"
            try:
                receipts = self.control.receipts()
            except (CallError, AnswerError, OSError, CredentialError) as error:
                receipts = {"error": type(error).__name__}
            record = self._cleanup_record(cancelled, receipts, stub, confirmed, errors, earlier)
            _write_json(self.paths["cleanup"], record)
            self.journal.append({"k": "cleanup", "phase": "end", "complete": record["complete"]})
            why = "cleanup"
            self._say(f"cleanup complete={record['complete']} retained_jobs={len(record['retained_jobs'])}")
            return 0 if record["complete"] else 4
        finally:
            self._close(why)

    def _cleanup_record(self, cancelled: list, receipts: dict, stub: str, confirmed: bool, errors: dict,
                        earlier: set) -> dict:
        state = self.state
        retained = [{"job": job.job, "kind": job.kind, "batch_id": job.batch_id, "status": job.status,
                     "terminal": job.terminal, "accepted_at": job.outcome_t, "request_bytes": job.bytes}
                    for job in state.jobs.values() if job.batch_id is not None]
        unresolved = [{"job": job.job, "kind": job.kind, "resolution": job.resolution, "why": job.why}
                      for job in state.unresolved()]
        unfinished = [job.job for job in state.jobs.values() if job.batch_id is not None and not job.terminal]
        counters = {name: receipts.get(name) for name in ("charges_microdollars", "holds_microdollars",
                                                          "payouts_microdollars", "open_orders", "open_grants",
                                                          "real_provider_routes")}
        foreign = list(state.foreign)
        unattributed = [{"batch_id": batch_id, "kind": record["kind"], "status": record["status"]}
                        for batch_id, record in state.unattributed.items()]
        anomalies = [{"job": name, "journal_said": state.jobs[name].anomaly, "batch_id": state.jobs[name].batch_id}
                     for name in state.anomalies]
        # Reconciliation may have seen an earlier receipt. Keep every
        # difference in the final audit outstanding until it is explained.
        local = Counter((job["batch_id"], job["kind"]) for job in retained)
        seen = {(entry["batch_id"], entry["kind"]) for entry in receipts.get("batches", [])}
        differences = [{"batch_id": batch_id, "kind": kind, "local_jobs": local[batch_id, kind],
                        "in_receipt": (batch_id, kind) in seen}
                       for batch_id, kind in sorted(local.keys() | seen | earlier)
                       if local[batch_id, kind] != 1 or (batch_id, kind) not in seen]
        stopped = confirmed and receipts.get("stopped") is True
        complete = stopped and not unresolved and not unfinished and not foreign and not unattributed and not anomalies \
            and not errors and not differences and "error" not in receipts \
            and all(value == 0 for value in counters.values()) and stub == "expired"
        return {"version": VERSION, "manifest_sha256": self.m.sha256, "run": self.m.run,
                "generated_at": self.clock.now(), "complete": complete,
                "retained_jobs": retained, "retention": "the shared bucket's lifecycle removes these jobs' objects;"
                                                        " no janitor runs without the synthetic namespace (L2)",
                "unfinished_jobs": unfinished, "unresolved_creates": unresolved, "cancelled_orders": cancelled,
                "foreign_batches": foreign, "unattributed_batches": unattributed, "anomalies": anomalies,
                "control_plane": counters if "error" not in receipts else receipts, "stub": stub,
                "stop_confirmed": stopped, "receipt_differences": differences, "cleanup_errors": errors,
                "owner_actions": ["revoke the run's test key and disable the synthetic route (control plane)",
                                  "stop and delete the stub service and its credential",
                                  "remove the helper's object grants", "remove the driver's compute",
                                  "end the hold on other releases once the closing samples are in"]}

    # The report.

    def report(self) -> dict:
        """The accounting and the minute series, from the journal and the stub
        ledger copy. Reads only: it may run beside a driver."""
        records, _, _ = read_records(self.paths["journal"])
        for record in records:
            if record["k"] == "open" and record["manifest_sha256"] != self.m.sha256:
                raise Refused("the journal belongs to another manifest")
        state = fold(records)
        ledger, _, _ = read_records(self.paths["ledger"])
        report = build_report(self.m, state, records, _once_each(ledger), self.clock.now())
        _write_json(self.paths["report"], report)
        return report


def _accepted(kind: str, raw: bytes):
    """The batch id, Pool order id and status of a 2xx create answer, or None
    if the answer does not name a batch of the right kind."""
    try:
        document = strict_loads(raw)
    except ValueError:
        return None
    if type(document) is not dict:
        return None
    batch_id = document.get("id")
    if type(batch_id) is not str or not _BATCH_ID[kind].fullmatch(batch_id):
        return None
    order_id = None
    pool = document.get("pool")
    if kind == "pool" and type(pool) is dict and type(pool.get("order_id")) is str \
            and 0 < len(pool["order_id"]) <= 128:
        order_id = pool["order_id"]
    status = document.get("status")
    return batch_id, order_id, status if type(status) is str and len(status) <= 32 else None


def _error_code(raw: bytes) -> str | None:
    try:
        code = strict_loads(raw)["error"]["code"]
    except (ValueError, KeyError, TypeError):
        return None
    return code if type(code) is str and len(code) <= 64 else None


def _whole_lines(descriptor: int) -> int:
    """Cuts a last line that a crash left without its newline; returns the
    length of the whole lines."""
    size = os.fstat(descriptor).st_size
    if size == 0 or os.pread(descriptor, 1, size - 1) == b"\n":
        return size
    start = max(0, size - (1 << 20))
    tail = os.pread(descriptor, size - start, start)
    cut = tail.rfind(b"\n")
    if cut < 0 and start > 0:
        raise ValueError("the ledger copy has a line longer than 1 MiB")
    length = start + cut + 1
    os.ftruncate(descriptor, length)
    return length


def _once_each(ledger: list[dict]) -> list[dict]:
    """The ledger copy's records, each sequence number once. A copy that was
    synced by two processes before they shared a lock may repeat lines."""
    seen: set[int] = set()
    unique = []
    for record in ledger:
        if record["seq"] not in seen:
            seen.add(record["seq"])
            unique.append(record)
    return unique


def _write_json(path: str, document: dict):
    temporary = f"{path}.tmp{os.getpid()}"
    with open(temporary, "w") as target:
        json.dump(document, target, indent=1, sort_keys=True)
        target.write("\n")
        target.flush()
        os.fsync(target.fileno())
    os.replace(temporary, path)


def _percentiles(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    ordered = sorted(values)

    def at(fraction: float) -> float:
        return round(ordered[min(len(ordered) - 1, int(fraction * len(ordered)))] * 1000, 1)
    return {"n": len(ordered), "p50": at(0.50), "p95": at(0.95), "p99": at(0.99)}


def build_report(m: Manifest, state, records: list[dict], ledger: list[dict], now: float) -> dict:
    epoch = state.epoch
    stop_t = state.stop["t"] if state.stop else None
    kinds: dict = {}
    for kind in KINDS:
        jobs = [job for job in state.jobs.values() if job.kind == kind and job.case is None]
        slots = [slot for slot in m.slots if slot.kind == kind]
        kinds[kind] = _tally(jobs, slots, state, epoch)
    kinds["native"] = dict(NATIVE)
    cases = {}
    for case in CASES:
        jobs = [job for job in state.jobs.values() if job.case == case]
        if jobs:
            cases[case] = _tally(jobs, [], state, epoch)
    unresolved = state.unresolved()
    unfinished = [job.job for job in state.jobs.values() if job.outstanding and not job.unresolved]
    refused = [job.job for job in state.jobs.values() if job.refusal is not None]
    why = []
    if unresolved:
        why.append(f"{len(unresolved)} ambiguous creates unresolved")
    if unfinished:
        why.append(f"{len(unfinished)} jobs not finished")
    if refused:
        why.append(f"{len(refused)} result streams refused")
    if state.foreign:
        why.append(f"{len(state.foreign)} batches no journal entry made")
    if state.unattributed:
        why.append(f"{len(state.unattributed)} batches ended with no result to name their create")
    if state.anomalies:
        why.append(f"{len(state.anomalies)} jobs made by creates the journal said were refused, missed or not made")
    return {
        "version": VERSION, "manifest_sha256": m.sha256, "run": m.run, "generated_at": now,
        "epoch": epoch, "stop": state.stop, "schedule_ended": state.schedule_end, "phases": m.phase_minutes(),
        "accounting": {"complete": not why, "why_incomplete": why, "kinds": kinds, "cases": cases,
                       "foreign_batches": state.foreign, "unattributed_batches": sorted(state.unattributed),
                       "anomalies": state.anomalies},
        "minutes": _minutes(m, state, records, ledger, epoch, stop_t),
        "minutes_method": "scheduled, accepted, missed, refused, ambiguous and late columns are placed by the"
                          " schedule; completed and failed by the driver's clock; first_arrivals, attempts and"
                          " unique_successes by the stub's clock against the driver's epoch, so their minute"
                          " boundaries carry the offset between the two hosts' clocks, which this report does not"
                          f" measure. A create is late when journaled {LATE_MS} ms or more after its time.",
        "latency": _latency(state, records, ledger),
        "poll_errors": _poll_errors(records),
        "case_bindings": _bindings(state, ledger),
        "stub": _stub_summary(ledger),
    }


def _tally(jobs: list[Job], slots: list, state, epoch) -> dict:
    def total(selected):
        return {"jobs": len(selected), "items": sum(job.items for job in selected)}
    ambiguous = [job for job in jobs if job.outcome == "ambiguous"]
    terminal: dict[str, int] = {}
    for job in jobs:
        if job.terminal:
            key = "refused_by_verifier" if job.refusal is not None else job.status
            terminal[key] = terminal.get(key, 0) + 1
    recorded = {job.job for job in jobs}
    unsubmitted = [slot for slot in slots if slot.job not in recorded]
    return {
        "scheduled": {"jobs": len(slots), "items": sum(slot.items for slot in slots)},
        "sent": total([job for job in jobs if job.intent_t is not None]),
        "accepted": total([job for job in jobs if job.outcome == "accepted"]),
        "refused": total([job for job in jobs if job.outcome == "refused"]),
        "missed": total([job for job in jobs if job.outcome == "missed"]),
        "in_flight": total([job for job in jobs if job.outcome is None]),
        "unsubmitted": {"jobs": len(unsubmitted), "items": sum(slot.items for slot in unsubmitted)},
        "ambiguous": {**total(ambiguous),
                      **{name: total([job for job in ambiguous if job.resolution == value])
                         for name, value in (("created", "created"), ("not_created", "not_created"),
                                             ("created_unidentified", "created_unidentified"),
                                             ("unresolved", None))}},
        "terminal_jobs": terminal,
        "items_completed": sum(job.completed for job in jobs if job.terminal),
        "items_failed": sum(job.failed for job in jobs if job.terminal),
        "items_missing": sum((job.verdict or {}).get("items_missing") or 0 for job in jobs if job.terminal),
        "outstanding_jobs": sum(1 for job in jobs if job.outstanding),
    }


def _minutes(m: Manifest, state, records, ledger, epoch, stop_t) -> list[dict]:
    if epoch is None:
        return []
    fields = ("scheduled", "accepted", "missed", "refused", "ambiguous", "late_creates", "late_max_ms",
              "first_arrivals", "attempts", "unique_successes", "completed", "failed")
    series: dict[int, dict] = {}

    def add(minute: int, kind: str, name: str, amount: int, most: bool = False):
        if minute < 0 or kind not in KINDS:
            return
        row = series.setdefault(minute, {k: {f: 0 for f in fields} for k in KINDS})
        row[kind][name] = max(row[kind][name], amount) if most else row[kind][name] + amount
    for slot in m.slots:
        if stop_t is None or epoch + slot.offset < stop_t:
            add(slot.minute, slot.kind, "scheduled", slot.items)
    slot_minutes = {slot.job: slot.minute for slot in m.slots}
    for job in state.jobs.values():
        minute = slot_minutes.get(job.job)
        if minute is None:
            continue
        if job.outcome == "accepted" or job.resolution == "created":
            add(minute, job.kind, "accepted", job.items)
        elif job.outcome in ("missed", "refused", "ambiguous"):
            add(minute, job.kind, job.outcome, job.items)
    for record in records:
        minute = slot_minutes.get(record.get("job")) if record["k"] == "intent" else None
        if minute is not None:
            late = int(record["late"] * 1000)
            add(minute, record["kind"], "late_max_ms", late, most=True)
            add(minute, record["kind"], "late_creates", int(late >= LATE_MS))
    progress: dict[str, tuple[int, int]] = {}
    for record in records:
        if record["k"] in ("observe", "terminal") and record.get("job") in state.jobs:
            job = state.jobs[record["job"]]
            if job.case is not None:
                continue
            if record["k"] == "observe":
                done = (record["completed"] or 0, record["failed"] or 0)
            else:
                done = (record["verdict"]["completed"] or 0, record["verdict"]["failed"] or 0)
            before = progress.get(job.job, (0, 0))
            minute = int((record["t"] - epoch) // 60)
            add(minute, job.kind, "completed", max(0, done[0] - before[0]))
            add(minute, job.kind, "failed", max(0, done[1] - before[1]))
            progress[job.job] = (max(done[0], before[0]), max(done[1], before[1]))
    arrivals = {}
    answered: set[str] = set()
    for record in ledger:
        if record["k"] == "arrive" and record["marker"]["job"].startswith("s"):
            arrivals[record["seq"]] = record
            minute = int((record["t"] - epoch) // 60)
            kind = record["marker"]["kind"]
            add(minute, kind, "attempts", 1)
            if record["attempt"] == 1:
                add(minute, kind, "first_arrivals", 1)
        elif record["k"] == "end" and record["arrive"] in arrivals and record["status"] == 200 \
                and record["outcome"] == "answered":
            arrival = arrivals[record["arrive"]]
            key = f"{arrival['marker']['job']}:{arrival['marker']['item']}"
            if key not in answered:
                answered.add(key)
                add(int((record["t"] - epoch) // 60), arrival["marker"]["kind"], "unique_successes", 1)
    return [{"minute": minute, **series[minute]} for minute in sorted(series)]


def _latency(state, records, ledger) -> dict:
    creates = [record["took"] for record in records
               if record["k"] in ("accepted", "refused", "ambiguous") and type(record.get("took")) is float]
    jobs = [job.terminal_t - job.intent_t for job in state.jobs.values()
            if job.terminal and job.intent_t is not None and job.verdict and job.refusal is None]
    arrivals = {record["seq"]: record for record in ledger if record["k"] == "arrive"}
    provider = [record["t"] - arrivals[record["arrive"]]["t"] for record in ledger
                if record["k"] == "end" and record["arrive"] in arrivals and record["status"] == 200]
    first: dict[str, float] = {}
    answered: dict[str, float] = {}
    for record in ledger:
        if record["k"] == "arrive":
            first.setdefault(f"{record['marker']['job']}:{record['marker']['item']}", record["t"])
        elif record["k"] == "end" and record["arrive"] in arrivals and record["outcome"] == "answered":
            marker = arrivals[record["arrive"]]["marker"]
            answered.setdefault(f"{marker['job']}:{marker['item']}", record["t"])
    items = [answered[key] - first[key] for key in answered]
    late = [record["late"] for record in records if record["k"] == "intent" and record.get("case") is None]
    return {
        "create_ms": _percentiles(creates), "provider_response_ms": _percentiles(provider),
        "item_answer_ms": _percentiles(items), "job_completion_ms": _percentiles(jobs),
        "dispatch_late_ms": _percentiles(late),
        "method": "create: send to answer on the driver's monotonic clock, every answered or failed create;"
                  " provider response: stub arrival to end on the stub's clock, every answered attempt; item"
                  " answer: an item's first arrival to its first full answer on the stub's clock, retries"
                  " included, which is not durable completion; job completion: intent to the poll that saw the"
                  " end on the driver's clock, so late by up to one poll interval, which bounds durable item"
                  " completion too; dispatch late: how long after its scheduled time each scheduled create was"
                  " journaled, on the driver's clock. Each figure uses one clock.",
    }


def _poll_errors(records) -> dict:
    """Failed reads by reason: transport errors, HTTP statuses, incomplete
    result streams, and failed reads of receipts or the stub ledger."""
    counts: dict[str, int] = {}
    for record in records:
        if record["k"] == "poll_error":
            reason = str(record["why"]).split(":", 1)[0] if record.get("job") is None else str(record["why"])
            counts[reason] = counts.get(reason, 0) + 1
    return counts


def _bindings(state, ledger) -> dict:
    """For each case job, the client addresses its held requests came from:
    the stop case binds to one VM only if there is exactly one."""
    arrivals = {record["seq"]: record for record in ledger if record["k"] == "arrive"}
    held: dict[str, dict] = {}
    for record in ledger:
        if record["k"] == "hold" and record["arrive"] in arrivals:
            arrival = arrivals[record["arrive"]]
            job = arrival["marker"]["job"]
            if job in state.jobs and state.jobs[job].case is not None:
                entry = held.setdefault(job, {"case": state.jobs[job].case, "held": 0, "clients": set()})
                entry["held"] += 1
                entry["clients"].add(arrival["client"])
    return {job: {"case": entry["case"], "held": entry["held"], "clients": sorted(entry["clients"]),
                  "bound_to_one_address": len(entry["clients"]) == 1} for job, entry in held.items()}


def _stub_summary(ledger) -> dict:
    summary = {"requests": 0, "retries": 0, "refusals": {}, "cancelled": 0, "outcomes": {}}
    for record in ledger:
        if record["k"] == "arrive":
            summary["requests"] += 1
            summary["retries"] += record["attempt"] > 1
        elif record["k"] == "refuse":
            summary["refusals"][record["reason"]] = summary["refusals"].get(record["reason"], 0) + 1
        elif record["k"] == "end":
            summary["cancelled"] += bool(record["cancelled"])
            summary["outcomes"][record["outcome"]] = summary["outcomes"].get(record["outcome"], 0) + 1
    return summary
