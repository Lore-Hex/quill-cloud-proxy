"""Loopback stand-ins for the services around the harness, for its tests
only: a gateway that runs each item through the real stub as the image's
provider adapter would, a control plane with the run operations, and an
object store with generations. Nothing here contacts anything beyond
127.0.0.1, and every credential is random and written at test time.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import fcntl
import hashlib
import http.client
import json
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from batchload import fixtures
from batchload.driver import Driver, ScaledClock
from batchload.journal import read_records
from batchload.manifest import Manifest
from batchload.stub import PROVIDER_PATH, Stub

SEED = 20261211
FACTOR = 60.0
GUARD = 120
CREATE_TIMEOUT = GUARD + 1  # no other call's
WEEK = 7 * 24 * 3600
MAX_BARRIER_SECONDS = 86400
PORT_LOW = 20000
PORT_HIGH = 31999
_HELD_CREATE_TIMEOUT = 0.01
_PORT_LOCK = threading.Lock()
_PORT_FILE: int | None = None
_HELD_PORTS: set[int] = set()
_NEXT_PORT = PORT_LOW + secrets.randbelow(PORT_HIGH - PORT_LOW + 1)


def free_port() -> int:
    """A loopback port for a server that starts later, the caller's until
    release_port. It is below the range a system gives out by itself, and a
    lock on one byte of a file keeps other processes of this suite off it."""
    global _NEXT_PORT, _PORT_FILE
    with _PORT_LOCK:
        if _PORT_FILE is None:
            path = os.path.join(tempfile.gettempdir(), f"trload-ports-{os.getuid()}.lock")
            _PORT_FILE = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        for _ in range(PORT_HIGH - PORT_LOW + 1):
            port = _NEXT_PORT
            _NEXT_PORT = PORT_LOW if port == PORT_HIGH else port + 1
            if port in _HELD_PORTS:
                continue
            try:
                fcntl.lockf(_PORT_FILE, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, port)
            except OSError:
                continue
            try:
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", port))
            except OSError:
                fcntl.lockf(_PORT_FILE, fcntl.LOCK_UN, 1, port)
                continue
            _HELD_PORTS.add(port)
            return port
    raise RuntimeError(f"no free port in {PORT_LOW}..{PORT_HIGH}")


def release_port(port: int):
    with _PORT_LOCK:
        _HELD_PORTS.remove(port)
        fcntl.lockf(_PORT_FILE, fcntl.LOCK_UN, 1, port)


class FixedClock:
    """A clock that stands still unless the caller moves it or sleeps on it."""

    def __init__(self, moment: float):
        self.moment = float(moment)

    def now(self) -> float:
        return self.moment

    def sleep(self, seconds: float):
        self.moment += max(0.0, seconds)


class TestClock(ScaledClock):
    """A scaled clock that jumps forward to a moment once a condition holds.
    It never goes back, whatever happens to the machine's own date."""

    def __init__(self, factor: float, origin: float, started: float | None = None):
        super().__init__(factor, origin)
        self.started = time.monotonic() if started is None else started
        self._lock = threading.Lock()
        self._local = threading.local()
        self._offset = 0.0
        self._triggers: list[tuple[object, float]] = []

    def _scaled(self) -> float:
        return self.origin + (time.monotonic() - self.started) * self.factor

    def pass_when(self, condition, moment: float):
        with self._lock:
            self._triggers.append((condition, float(moment)))

    def _advance(self) -> bool:
        if getattr(self._local, "checking", False):
            return False
        with self._lock:
            if not self._triggers:
                return False
            current = self._scaled() + self._offset
            pending = [entry for entry in self._triggers if entry[1] > current]
            if len(pending) != len(self._triggers):
                self._triggers = list(pending)
        jumped = False
        self._local.checking = True
        try:
            for entry in pending:
                condition, moment = entry
                if condition():
                    with self._lock:
                        base = self._scaled()
                        if moment > base + self._offset:
                            self._offset = moment - base
                            jumped = True
                        if entry in self._triggers:
                            self._triggers.remove(entry)
        finally:
            self._local.checking = False
        return jumped

    def now(self) -> float:
        self._advance()
        with self._lock:
            return self._scaled() + self._offset

    def sleep(self, seconds: float):
        if self._advance():
            return
        super().sleep(seconds)


def wait_for(predicate, seconds: float = GUARD, interval: float = 0.01):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    if predicate():
        return
    raise AssertionError("condition not met in time")


class Caller(threading.Thread):
    """Runs one call in the background. join raises what the call raised."""

    def __init__(self, call):
        super().__init__(daemon=True)
        self.call, self.value, self.error = call, None, None

    def run(self):
        try:
            self.value = self.call()
        except BaseException as error:  # noqa: BLE001 - join raises it in the caller's thread
            self.error = error


def join(thread: threading.Thread, seconds: float = GUARD):
    thread.join(seconds)
    if thread.is_alive():
        raise AssertionError("thread did not finish in time")
    if getattr(thread, "error", None) is not None:
        raise thread.error


class GuardedDriver(Driver):
    """The driver, with a limit in real time on every command that may wait
    for something. The manifest's deadlines are weeks away, so a state that
    never comes would otherwise hold its test until they pass."""

    def _guarded(self, command, *args):
        caller = Caller(lambda: command(*args))
        caller.start()
        caller.join(GUARD)
        if caller.is_alive() and isinstance(self.clock, TestClock):
            # Past the work deadline the driver ends by itself, so nothing of
            # it still runs when the test is torn down.
            self.clock.pass_when(lambda: True, self.m["run"]["work_deadline"])
            caller.join(GUARD)
            raise AssertionError(f"{command.__name__} did not end in time")
        join(caller, 0)
        return caller.value

    def submit(self):
        return self._guarded(super().submit)

    def drain(self):
        return self._guarded(super().drain)

    def case(self, *args):
        return self._guarded(super().case, *args)

    def fetch(self, *args):
        return self._guarded(super().fetch, *args)

    def resolve(self):
        return self._guarded(super().resolve)

    def cleanup(self):
        return self._guarded(super().cleanup)


def whole_records(path: str) -> list[dict]:
    """Every record of a journal or ledger. A writer may be in the middle of
    its last line, which is then read again; a line that stays cut short is
    an error."""
    read = []

    def whole():
        records, _, torn = read_records(path)
        read[:] = [records]
        return not torn
    wait_for(whole)
    return read[0]


def write_secret(path: str) -> str:
    value = secrets.token_hex(24)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as target:
        target.write(value + "\n")
    return value


def utc(moment: float) -> str:
    return datetime.fromtimestamp(int(moment), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def profile(**changes) -> dict:
    base = {"first_byte_ms": [0, 4], "chunk_ms": [0, 2], "total_ms": [0, 6], "output_tokens": [4, 9],
            "tokens_per_chunk": 3, "errors_bps": {"429": 0, "500": 0, "502": 0, "503": 0, "504": 0},
            "retry_after_seconds": 1, "end_before_headers_bps": 0, "end_mid_body_bps": 0}
    base.update(changes)
    return base


def manifest_document(directory: str, now: float, ports: dict, urls: dict) -> dict:
    """A small manifest with a fixed seed: two minutes of eight items a
    minute, half managed and half Pool, in two-item jobs."""
    secrets_dir = os.path.join(directory, "secrets")
    state = os.path.join(directory, "state")
    shape = {"text_bytes": 96, "max_tokens": 8, "profile": "steady"}
    return {
        "schema": "tr-batch-load/manifest/v1",
        "run": {"name": "rehearsal-unit", "qualifying": False, "seed": SEED, "start_not_before": utc(now - 30),
                "start_not_after": utc(now + 2 * WEEK), "submit_deadline": utc(now + 4 * WEEK),
                "work_deadline": utc(now + 6 * WEEK)},
        "harness": {"state_dir": state},
        "target": {"url": urls["gateway"], "key_file": os.path.join(secrets_dir, "test-key"), "ca_file": None,
                   "connect_timeout_seconds": GUARD, "create_timeout_seconds": CREATE_TIMEOUT,
                   "read_timeout_seconds": GUARD},
        "jobs": {"endpoint": "/v1/chat/completions", "managed_model": "trustedrouter/stand-in",
                 "pool_model": "efficient",
                 "pool": {"max_price": "100%", "finish_within": "1h", "on_deadline": "cancel",
                          "min_privacy": "open"},
                 "max_create_body_bytes": 10 << 20},
        "phases": [{"name": "plateau", "capacity": True, "minutes": 2, "items_per_minute": 8,
                    "mix_bps": {"managed": 5000, "pool": 5000}, "job_items": {"managed": 2, "pool": 2},
                    **shape}],
        "cases": {case: {"items": {"managed": 3, "pool": 3}, **shape} for case in ("stop", "rewrite", "finishing")},
        "polling": {"interval_seconds": 6, "jitter_seconds": 2, "max_calls_per_second": 20,
                    "max_inflight_polls": 2},
        "verifier": {"max_stream_bytes": 1 << 20, "max_item_bytes": 16384},
        "limits": {"max_elapsed_seconds": WEEK, "max_accepted_items": 64, "max_outstanding_jobs": 32,
                   "max_outstanding_bytes": 1 << 20, "max_inflight_calls": 16, "max_ambiguous_creates": 4,
                   "max_refused_creates": 4, "max_cost_microdollars": 1000, "cost_per_item_microdollars": 10,
                   "cleanup_reserve_microdollars": 100},
        "stop": {"check_interval_seconds": 5, "observations_file": os.path.join(state, "observations.json"),
                 "max_observation_age_seconds": 86400, "max_failed_checks": 2,
                 "thresholds": {"serving_p99_ms": 2000, "serving_error_bps": 100, "control_plane_p99_ms": 1000,
                                "control_plane_error_bps": 100, "store_operations": 100000}},
        "control_plane": {"url": urls["control"], "credential_file": os.path.join(secrets_dir, "control"),
                          "ca_file": None, "timeout_seconds": GUARD},
        "stub_admin": {"url": f"http://127.0.0.1:{ports['admin']}", "credential_file":
                       os.path.join(secrets_dir, "stub-admin"), "ca_file": None, "timeout_seconds": GUARD},
        "stub": {"provider_listen": {"host": "127.0.0.1", "port": ports["provider"], "tls": None},
                 "admin_listen": {"host": "127.0.0.1", "port": ports["admin"], "tls": None},
                 "provider_credential_file": os.path.join(secrets_dir, "stub-provider"),
                 "admin_credential_file": os.path.join(secrets_dir, "stub-admin"),
                 "ledger_file": os.path.join(directory, "stub", "ledger.jsonl"),
                 "models": ["stand-in-wire-1"], "allowed_clients": ["127.0.0.1/32"],
                 "expires_at": utc(now + 8 * WEEK), "max_request_bytes": 65536, "max_concurrent": 64,
                 "max_requests": 1000, "max_attempts_per_item": 4, "max_barrier_seconds": MAX_BARRIER_SECONDS,
                 "max_held": 8, "handshake_timeout_seconds": GUARD, "read_timeout_seconds": GUARD,
                 "fsync_interval_ms": 100},
        "schedule": {"version": 1, "profiles": {"steady": profile()}},
        "helper": {"storage_url": urls["storage"], "bucket": "unit-batch-bucket",
                   "token_file": os.path.join(secrets_dir, "helper-token"), "ca_file": None, "max_attempts": 3,
                   "max_object_bytes": 65536, "timeout_seconds": GUARD},
    }


def write_manifest(path: str, document: dict) -> Manifest:
    raw = json.dumps(document, indent=1).encode()
    with open(path, "wb") as target:
        target.write(raw)
    return Manifest(raw)


class _Quiet(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def reply(self, status: int, document, headers=()):
        body = json.dumps(document).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def body(self) -> bytes:
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        """A client that left mid-answer (the driver closing a stream it
        refused) is expected here; anything else is still printed."""
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


def _serve(handler) -> ThreadingHTTPServer:
    server = _Server(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server


class FakeControlPlane:
    """The run operations of clients.py, at /cp."""

    def __init__(self, credential: str, run: str):
        self.credential, self.run = credential, run
        self.calls: list[tuple[str, str, dict | None]] = []
        self.batches: list[dict] = []
        self.counters = {"charges_microdollars": 0, "holds_microdollars": 0, "payouts_microdollars": 0,
                         "open_orders": 0, "open_grants": 0, "real_provider_routes": 0}
        self.stopped = False
        self.fail_stop = 0
        self.lock = threading.Lock()
        fake = self

        class Handler(_Quiet):
            def _authorized(self):
                if self.headers.get("Authorization") != "Bearer " + fake.credential:
                    self.reply(401, {"error": "credential"})
                    return False
                return True

            def do_GET(self):  # noqa: N802 - the stdlib's name
                if not self._authorized():
                    return
                parts = urlsplit(self.path)
                fake.calls.append(("GET", parts.path, None))
                if parts.path == "/cp/receipts" and parse_qs(parts.query) == {"run": [fake.run]}:
                    with fake.lock:
                        answer = {"run": fake.run, "batches": list(fake.batches), "stopped": fake.stopped,
                                  **fake.counters}
                    return self.reply(200, answer)
                self.reply(404, {})

            def do_POST(self):  # noqa: N802 - the stdlib's name
                if not self._authorized():
                    return
                document = json.loads(self.body())
                fake.calls.append(("POST", self.path, document))
                if self.path == "/cp/stop":
                    if fake.fail_stop:
                        fake.fail_stop -= 1
                        return self.reply(503, {"error": "unavailable"})
                    fake.stopped = True
                    return self.reply(200, {"run": fake.run, "stopped": True})
                if self.path == "/cp/orders/cancel":
                    return self.reply(200, {"run": fake.run, "order_id": document["order_id"],
                                            "status": "cancelled"})
                self.reply(404, {})

        self.server = _serve(Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/cp"

    def register(self, batch_id: str):
        with self.lock:
            if all(entry["batch_id"] != batch_id for entry in self.batches):
                kind = "pool" if batch_id.startswith("batch_pool_") else "managed"
                self.batches.append({"batch_id": batch_id, "kind": kind})

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeGateway:
    """POST and GET /api/beta/batches as enclave-go/cmd/enclave/batch.go
    answers them, running each item through the stub.

    plan maps a job name (the first custom_id's) to how its create goes:
    "ok", "hold" (answer only after release; the job is made first),
    "drop_before" (close, no job), "drop_after" (make the job, close),
    "refuse" (400), "unconfirmed" (make a Pool job, 503 naming it),
    "unconfirmed_absent" (503 naming a Pool batch that was never made),
    "error_after" (make the job, 500), "answer_408" (make the job, 408, as a
    proxy that gave up waiting answers),
    "made_then_400" (make the job, then answer 400 as if refused). ends
    maps a job name to a status the job takes at once, with no result run
    ("expired", "failed"). faults maps a job name to how its
    finished results are served: "truncate", "truncate_once", "duplicate",
    "alter", "cost", "foreign_marker", and "renamed", which answers any read
    of the job under another batch's id.
    """

    def __init__(self, key: str, stub_url: str, provider_key: str, wire_model: str,
                 control: FakeControlPlane | None = None, item_workers: int = 4):
        self.key, self.stub_url, self.provider_key, self.wire_model = key, stub_url, provider_key, wire_model
        self.control = control
        self.jobs: dict[str, dict] = {}
        self.creates: list[str] = []
        self.plan: dict[str, str] = {}
        self.ends: dict[str, str] = {}
        self.faults: dict[str, str] = {}
        self.hold_after = None
        self.release = threading.Event()
        self.timed_out: list[str] = []
        self.lock = threading.Lock()
        self.requests: list[tuple[str, str]] = []
        self.settled = lambda: None  # waits until the stub has recorded the end of what it answered
        self.pool = ThreadPoolExecutor(max_workers=item_workers)
        fake = self

        class Handler(_Quiet):
            def do_POST(self):  # noqa: N802 - the stdlib's name
                fake.requests.append(("POST", self.path))
                if self.path != "/api/beta/batches":
                    return self.reply(404, {"error": {"code": "not_found"}})
                if self.headers.get("Authorization") != "Bearer " + fake.key:
                    return self.reply(401, {"error": {"code": "unauthorized"}})
                size = int(self.headers.get("Content-Length", "0"))
                if size > 10 << 20:
                    self.close_connection = True
                    return self.reply(413, {"error": {"code": "too_large"}})
                document = json.loads(self.rfile.read(size))
                job = fixtures.parse_custom_id(document["requests"][0]["custom_id"])[0]
                with fake.lock:
                    fake.creates.append(job)
                    number = len(fake.creates)
                behavior = fake.plan.get(job, "ok")
                if fake.hold_after is not None and number > fake.hold_after:
                    behavior = "hold"
                fake.handle_create(self, document, job, behavior)

            def do_GET(self):  # noqa: N802 - the stdlib's name
                fake.requests.append(("GET", self.path))
                if self.headers.get("Authorization") != "Bearer " + fake.key:
                    return self.reply(401, {"error": {"code": "unauthorized"}})
                batch_id = self.path.rsplit("/", 1)[-1]
                with fake.lock:
                    job = fake.jobs.get(batch_id)
                if not self.path.startswith("/api/beta/batches/") or job is None:
                    return self.reply(404, {"error": {"code": "not_found"}})
                fake.serve_batch(self, job)

            do_DELETE = do_PUT = do_GET  # noqa: N815

        self.server = _serve(Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    # Creating.

    def handle_create(self, handler, document: dict, job: str, behavior: str):
        pool = "pool" in document
        if behavior == "refuse":
            return handler.reply(400, {"error": {"message": "refused", "type": "invalid_request_error",
                                                 "code": "bad_request"}})
        if behavior == "drop_before":
            handler.close_connection = True
            handler.connection.shutdown(socket.SHUT_RDWR)
            return
        if behavior == "unconfirmed_absent":
            missing = "batch_pool_" + secrets.token_hex(16)
            return handler.reply(503, {"error": {"message": "pool batch registration could not be confirmed;"
                                                 f" if it was registered, the batch is {missing}",
                                                 "type": "server_error", "code": "pool_unavailable"}})
        batch = self.make(document, job, pool)
        if behavior == "hold":
            if not self.release.wait(GUARD):
                with self.lock:
                    self.timed_out.append(job)
        if behavior == "drop_after":
            handler.close_connection = True
            handler.connection.shutdown(socket.SHUT_RDWR)
            return
        if behavior == "unconfirmed":
            return handler.reply(503, {"error": {"message": "pool batch registration could not be confirmed;"
                                                 f" if it was registered, the batch is {batch['id']}",
                                                 "type": "server_error", "code": "pool_unavailable"}})
        if behavior == "error_after":
            return handler.reply(500, {"error": {"code": "internal_error"}})
        if behavior == "answer_408":
            return handler.reply(408, {"error": {"message": "request timeout", "type": "invalid_request_error",
                                                 "code": "timeout"}})
        if behavior == "made_then_400":
            return handler.reply(400, {"error": {"message": "refused", "type": "invalid_request_error",
                                                 "code": "bad_request"}})
        try:
            handler.reply(202, self.public(batch))
        except OSError:
            pass

    def make(self, document: dict, job: str, pool: bool) -> dict:
        batch_id = ("batch_pool_" if pool else "batch_") + secrets.token_hex(16)
        batch = {"id": batch_id, "job": job, "endpoint": document["endpoint"], "model": document["model"],
                 "pool": document.get("pool"), "requests": document["requests"], "status": "in_progress",
                 "created_at": int(time.time()), "finalized_at": None, "results": {}, "order_id":
                 "order_" + secrets.token_hex(8) if pool else None}
        with self.lock:
            self.jobs[batch_id] = batch
        if pool and self.control is not None:
            self.control.register(batch_id)
        self.pool.submit(self.run, batch)
        return batch

    def run(self, batch: dict):
        if self.control is not None:
            self.control.register(batch["id"])
        if batch["job"] in self.ends:
            with self.lock:
                batch["status"], batch["finalized_at"] = self.ends[batch["job"]], int(time.time())
            return
        for index, request in enumerate(batch["requests"]):
            result = self.execute(batch, index, request)
            with self.lock:
                batch["results"][index] = result
        self.settled()
        with self.lock:
            batch["status"], batch["finalized_at"] = "completed", int(time.time())

    def execute(self, batch: dict, index: int, request: dict) -> dict:
        body = dict(request["body"], model=self.wire_model, stream=index % 2 == 1)
        if body["stream"]:
            body["stream_options"] = {"include_usage": True}
        result = {"id": fixtures.result_id(batch["id"], request["custom_id"]), "custom_id": request["custom_id"],
                  "response": None, "error": None}
        for _attempt in range(2):
            status, answer = self.provider(body)
            if status == 200:
                result["response"] = {"status_code": 200, "request_id": answer["id"], "body": answer}
                return result
            if status not in (429, 500, 502, 503, 504, None):
                break
        result["error"] = {"message": "upstream failed", "type": "server_error", "code": "batch_request_failed"}
        return result

    def provider(self, body: dict):
        """One provider call as the image's adapter would make it."""
        port = int(self.stub_url.rsplit(":", 1)[1])
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=GUARD)
        try:
            raw = json.dumps(body).encode()
            connection.request("POST", PROVIDER_PATH, raw, {"Authorization": "Bearer " + self.provider_key,
                                                           "Content-Type": "application/json"})
            response = connection.getresponse()
            data = response.read()
            if response.status != 200:
                return response.status, None
            if not body["stream"]:
                return 200, json.loads(data)
            return 200, _assemble(data)
        except (OSError, http.client.HTTPException, ValueError):
            return None, None
        finally:
            connection.close()

    # Reading.

    def public(self, batch: dict) -> dict:
        """The batch as one answer gives it, all of one moment."""
        with self.lock:
            return self._public(batch)

    def _public(self, batch: dict) -> dict:
        done = list(batch["results"].values())
        completed = sum(1 for result in done if result["response"] is not None)
        usage = None
        if batch["status"] == "completed":
            prompt = sum(r["response"]["body"]["usage"]["prompt_tokens"] for r in done if r["response"])
            output = sum(r["response"]["body"]["usage"]["completion_tokens"] for r in done if r["response"])
            usage = {"prompt_tokens": prompt, "completion_tokens": output, "total_tokens": prompt + output,
                     "cost": 0, "is_byok": False}
        document = {"id": batch["id"], "object": "batch", "endpoint": batch["endpoint"], "model": batch["model"],
                    "completion_window": "24h", "status": batch["status"], "created_at": batch["created_at"],
                    "finalized_at": batch["finalized_at"],
                    "request_counts": {"total": len(batch["requests"]), "completed": completed,
                                       "failed": len(done) - completed},
                    "usage": usage, "results": None, "error": None}
        if batch["pool"] is not None:
            document["pool"] = {**batch["pool"], "order_id": batch["order_id"]}
        return document

    def serve_batch(self, handler, batch: dict):
        document = self.public(batch)
        fault = self.faults.get(batch["job"])
        renamed = batch["id"][:-32] + ("f" * 32 if batch["id"][-32:] != "f" * 32 else "e" * 32)
        if document["status"] not in ("completed", "expired"):
            if fault == "renamed":
                document["id"] = renamed
            return handler.reply(200, document)
        if fault == "truncate_once":
            self.faults.pop(batch["job"])
            fault = "truncate"
        if fault == "renamed":
            document["id"] = renamed
        if fault == "cost":
            document["usage"]["cost"] = 0.25
        items = [batch["results"][index] for index in sorted(batch["results"])]
        if fault == "duplicate":
            items = items + items[-1:]
        if fault == "alter":
            items = [json.loads(json.dumps(item)) for item in items]
            items[0]["response"]["body"]["choices"][0]["message"]["content"] += " x"
        if fault == "foreign_marker":
            items = [json.loads(json.dumps(item)) for item in items]
            items[0]["custom_id"] = fixtures.custom_id("s999", 0)
        pool = document.pop("pool", None)
        document.pop("results"), document.pop("error")
        prefix = json.dumps(document, separators=(",", ":"))[:-1] + ',"results":['
        parts = [prefix.encode()]
        for number, item in enumerate(items):
            parts.append((b"," if number else b"") + json.dumps(item, separators=(",", ":")).encode())
        trailer = '],"error":null' + (',"pool":' + json.dumps(pool, separators=(",", ":")) if pool else "") + "}"
        parts.append(trailer.encode())
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Transfer-Encoding", "chunked")
        handler.end_headers()
        for number, part in enumerate(parts):
            if fault == "truncate" and number == len(parts) - 1:
                handler.close_connection = True
                handler.connection.shutdown(socket.SHUT_RDWR)
                return
            handler.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
        handler.wfile.write(b"0\r\n\r\n")

    def has_job(self, job: str) -> bool:
        with self.lock:
            return any(batch["job"] == job for batch in self.jobs.values())

    def job_finished(self, job: str) -> bool:
        with self.lock:
            matches = [batch for batch in self.jobs.values() if batch["job"] == job]
            return bool(matches) and all(batch["status"] in ("completed", "expired", "failed") for batch in matches)

    def finished(self) -> bool:
        with self.lock:
            return all(batch["status"] in ("completed", "expired", "failed") for batch in self.jobs.values())

    def close(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.pool.shutdown(wait=True)


def _assemble(data: bytes) -> dict:
    """A chat.completion from a stream, as a non-streaming client gets it."""
    content, finish, usage, name, created, model = [], None, None, None, None, None
    events = [line[6:] for line in data.decode().split("\n") if line.startswith("data: ")]
    if not events or events[-1] != "[DONE]":
        raise ValueError("no terminal marker")
    for event in events[:-1]:
        chunk = json.loads(event)
        name, created, model = chunk["id"], chunk["created"], chunk["model"]
        for choice in chunk["choices"]:
            content.append(choice["delta"].get("content", ""))
            finish = choice["finish_reason"] or finish
        usage = chunk.get("usage") or usage
    return {"id": name, "object": "chat.completion", "created": created, "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "".join(content)},
                         "finish_reason": finish}], "usage": usage}


class FakeStorage:
    """The Cloud Storage JSON API calls the helper makes, with generations.
    after_read, if set, runs after each media read and before its answer is
    sent (a worker's write)."""

    def __init__(self, bucket: str, token: str):
        self.bucket, self.token = bucket, token
        self.objects: dict[str, tuple[bytes, int]] = {}
        self.requests: list[tuple[str, str, dict]] = []
        self.after_read = None
        self.answer_status = None
        self.lock = threading.Lock()
        fake = self

        class Handler(_Quiet):
            def _authorized(self):
                if self.headers.get("Authorization") != "Bearer " + fake.token:
                    self.reply(401, {})
                    return False
                return True

            def do_GET(self):  # noqa: N802 - the stdlib's name
                parts = urlsplit(self.path)
                query = parse_qs(parts.query)
                fake.requests.append(("GET", parts.path, query))
                if not self._authorized():
                    return
                prefix = f"/storage/v1/b/{fake.bucket}/o/"
                if not parts.path.startswith(prefix):
                    return self.reply(404, {})
                name = unquote(parts.path[len(prefix):])
                with fake.lock:
                    stored = fake.objects.get(name)
                if stored is None:
                    return self.reply(404, {})
                if fake.answer_status is not None:
                    return self.reply(fake.answer_status, {})
                data, generation = stored
                if query.get("alt") == ["media"]:
                    if fake.after_read is not None:
                        fake.after_read(name)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("X-Goog-Generation", str(generation))
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.reply(200, {"name": name, "generation": str(generation), "metageneration": "1",
                                 "size": str(len(data)), "updated": "2026-12-11T00:00:00Z"})

            def do_POST(self):  # noqa: N802 - the stdlib's name
                parts = urlsplit(self.path)
                query = parse_qs(parts.query)
                data = self.body()
                fake.requests.append(("POST", parts.path, query))
                if not self._authorized():
                    return
                if parts.path != f"/upload/storage/v1/b/{fake.bucket}/o" or query.get("uploadType") != ["media"]:
                    return self.reply(404, {})
                name, match = query["name"][0], int(query["ifGenerationMatch"][0])
                with fake.lock:
                    current = fake.objects.get(name, (b"", 0))[1]
                    if current != match:
                        return self.reply(412, {"error": {"code": 412}})
                    fake.objects[name] = (data, current + 1)
                self.reply(200, {"name": name, "generation": str(current + 1)})

            do_PUT = do_DELETE = do_PATCH = do_GET  # noqa: N815

        self.server = _serve(Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def bump(self, name: str):
        """A worker's conditional rewrite of the object."""
        with self.lock:
            data, generation = self.objects[name]
            self.objects[name] = (data, generation + 1)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Harness:
    """A temporary state directory, credentials, the stub and the fakes,
    and a manifest that names them, on a clock FACTOR times faster than
    real time."""

    def __init__(self, change=None, start_stub: bool = True, gateway: bool = True):
        self.directory = tempfile.mkdtemp(prefix="trload-")
        self.origin = time.time()
        self.clock = TestClock(FACTOR, self.origin)
        os.makedirs(os.path.join(self.directory, "secrets"), mode=0o700)
        os.makedirs(os.path.join(self.directory, "state"), mode=0o700)
        secret = lambda name: write_secret(os.path.join(self.directory, "secrets", name))  # noqa: E731
        self.key, self.control_key = secret("test-key"), secret("control")
        self.admin_key, self.provider_key = secret("stub-admin"), secret("stub-provider")
        self.helper_token = secret("helper-token")
        self.control = FakeControlPlane(self.control_key, "rehearsal-unit")
        self.storage = FakeStorage("unit-batch-bucket", self.helper_token)
        self.stub = None
        self.gateway = None
        self.held_timeouts: list[float | None] = []
        ports = {"provider": free_port(), "admin": free_port()}
        self.taken = list(ports.values())
        self.manifest_path = os.path.join(self.directory, "manifest.json")
        self.gateway_url = "http://127.0.0.1:9"
        if gateway:
            self.gateway = FakeGateway(self.key, f"http://127.0.0.1:{ports['provider']}", self.provider_key,
                                       "stand-in-wire-1", self.control)
            self.gateway.settled = self.ledger
            self.gateway_url = self.gateway.url
        urls = {"gateway": self.gateway_url, "control": self.control.url, "storage": self.storage.url}
        self.document = manifest_document(self.directory, self.clock.now(), ports, urls)
        if change is not None:
            change(self.document)
        self.manifest = write_manifest(self.manifest_path, self.document)
        self.state = self.document["harness"]["state_dir"]
        if start_stub:
            self.start_stub()

    def start_stub(self):
        self.stub = Stub(self.manifest, self.clock)
        # The stub's halt waits 1 s for its handlers to end, which one paused
        # on a slow machine may miss. The halt tests check that bound.
        cond_wait_for = self.stub.cond.wait_for
        self.stub.cond.wait_for = lambda predicate, timeout=None: cond_wait_for(
            predicate, GUARD if timeout == 1 else timeout)
        self.ports = self.stub.start()

    def attach(self, driver):
        """Gives creates planned as "hold" a short response timeout once sent,
        while keeping connect, send and every other call on the hang guard.
        held_timeouts keeps the one each would have had."""
        if self.gateway is None:
            return driver
        endpoint = driver.target
        original_call = endpoint.call
        original_conn = endpoint._connection
        local = threading.local()
        gateway = self.gateway

        def connection(timeout, via):
            conn = original_conn(timeout, via)
            if getattr(local, "hold", False):
                getresponse = conn.getresponse

                def timed_response():
                    self.held_timeouts.append(conn.sock.gettimeout())
                    conn.sock.settimeout(_HELD_CREATE_TIMEOUT)
                    return getresponse()
                conn.getresponse = timed_response
            return conn

        def call(method, path, body=None, headers=None, timeout=30.0, deadline=None,
                 via=None, before_send=None):
            hold = False
            if method == "POST" and path == "/api/beta/batches" and body and timeout is not None:
                try:
                    job = fixtures.parse_custom_id(json.loads(body)["requests"][0]["custom_id"])[0]
                    hold = gateway.plan.get(job) == "hold"
                except (ValueError, KeyError, IndexError, TypeError):
                    pass
            if not hold:
                return original_call(method, path, body, headers, timeout, deadline, via, before_send)
            local.hold = True
            try:
                return original_call(method, path, body, headers, timeout, deadline, via, before_send)
            finally:
                local.hold = False

        endpoint._connection = connection
        endpoint.call = call
        return driver

    def stop_stub(self):
        if self.stub is not None:
            self.stub.close()
            self.stub = None

    def ledger(self) -> list[dict]:
        """The stub's records, once each request it answered has its end
        there: the stub writes that after it has sent the answer. A request
        that a barrier holds has no end yet."""
        read = []

        def ended():
            records = whole_records(self.document["stub"]["ledger_file"])
            running = set()
            for record in records:
                if record["k"] in ("arrive", "unhold"):
                    running.add(record["seq"] if record["k"] == "arrive" else record["arrive"])
                elif record["k"] in ("hold", "end"):
                    running.discard(record["arrive"])
            read[:] = [records]
            return not running
        wait_for(ended)
        return read[0]

    def journal(self) -> list[dict]:
        return whole_records(os.path.join(self.state, "journal.jsonl"))

    def write_observations(self, **changes):
        document = {"schema": "tr-batch-load/observations/v1", "run": "rehearsal-unit",
                    "observed_at": self.clock.now(), "serving_p99_ms": 100, "serving_error_bps": 0,
                    "control_plane_p99_ms": 100, "control_plane_error_bps": 0, "store_operations": 10,
                    "spend_microdollars": 0, "real_provider_routes": 0, "nonzero_charges": 0}
        document.update(changes)
        with open(self.document["stop"]["observations_file"], "w") as target:
            json.dump(document, target)

    def close(self):
        self.stop_stub()
        if self.gateway is not None:
            self.gateway.close()
        self.control.close()
        self.storage.close()
        while self.taken:
            release_port(self.taken.pop())


def digest(path: str) -> str:
    with open(path, "rb") as source:
        return hashlib.sha256(source.read()).hexdigest()
