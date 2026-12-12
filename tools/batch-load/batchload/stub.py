"""The stand-in provider ("The stand-in provider" in the load-test design).

Two listeners. The provider frontend speaks OpenAI-compatible chat
completions, JSON and streaming, on PROVIDER_PATH. It terminates TLS itself,
so the client address it records is the TCP peer of the connection it
accepted: never a header a caller can set. Requests from addresses outside
the allowlist, without the provider credential, for unknown models, or
whose body is not exactly the harness's synthetic item are refused, and the
ledger keeps only the refusal (address, status, reason, size), never the
content. The administration listener is separate, has its own credential,
and must be on loopback or behind TLS.

Answers follow the manifest's seeded schedule (delay to first byte, chunk
spacing, total delay, output length, selected 429/5xx answers, connection
endings). Barriers hold a job's later items until released, until their
bound runs out, or until the stub expires. The stub expires at
the work deadline even if nothing else tells it to. An earlier admission
halt refuses new work while accepted responses drain. The stub caps requests,
attempts per item and concurrent work.

The ledger is append-only JSON lines: arrivals with the attempt number (1
is new work, more is a retry), ends with status, bytes and cancellation,
barrier receipts, allowlist changes, expiry and refusals. A restarted stub
reads it back: it continues the attempt numbering and the request count,
and keeps what administration set, so an expiry, an allowlist and an armed
barrier (with its deadline and the items it let through) survive a
restart.

The stub never forwards a request: it opens no outbound connection.

Piece 3 (the image) must give the stand-in's provider spec a base URL whose
chat path is PROVIDER_PATH on this frontend, send the dedicated provider
credential as "Authorization: Bearer", send the item's messages unchanged
with the item's max_tokens (or max_completion_tokens) and a Content-Length
body, and send the upstream model as one of stub.models.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import fcntl
import hashlib
import ipaddress
import itertools
import json
import os
import select
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import VERSION, fixtures
from .ownerfiles import check_owner_only, read_secret
from .manifest import Manifest, ManifestError

PROVIDER_PATH = "/v1/chat/completions"
MAX_ADMIN_BODY = 1 << 20
MAX_LEDGER_PAGE = 1 << 20
MIN_LEDGER_PAGE = 1 << 16
REFUSED_KEYS = ("tools", "functions", "tool_choice", "function_call", "response_format", "audio", "prediction",
                "top_logprobs")
BODY_REFUSALS = ("unknown_model", "not_synthetic")


class LedgerError(Exception):
    pass


class _Gone(Exception):
    """The client's connection ended."""


class _Expired(Exception):
    """The stub expired while answering."""


def peer(address) -> str:
    """The client address as the accepted socket reports it."""
    host = address[0] if isinstance(address, tuple) else str(address)
    parsed = ipaddress.ip_address(host.split("%", 1)[0])
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return str(parsed)


class Ledger:
    """Append-only JSON lines, one writer at a time (an exclusive lock on the
    file), fsynced on a timer and at close."""

    def __init__(self, path: str, manifest_sha256: str, fsync_seconds: float, now=time.time):
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        self.path = path
        self.now = now
        self.lock = threading.Lock()
        self.attempts: dict[str, int] = {}
        self.requests = 0
        self.refused_bodies = 0
        self.seq = 0
        self.restored_expired: str | None = None
        self.restored_halt = False
        self.restored_allowlist: list[str] | None = None
        self.restored_barriers: dict[str, Barrier] = {}
        self._closed = threading.Event()
        self._descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o600)
        try:
            try:
                fcntl.flock(self._descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise LedgerError("another stub is writing this ledger") from None
            torn = self._load(manifest_sha256)
        except BaseException:
            os.close(self._descriptor)
            raise
        threading.Thread(target=self._flush, args=(fsync_seconds,), daemon=True).start()
        if torn is not None:
            self.write({"k": "torn", "bytes": torn[0], "sha256": torn[1]})

    def _load(self, manifest_sha256: str):
        """Reads the ledger back. A last line without its newline was torn by
        a crash mid-write; it is cut off and its size and hash recorded."""
        good, torn = 0, None
        gated: dict[int, tuple[str, int]] = {}  # arrivals while a barrier was armed for their job
        stopped: set[int] = set()  # of those, the ones a barrier held or turned away
        with open(self.path, "rb") as source:
            for number, line in enumerate(source, 1):
                if not line.endswith(b"\n"):
                    torn = (len(line), hashlib.sha256(line).hexdigest())
                    break
                good += len(line)
                try:
                    self._restore(json.loads(line), manifest_sha256, gated, stopped)
                except (ValueError, KeyError, TypeError):
                    raise LedgerError(f"ledger line {number} is not a record") from None
        for seq, (name, item) in gated.items():
            if seq not in stopped:
                self.restored_barriers[name].passed.add(item)
        if torn is not None:
            os.ftruncate(self._descriptor, good)
        return torn

    def _restore(self, record: dict, manifest_sha256: str, gated: dict, stopped: set):
        kind = record["k"]
        self.seq = max(self.seq, int(record["seq"]))
        if kind == "start" and record["manifest_sha256"] != manifest_sha256:
            raise LedgerError("the ledger was written under another manifest")
        if kind == "arrive":
            marker = record["marker"]
            key = f"{marker['job']}:{marker['item']}"
            self.attempts[key] = max(self.attempts.get(key, 0), int(record["attempt"]))
            self.requests += 1
            for barrier in self.restored_barriers.values():
                if barrier.state == "armed" and barrier.job == marker["job"]:
                    gated[record["seq"]] = (barrier.name, int(marker["item"]))
        elif kind == "refuse" and record.get("reason") in BODY_REFUSALS:
            self.refused_bodies += 1
        elif kind == "halt":
            self.restored_halt = True
            if self.restored_expired is None:
                self.restored_expired = record["expired"]
        elif kind == "expire" and self.restored_expired is None:
            self.restored_expired = str(record["reason"])
        elif kind == "allowlist":
            self.restored_allowlist = [str(cidr) for cidr in record["cidrs"]]
        elif kind == "barrier":
            self.restored_barriers[record["name"]] = Barrier(record["name"], record["job"],
                                                             int(record["pass_first_items"]),
                                                             float(record["deadline"]), int(record["max_held"]))
        elif kind == "barrier_end" and record["name"] in self.restored_barriers:
            self.restored_barriers[record["name"]].state = {"released": "released", "timeout": "timeout",
                                                            "expired": "expired"}[record["why"]]
        elif kind == "hold":
            stopped.add(record["arrive"])
        elif kind == "end" and record.get("barrier") is not None:
            stopped.add(record["arrive"])

    def _flush(self, seconds: float):
        while not self._closed.wait(seconds):
            with self.lock:
                if self._closed.is_set():
                    return
                os.fsync(self._descriptor)

    def _append(self, record: dict) -> int:
        self.seq += 1
        line = json.dumps({"seq": self.seq, "t": self.now(), **record}, separators=(",", ":"),
                          sort_keys=True).encode() + b"\n"
        view = memoryview(line)
        while view:
            view = view[os.write(self._descriptor, view):]
        return self.seq

    def write(self, record: dict) -> int:
        with self.lock:
            if self._closed.is_set():
                return 0
            if record.get("k") == "refuse" and record.get("reason") in BODY_REFUSALS:
                self.refused_bodies += 1
            return self._append(record)

    def sync(self):
        with self.lock:
            if self._closed.is_set():
                raise LedgerError("ledger closed")
            os.fsync(self._descriptor)

    def arrive(self, record: dict, marker: fixtures.Marker, max_attempts: int, max_requests: int, deadline):
        """Numbers the attempt and records the arrival, or names the cap that
        refuses it."""
        with self.lock:
            attempt = self.attempts.get(marker.key, 0) + 1
            if self._closed.is_set():
                return None, attempt, "closing"
            if self.now() >= deadline:
                return None, attempt, "stub_expired"
            if attempt > max_attempts:
                return None, attempt, "attempt_cap"
            if self.requests >= max_requests:
                return None, attempt, "request_cap"
            self.attempts[marker.key] = attempt
            self.requests += 1
            return self._append({**record, "k": "arrive", "attempt": attempt, "marker": marker.record()}), attempt, None

    def page(self, offset: int, limit: int) -> tuple[bytes, int, int]:
        """Whole lines from offset, at most limit bytes (at least 64 KiB)."""
        limit = max(limit, MIN_LEDGER_PAGE)
        with open(self.path, "rb") as source:
            size = os.fstat(source.fileno()).st_size
            if offset < 0 or offset > size:
                raise LedgerError("offset outside the ledger")
            if offset:
                source.seek(offset - 1)
                if source.read(1) != b"\n":
                    raise LedgerError("offset is not at a line boundary")
            data = source.read(min(limit, size - offset))
        end = data.rfind(b"\n") + 1
        return data[:end], offset + end, size

    def close(self):
        with self.lock:
            if self._closed.is_set():
                return
            self._closed.set()
            os.fsync(self._descriptor)
            os.close(self._descriptor)


@dataclass
class Barrier:
    name: str
    job: str
    pass_first: int
    deadline: float
    max_held: int
    state: str = "armed"  # armed, released, timeout, expired
    passed: set = field(default_factory=set)
    held: int = 0

    def view(self) -> dict:
        return {"name": self.name, "job": self.job, "pass_first_items": self.pass_first, "deadline": self.deadline,
                "max_held": self.max_held, "state": self.state, "passed": len(self.passed), "held": self.held}


class _Clock:
    @staticmethod
    def now() -> float:
        return time.time()


class Stub:
    def __init__(self, manifest: Manifest, clock=None):
        """clock gives wall time for the ledger, the expiry and barrier
        bounds (tests pass a faster one); answer delays are real time."""
        self.manifest = manifest
        self.clock = clock or _Clock()
        self.config = manifest["stub"]
        self.provider_secret = read_secret(self.config["provider_credential_file"])
        self.admin_secret = read_secret(self.config["admin_credential_file"])
        if self.provider_secret.same_as(self.admin_secret):
            raise ManifestError("stub: the admin credential must differ from the provider credential")
        self.models = frozenset(self.config["models"])
        self.cond = threading.Condition()
        self.held: dict[int, dict] = {}
        self.active = 0
        self.slots = threading.BoundedSemaphore(self.config["max_concurrent"])
        self.connections = itertools.count(1)
        self.ledger = Ledger(self.config["ledger_file"], manifest.sha256, self.config["fsync_interval_ms"] / 1000,
                             self.clock.now)
        self.deadline = min(manifest["run"]["work_deadline"], self.config["expires_at"])
        self.halted = self.ledger.restored_halt
        self.expired: str | None = self.ledger.restored_expired
        restored = self.ledger.restored_allowlist
        self.allowlist = list(self.config["allowed_clients"]) if restored is None else \
            [ipaddress.ip_network(cidr, strict=True) for cidr in restored]
        self.barriers: dict[str, Barrier] = self.ledger.restored_barriers
        self._closing = threading.Event()
        self._servers: list[ThreadingHTTPServer] = []

    # Lifecycle.

    def start(self) -> tuple[int, int]:
        try:
            self._servers.append(_Server(self.config["provider_listen"], _ProviderHandler, self))
            self._servers.append(_Server(self.config["admin_listen"], _AdminHandler, self))
        except BaseException:
            for server in self._servers:
                server.server_close()
            self.ledger.close()
            raise
        provider, admin = (server.server_address[1] for server in self._servers)
        self.ledger.write({"k": "start", "manifest_sha256": self.manifest.sha256, "version": VERSION,
                           "pid": os.getpid(), "provider_port": provider, "admin_port": admin,
                           "expires_at": self.deadline, "expired": self.expired,
                           "allowlist": [str(network) for network in self.allowlist],
                           "armed_barriers": sorted(b.name for b in self.barriers.values() if b.state == "armed")})
        for server in self._servers:
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        threading.Thread(target=self._reap, daemon=True).start()
        return provider, admin

    def close(self):
        """Ends held and running answers, then closes the ledger."""
        self._closing.set()
        with self.cond:
            if self.expired is None:
                self.expired = "closing"
            self.cond.notify_all()
        for server in self._servers:
            server.shutdown()
            server.server_close()
        deadline = time.monotonic() + 5
        with self.cond:
            while self.active and time.monotonic() < deadline:
                self.cond.wait(0.05)
        self.ledger.close()

    def _reap(self):
        """Ends the stub at its expiry and each barrier at its bound."""
        while not self._closing.wait(0.05):
            now = self.clock.now()
            with self.cond:
                if self.expired is None and now >= self.deadline:
                    self._expire("expires_at")
                for barrier in self.barriers.values():
                    if barrier.state == "armed" and now >= barrier.deadline:
                        barrier.state = "timeout"
                        self.ledger.write({"k": "barrier_end", "name": barrier.name, "why": "timeout"})
                        self.cond.notify_all()

    def _expire(self, reason: str):
        """Caller holds cond."""
        self.expired = reason
        self.ledger.write({"k": "expire", "reason": reason})
        for barrier in self.barriers.values():
            if barrier.state == "armed":
                barrier.state = "expired"
                self.ledger.write({"k": "barrier_end", "name": barrier.name, "why": "expired"})
        self.cond.notify_all()

    # Administration.

    def status(self) -> dict:
        with self.cond:
            held = sorted(self.held.values(), key=lambda entry: entry["arrive"])
            barriers = [barrier.view() for barrier in self.barriers.values()]
            expired = self.expired
            closed = self.halted or expired is not None
            allowlist = [str(network) for network in self.allowlist]
        with self.ledger.lock:
            requests, items, refused = self.ledger.requests, len(self.ledger.attempts), self.ledger.refused_bodies
        return {"version": VERSION, "manifest_sha256": self.manifest.sha256, "run": self.manifest.run,
                "admission_closed": closed, "expired": expired, "expires_at": self.deadline,
                "requests": requests, "items": items,
                "refused_bodies": refused, "held": held, "barriers": barriers, "allowlist": allowlist,
                "ledger_bytes": os.path.getsize(self.config["ledger_file"])}

    def halt(self, expire: str | None):
        """Acknowledge only a durable halt. Repeating a lost reply is safe."""
        with self.cond:
            if self._closing.is_set():
                raise LedgerError("stub closing")
            self.halted = True
            if expire is not None and self.expired is None:
                self._expire("admin:" + expire)
            self.ledger.write({"k": "halt", "expired": self.expired})
            self.ledger.sync()
            if expire is not None and not self.cond.wait_for(lambda: self.active == 0, timeout=1):
                raise ValueError("stub replies still ending")

    def set_allowlist(self, cidrs: list, client: str):
        if len(cidrs) > 4096:
            raise ValueError("too many networks")
        networks = [ipaddress.ip_network(cidr, strict=True) for cidr in cidrs]
        with self.cond:
            self.allowlist = networks
            self.ledger.write({"k": "allowlist", "client": client, "cidrs": [str(n) for n in networks]})

    def arm(self, name: str, job: str, pass_first: int, max_hold: int, max_held: int, client: str):
        if max_hold > self.config["max_barrier_seconds"] or max_held > self.config["max_held"]:
            raise ValueError("barrier bounds beyond the manifest's")
        with self.cond:
            if self.halted or self.expired is not None or self.clock.now() >= self.deadline:
                raise ValueError("the stub is closed to new work")
            if name in self.barriers:
                raise ValueError("a barrier with this name exists")
            if any(b.job == job and b.state == "armed" for b in self.barriers.values()):
                raise ValueError("this job already has an armed barrier")
            self.barriers[name] = Barrier(name, job, pass_first, self.clock.now() + max_hold, max_held)
            self.ledger.write({"k": "barrier", "client": client, **self.barriers[name].view()})

    def release(self, name: str, client: str):
        with self.cond:
            barrier = self.barriers.get(name)
            if barrier is None:
                raise ValueError("no such barrier")
            if barrier.state != "armed":
                raise ValueError(f"the barrier is {barrier.state}")
            barrier.state = "released"
            self.ledger.write({"k": "barrier_end", "name": name, "why": "released", "client": client})
            self.cond.notify_all()

    def expire(self, reason: str, client: str):
        with self.cond:
            if self.expired is None:
                self.ledger.write({"k": "admin", "op": "expire", "client": client})
                self._expire(reason)

    # Provider work.

    def admit(self, record: dict, marker: fixtures.Marker):
        # Reading the body and acquiring capacity can cross a stop or
        # allowlist change. Serialize the final check and ledger entry.
        with self.cond:
            if self.expired is not None:
                return None, 0, "stub_expired"
            if self.halted:
                return None, 0, "admission_closed"
            if not any(ipaddress.ip_address(record["client"]) in net for net in self.allowlist):
                return None, 0, "address"
            return self.ledger.arrive(record, marker, self.config["max_attempts_per_item"],
                                      self.config["max_requests"], self.deadline)

    def parse(self, raw: bytes):
        """The synthetic item in a body, or the reason it is refused."""
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return None, "not_synthetic"
        if type(document) is not dict:
            return None, "not_synthetic"
        model = document.get("model")
        if type(model) is not str or model not in self.models:
            return None, "unknown_model"
        messages = document.get("messages")
        if type(messages) is not list or len(messages) != 1 or type(messages[0]) is not dict \
                or messages[0].get("role") != "user" or set(messages[0]) - {"role", "content"}:
            return None, "not_synthetic"
        content = messages[0].get("content")
        if type(content) is list and len(content) == 1 and type(content[0]) is dict \
                and content[0].get("type") == "text" and set(content[0]) == {"type", "text"}:
            content = content[0]["text"]
        marker = fixtures.parse_text(content)
        if marker is None or marker.run != self.manifest.run or any(key in document for key in REFUSED_KEYS) \
                or document.get("n", 1) != 1 or document.get("logprobs", False) is not False \
                or document.get("modalities", ["text"]) != ["text"]:
            return None, "not_synthetic"
        try:
            shape = self.manifest.shape(marker.phase)
        except KeyError:
            return None, "not_synthetic"
        caps = [document[key] for key in ("max_tokens", "max_completion_tokens") if key in document]
        stream = document.get("stream", False)
        if not caps or any(type(cap) is not int or cap != shape["max_tokens"] for cap in caps) \
                or type(stream) is not bool or len(content) != shape["text_bytes"]:
            return None, "not_synthetic"
        return (marker, model, stream, content, shape), None

    def gate(self, marker: fixtures.Marker):
        """The armed barrier that holds this item, if any. Caller holds cond."""
        for barrier in self.barriers.values():
            if barrier.state != "armed" or barrier.job != marker.job:
                continue
            if marker.item in barrier.passed:
                return None
            if len(barrier.passed) < barrier.pass_first:
                barrier.passed.add(marker.item)
                return None
            return barrier
        return None


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    request_queue_size = 1024

    def __init__(self, listen: dict, handler, stub: Stub):
        self.stub = stub
        self.address_family = socket.AF_INET6 if ":" in listen["host"] else socket.AF_INET
        self.tls = None
        if listen["tls"] is not None:
            check_owner_only(listen["tls"]["key_file"])
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(listen["tls"]["cert_file"], listen["tls"]["key_file"])
            self.tls = context
        handler = type(handler.__name__, (handler,), {"timeout": stub.config["read_timeout_seconds"]})
        super().__init__((listen["host"], listen["port"]), handler)

    def finish_request(self, request, client_address):
        connection = request
        try:
            if self.tls is not None:
                request.settimeout(self.stub.config["handshake_timeout_seconds"])
                try:
                    connection = self.tls.wrap_socket(request, server_side=True)
                except (ssl.SSLError, OSError):
                    self.stub.ledger.write({"k": "refuse", "client": peer(client_address), "status": 0,
                                            "reason": "tls_handshake", "bytes_in": 0})
                    return
            self.RequestHandlerClass(connection, client_address, self)
        finally:
            if connection is not request:
                try:
                    connection.close()
                except OSError:
                    pass

    def handle_error(self, request, client_address):
        """Records that a handler failed, without its message or content."""
        self.stub.ledger.write({"k": "error", "client": peer(client_address),
                                "type": type(sys.exc_info()[1]).__name__})


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "trload-stub"
    sys_version = ""

    def setup(self):
        super().setup()
        self.client = peer(self.client_address)
        self.number = next(self.server.stub.connections)
        self.bytes_out = 0

    def log_message(self, *_args):
        pass  # no request log: it would hold paths and addresses outside the ledger

    def _send(self, data: bytes, *, reply: Stub | None = None):
        try:
            if reply is not None:
                # Only successful provider writes have this bound. Admission
                # closure alone leaves already accepted replies running.
                left = reply.deadline - reply.clock.now()
                if reply.expired is not None or left <= 0:
                    raise _Expired()
                timeout = reply.config["read_timeout_seconds"]
                self.connection.settimeout(min(timeout, left))
            self.wfile.write(data)
            self.bytes_out += len(data)
            if reply is not None:
                if reply.expired is not None or reply.clock.now() >= reply.deadline:
                    raise _Expired()
                self.connection.settimeout(timeout)
        except OSError:
            raise _Gone() from None

    def _head(self, status: int, headers: list[tuple[str, str]], *, reply: Stub | None = None):
        reason = self.responses.get(status, ("",))[0]
        lines = [f"HTTP/1.1 {status} {reason}"] + [f"{name}: {value}" for name, value in headers]
        self._send(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"), reply=reply)

    def _json(self, status: int, document, extra=()):
        body = json.dumps(document, separators=(",", ":")).encode()
        self._head(status, [("Content-Type", "application/json"), ("Content-Length", str(len(body))),
                            ("Connection", "close" if self.close_connection else "keep-alive"), *extra])
        self._send(body)

    def _error(self, status: int, code: str, message: str, extra=()):
        kind = "server_error" if status >= 500 else "invalid_request_error"
        self._json(status, {"error": {"message": message, "type": kind, "code": code}}, extra)


class _ProviderHandler(_Handler):
    def handle_one_request(self):
        self.bytes_out = 0
        super().handle_one_request()

    def do_GET(self):  # noqa: N802 - the stdlib's name
        self._refuse(404, "route", "no such route", read=False)

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_GET  # noqa: N815

    def _refuse(self, status: int, reason: str, message: str, read: bool, extra=(), size: int = 0, marker=None):
        """Answers and records a refusal: never the body's content."""
        if not read:
            self.close_connection = True
        record = {"k": "refuse", "client": self.client, "status": status, "reason": reason, "bytes_in": size}
        if marker is not None:
            record["marker"] = marker.record()
        self.server.stub.ledger.write(record)
        try:
            self._error(status, reason, message, extra)
        except _Gone:
            self.close_connection = True

    def do_POST(self):  # noqa: N802 - the stdlib's name
        stub: Stub = self.server.stub
        arrived = stub.clock.now()
        if stub.expired is not None or arrived >= stub.deadline:
            return self._refuse(503, "stub_expired", "the stand-in has expired", read=False)
        if stub.halted:
            return self._refuse(503, "admission_closed", "closed to new work", read=False)
        if not any(ipaddress.ip_address(self.client) in network for network in stub.allowlist):
            return self._refuse(403, "address", "client address not allowed", read=False)
        target = urlsplit(self.path)
        if target.path != PROVIDER_PATH or target.query:
            return self._refuse(404, "route", "no such route", read=False)
        authorization = self.headers.get("Authorization", "")
        offered = authorization[7:] if authorization.startswith("Bearer ") else None
        if not stub.provider_secret.matches(offered):
            return self._refuse(401, "credential", "invalid provider credential", read=False)
        if self.headers.get("Transfer-Encoding") is not None:
            return self._refuse(411, "length", "a Content-Length body is required", read=False)
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._refuse(411, "length", "a Content-Length body is required", read=False)
        if not 0 < size <= stub.config["max_request_bytes"]:
            return self._refuse(413, "size", "request body too large", read=False, size=max(size, 0))
        try:
            raw = self.rfile.read(size)
        except OSError:
            raw = b""
        if len(raw) != size:
            self.close_connection = True
            stub.ledger.write({"k": "refuse", "client": self.client, "status": 0, "reason": "short_body",
                               "bytes_in": len(raw)})
            return
        parsed, reason = stub.parse(raw)
        del raw
        if parsed is None:
            return self._refuse(400, reason, "the stand-in accepts only synthetic load items", read=True,
                                size=size)
        marker = parsed[0]
        if not stub.slots.acquire(blocking=False):
            return self._refuse(503, "busy", "the stand-in is at its concurrency cap", read=True, size=size,
                                marker=marker)
        with stub.cond:
            stub.active += 1
        try:
            self._answer(stub, *parsed, size, arrived)
        finally:
            with stub.cond:
                stub.active -= 1
                stub.cond.notify_all()
            stub.slots.release()

    def _answer(self, stub: Stub, marker, model, stream, content, shape, size, arrived):
        seq, attempt, cap = stub.admit(
            {"client": self.client, "stream": stream, "bytes_in": size, "conn": self.number}, marker)
        if seq is None:
            return self._refuse(403 if cap == "address" else 503, cap, "item refused",
                                read=True, size=size, marker=marker)
        end = {"k": "end", "arrive": seq, "status": 0, "outcome": "", "cancelled": False, "barrier": None,
               "first_byte": None}
        try:
            held = self._hold(stub, marker, attempt, seq, end)
            if held is not None:
                end["outcome"] = held
                if held != "cancelled":
                    end["status"] = 503
                    self._error(503, held, "held work ended without release")
                return
            profile_name, profile = stub.manifest.profile(marker.phase)
            plan = fixtures.attempt_plan(stub.manifest.seed, stub.manifest.version, profile_name, profile, marker,
                                         attempt)
            text, completion, finish = fixtures.expected_output(stub.manifest.seed, stub.manifest.version,
                                                                profile_name, profile, marker, shape["max_tokens"])
            prompt = fixtures.prompt_tokens(content)
            start = time.monotonic()
            self._wait(stub, start + plan.first_byte_ms / 1000)
            end["first_byte"] = stub.clock.now()
            if plan.error is not None:
                end["status"], end["outcome"] = plan.error, "error"
                extra = [("Retry-After", str(profile["retry_after_seconds"]))] if plan.error == 429 else []
                self._error(plan.error, "scheduled_error", "scheduled stand-in error", extra)
                return
            if plan.ending == "before_headers":
                end["outcome"] = "ended_before_headers"
                self._cut()
                return
            name = "chatcmpl-trload-" + hashlib.sha256(
                f"{stub.manifest.seed}:{marker.key}:{attempt}".encode()).hexdigest()[:24]
            usage = {"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion}
            end["status"] = 200
            if stream:
                self._stream(stub, plan, profile, name, int(arrived), model, text, finish, usage, start, end)
            else:
                self._whole(stub, plan, name, int(arrived), model, text, finish, usage, start, end)
        except _Gone:
            end["cancelled"] = True
            end["outcome"] = end["outcome"] or "cancelled"
            self.close_connection = True
        except _Expired:
            end["outcome"] = "expired"
            self.close_connection = True
            if end["first_byte"] is None:
                end["status"] = 503
                try:
                    self._error(503, "stub_expired", "the stand-in has expired")
                except _Gone:
                    end["cancelled"] = True
            else:
                self._cut()
        finally:
            end["bytes_out"] = self.bytes_out
            stub.ledger.write(end)

    def _hold(self, stub: Stub, marker, attempt: int, seq: int, end: dict):
        """Holds the request at its job's barrier, if one holds it. Returns
        None to answer normally, or how the hold ended."""
        with stub.cond:
            barrier = stub.gate(marker)
            if barrier is None:
                return None
            end["barrier"] = barrier.name
            if barrier.held >= barrier.max_held:
                return "barrier_full"
            barrier.held += 1
            stub.held[seq] = {"arrive": seq, "barrier": barrier.name, "job": marker.job, "item": marker.item,
                              "attempt": attempt, "client": self.client, "since": stub.clock.now()}
        stub.ledger.write({"k": "hold", "arrive": seq, "barrier": barrier.name})
        why = None
        try:
            while why is None:
                with stub.cond:
                    if barrier.state == "released":
                        why = "released"
                    elif barrier.state == "timeout":
                        why = "barrier_timeout"
                    elif barrier.state == "expired" or stub.expired is not None:
                        why = "stub_expired"
                    else:
                        stub.cond.wait(0.05)
                if why is None and self._client_gone():
                    why = "cancelled"
        finally:
            with stub.cond:
                barrier.held -= 1
                stub.held.pop(seq, None)
                stub.cond.notify_all()
            stub.ledger.write({"k": "unhold", "arrive": seq, "barrier": barrier.name, "why": why})
        if why == "cancelled":
            self.close_connection = True
            end["cancelled"] = True
        return None if why == "released" else why

    def _client_gone(self) -> bool:
        connection = self.connection
        try:
            readable, _, _ = select.select([connection], [], [], 0)
        except (OSError, ValueError):
            return True
        if not readable:
            return False
        try:
            if isinstance(connection, ssl.SSLSocket):
                data = connection.recv(1)
                if data:
                    self.close_connection = True  # unexpected bytes: answer, then close
            else:
                data = connection.recv(1, socket.MSG_PEEK)
        except (ssl.SSLWantReadError, BlockingIOError):
            return False
        except (OSError, ssl.SSLError):
            return True
        return data == b""

    def _wait(self, stub: Stub, until: float):
        while True:
            if stub.expired is not None or stub.clock.now() >= stub.deadline:
                raise _Expired()
            remaining = until - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(remaining, 0.05))

    def _cut(self):
        self.close_connection = True
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _whole(self, stub, plan, name, created, model, text, finish, usage, start, end):
        body = json.dumps({"id": name, "object": "chat.completion", "created": created, "model": model,
                           "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                                        "finish_reason": finish}], "usage": usage},
                          separators=(",", ":")).encode()
        self._head(200, [("Content-Type", "application/json"), ("Content-Length", str(len(body))),
                         ("Connection", "close" if self.close_connection else "keep-alive")], reply=stub)
        if plan.ending == "mid_body":
            self._send(body[:len(body) // 2], reply=stub)
            end["outcome"] = "ended_mid_body"
            self._cut()
            return
        self._wait(stub, start + max(plan.total_ms, plan.first_byte_ms) / 1000)
        self._send(body, reply=stub)
        end["outcome"] = "answered"

    def _stream(self, stub, plan, profile, name, created, model, text, finish, usage, start, end):
        def event(choices, extra=None) -> bytes:
            document = {"id": name, "object": "chat.completion.chunk", "created": created, "model": model,
                        "choices": choices, **(extra or {})}
            payload = b"data: " + json.dumps(document, separators=(",", ":")).encode() + b"\n\n"
            return b"%x\r\n%s\r\n" % (len(payload), payload)

        self._head(200, [("Content-Type", "text/event-stream"), ("Cache-Control", "no-cache"),
                         ("Transfer-Encoding", "chunked"),
                         ("Connection", "close" if self.close_connection else "keep-alive")], reply=stub)
        self._send(event([{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]), reply=stub)
        pieces = fixtures.chunks(text, profile["tokens_per_chunk"])
        for number, piece in enumerate(pieces):
            if plan.ending == "mid_body" and number == len(pieces) // 2:
                end["outcome"] = "ended_mid_body"
                self._cut()
                return
            self._wait(stub, time.monotonic() + plan.chunk_ms / 1000)
            self._send(event([{"index": 0, "delta": {"content": piece}, "finish_reason": None}]), reply=stub)
        self._wait(stub, start + plan.total_ms / 1000)
        self._send(event([{"index": 0, "delta": {}, "finish_reason": finish}]), reply=stub)
        self._send(event([], {"usage": usage}), reply=stub)
        done = b"data: [DONE]\n\n"
        self._send(b"%x\r\n%s\r\n0\r\n\r\n" % (len(done), done), reply=stub)
        end["outcome"] = "answered"


class _AdminHandler(_Handler):
    def _authorized(self) -> bool:
        stub: Stub = self.server.stub
        authorization = self.headers.get("Authorization", "")
        offered = authorization[7:] if authorization.startswith("Bearer ") else None
        if stub.admin_secret.matches(offered):
            return True
        self.close_connection = True
        stub.ledger.write({"k": "admin", "op": "refused", "client": self.client, "status": 401})
        try:
            self._error(401, "credential", "invalid admin credential")
        except _Gone:
            pass
        return False

    def do_GET(self):  # noqa: N802 - the stdlib's name
        if not self._authorized():
            return
        stub: Stub = self.server.stub
        parts = urlsplit(self.path)
        try:
            if parts.path == "/admin/status":
                return self._json(200, stub.status())
            if parts.path == "/admin/ledger":
                query = parse_qs(parts.query, strict_parsing=bool(parts.query))
                offset = int(query.get("offset", ["0"])[0])
                limit = min(int(query.get("limit", [str(MAX_LEDGER_PAGE)])[0]), MAX_LEDGER_PAGE)
                data, after, size = stub.ledger.page(offset, limit)
                self._head(200, [("Content-Type", "application/x-ndjson"), ("Content-Length", str(len(data))),
                                 ("X-Ledger-Next", str(after)), ("X-Ledger-Size", str(size)),
                                 ("Connection", "keep-alive")])
                return self._send(data)
            self.close_connection = True
            return self._error(404, "route", "no such route")
        except (ValueError, LedgerError) as error:
            self.close_connection = True
            return self._error(400, "bad_request", str(error)[:200])
        except _Gone:
            self.close_connection = True

    def do_POST(self):  # noqa: N802 - the stdlib's name
        if not self._authorized():
            return
        stub: Stub = self.server.stub
        try:
            size = int(self.headers.get("Content-Length", ""))
            if not 0 < size <= MAX_ADMIN_BODY:
                raise ValueError("bad body size")
            document = _strict(self.rfile.read(size))
            path = urlsplit(self.path).path
            if path == "/admin/halt":
                _fields(document, {"run", "manifest_sha256", "expire"})
                if (document["run"] != stub.manifest.run or document["manifest_sha256"] != stub.manifest.sha256
                        or document["expire"] not in (None, "work_deadline", "cleanup")):
                    raise ValueError("invalid halt scope")
                stub.halt(document["expire"])
                return self._json(200, {**document, "closed": True})
            if path == "/admin/allowlist":
                _fields(document, {"cidrs"})
                if type(document["cidrs"]) is not list or any(type(c) is not str for c in document["cidrs"]):
                    raise ValueError("cidrs must be a list of strings")
                stub.set_allowlist(document["cidrs"], self.client)
            elif path == "/admin/barrier":
                _fields(document, {"name", "job", "pass_first_items", "max_hold_seconds", "max_held"})
                numbers = [document[k] for k in ("pass_first_items", "max_hold_seconds", "max_held")]
                if type(document["job"]) is not str or fixtures.parse_custom_id(f"trload-{document['job']}-0") is None \
                        or type(document["name"]) is not str or not 0 < len(document["name"]) <= 64 \
                        or any(type(n) is not int for n in numbers) or numbers[0] < 0 or min(numbers[1:]) < 1:
                    raise ValueError("invalid barrier")
                stub.arm(document["name"], document["job"], *numbers, self.client)
            elif path == "/admin/release":
                _fields(document, {"name"})
                if type(document["name"]) is not str:
                    raise ValueError("invalid name")
                stub.release(document["name"], self.client)
            elif path == "/admin/expire":
                _fields(document, {"reason"})
                if type(document["reason"]) is not str or not 0 < len(document["reason"]) <= 64:
                    raise ValueError("invalid reason")
                stub.expire("admin:" + document["reason"], self.client)
            else:
                self.close_connection = True
                return self._error(404, "route", "no such route")
            return self._json(200, {"ok": True})
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as error:
            self.close_connection = True
            try:
                return self._error(400, "bad_request", str(error)[:200])
            except _Gone:
                pass
        except _Gone:
            self.close_connection = True


def _strict(raw: bytes):
    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result
    document = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    if type(document) is not dict:
        raise ValueError("expected an object")
    return document


def _fields(document: dict, expected: set):
    if set(document) != expected:
        raise ValueError(f"expected exactly the fields {sorted(expected)}")


def serve(manifest: Manifest, ready=None, stop: threading.Event | None = None):
    """Runs the stub until stop is set (or the process is interrupted)."""
    stub = Stub(manifest)
    ports = stub.start()
    if ready is not None:
        ready(ports)
    try:
        (stop or threading.Event()).wait()
    finally:
        stub.close()
