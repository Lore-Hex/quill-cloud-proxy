"""Bounded HTTP calls to the endpoints the manifest names.

One connection per call, so no request is ever sent on a reused connection
whose state is unknown. Certificates and host names are always verified;
there is no switch to turn that off. A call may be sent to one chosen
address while keeping the endpoint's TLS name, as the design's direct path
to one instance requires; the attestation check that path also needs is not
done here.

Errors carry only the exception's type and whether the request was fully
sent, never headers, so a credential cannot reach an error message.
"""
from __future__ import annotations

from collections.abc import Callable
import http.client
import ipaddress
import json
import socket
import ssl
import time
from urllib.parse import urlsplit

# A result stream may run this many per-read timeouts in total.
STREAM_DEADLINE_FACTOR = 10


class CallError(Exception):
    """The call failed in transport. sent says whether the whole request had
    been written to the connection: if not, the server cannot have acted on
    it."""

    def __init__(self, reason: str, sent: bool, certificate: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.sent = sent
        self.certificate = certificate


class _PinnedConnection(http.client.HTTPSConnection):
    """Connects to one address and verifies the certificate for the
    endpoint's TLS name."""

    def __init__(self, address: str, name: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(name, port, timeout=timeout, context=context)
        self._address = address

    def connect(self):
        raw = socket.create_connection((self._address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class Endpoint:
    def __init__(self, url: str, ca_file: str | None, connect_timeout: float):
        parts = urlsplit(url)
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.base = parts.path.rstrip("/")
        self.connect_timeout = connect_timeout
        self._context = None
        if self.scheme == "https":
            context = ssl.create_default_context(cafile=ca_file)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            self._context = context

    @property
    def host_header(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        return host if self.port == default else f"{host}:{self.port}"

    def _connection(self, timeout: float, via: str | None) -> http.client.HTTPConnection:
        if via is not None:
            address = str(ipaddress.ip_address(via))
            if self.scheme != "https":
                raise CallError("via needs https", sent=False)
            return _PinnedConnection(address, self.host, self.port, timeout, self._context)
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self._context)
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)

    def call(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None,
             timeout: float = 30.0, deadline: float | None = None, via: str | None = None,
             before_send: Callable[[], None] | None = None) -> "Response":
        """Sends one request and returns once the status line and headers are
        read. The body is read through the Response, within the deadline."""
        connection = self._connection(min(timeout, self.connect_timeout), via)
        sent = False
        try:
            connection.connect()
            connection.sock.settimeout(timeout)
            connection.timeout = timeout
            all_headers = {"Host": self.host_header, "Connection": "close", "Accept-Encoding": "identity"}
            all_headers.update(headers or {})
            if body is not None:
                all_headers["Content-Length"] = str(len(body))
            connection.putrequest(method, self.base + path, skip_host=True, skip_accept_encoding=True)
            for name, value in all_headers.items():
                connection.putheader(name, value)
            # endheaders writes the buffered headers and request body.
            if before_send is not None:
                before_send()
            connection.endheaders(body)
            sent = True
            response = connection.getresponse()
        except CallError:
            connection.close()
            raise
        except ssl.SSLCertVerificationError:
            connection.close()
            raise CallError("SSLCertVerificationError", sent=False, certificate=True) from None
        except (OSError, http.client.HTTPException, ValueError) as error:
            connection.close()
            raise CallError(type(error).__name__, sent=sent) from None
        return Response(connection, response, time.monotonic() + (deadline or timeout))


class Response:
    def __init__(self, connection, response, deadline: float):
        self._connection = connection
        self._response = response
        self._deadline = deadline
        self.status = response.status
        self.headers = {name.lower(): value for name, value in response.getheaders()[:100]}

    def read(self, size: int = 65536) -> bytes:
        if time.monotonic() > self._deadline:
            raise CallError("deadline", sent=True)
        try:
            return self._response.read1(size) if size > 0 else b""
        except (OSError, http.client.HTTPException, ValueError) as error:
            raise CallError(type(error).__name__, sent=True) from None

    def body(self, limit: int) -> bytes:
        """The whole body, refused beyond limit bytes."""
        chunks, total = [], 0
        while True:
            chunk = self.read(65536)
            if not chunk:
                return b"".join(chunks)
            total += len(chunk)
            if total > limit:
                raise CallError("body_too_large", sent=True)
            chunks.append(chunk)

    def json(self, limit: int):
        raw = self.body(limit)
        try:
            return strict_loads(raw)
        except ValueError:
            raise CallError("malformed_json", sent=True) from None

    def close(self):
        # With "Connection: close" the response owns the socket.
        self._response.close()
        self._connection.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def strict_loads(raw: bytes):
    """JSON with no duplicate keys and no non-finite numbers."""
    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    def constant(_name):
        raise ValueError("non-finite number")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except RecursionError:
        raise ValueError("JSON too deeply nested") from None


def bearer(secret) -> dict:
    return {"Authorization": "Bearer " + secret.reveal()}
