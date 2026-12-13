"""The streamed result verifier ("Driver, rates and limits": "Stream final
results to a bounded verifier; check every expected item once, status,
marker, usage and terminal count").

GET /api/beta/batches/{id} answers with the batch object; when the batch is
completed or expired, its "results" array is streamed one item at a time
(enclave-go/cmd/enclave/batch.go, writePreparedBatch). This reader never
holds more than one item: it scans the stream with a bounded buffer, parses
one value at a time and checks it, and keeps only counts, a running hash
and the set of item indexes seen. The stream as a whole, each item and each
other field have their own byte bounds.

A refusal names what failed. It is not a failed item: an item the gateway
answered with an error is counted as failed, while an item whose answer
does not match what the stand-in was scheduled to say (another item's
marker, other usage, a nonzero charge, a duplicate, an unknown id) refuses
the whole result. An interrupted stream is refused as incomplete, as the
gateway intends ("makes clients retry instead of accepting partial
results").
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Callable

from . import fixtures

TERMINAL = ("completed", "failed", "expired", "cancelled")
STATUSES = ("validating", "in_progress", "finalizing", "cancelling") + TERMINAL
WITH_RESULTS = ("completed", "expired")
MAX_FIELD_BYTES = 1 << 16
COST_FIELDS = ("cost", "cost_microdollars", "total_cost_microdollars")
_SPACE = b" \t\r\n"
_SCALAR = frozenset(b"-+.0123456789eEtrufalsn")


class Refusal(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Expectation:
    """What one job's results must be, from the journal and the manifest."""
    batch_id: str
    kind: str
    job: str
    phase: str
    items: int
    order_id: str | None
    run: str
    seed: int
    version: int
    profile_name: str
    profile: dict
    text_bytes: int
    max_tokens: int


@dataclass(frozen=True)
class Limits:
    max_stream_bytes: int
    max_item_bytes: int


def _loads(raw: bytes):
    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise Refusal("duplicate_key", key[:64])
            result[key] = value
        return result

    def constant(name):
        raise Refusal("malformed_json", "non-finite number")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Refusal("malformed_json") from None


class _Source:
    """A byte stream read in pieces, with a bound on the total."""

    def __init__(self, read: Callable[[int], bytes], limit: int):
        self._read = read
        self._limit = limit
        self.total = 0
        self.buffer = bytearray()
        self.position = 0
        self.ended = False

    def _more(self) -> bool:
        if self.ended:
            return False
        data = self._read(65536)
        if not data:
            self.ended = True
            return False
        self.total += len(data)
        if self.total > self._limit:
            raise Refusal("stream_too_large")
        self.buffer += data
        return True

    def _compact(self):
        if self.position > 65536:
            del self.buffer[:self.position]
            self.position = 0

    def peek(self) -> int | None:
        """The next byte that is not whitespace, without taking it."""
        while True:
            while self.position < len(self.buffer) and self.buffer[self.position] in _SPACE:
                self.position += 1
            if self.position < len(self.buffer):
                return self.buffer[self.position]
            self._compact()
            if not self._more():
                return None

    def take(self) -> int:
        byte = self.peek()
        if byte is None:
            raise Refusal("incomplete_stream")
        self.position += 1
        return byte

    def expect(self, byte: bytes):
        if self.take() != byte[0]:
            raise Refusal("malformed_json", f"expected {byte.decode()}")

    def value(self, limit: int, code: str) -> bytes:
        """The raw bytes of the next JSON value, at most limit long. Only its
        extent is found here; json.loads checks its syntax."""
        self._compact()
        first = self.peek()
        if first is None:
            raise Refusal("incomplete_stream")
        start = index = self.position
        depth, in_string, escaped = 0, first == 0x22, False
        index += 1
        while True:
            if index - start > limit:
                raise Refusal(code)
            if index >= len(self.buffer):
                if self._more():
                    continue
                if first in _SCALAR:
                    break  # a scalar may end the stream
                raise Refusal("incomplete_stream")
            byte = self.buffer[index]
            if first in _SCALAR:
                if byte not in _SCALAR:
                    break
            elif in_string:
                if escaped:
                    escaped = False
                elif byte == 0x5C:  # backslash
                    escaped = True
                elif byte == 0x22:  # quote
                    in_string = False
                    if first == 0x22:
                        index += 1
                        break
            elif first not in b"{[":
                raise Refusal("malformed_json")
            elif byte == 0x22:
                in_string = True
            elif byte in b"{[":
                depth += 1
            elif byte in b"}]":
                if depth == 0:
                    index += 1
                    break
                depth -= 1
            index += 1
        raw = bytes(self.buffer[start:index])
        self.position = index
        return raw


def read_batch(read: Callable[[int], bytes], limits: Limits, on_item: Callable[[dict, dict], None],
               fields: dict | None = None) -> dict:
    """Reads one batch object. Calls on_item(item, fields_so_far) for each
    result and returns the other fields; "results" is None when the answer
    had none, or the number of items streamed."""
    source = _Source(read, limits.max_stream_bytes)
    source.expect(b"{")
    if fields is None:
        fields = {}
    while True:
        key = _loads(source.value(MAX_FIELD_BYTES, "field_too_large"))
        if type(key) is not str:
            raise Refusal("malformed_json", "object key")
        if key in fields:
            raise Refusal("duplicate_key", key[:64])
        source.expect(b":")
        if key == "results":
            if source.peek() == ord("n"):
                if _loads(source.value(16, "malformed_json")) is not None:
                    raise Refusal("malformed_json", "results")
                fields["results"] = None
            else:
                source.expect(b"[")
                count = 0
                if source.peek() == ord("]"):
                    source.take()
                else:
                    while True:
                        on_item(_loads(source.value(limits.max_item_bytes, "item_too_large")), fields)
                        count += 1
                        separator = source.take()
                        if separator == ord("]"):
                            break
                        if separator != ord(","):
                            raise Refusal("malformed_json", "results separator")
                fields["results"] = count
        else:
            fields[key] = _loads(source.value(MAX_FIELD_BYTES, "field_too_large"))
        separator = source.take()
        if separator == ord("}"):
            break
        if separator != ord(","):
            raise Refusal("malformed_json", "object separator")
    if source.peek() is not None:
        raise Refusal("trailing_data")
    return fields


def _int(value) -> bool:
    return type(value) is int


def _zero(value) -> bool:
    return type(value) in (int, float) and value == 0


class _Check:
    """The checks one job's stream must pass."""

    def __init__(self, expect: Expectation | None, resolve: Callable[[str], Expectation | None] | None):
        self.expect = expect
        self.resolve = resolve
        self.seen: set[int] = set()
        self.last = -1
        self.ok = 0
        self.failed = 0
        self.errors: dict[str, int] = {}
        self.digest = hashlib.sha256()

    def item(self, item, fields: dict):
        for name in ("id", "status", "request_counts"):
            if name not in fields:
                raise Refusal("results_before_fields", name)
        if type(item) is not dict or set(item) != {"id", "custom_id", "response", "error"}:
            raise Refusal("item_shape")
        parsed = fixtures.parse_custom_id(item["custom_id"])
        if parsed is None:
            raise Refusal("unknown_item", "custom_id")
        if self.expect is None:
            self.expect = self.resolve(parsed[0]) if self.resolve else None
            if self.expect is None:
                raise Refusal("unknown_item", "job")
        expect = self.expect
        if fields["id"] != expect.batch_id:
            raise Refusal("batch_id")
        job, index = parsed
        if job != expect.job or index >= expect.items:
            raise Refusal("unknown_item", item["custom_id"])
        if index in self.seen:
            raise Refusal("duplicate_item", item["custom_id"])
        if index < self.last:
            raise Refusal("out_of_order", item["custom_id"])
        self.seen.add(index)
        self.last = index
        if item["id"] != fixtures.result_id(fields["id"], item["custom_id"]):
            raise Refusal("result_id", item["custom_id"])
        self.digest.update(json.dumps(item, sort_keys=True, separators=(",", ":")).encode() + b"\n")
        if item["response"] is None:
            error = item["error"]
            if type(error) is not dict:
                raise Refusal("item_shape", "error")
            code = error.get("code")
            code = code if type(code) is str and len(code) <= 64 else "unknown"
            self.errors[code] = self.errors.get(code, 0) + 1
            self.failed += 1
            return
        if item["error"] is not None:
            raise Refusal("item_shape", "response and error")
        self._answer(item["response"], index, item["custom_id"])
        self.ok += 1

    def _answer(self, response, index: int, cid: str):
        expect = self.expect
        if type(response) is not dict or not _int(response.get("status_code")) \
                or not 200 <= response["status_code"] < 300 or type(response.get("body")) is not dict:
            raise Refusal("response_shape", cid)
        marker = fixtures.Marker(expect.run, expect.phase, expect.kind, expect.job, index)
        text, completion, finish = fixtures.expected_output(expect.seed, expect.version, expect.profile_name,
                                                            expect.profile, marker, expect.max_tokens)
        prompt = fixtures.prompt_tokens(fixtures.item_text(expect.run, expect.phase, expect.kind, expect.job, index,
                                                           expect.text_bytes))
        body = response["body"]
        choices = body.get("choices")
        if type(choices) is not list or not choices or type(choices[0]) is not dict \
                or type(choices[0].get("message")) is not dict:
            raise Refusal("response_shape", cid)
        if choices[0]["message"].get("content") != text:
            raise Refusal("content", cid)
        if choices[0].get("finish_reason") != finish:
            raise Refusal("finish_reason", cid)
        usage = body.get("usage")
        if type(usage) is not dict or not _int(usage.get("prompt_tokens")) \
                or not _int(usage.get("completion_tokens")):
            raise Refusal("usage", cid)
        if usage["prompt_tokens"] != prompt or usage["completion_tokens"] != completion \
                or ("total_tokens" in usage and usage["total_tokens"] != prompt + completion):
            raise Refusal("usage", cid)
        for name in COST_FIELDS:
            if name in usage and not _zero(usage[name]):
                raise Refusal("nonzero_cost", cid)


_UNTRUSTED_STATUS_REFUSALS = frozenset({
    "incomplete_stream", "malformed_json", "duplicate_key", "trailing_data",
    "batch_id", "unknown_item", "pool", "batch_shape", "results_before_fields",
    "stream_too_large", "field_too_large",
})


def _refusal_status(fields: dict, check: _Check, refusal: str, complete: bool) -> str | None:
    """Status from a refused read only when the stream already established
    valid batch identity and status, never on framing/identity/pool mismatches
    or incomplete streams."""
    if refusal in _UNTRUSTED_STATUS_REFUSALS:
        return None
    status = fields.get("status")
    if type(status) is not str or status not in STATUSES or fields.get("object") != "batch":
        return None
    expect = check.expect
    if expect is not None:
        if fields.get("id") != expect.batch_id:
            return None
        if complete and expect.kind == "pool" and "pool" not in fields:
            return None
        if "pool" in fields:
            pool = fields["pool"]
            if expect.kind != "pool" or type(pool) is not dict or pool.get("min_privacy") != "open" \
                    or (expect.order_id is not None and pool.get("order_id") != expect.order_id):
                return None
    return status


def verify(read: Callable[[int], bytes], limits: Limits, expect: Expectation | None = None,
           resolve: Callable[[str], Expectation | None] | None = None) -> dict:
    """Reads and checks one GET answer. With no expectation, the job is
    taken from the first result's custom_id through resolve. Returns the
    verdict: refusal is None when every check passed."""
    check = _Check(expect, resolve)
    verdict: dict = {"refusal": None, "detail": "", "status": None, "batch_id": None, "total": None,
                     "completed": None, "failed": None, "results": None, "items_ok": 0, "items_failed": 0,
                     "items_missing": None, "errors": {}, "result_sha256": None, "job": None, "order_id": None}
    fields: dict = {}
    complete = False
    try:
        read_batch(read, limits, check.item, fields)
        complete = True
        _batch(fields, check)
        verdict.update(status=fields["status"], batch_id=fields["id"], total=fields["request_counts"]["total"],
                       completed=fields["request_counts"]["completed"], failed=fields["request_counts"]["failed"],
                       results=fields["results"])
        pool = fields.get("pool")
        if type(pool) is dict and type(pool.get("order_id")) is str and 0 < len(pool["order_id"]) <= 128:
            verdict["order_id"] = pool["order_id"]
        if fields["results"] is not None:
            verdict.update(items_missing=check.expect.items - len(check.seen) if check.expect else 0,
                           result_sha256=check.digest.hexdigest())
    except Refusal as refusal:
        verdict.update(refusal=refusal.code, detail=refusal.detail[:200],
                       status=_refusal_status(fields, check, refusal.code, complete))
    verdict.update(items_ok=check.ok, items_failed=check.failed, errors=check.errors,
                   job=check.expect.job if check.expect else None)
    return verdict


def _batch(fields: dict, check: _Check):
    for name in ("id", "object", "status", "request_counts", "results"):
        if name not in fields:
            raise Refusal("batch_shape", name)
    expect = check.expect
    if fields["object"] != "batch" or fields["status"] not in STATUSES:
        raise Refusal("batch_shape", "object or status")
    counts = fields["request_counts"]
    if type(counts) is not dict or set(counts) != {"total", "completed", "failed"} \
            or not all(_int(value) and value >= 0 for value in counts.values()):
        raise Refusal("batch_shape", "request_counts")
    if expect is not None:
        if fields["id"] != expect.batch_id:
            raise Refusal("batch_id")
        if counts["total"] != expect.items:
            raise Refusal("counts", "total")
        pool = fields.get("pool")
        if expect.kind == "pool":
            if type(pool) is not dict or pool.get("min_privacy") != "open" \
                    or (expect.order_id is not None and pool.get("order_id") != expect.order_id):
                raise Refusal("pool", "order or privacy")
        elif "pool" in fields:
            raise Refusal("pool", "managed batch with a pool block")
    usage = fields.get("usage")
    if usage is not None:
        if type(usage) is not dict or not _zero(usage.get("cost")):
            raise Refusal("nonzero_cost", "batch")
    status = fields["status"]
    if status not in WITH_RESULTS:
        if fields["results"] is not None:
            raise Refusal("unexpected_results", status)
        return
    if fields["results"] is None:
        raise Refusal("missing_results", status)
    if expect is None:
        if fields["results"]:
            raise Refusal("unknown_item", "job")
        raise Refusal("unattributed", "no result names the job")
    if counts["completed"] != check.ok or counts["failed"] != check.failed:
        raise Refusal("counts", "results disagree with request_counts")
    if status == "completed":
        if len(check.seen) != expect.items:
            raise Refusal("missing_item", f"{expect.items - len(check.seen)} missing")
        if fields.get("error") is not None:
            raise Refusal("batch_shape", "error on a completed batch")
