"""Synthetic items and the seeded response plan.

Every item's prompt is harness data: one line that carries the run marker
and the item's place in the run, padded to the approved size. Nothing in it
comes from a customer. The stub refuses any body that is not exactly such a
line, and answers each item with text that the verifier can predict from
the same manifest: a deterministic result marker, then filler words.

The stub and the verifier both derive their numbers here, from the manifest
seed and schedule version, so a schedule is reproducible and a result that
belongs to another item cannot pass as this one's.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re

TEXT_PREFIX = "trload/1"
RESULT_WORD = "trload-result/1"
ERROR_STATUSES = (429, 500, 502, 503, 504)
_TEXT = re.compile(
    r"trload/1 run=(?P<run>[a-z0-9][a-z0-9-]{0,39}) phase=(?P<phase>[a-z0-9][a-z0-9-]{0,31})"
    r" kind=(?P<kind>managed|pool) job=(?P<job>[sc][1-9][0-9]{0,8}) item=(?P<item>0|[1-9][0-9]{0,4}) pad=x*")
_CUSTOM_ID = re.compile(r"trload-(?P<job>[sc][1-9][0-9]{0,8})-(?P<item>0|[1-9][0-9]{0,4})")


@dataclass(frozen=True)
class Marker:
    """What one item's text says about it."""
    run: str
    phase: str
    kind: str
    job: str
    item: int

    @property
    def key(self) -> str:
        return f"{self.job}:{self.item}"

    def record(self) -> dict:
        return {"run": self.run, "phase": self.phase, "kind": self.kind, "job": self.job, "item": self.item}


@dataclass(frozen=True)
class AttemptPlan:
    """How the stub answers one attempt of one item."""
    first_byte_ms: int
    chunk_ms: int
    total_ms: int
    error: int | None
    ending: str | None  # None, "before_headers" or "mid_body"


def base_text(run: str, phase: str, kind: str, job: str, item: int) -> str:
    return f"{TEXT_PREFIX} run={run} phase={phase} kind={kind} job={job} item={item} pad="


def item_text(run: str, phase: str, kind: str, job: str, item: int, text_bytes: int) -> str:
    """The item's prompt, exactly text_bytes long (ASCII)."""
    head = base_text(run, phase, kind, job, item)
    if len(head) > text_bytes:
        raise ValueError("text_bytes is shorter than the item marker")
    return head + "x" * (text_bytes - len(head))


def parse_text(text: object) -> Marker | None:
    if type(text) is not str:
        return None
    match = _TEXT.fullmatch(text)
    if match is None:
        return None
    return Marker(match["run"], match["phase"], match["kind"], match["job"], int(match["item"]))


def custom_id(job: str, item: int) -> str:
    return f"trload-{job}-{item}"


def parse_custom_id(value: object) -> tuple[str, int] | None:
    if type(value) is not str:
        return None
    match = _CUSTOM_ID.fullmatch(value)
    return (match["job"], int(match["item"])) if match else None


def result_id(batch_id: str, cid: str) -> str:
    """The gateway's result id (enclave-go/internal/batch/service.go, resultID)."""
    return "batch_req_" + hashlib.sha256((batch_id + "\x00" + cid).encode()).hexdigest()[:24]


def prompt_tokens(text: str) -> int:
    return len(text.split())


def draw(seed: int, *parts: object) -> float:
    """A uniform value in [0, 1), fixed by the seed and the parts."""
    material = "\x00".join([str(seed), *map(str, parts)]).encode()
    return int.from_bytes(hashlib.sha256(material).digest()[:8], "big") / 2.0 ** 64


def pick(seed: int, bounds: tuple[int, int], *parts: object) -> int:
    low, high = bounds
    return low + min(high - low, int(draw(seed, *parts) * (high - low + 1)))


def result_marker(seed: int, run: str, job: str, item: int) -> str:
    material = f"{RESULT_WORD}\x00{seed}\x00{run}\x00{job}\x00{item}".encode()
    return hashlib.sha256(material).hexdigest()[:24]


def expected_output(seed: int, version: int, profile_name: str, profile: dict, marker: Marker,
                    max_tokens: int) -> tuple[str, int, str]:
    """The answer text, its completion tokens and finish reason for an item.
    The same for every attempt of the item, so a retry cannot change it."""
    tokens = pick(seed, profile["output_tokens"], version, "output", profile_name, marker.run, marker.job,
                  marker.item)
    finish = "stop"
    if tokens > max_tokens:
        tokens, finish = max_tokens, "length"
    words = [RESULT_WORD, result_marker(seed, marker.run, marker.job, marker.item)] + ["x"] * (tokens - 2)
    return " ".join(words[:tokens]), tokens, finish


def attempt_plan(seed: int, version: int, profile_name: str, profile: dict, marker: Marker,
                 attempt: int) -> AttemptPlan:
    parts = (version, profile_name, marker.run, marker.job, marker.item, attempt)
    roll = int(draw(seed, "error", *parts) * 10_000)
    error, edge = None, 0
    for status in ERROR_STATUSES:
        edge += profile["errors_bps"][str(status)]
        if roll < edge:
            error = status
            break
    ending = None
    if error is None:
        roll = int(draw(seed, "ending", *parts) * 10_000)
        if roll < profile["end_before_headers_bps"]:
            ending = "before_headers"
        elif roll < profile["end_before_headers_bps"] + profile["end_mid_body_bps"]:
            ending = "mid_body"
    return AttemptPlan(first_byte_ms=pick(seed, profile["first_byte_ms"], "first_byte", *parts),
                       chunk_ms=pick(seed, profile["chunk_ms"], "chunk", *parts),
                       total_ms=pick(seed, profile["total_ms"], "total", *parts),
                       error=error, ending=ending)


def chunks(text: str, tokens_per_chunk: int) -> list[str]:
    """Stream deltas whose concatenation is exactly text."""
    words = text.split(" ")
    pieces = []
    for start in range(0, len(words), tokens_per_chunk):
        piece = " ".join(words[start:start + tokens_per_chunk])
        pieces.append(piece if start == 0 else " " + piece)
    return pieces


def item_body(text: str, max_tokens: int) -> dict:
    return {"messages": [{"role": "user", "content": text}], "max_tokens": max_tokens}


def create_body(endpoint: str, model: str, pool: dict | None, run: str, phase: str, kind: str, job: str,
                items: int, text_bytes: int, max_tokens: int) -> bytes:
    """The full create body. endpoint and model come before requests, and
    the pool block too (enclave-go/internal/batch/validate.go)."""
    document: dict = {"endpoint": endpoint, "model": model}
    if pool is not None:
        document["pool"] = pool
    document["requests"] = [
        {"custom_id": custom_id(job, item),
         "body": item_body(item_text(run, phase, kind, job, item, text_bytes), max_tokens)}
        for item in range(items)]
    return json.dumps(document, separators=(",", ":")).encode()
