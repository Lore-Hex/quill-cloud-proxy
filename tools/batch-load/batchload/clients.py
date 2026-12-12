"""Clients for the stub's administration interface and for the control
plane's run operations.

The control-plane operations are piece 2's to build (the load-test design's
L4 and "Pieces to build and review", row 2). This harness calls them at
control_plane.url with the bearer credential in control_plane.credential_file,
and expects exactly:

* POST {url}/stop, body {"run": RUN, "reason": REASON}: stop new synthetic
  authorizations and grants for the run, including cached authorizations
  and grants already issued, while settlement, cancel and cleanup keep
  working. Idempotent. Answer 200 {"run": RUN, "stopped": true} only after
  confirming admission closure at this run's stub and the end of every
  prior dispatch permission. A pending or failed answer needs another
  request. Only the control plane can confirm this across all boots.
* POST {url}/orders/cancel, body {"run": RUN, "order_id": ID}: the owner
  operation that cancels one Pool order of the run. Answer 200
  {"run": RUN, "order_id": ID, "status": "cancelled" | "ended"}.
* GET {url}/receipts?run=RUN: the run's restricted counters and receipts.
  Answer 200 {"run": RUN, "batches": [{"batch_id": ID, "kind": "managed" |
  "pool"}], "charges_microdollars": N, "holds_microdollars": N,
  "payouts_microdollars": N, "open_orders": N, "open_grants": N,
  "real_provider_routes": N, "stopped": BOOL}, where batches lists every
  batch the control plane has seen for the run's key (a Pool batch from its
  order registration, a managed batch from its first authorization), each
  once.
"""
from __future__ import annotations

import json
import re
from urllib.parse import quote

from .ownerfiles import read_secret
from .httpclient import CallError, Endpoint, bearer, strict_loads
from .manifest import Manifest

MAX_ANSWER_BYTES = 1 << 20
MAX_RECEIPTS_BYTES = 64 << 20
_BATCH_ID = re.compile(r"batch_(pool_)?[0-9a-f]{32}")
_COUNTERS = ("charges_microdollars", "holds_microdollars", "payouts_microdollars", "open_orders", "open_grants",
             "real_provider_routes")


class AnswerError(Exception):
    """A service answered, but not as the contract says."""


class _Service:
    def __init__(self, config: dict):
        self.endpoint = Endpoint(config["url"], config["ca_file"], config["timeout_seconds"])
        self.config = config
        self._secret = None

    def _headers(self, body: bool) -> dict:
        if self._secret is None:
            self._secret = read_secret(self.config["credential_file"])
        headers = bearer(self._secret)
        if body:
            headers["Content-Type"] = "application/json"
        return headers

    def _call(self, method: str, path: str, document=None, limit: int = MAX_ANSWER_BYTES):
        body = None if document is None else json.dumps(document, separators=(",", ":")).encode()
        timeout = self.config["timeout_seconds"]
        with self.endpoint.call(method, path, body, self._headers(body is not None), timeout=timeout,
                                deadline=timeout) as response:
            raw = response.body(limit)
            if response.status != 200:
                raise AnswerError(f"{method} {path.split('?')[0]} answered {response.status}")
            try:
                answer = strict_loads(raw)
            except ValueError:
                raise AnswerError(f"{method} {path.split('?')[0]} answered malformed JSON") from None
            if type(answer) is not dict:
                raise AnswerError(f"{method} {path.split('?')[0]} answered a non-object")
            return answer


class StubAdmin(_Service):
    def __init__(self, manifest: Manifest):
        super().__init__(manifest["stub_admin"])
        self.run = manifest.run
        self.digest = manifest.sha256

    def halt(self, expire: str | None = None):
        """Close admission permanently. Expiry also ends existing responses."""
        scope = {"run": self.run, "manifest_sha256": self.digest, "expire": expire}
        answer = self._call("POST", "/admin/halt", scope)
        if answer != {**scope, "closed": True} or answer.get("closed") is not True:
            raise AnswerError("missing stub closure confirmation")

    def status(self) -> dict:
        return self._call("GET", "/admin/status")

    def ledger_page(self, offset: int, limit: int) -> tuple[bytes, int, int]:
        timeout = self.config["timeout_seconds"]
        with self.endpoint.call("GET", f"/admin/ledger?offset={offset}&limit={limit}", None,
                                self._headers(False), timeout=timeout, deadline=timeout) as response:
            data = response.body(limit + 1)
            if response.status != 200:
                raise AnswerError(f"ledger page answered {response.status}")
            try:
                after, size = int(response.headers["x-ledger-next"]), int(response.headers["x-ledger-size"])
            except (KeyError, ValueError):
                raise AnswerError("ledger page without its offsets") from None
            if after != offset + len(data) or after > size or (not data and after < size) \
                    or (data and not data.endswith(b"\n")):
                raise AnswerError("ledger page offsets disagree with its data")
            return data, after, size

    def arm(self, name: str, job: str, pass_first: int, max_hold: int, max_held: int):
        self._call("POST", "/admin/barrier", {"name": name, "job": job, "pass_first_items": pass_first,
                                              "max_hold_seconds": max_hold, "max_held": max_held})

    def release(self, name: str):
        self._call("POST", "/admin/release", {"name": name})

    def expire(self, reason: str):
        self._call("POST", "/admin/expire", {"reason": reason})

    def allowlist(self, cidrs: list[str]):
        self._call("POST", "/admin/allowlist", {"cidrs": cidrs})


class ControlPlane(_Service):
    def __init__(self, manifest: Manifest):
        super().__init__(manifest["control_plane"])
        self.run = manifest.run

    def stop(self, reason: str) -> dict:
        answer = self._call("POST", "/stop", {"run": self.run, "reason": reason})
        if answer != {"run": self.run, "stopped": True} or answer.get("stopped") is not True:
            raise AnswerError("stop answered outside the contract")
        return answer

    def cancel_order(self, order_id: str) -> dict:
        answer = self._call("POST", "/orders/cancel", {"run": self.run, "order_id": order_id})
        if set(answer) != {"run", "order_id", "status"} or answer["run"] != self.run \
                or answer["order_id"] != order_id or answer["status"] not in ("cancelled", "ended"):
            raise AnswerError("order cancel answered outside the contract")
        return answer

    def receipts(self) -> dict:
        answer = self._call("GET", "/receipts?run=" + quote(self.run, safe=""), limit=MAX_RECEIPTS_BYTES)
        expected = {"run", "batches", "stopped", *_COUNTERS}
        if set(answer) != expected or answer["run"] != self.run or type(answer["stopped"]) is not bool \
                or any(type(answer[name]) is not int or answer[name] < 0 for name in _COUNTERS) \
                or type(answer["batches"]) is not list:
            raise AnswerError("receipts answered outside the contract")
        listed = set()
        for entry in answer["batches"]:
            if type(entry) is not dict or set(entry) != {"batch_id", "kind"} \
                    or type(entry["batch_id"]) is not str or not _BATCH_ID.fullmatch(entry["batch_id"]) \
                    or entry["kind"] != ("pool" if entry["batch_id"].startswith("batch_pool_") else "managed"):
                raise AnswerError("receipts list a batch outside the contract")
            if entry["batch_id"] in listed:
                raise AnswerError("receipts list a batch twice")
            listed.add(entry["batch_id"])
        return answer


__all__ = ["AnswerError", "CallError", "ControlPlane", "StubAdmin"]
