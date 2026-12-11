"""The bounded rewrite helper ("Rewrite under contention", L8).

It touches exactly one object: the active record of the job the driver made
for the rewrite case, named by the job's batch id as the gateway names it
(enclave-go/internal/batch: activeJobName, auctionActiveJobName). It never
lists. It reads the object and its generation, then writes the same bytes
to the same name with ifGenerationMatch set to that generation, the way the
gateway writes (uploadType=media, application/octet-stream), so no record
field, lease, side field or MAC changes. A precondition refusal means a
worker wrote first; a success means the next conditional write of the old
worker must fail. Either is the contention the case needs.

Each job has at most helper.max_attempts attempts (a read, then a
conditional write), counted across invocations from the receipts. Receipts keep names, generations, byte
hashes and sizes, times and status, never bodies. The observe command reads
only the object's metadata, a bounded number of times, to show the
generations that follow.

The token file holds an access token for the helper's identity, which piece
5 grants read and conditional write on the exact object name only.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import sys
from urllib.parse import quote, urlencode

from .credentials import read_secret
from .driver import Clock, state_paths
from .httpclient import CallError, Endpoint, bearer, strict_loads
from .journal import fold, read_records
from .manifest import Manifest

ACTIVE = {"managed": "trustedrouter-batches/v1/active/", "pool": "trustedrouter-batches/v1/auction/active/"}
_BATCH_ID = {"managed": re.compile(r"batch_[0-9a-f]{32}"), "pool": re.compile(r"batch_pool_[0-9a-f]{32}")}
MAX_OBSERVE_READS = 100
MAX_METADATA_BYTES = 65536


class HelperRefused(Exception):
    pass


class Helper:
    def __init__(self, manifest: Manifest, clock: Clock | None = None, out=None):
        self.m = manifest
        self.config = manifest["helper"]
        self.clock = clock or Clock()
        self.out = out or sys.stdout
        self.paths = state_paths(manifest)
        self.storage = Endpoint(self.config["storage_url"], self.config["ca_file"], self.config["timeout_seconds"])
        self._descriptor = None

    def target(self, name: str) -> tuple[str, str]:
        """The case job's batch id and the one object name it may touch."""
        records, _, _ = read_records(self.paths["journal"])
        if any(r["k"] == "open" and r["manifest_sha256"] != self.m.sha256 for r in records):
            raise HelperRefused("the journal belongs to another manifest")
        job = fold(records).jobs.get(name)
        if job is None or job.case != "rewrite":
            raise HelperRefused(f"{name} is not a job made for the rewrite case")
        if job.batch_id is None or not _BATCH_ID[job.kind].fullmatch(job.batch_id):
            raise HelperRefused(f"{name} has no batch id")
        return job.batch_id, ACTIVE[job.kind] + job.batch_id + ".json"

    def _open(self):
        path = self.paths["helper"]
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        self._descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(self._descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self._descriptor)
            raise HelperRefused("another helper is running") from None

    def _close(self):
        os.close(self._descriptor)
        self._descriptor = None

    def _receipt(self, record: dict):
        line = json.dumps({"t": self.clock.now(), **record}, separators=(",", ":"), sort_keys=True).encode()
        view = memoryview(line + b"\n")
        while view:
            view = view[os.write(self._descriptor, view):]
        os.fsync(self._descriptor)

    def _attempts_so_far(self, job: str) -> int:
        records, _, _ = read_records(self.paths["helper"])
        return sum(1 for record in records if record["k"] == "read" and record["job"] == job)

    def _headers(self) -> dict:
        return bearer(read_secret(self.config["token_file"]))

    def _object_path(self, name: str) -> str:
        return f"/storage/v1/b/{quote(self.config['bucket'], safe='')}/o/{quote(name, safe='')}"

    def rewrite(self, job: str) -> int:
        batch_id, name = self.target(job)
        self._open()
        try:
            done = self._attempts_so_far(job)
            if done >= self.config["max_attempts"]:
                raise HelperRefused(f"{job} has had its {self.config['max_attempts']} attempts")
            for attempt in range(done + 1, self.config["max_attempts"] + 1):
                if attempt > done + 1:
                    self.clock.sleep(1.0)
                read = self._read(job, batch_id, name, attempt)
                if read is None:
                    return 6
                data, generation = read
                if data is None:
                    continue
                status = self._write(job, batch_id, name, attempt, data, generation)
                if status in (200, 201, 412):
                    self._say(f"{job}: conditional write answered {status}"
                              f" ({'the helper won' if status != 412 else 'a worker wrote first'})")
                    return 0
            self._say(f"{job}: no definite answer within the attempts")
            return 7
        finally:
            self._close()

    def _read(self, job, batch_id, name, attempt):
        timeout = self.config["timeout_seconds"]
        started = self.clock.now()
        receipt = {"k": "read", "job": job, "batch_id": batch_id, "name": name, "attempt": attempt,
                   "started": started}
        try:
            with self.storage.call("GET", self._object_path(name) + "?alt=media", None, self._headers(),
                                   timeout=timeout, deadline=timeout) as response:
                receipt["status"] = response.status
                if response.status != 200:
                    self._receipt(receipt)
                    return None if response.status == 404 else (None, None)
                data = response.body(self.config["max_object_bytes"])
                generation = response.headers.get("x-goog-generation", "")
        except CallError as error:
            self._receipt({**receipt, "status": None, "error": error.reason})
            if error.reason == "body_too_large":
                raise HelperRefused(f"{name} is larger than helper.max_object_bytes") from None
            return None, None
        if not generation.isdigit() or int(generation) <= 0:
            self._receipt({**receipt, "error": "no generation"})
            return None, None
        self._receipt({**receipt, "generation": int(generation), "bytes": len(data),
                       "sha256": hashlib.sha256(data).hexdigest(), "ended": self.clock.now()})
        return data, int(generation)

    def _write(self, job, batch_id, name, attempt, data: bytes, generation: int) -> int | None:
        timeout = self.config["timeout_seconds"]
        query = urlencode({"uploadType": "media", "name": name, "ifGenerationMatch": str(generation)})
        path = f"/upload/storage/v1/b/{quote(self.config['bucket'], safe='')}/o?{query}"
        headers = {**self._headers(), "Content-Type": "application/octet-stream"}
        receipt = {"k": "write", "job": job, "batch_id": batch_id, "name": name, "attempt": attempt,
                   "if_generation_match": generation, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                   "started": self.clock.now()}
        try:
            with self.storage.call("POST", path, data, headers, timeout=timeout, deadline=timeout) as response:
                receipt["status"] = response.status
                answer = response.body(MAX_METADATA_BYTES)
        except CallError as error:
            self._receipt({**receipt, "status": None, "error": error.reason, "sent": error.sent})
            return None
        receipt["ended"] = self.clock.now()
        if receipt["status"] in (200, 201):
            try:
                receipt["generation"] = int(strict_loads(answer)["generation"])
            except (ValueError, KeyError, TypeError):
                receipt["generation"] = None
        self._receipt(receipt)
        return receipt["status"]

    def observe(self, job: str, reads: int, interval: float) -> int:
        if not 1 <= reads <= MAX_OBSERVE_READS or interval < 1:
            raise HelperRefused(f"observe takes 1 to {MAX_OBSERVE_READS} reads at least one second apart")
        batch_id, name = self.target(job)
        timeout = self.config["timeout_seconds"]
        self._open()
        try:
            for number in range(1, reads + 1):
                receipt = {"k": "metadata", "job": job, "batch_id": batch_id, "name": name, "read": number,
                           "started": self.clock.now()}
                try:
                    with self.storage.call("GET", self._object_path(name), None, self._headers(), timeout=timeout,
                                           deadline=timeout) as response:
                        receipt["status"] = response.status
                        answer = response.body(MAX_METADATA_BYTES)
                    if receipt["status"] == 200:
                        metadata = strict_loads(answer)
                        for field in ("generation", "metageneration", "size"):
                            receipt[field] = int(metadata[field])
                        receipt["updated"] = str(metadata.get("updated", ""))[:40]
                except CallError as error:
                    receipt.update(status=None, error=error.reason)
                except (ValueError, KeyError, TypeError):
                    receipt["error"] = "malformed_metadata"
                self._receipt(receipt)
                self._say(f"{job}: read {number} generation={receipt.get('generation')} status={receipt['status']}")
                if number < reads:
                    self.clock.sleep(interval)
            return 0
        finally:
            self._close()

    def _say(self, line: str):
        print(line, file=self.out, flush=True)
