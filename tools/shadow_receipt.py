"""Restricted interface between the collection journal and the Go verifier.

A trusted caller supplies authenticated interval evidence as it stood at
first receipt. It must retain that resolution, clock evidence, immutable
input, verification material and exact verifier version under the signed
index. The later full process ledger remains an independent requirement.
Only the pinned Go worker on a private channel can supply responses.
"""
from __future__ import annotations

from hashlib import sha256
import re
from typing import Protocol

from tools import shadow_collect as collect
from tools import shadow_decision as d
from tools import shadow_facts as sf


class Intervals(Protocol):
    def at_receipt(self, name: str, generation: int, boot_id: bytes,
                   stamp: collect.Stamp, deadline_ns: int) -> tuple[d.Machine, d.Boot]: ...


class Worker(Protocol):
    """Keep the replies private. Enforce size, deadline and full framing.

    First uses VerifyFrame with the production resolver. Replay uses
    ReplayFrame, never current issuer material or a new receipt time.
    A failed verification raises or yields no reply. Archive the failed
    resolution and any available issuer evidence with the original read.
    """
    def first(self, frame: bytes, deadline_ns: int) -> bytes: ...
    def replay(self, frame: bytes, material: bytes, deadline_ns: int) -> bytes: ...


def _ns(value):
    return type(value) is int and 0 <= value < 1 << 63


def _require(ok):
    if not ok:
        raise d.Gap("receipt")


def _request(name, generation, raw, stamp, signed, machine, boot):
    _require(type(machine) is d.Machine and type(boot) is d.Boot and boot.boot_id == signed.boot_id)
    _require(type(machine.instance) is int and 0 < machine.instance < 1 << 64 and
             type(machine.project) is int and 0 < machine.project < 1 << 64 and
             type(machine.zone) is str and re.fullmatch(r"[a-z]+-[a-z]+[0-9]+-[a-z]", machine.zone))
    _require(type(boot.digest) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", boot.digest))
    _require(type(boot.start) is d.Span and boot.start.high <= stamp.received - stamp.error)
    end = "-"
    if boot.end is not None:
        _require(type(boot.end) is d.Span and _ns(boot.end.high) and boot.start.high <= boot.end.low)
        end = str(boot.end.high)
    header = "\n".join(("receipt1", str(generation), str(stamp.received), str(stamp.error),
                       str(boot.start.high), end, str(machine.instance), machine.zone, boot.digest, name, ""))
    frame = header.encode("ascii") + sha256(stamp.proof).digest() + raw
    _require(len(frame) <= 98 << 10)
    return frame


def _check(frame, result, signed, machine):
    _require(type(result) is bytes and len(result) <= 67 << 10)
    content, checksum = result[:-32], result[-32:]
    _require(sha256(content).digest() == checksum)
    version, project, size, der, body = content.split(b"\n", 4)
    _require(version == b"verified1" and project == str(machine.project).encode("ascii"))
    _require(re.fullmatch(rb"[1-9][0-9]{0,4}", size))
    _require(re.fullmatch(rb"[1-9][0-9]{0,3}", der))
    issuer = int(size)
    digest = sha256(signed.token).digest()
    prefix = sha256(frame).digest() + signed.binding + digest + signed.boot_id
    _require(body.startswith(prefix) and issuer <= sf.MAX_TOKEN_BYTES and
             len(body) - len(prefix) - issuer == int(der) <= 2048)
    return digest


class ReceiptVerifier:
    def __init__(self, intervals: Intervals, worker: Worker, clock: collect.Clock):
        self.intervals = intervals
        self.worker = worker
        self.clock = clock

    def verify(self, name: str, generation: int, raw: bytes, stamp: collect.Stamp,
               material: bytes | None, deadline_ns: int) -> collect.Verification:
        # No diagnostic from a client or data decoder can reach public output.
        try:
            start = self.clock.monotonic_ns()
            _require(type(start) is int and type(deadline_ns) is int and 0 <= start < deadline_ns)
            _require(type(name) is str and _ns(generation) and generation > 0 and
                     type(raw) is bytes and len(raw) <= sf.MAX_SNAPSHOT_BYTES)
            _require(type(stamp) is collect.Stamp and _ns(stamp.received) and _ns(stamp.error) and
                     stamp.error <= stamp.received and _ns(stamp.received + stamp.error) and
                     type(stamp.proof) is bytes and stamp.proof)
            _require(material is None or (type(material) is bytes and 0 < len(material) <= 67 << 10))
            signed = sf.verify_snapshot(raw)
            sf.check_name(name, signed)
            parsed = self.clock.monotonic_ns()
            _require(type(parsed) is int and start <= parsed < deadline_ns)
            machine, boot = self.intervals.at_receipt(name, generation, signed.boot_id, stamp, deadline_ns)
            frame = _request(name, generation, raw, stamp, signed, machine, boot)
            now = self.clock.monotonic_ns()
            _require(type(now) is int and parsed <= now < deadline_ns)
            if material is None:
                result = self.worker.first(frame, deadline_ns)
            else:
                result = self.worker.replay(frame, material, deadline_ns)
                _require(result == material)
            digest = _check(frame, result, signed, machine)
            finish = self.clock.monotonic_ns()
            _require(type(finish) is int and now <= finish < deadline_ns)
            claims = d.Attestation(machine, boot.digest, signed.binding, digest, stamp.received)
            return collect.Verification(claims, result)
        except Exception:
            return collect.Verification(None, b"receipt_refused")
