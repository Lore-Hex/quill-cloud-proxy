"""Acquire a single restricted shadow collection from explicit trusted clients.

There is no decoder, public evidence, stage decision or live client here.
Adapters must pin their sources, authenticate provider responses, retain the
query and response evidence, and enforce the supplied absolute monotonic
nanosecond deadlines (including cancellation and body reads). Calls are
serial, one outstanding at most. No retries or hidden parallel requests.

The only public result is a set of fixed collection gap codes. An empty set
says nothing about archive authenticity, lifecycle completeness, release,
the scheduler or qualification. Those require independent evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from typing import Protocol

from tools import shadow_decision as d
from tools import shadow_facts as sf

_PAGES = 100
_ENTRIES = 1000
_COLLECTION = 240 * sf.NANOS
_READ = 10 * sf.NANOS


class _Restricted:
    def __repr__(self):
        return f"{type(self).__name__}(<restricted>)"


@dataclass(frozen=True, repr=False)
class Stamp(_Restricted):
    """UTC Unix nanoseconds with symmetric uncertainty and clock evidence."""
    received: int
    error: int
    proof: bytes


@dataclass(frozen=True, repr=False)
class Listing(_Restricted):
    page: d.Page
    evidence: bytes


@dataclass(frozen=True, repr=False)
class Body(_Restricted):
    """Actual response identity. Complete requires proven EOF."""
    name: str
    generation: int
    raw: bytes
    complete: bool
    evidence: bytes


@dataclass(frozen=True, repr=False)
class Captured(_Restricted):
    """The response with its stamp taken at receipt by the reader."""
    body: Body
    stamp: Stamp | None


@dataclass(frozen=True, repr=False)
class Moment(_Restricted):
    """Independently authenticated contents of the clock proof."""
    name: str
    generation: int
    raw_hash: bytes
    completed: int  # Same monotonic nanosecond epoch as the read window.
    received: int
    error: int


@dataclass(frozen=True, repr=False)
class Prior(_Restricted):
    report: d.Report
    material: bytes
    proof: bytes  # Original Stamp.proof.


@dataclass(frozen=True, repr=False)
class Verification(_Restricted):
    claims: d.Attestation | None
    material: bytes


@dataclass(frozen=True, repr=False)
class Opening(_Restricted):
    started: int


@dataclass(frozen=True, repr=False)
class Source(_Restricted):
    kind: str
    cursor: bytes | None
    listing: Listing | None


@dataclass(frozen=True, repr=False)
class Pending(_Restricted):
    name: str
    generation: int
    checkpoint: bytes | None
    prior: Prior | None
    gap: str | None


@dataclass(frozen=True, repr=False)
class Reading(_Restricted):
    name: str
    generation: int
    body: Body | None
    stamp: Stamp | None
    started: int
    elapsed: int
    gaps: tuple[str, ...]


@dataclass(frozen=True, repr=False)
class Check(_Restricted):
    name: str
    generation: int
    verification: Verification | None
    gap: str | None
    fresh: bool | None  # Only verified open samples have a freshness mark.


@dataclass(frozen=True, repr=False)
class Summary(_Restricted):
    """The adapter must include final archival in the signed elapsed time."""
    elapsed_before_commit: int
    longest_read: int
    gaps: tuple[str, ...]


@dataclass(frozen=True)
class Outcome:
    gaps: tuple[str, ...]


class Clock(Protocol):
    """Pin the clock, monotonic epoch and bucket scope independently.

    Authenticate the proof's UTC interval at body receipt, including clock
    uncertainty and any delay sampling the clock, and its object binding.
    """
    def monotonic_ns(self) -> int: ...
    def authenticate(self, proof: bytes, deadline_ns: int) -> Moment: ...


class Pages(Protocol):
    """Full inventory including MIGs, or all objects without a prefix."""
    def page(self, cursor: bytes | None, limit: int, deadline_ns: int) -> Listing: ...


class Bucket(Pages, Protocol):
    """One generation-pinned read, at most max_bytes including a size probe.

    Capture the stamp and monotonic instant at final byte receipt inside
    the reader, before queuing or handing off the body. The clock proof
    must cover that instant and bind the exact received bytes. Return any
    available response even if the stamp is unavailable.
    """
    def read(self, name: str, generation: int, max_bytes: int, deadline_ns: int) -> Captured: ...


class Receipts(Protocol):
    """Check independently against a pinned, complete, current archive head.

    Authenticate the checkpoint, its identity and scope, all referenced
    hashes, original clock proof including read window, name, generation
    and body binding, and first durable verification time. Return
    None ONLY for proven absence. Raise on any uncertainty, including a
    prior refusal, interrupted verification, ambiguous write or conflict.
    """
    def lookup(self, name: str, deadline_ns: int) -> bytes: ...
    def authenticate(self, name: str, checkpoint: bytes, deadline_ns: int) -> Prior | None: ...


class Verifier(Protocol):
    """Use the production peer verifier across the entire stamp interval.

    Check audience, nonce, policy and ledger identity. Replay uses only the
    original issuer and policy material. Retain material on refusal too.
    """
    def verify(self, name: str, generation: int, raw: bytes, stamp: Stamp,
               material: bytes | None, deadline_ns: int) -> Verification: ...


class Archive(Protocol):
    """Immutable journal for this scan. Return the durable UTC span or raise.

    Persist every record with its evidence and receipt, even on conflicts.
    Pending durably marks a read in progress against the current authenticated
    checkpoint. A Pending with a gap retains only a refused attempt and
    authorizes no media read. Interrupted reads and uncertain checkpoints
    may never look absent. Reading must atomically commit the raw first
    receipt, including refusals, or link the authenticated existing
    reservation. Retain competing bytes and fail on uncertainty.
    Never replace a reservation. Bind each
    Check to its Reading and each Reading to its Pending. Only a verified
    first Check and its durable timestamp can complete the first report.
    Require the original clock proof bound to the clock, read interval,
    source, name, generation and SHA-256 of the archived bytes.

    Retain interrupted scans as incomplete. A Summary alone cannot establish
    completion. The archive verifier needs the signed index, file hashes,
    clock and timing evidence through the last acknowledgement, all records
    and a complete chain of reservations across scans.
    """
    def append(self, record: Opening | Source | Pending | Reading | Check | Summary,
               deadline_ns: int) -> d.Span: ...


def _nat(value):
    return type(value) is int and value >= 0


def _bytes(value):
    return type(value) is bytes and len(value) > 0


def _stamp(stamp):
    return (type(stamp) is Stamp and _nat(stamp.received) and _nat(stamp.error)
            and stamp.error <= stamp.received and _bytes(stamp.proof))


def _bound(moment, reading):
    stamp = reading.stamp
    return (type(moment) is Moment and _identity((moment.name, moment.generation))
            and moment.name == reading.name and moment.generation == reading.generation
            and _bytes(moment.raw_hash) and moment.raw_hash == sha256(reading.body.raw).digest()
            and _nat(moment.completed) and reading.started <= moment.completed <= reading.started + reading.elapsed
            and _nat(moment.received) and moment.received == stamp.received
            and _nat(moment.error) and moment.error == stamp.error)


def _page(listing, kind, cursor, seen):
    if type(listing) is not Listing or not _bytes(listing.evidence):
        return "listing"
    page = listing.page
    if type(page) is not (d.ObjectPage if kind == "objects" else d.Page):
        return "page_type"
    if type(page.cursor) is not type(cursor) or page.cursor != cursor:
        return "page_chain"
    if page.following is not None and (not _bytes(page.following) or page.following in seen):
        return "page_cursor"
    if not _nat(page.entries) or page.entries > _ENTRIES:
        return "page_size"
    if kind == "objects" and (type(page.listed) is not tuple or len(page.listed) != page.entries):
        return "object_page"
    return None


def _identity(pair):
    return (type(pair) is tuple and len(pair) == 2 and type(pair[0]) is str and pair[0]
            and _nat(pair[1]) and pair[1] > 0)


def _match(body, name, generation):
    if type(body) is not Body or not _bytes(body.evidence):
        return "read"
    if not _identity((body.name, body.generation)) or (body.name, body.generation) != (name, generation):
        return "read_identity"
    if type(body.raw) is not bytes or len(body.raw) > sf.MAX_SNAPSHOT_BYTES:
        return "size"
    if body.complete is not True:
        return "truncated"
    return None


def _prior(first, body, current):
    report = first.report
    if (type(report) is not d.Report or not _identity((report.name, report.generation))
            or report.name != body.name or report.generation != body.generation
            or type(report.raw) is not bytes or report.raw != body.raw):
        return "object_conflict"
    stamp = Stamp(report.received, report.receipt_error, first.proof)
    if (not _stamp(stamp) or not _bytes(first.material) or type(report.archived) is not d.Span
            or report.arrival.high > report.archived.low
            or report.archived.high > current.received - current.error):
        return "prior_receipt"
    return None


def _claims(claims, sample, stamp):
    if type(claims) is not d.Attestation or type(claims.machine) is not d.Machine:
        return False
    vm = claims.machine
    return (_nat(vm.project) and vm.project > 0 and _nat(vm.instance) and vm.instance > 0
            and type(vm.zone) is str and vm.zone and vm.zone == vm.zone.strip()
            and type(claims.digest) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", claims.digest)
            and _bytes(claims.binding) and claims.binding == sample.binding
            and _bytes(claims.token_hash) and claims.token_hash == sha256(sample.token).digest()
            and _nat(claims.verified_at) and claims.verified_at == stamp.received)


class _Stop(Exception):
    """Internal fixed code only."""


_FAILED = object()


class _Scan:
    def __init__(self, clock, inventory, bucket, receipts, verifier, archive):
        self.clock = clock
        self.inventory = inventory
        self.bucket = bucket
        self.receipts = receipts
        self.verifier = verifier
        self.archive = archive
        self.gaps = set()
        self.history = {}
        self.longest = 0

    def now(self):
        try:
            value = self.clock.monotonic_ns()
        except Exception:
            raise _Stop("clock") from None
        if not _nat(value) or value < self.last:
            raise _Stop("clock")
        self.last = value
        return value

    def call(self, function, *args, read=False):
        start = self.now()
        if start >= self.deadline:
            raise _Stop("deadline")
        limit = min(self.deadline, start + _READ) if read else self.deadline
        try:
            answer = function(*args, limit)
        except Exception:
            answer = _FAILED
        end = self.now()
        if end > self.deadline:
            raise _Stop("deadline")
        return answer, end - start

    def save(self, record):
        ack, _ = self.call(self.archive.append, record)
        if type(ack) is not d.Span:
            raise _Stop("archive")
        return ack

    def collect(self):
        self.last = 0
        start = self.now()
        self.deadline = start + _COLLECTION
        self.save(Opening(start))
        self.walk("inventory", self.inventory)
        self.walk("objects", self.bucket)
        for rows in self.history.values():
            # Publication order is independent of the signed sample minutes.
            retained = 0
            for _, _, facts, identity in sorted(rows, key=lambda row: row[:2]):
                if identity != rows[0][3]:
                    self.gaps.add("card_changed")
                if retained & sf.CLOSED or retained & ~facts:
                    self.gaps.add("fact_conflict")
                retained |= facts
        self.save(Summary(self.now() - start, self.longest, tuple(sorted(self.gaps))))

    def walk(self, kind, source):
        cursor = None
        seen = set()
        names = set()
        read = set()
        for _ in range(_PAGES):
            seen.add(cursor)
            listing, _ = self.call(source.page, cursor, _ENTRIES)
            self.save(Source(kind, cursor, listing if type(listing) is Listing else None))
            gap = _page(listing, kind, cursor, seen)
            if gap:
                self.gaps.add(gap)
                return
            page = listing.page
            if kind == "objects":
                for pair in page.listed:
                    if not _identity(pair):
                        self.gaps.add("object_identity")
                        continue
                    if pair[0] in names:
                        self.gaps.add("duplicate_listing")
                    names.add(pair[0])
                    if pair not in read:
                        read.add(pair)
                        self.acquire(*pair)
            cursor = page.following
            if cursor is None:
                return
        self.gaps.add("page_limit")

    def acquire(self, name, generation):
        checkpoint, _ = self.call(self.receipts.lookup, name)
        first = _FAILED
        if _bytes(checkpoint):
            first, _ = self.call(self.receipts.authenticate, name, checkpoint)
        issues = []
        if first is not None and type(first) is not Prior:
            issues.append("checkpoint")
        self.save(Pending(name, generation, checkpoint if type(checkpoint) is bytes else None,
                          first if type(first) is Prior else None, issues[0] if issues else None))
        if issues:
            self.gaps.update(issues)
            return
        captured, elapsed = self.call(self.bucket.read, name, generation, sf.MAX_SNAPSHOT_BYTES + 1, read=True)
        started = self.last - elapsed
        body = captured.body if type(captured) is Captured else None
        stamp = captured.stamp if type(captured) is Captured else None
        self.longest = max(self.longest, elapsed)
        if elapsed > _READ:
            issues.append("read_timeout")
        if body is not None and not _stamp(stamp):
            issues.append("receipt")
        gap = _match(body, name, generation)
        if gap:
            issues.append(gap)
        if not issues and first is not None:
            gap = _prior(first, body, stamp)
            if gap:
                issues.append(gap)
        self.gaps.update(issues)
        reading = Reading(name, generation, body if type(body) is Body else None,
                          stamp if type(stamp) is Stamp else None, started, elapsed, tuple(issues))
        self.save(reading)
        if issues:
            return

        moment, _ = self.call(self.clock.authenticate, stamp.proof)
        if not _bound(moment, reading):
            self.gaps.add("clock_binding")
            self.save(Check(name, generation, None, "clock_binding", None))
            return

        arrival = stamp.received + stamp.error
        material = None
        if first is not None:
            stamp = Stamp(first.report.received, first.report.receipt_error, first.proof)
            material = first.material
        try:
            sample = sf.verify_snapshot(body.raw)
            sf.check_name(name, sample)
        except sf.SnapshotError:
            self.gaps.add("snapshot")
            self.save(Check(name, generation, None, "snapshot", None))
            return

        fresh = None
        result, _ = self.call(self.verifier.verify, name, generation, body.raw, stamp, material)
        if (type(result) is not Verification or not _bytes(result.material)
                or not _claims(result.claims, sample, stamp)):
            gap = "attestation"
        elif first is not None and (result.material != material or result.claims != first.report.claims
                                     or not _claims(first.report.claims, sample, stamp)):
            gap = "prior_verification"
        elif sf.sample_bounds(sample.sample_minute)[0] * sf.NANOS > stamp.received - stamp.error:
            gap = "sample_time"
        else:
            gap = None
            if not sample.closed:
                fresh = (sf.snapshot_fresh(sample.sample_minute, stamp.received - stamp.error)
                         and sf.snapshot_fresh(sample.sample_minute, stamp.received + stamp.error))
        checked = result if type(result) is Verification else None
        ack = self.save(Check(name, generation, checked, gap, fresh))
        if gap:
            self.gaps.add(gap)
            return
        if ack.low < arrival:
            self.gaps.add("archive_time")
        identity = (sample.binding, result.claims.machine, result.claims.digest)
        self.history.setdefault(sample.boot_id, []).append(
            (sample.sample_minute, sample.closed, sample.facts, identity))


def collect(*, clock: Clock, inventory: Pages, bucket: Bucket, receipts: Receipts,
            verifier: Verifier, archive: Archive) -> Outcome:
    """Acquire once. Never expose provider exceptions or identifying records."""
    scan = _Scan(clock, inventory, bucket, receipts, verifier, archive)
    try:
        scan.collect()
    except _Stop as stop:
        code = stop.args[0] if stop.args else None
        scan.gaps.add(code if type(code) is str and code in {"clock", "archive", "deadline"} else "incomplete")
    except Exception:
        scan.gaps.add("incomplete")
    return Outcome(tuple(sorted(scan.gaps)))
