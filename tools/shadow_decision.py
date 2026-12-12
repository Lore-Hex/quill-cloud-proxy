"""Restricted offline reduction of already authenticated shadow evidence.

Only an archive verifier can supply these typed records. It checks the signed
index and its files, production release, clock evidence, first-receipt token
validity across the receipt interval, policy and nonce, first verified archive
time, source completeness and harness records. This module has no input
decoder, command or qualification verdict. Its witnesses are one input to
the separate stage decision. Never publish these records.

All intervals are inclusive UTC Unix nanoseconds. They include the evidence
source's uncertainty. The driver's clock error is applied separately.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re

from tools import shadow_facts as sf

_HOUR = 3600 * sf.NANOS
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class _Restricted:
    def __repr__(self):
        return f"{type(self).__name__}(<restricted>)"


class Gap(ValueError):
    """A fixed refusal code. Do not include identifying evidence."""


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise Gap(code)


def _nat(value: int) -> bool:
    return type(value) is int and value >= 0


@dataclass(frozen=True, repr=False)
class Span(_Restricted):
    low: int
    high: int

    def __post_init__(self):
        _require(_nat(self.low) and _nat(self.high) and self.low <= self.high, "interval")


@dataclass(frozen=True, repr=False)
class Run(_Restricted):
    project: int
    digest: str
    shadow_digests: frozenset[str]
    start: int
    end: int
    first_create: int  # First attempt, including an unsuccessful attempt.
    driver_error: int


@dataclass(frozen=True, repr=False)
class Machine(_Restricted):
    project: int
    zone: str
    instance: int


@dataclass(frozen=True, repr=False)
class Boot(_Restricted):
    boot_id: bytes
    digest: str
    start: Span
    end: Span | None


@dataclass(frozen=True, repr=False)
class Exposure(_Restricted):
    """A continuous interval during which gateway work was possible.

    The independent lifecycle source supplies the expected process spans.
    A shared restart boundary joins adjacent spans. A proven work-free gap
    separates exposures. Process exit need not mean deletion of the VM.
    """
    machine: Machine
    start: Span
    end: Span | None
    deleted: Span | None
    boots: tuple[Boot, ...]


@dataclass(frozen=True, repr=False)
class VerifiedLedger(_Restricted):
    index_hash: bytes
    covered_from: int
    delivered_through: int
    reconciled_through: int
    exposures: tuple[Exposure, ...]


@dataclass(frozen=True, repr=False)
class Attestation(_Restricted):
    """The verifier's authenticated peer claims at first receipt."""
    machine: Machine
    digest: str
    binding: bytes
    token_hash: bytes
    verified_at: int


@dataclass(frozen=True, repr=False)
class Report(_Restricted):
    name: str
    generation: int
    received: int
    raw: bytes
    claims: Attestation
    receipt_error: int
    archived: Span  # First durable archive of the verified report, including clock error.

    @property
    def arrival(self) -> Span:
        return Span(self.received - self.receipt_error, self.received + self.receipt_error)


@dataclass(frozen=True, repr=False)
class Page(_Restricted):
    cursor: bytes | None
    following: bytes | None
    entries: int


@dataclass(frozen=True, repr=False)
class ObjectPage(Page):
    listed: tuple[tuple[str, int], ...]  # Exact names and generations from this signed index page.


@dataclass(frozen=True, repr=False)
class Collection(_Restricted):
    elapsed: int
    concurrency: int
    longest_read: int
    read_retries: int
    inventory: tuple[Page, ...]
    objects: tuple[ObjectPage, ...]
    reports: tuple[Report, ...]


@dataclass(frozen=True, repr=False)
class Recovery(_Restricted):
    """A reference to separate harness evidence for one orderly stop."""
    kind: str
    stopped: bytes
    recovered: bytes
    stop: Span
    recovery: Span


@dataclass(frozen=True, repr=False)
class VerifiedArchive(_Restricted):
    index_hash: bytes
    run: Run
    collections: tuple[Collection, ...]
    recoveries: tuple[Recovery, ...]


@dataclass(frozen=True, repr=False)
class Sample(_Restricted):
    boot: Boot
    report: Report
    bounds: Span
    minute: int
    facts: int


@dataclass(frozen=True, repr=False)
class Witness(_Restricted):
    operation: str
    kind: str
    sample: Sample


@dataclass(frozen=True, repr=False)
class Evidence(_Restricted):
    witnesses: tuple[Witness, ...]
    closures: tuple[Sample, ...]
    retained: tuple[Sample, ...]


def _pages(pages: tuple[Page, ...]) -> int:
    _require(0 < len(pages) <= 100, "page_limit")
    cursor = None
    seen = set()
    count = 0
    for page in pages:
        _require(page.cursor == cursor and cursor not in seen, "page_chain")
        _require(_nat(page.entries) and page.entries <= 1000, "page_size")
        seen.add(cursor)
        cursor = page.following
        _require(cursor is None or (type(cursor) is bytes and cursor), "page_cursor")
        count += page.entries
    _require(cursor is None, "page_missing")
    return count


def _reports(collections: tuple[Collection, ...]):
    _require(bool(collections), "collection_missing")
    objects = {}
    for scan in collections:
        _require(_nat(scan.elapsed) and scan.elapsed <= 240 * sf.NANOS and
                 _nat(scan.concurrency) and 1 <= scan.concurrency <= 16 and
                 _nat(scan.longest_read) and scan.longest_read <= min(scan.elapsed, 10 * sf.NANOS) and
                 _nat(scan.read_retries) and scan.read_retries == 0, "collection_limit")
        _pages(scan.inventory)
        _require(_pages(scan.objects) == len(scan.reports), "object_missing")
        listed = {}
        for page in scan.objects:
            _require(type(page) is ObjectPage and len(page.listed) == page.entries, "object_page")
            for name, generation in page.listed:
                _require(type(name) is str and name and _nat(generation) and generation > 0, "object_identity")
                _require(name not in listed, "duplicate_listing")
                listed[name] = generation
        for report in scan.reports:
            _require(_nat(report.generation) and report.generation > 0 and
                     _nat(report.received) and type(report.raw) is bytes and
                     len(report.raw) <= sf.MAX_SNAPSHOT_BYTES, "object_metadata")
            _require(listed.pop(report.name, None) == report.generation, "object_match")
            _require(_nat(report.receipt_error) and report.receipt_error <= report.received and
                     type(report.archived) is Span and report.arrival.high <= report.archived.low, "receipt_time")
            # Repeated reads point back to the same first-receipt record.
            _require(objects.setdefault(report.name, report) == report, "object_conflict")
    return objects.values()


def _participants(run: Run, ledger: VerifiedLedger):
    _require(_nat(run.project) and run.project > 0 and _DIGEST.fullmatch(run.digest) and
             run.digest in run.shadow_digests, "release")
    _require(_nat(run.start) and _nat(run.end) and run.start % _HOUR == run.end % _HOUR == 0 and
             _nat(run.first_create) and _nat(run.driver_error) and
             run.start < run.first_create - run.driver_error and
             run.first_create + run.driver_error < run.end, "window")
    _require(_nat(ledger.covered_from) and ledger.covered_from <= run.start and
             _nat(ledger.delivered_through) and ledger.delivered_through >= run.end and
             _nat(ledger.reconciled_through) and ledger.reconciled_through >= run.end, "lifecycle_delivery")
    first = run.first_create - run.driver_error
    # A VM can have multiple disjoint exposures before its final deletion.
    deletions = {e.machine: e.deleted for e in ledger.exposures if e.deleted is not None}
    previous = {}
    known = {}
    participants = set()
    for exposure in sorted(ledger.exposures, key=lambda e: e.start.low):
        machine = exposure.machine
        _require(machine.project == run.project and _nat(machine.instance) and machine.instance > 0 and
                 machine.zone and machine.zone == machine.zone.strip(), "machine")
        prior = previous.get(machine.instance)
        if prior is not None:
            _require(prior.machine == machine and prior.deleted is None and prior.end is not None and
                     prior.end.high < exposure.start.low, "vm_conflict")
        previous[machine.instance] = exposure
        if exposure.deleted is not None:
            _require(exposure.end is not None and (exposure.end == exposure.deleted or
                     exposure.end.high <= exposure.deleted.low), "deletion")
        _require(bool(exposure.boots), "missing_process")
        boundary = exposure.start
        for boot in exposure.boots:
            _require(boundary == boot.start and (boot.end is None or
                     boot.start.high <= boot.end.low), "process_gap")
            boundary = boot.end
            _require(type(boot.boot_id) is bytes and len(boot.boot_id) == sf.BOOT_ID_BYTES and
                     boot.boot_id not in known, "boot_conflict")
            known[boot.boot_id] = (machine, boot)
            if boot.start.low > run.end:
                continue
            if not boot.end or boot.end.high >= run.start:
                _require(_DIGEST.fullmatch(boot.digest) and boot.digest in run.shadow_digests, "image_unknown")
            if boot.digest != run.digest:
                deleted = deletions.get(machine)
                _require(deleted is not None and deleted.high < first, "prior_image")
            if boot.end and boot.end.high < first:
                continue
            _require(boot.start.low > run.start and boot.start.high < run.end, "reused_boot")
            participants.add(boot.boot_id)
        _require(boundary == exposure.end, "process_tail")
    _require(bool(participants), "no_participants")
    return known, participants


def _samples(reports, known):
    bindings = {}
    by_boot = {}
    for report in reports:
        try:
            snapshot = sf.verify_snapshot(report.raw)
            sf.check_name(report.name, snapshot)
        except sf.SnapshotError:
            raise Gap("snapshot") from None
        key = snapshot.boot_id
        _require(key in known, "unexplained_card")
        machine, boot = known[key]
        claims = report.claims
        _require(claims.machine == machine and claims.digest == boot.digest and
                 claims.binding == snapshot.binding and claims.token_hash == sha256(snapshot.token).digest() and
                 claims.verified_at == report.received, "attestation")
        _require(bindings.setdefault(key, snapshot.binding) == snapshot.binding, "card_changed")
        low, high = sf.sample_bounds(snapshot.sample_minute)
        bounds = Span(low * sf.NANOS, high * sf.NANOS)
        _require(bounds.low <= report.arrival.low and report.arrival.low >= boot.start.high and
                 bounds.high >= boot.start.low and (not boot.end or bounds.low <= boot.end.high), "sample_time")
        by_boot.setdefault(key, []).append(Sample(boot, report, bounds, snapshot.sample_minute, snapshot.facts))
    return by_boot


def _history(samples: list[Sample]) -> tuple[Sample, ...]:
    # One open name per hour. Closure can share an hour's first minute.
    ordered = sorted(samples, key=lambda s: (s.minute, bool(s.facts & sf.CLOSED)))
    retained = 0
    for sample in ordered:
        _require(not retained & sf.CLOSED and not retained & ~sample.facts, "fact_conflict")
        retained |= sample.facts
    return tuple(ordered)


def _recoveries(run: Run, cases: tuple[Recovery, ...], closures: dict[bytes, Sample]):
    _require(len(cases) == len(sf.KINDS) and {c.kind for c in cases} == set(sf.KINDS), "stop_cases")
    for case in cases:
        _require(case.stopped in closures and case.recovered in closures, "stop_boot")
        source, destination = closures[case.stopped], closures[case.recovered]
        end = source.boot.end
        # The harness independently links the unfinished job and its recovery.
        # The signed minute must admit that order even at the uncertain edges.
        # Neither the receipt nor these constraints shorten the witness bounds.
        _require(source.facts & sf.CLOSED and end is not None and
                 source.report.claims.machine.instance != destination.report.claims.machine.instance and
                 run.first_create + run.driver_error < case.stop.low and
                 source.boot.start.high <= case.stop.low and case.stop.high < end.low and
                 case.stop.high < source.bounds.high and source.bounds.low <= end.low and
                 case.stop.high < source.report.arrival.low and
                 source.report.archived.high < case.recovery.low and end.high < case.recovery.low and
                 destination.boot.start.high <= case.recovery.low and case.recovery.high < run.end and
                 (destination.boot.end is None or case.recovery.high < destination.boot.end.low), "stop_recovery")
        if destination.facts & sf.CLOSED:
            _require(case.recovery.high < destination.bounds.high and
                     case.recovery.high < destination.report.arrival.low, "recovery_closed")


def reduce_verified(archive: VerifiedArchive, ledger: VerifiedLedger) -> Evidence:
    """Return restricted evidence for the same signed index or raise Gap.

    No supplied matrix, status flag or current inventory substitutes for a
    verified archive and the independently reconciled process ledger.
    """
    _require(type(archive) is VerifiedArchive and type(ledger) is VerifiedLedger and
             type(archive.index_hash) is bytes and len(archive.index_hash) == 32 and
             archive.index_hash == ledger.index_hash, "archive_binding")
    run = archive.run
    known, participants = _participants(run, ledger)
    samples = _samples(_reports(archive.collections), known)
    retained = []
    closures = {}
    cells = {}
    for key in sorted(known):
        history = _history(samples.get(key, []))
        retained.extend(history)
        if key not in participants:
            continue
        boot = known[key][1]
        for sample in history:
            if key in closures:
                closing = closures[key]
                # A delayed earlier subset cannot clear a failure already
                # retained by the time this closing evidence arrived.
                if (sample.minute > closing.minute and
                        sample.report.arrival.low > closing.report.arrival.high):
                    continue
            _require(not sample.facts & sf.DISQUALIFIED, "disqualified")
            if key in closures:
                continue
            if run.start <= sample.bounds.low and sample.bounds.high <= run.end:
                for cell in range(sf.CELLS):
                    pair = (1 << cell) | (1 << (cell + sf.CELLS))
                    if sample.facts & pair == pair:
                        cells.setdefault(cell, sample)
            closed = bool(sample.facts & sf.CLOSED)
            if boot.end and boot.end.low <= run.end:
                if closed and (boot.end.high <= run.end or sample.bounds.low > run.end):
                    closures[key] = sample
            elif sample.bounds.low > run.end and (closed or (
                    sf.snapshot_fresh(sample.minute, sample.report.arrival.low) and
                    sf.snapshot_fresh(sample.minute, sample.report.arrival.high))):
                closures[key] = sample
        _require(key in closures, "missing_tail")
    _recoveries(run, archive.recoveries, closures)
    _require(len(cells) == sf.CELLS, "coverage")
    witnesses = tuple(Witness(op, kind, cells[i * len(sf.KINDS) + j])
                      for i, op in enumerate(sf.OPERATIONS) for j, kind in enumerate(sf.KINDS))
    return Evidence(witnesses, tuple(closures.values()), tuple(retained))
