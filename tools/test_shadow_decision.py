"""Offline shadow evidence, using synthetic cards and stand-in verifier records."""

from dataclasses import replace
from hashlib import sha256
import unittest

from tools import shadow_decision as d
from tools import shadow_facts as sf

M = 60 * sf.NANOS
H = 60 * M
START = 41 * H
END = START + 5 * H
FIRST = START + 31 * M
IMAGE = "sha256:" + "e" * 64
OLDER = "sha256:" + "d" * 64
INDEX = b"i" * 32
RUN = d.Run(1, IMAGE, frozenset({IMAGE, OLDER}), START, END, FIRST, M)
ALL = sf.OK_BITS | sf.SEEN_BITS
FIRST_PAIR = (1 << sf.CELLS) | 1
OTHER = ALL ^ FIRST_PAIR


def point(at):
    return d.Span(at, at)


def machine(number):
    return d.Machine(1, "example", number)


def boot(number, start, end=None, image=IMAGE):
    return d.Boot(number.to_bytes(16, "big"), image, point(start), point(end) if end else None)


def exposure(number, *boots, deleted=None):
    return d.Exposure(machine(number), boots[0].start, boots[-1].end, deleted, boots)


def page(size):
    return (d.Page(None, None, size),)


def listing(reports):
    return (d.ObjectPage(None, None, len(reports), tuple((r.name, r.generation) for r in reports)),)


def report(number, process, when, facts, *, received=None, identity=b"a", token=b"synthetic"):
    when_minute = when // M
    raw = sf.build_snapshot(sha256(process.boot_id + identity).digest(), process.boot_id,
                            bytes(sf.XWING_PUBLIC_KEY_BYTES), token, when_minute, facts)
    signed = sf.parse_snapshot(raw)
    receipt = when + sf.NANOS if received is None else received
    claims = d.Attestation(machine(number), process.digest, signed.binding, sha256(token).digest(), receipt)
    name = sf.snapshot_name(process.boot_id, when_minute, facts)
    return d.Report(name, 1, receipt, raw, claims, 0, point(receipt + sf.NANOS))


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.old = boot(7, START - H, START + 5 * M, OLDER)
        self.a = boot(1, START + M, START + 95 * M)
        self.b = boot(2, START + 110 * M)
        self.after = boot(3, END + 1, image=OLDER)
        self.rows = [exposure(7, self.old, deleted=point(START + 7 * M)),
                     exposure(1, self.a), exposure(2, self.b), exposure(3, self.after)]
        self.cases = [d.Recovery(kind, self.a.boot_id, self.b.boot_id,
                                 point(START + 94 * M), point(START + 125 * M)) for kind in sf.KINDS]
        self.reports = [report(1, self.a, START + H, FIRST_PAIR),
                        report(1, self.a, self.a.end.low, FIRST_PAIR | sf.CLOSED),
                        report(2, self.b, START + 2 * H, OTHER),
                        report(2, self.b, END + H, ALL)]
        self.run = RUN

    def inputs(self):
        collection = d.Collection(240 * sf.NANOS, 16, 10 * sf.NANOS, 0, page(4),
                                  listing(self.reports), tuple(self.reports))
        return (d.VerifiedArchive(INDEX, self.run, (collection,), tuple(self.cases)),
                d.VerifiedLedger(INDEX, START, END, END, tuple(self.rows)))

    def reduce(self):
        return d.reduce_verified(*self.inputs())

    def gap(self, code, archive=None, ledger=None):
        current, source = self.inputs()
        with self.assertRaisesRegex(d.Gap, "^" + code + "$"):
            d.reduce_verified(archive if archive is not None else current,
                              ledger if ledger is not None else source)

    def test_witnesses_are_exact_and_order_independent(self):
        self.reports[3] = report(2, self.b, END + H, ALL, token=b"renewed")
        self.reports.reverse()
        self.reports += [report(7, self.old, START, sf.DISQUALIFIED),
                         report(3, self.after, END + H, sf.DISQUALIFIED)]
        # A repeated read in another scan retains the original receipt.
        archive, ledger = self.inputs()
        repeated = (self.reports[0],)
        second = replace(archive.collections[0], objects=listing(repeated), reports=repeated)
        result = d.reduce_verified(replace(archive, collections=archive.collections + (second,)), ledger)
        self.assertEqual([(w.operation, w.kind) for w in result.witnesses],
                         [(op, kind) for op in sf.OPERATIONS for kind in sf.KINDS])
        self.assertEqual([w.sample.boot for w in result.witnesses], [self.a] + [self.b] * 11)
        self.assertEqual(result.witnesses[0].sample.bounds,
                         d.Span(START + 55 * M, START + 66 * M))
        self.assertEqual([c.report for c in result.closures], [self.reports[2], self.reports[0]])
        self.assertEqual(len(result.retained), 6)

    def test_restricted_display(self):
        archive, ledger = self.inputs()
        evidence = self.reduce()
        scan = archive.collections[0]
        row = ledger.exposures[1]
        sample = evidence.retained[0]
        for value in (archive, ledger, self.run, scan, scan.inventory[0], scan.objects[0], row, row.machine,
                      row.start, self.cases[0], evidence, evidence.witnesses[0], sample, sample.boot,
                      sample.report, sample.report.claims):
            with self.subTest(record=type(value).__name__):
                expected = type(value).__name__ + "(<restricted>)"
                self.assertEqual(repr(value), expected)
                self.assertEqual(str(value), expected)
                self.assertEqual(str([value]), "[" + expected + "]")
        self.assertIn(b"synthetic", sample.report.raw)
        self.reports[1] = replace(self.reports[1], name="private-name")
        self.gap("snapshot")

    def test_archive_binding(self):
        archive, ledger = self.inputs()
        self.gap("archive_binding", {"passed": True})
        self.gap("archive_binding", archive, replace(ledger, index_hash=b"z" * 32))

    def test_clock_window(self):
        for field, value in (("start", START + 1), ("end", END - 1), ("first_create", START + M),
                             ("first_create", END - M), ("driver_error", -1), ("driver_error", False)):
            with self.subTest(field=field):
                self.run = replace(RUN, **{field: value})
                self.gap("window")

    def test_delivery_limits(self):
        _, ledger = self.inputs()
        for field, value in (("covered_from", START + 1), ("delivered_through", END - 1),
                             ("reconciled_through", END - 1)):
            with self.subTest(field=field):
                self.gap("lifecycle_delivery", ledger=replace(ledger, **{field: value}))

    def test_collection_limits(self):
        archive, _ = self.inputs()
        scan = archive.collections[0]
        self.gap("collection_missing", replace(archive, collections=()))
        for field, value in (("elapsed", scan.elapsed + 1), ("longest_read", scan.longest_read + 1),
                             ("concurrency", 17), ("read_retries", 1)):
            with self.subTest(field=field):
                self.gap("collection_limit", replace(archive, collections=(replace(scan, **{field: value}),)))

    def test_pagination(self):
        archive, ledger = self.inputs()
        scan = archive.collections[0]
        hundred = tuple(d.Page(bytes([i]) if i else None, bytes([i + 1]) if i < 99 else None, 1000)
                        for i in range(100))
        d.reduce_verified(replace(archive, collections=(replace(scan, inventory=hundred),)), ledger)
        for field, value, code in (
                ("inventory", hundred + page(1), "page_limit"), ("inventory", (), "page_limit"),
                ("inventory", page(1001), "page_size"), ("inventory", hundred[:-1], "page_missing"),
                ("inventory", hundred[:2] + hundred[3:], "page_chain"),
                ("objects", (d.Page(None, b"", 4),), "page_cursor"), ("objects", page(5), "object_missing")):
            with self.subTest(field=field, code=code):
                self.gap(code, replace(archive, collections=(replace(scan, **{field: value}),)))

    def test_exact_listing(self):
        archive, ledger = self.inputs()
        scan = archive.collections[0]
        a, b = scan.objects[0].listed[:2], scan.objects[0].listed[2:]
        pages = (d.ObjectPage(None, b"next", 2, a), d.ObjectPage(b"next", None, 2, b))
        d.reduce_verified(replace(archive, collections=(replace(scan, objects=pages,
                                                              reports=scan.reports[::-1]),)), ledger)
        for entry, code in ((("elsewhere", 1), "object_match"), ((b[0][0], 2), "object_match"),
                            ((b[0][0], True), "object_identity"), (a[0], "duplicate_listing"),
                            ((a[0][0], 2), "duplicate_listing")):
            with self.subTest(entry=entry):
                invalid = (pages[0], replace(pages[1], listed=(entry, b[1])))
                self.gap(code, replace(archive, collections=(replace(scan, objects=invalid),)))
        shifted = (replace(pages[0], listed=a[:1]), replace(pages[1], listed=a[1:] + b))
        self.gap("object_page", replace(archive, collections=(replace(scan, objects=shifted),)))

    def test_duplicate_in_one_scan(self):
        self.reports.append(self.reports[0])
        self.gap("duplicate_listing")
        self.reports[-1] = report(7, self.old, START, 0)
        archive, _ = self.inputs()
        scan = archive.collections[0]
        repeated = scan.reports[:-1] + (self.reports[0],)
        self.gap("object_match", replace(archive, collections=(replace(scan, reports=repeated),)))

    def test_span(self):
        with self.assertRaisesRegex(d.Gap, "^interval$"):
            d.Span(END, START)

    def test_no_participants(self):
        self.rows = [self.rows[0], self.rows[3]]
        self.gap("no_participants")

    def test_prior_release_must_be_gone(self):
        self.rows[0] = replace(self.rows[0], deleted=d.Span(FIRST - 2 * M, FIRST - M))
        self.gap("prior_image")
        self.rows[0] = replace(self.rows[0], deleted=None)
        self.gap("prior_image")
        self.rows[0] = replace(self.rows[0], deleted=point(FIRST - M - 1))
        self.reduce()

    def test_prior_process_ended_before_window(self):
        early = replace(self.old, end=point(START - 1))
        for deleted in (None, point(FIRST + M), d.Span(FIRST - 2 * M, FIRST - M)):
            with self.subTest(deleted=deleted):
                self.rows[0] = exposure(7, early, deleted=deleted)
                self.gap("prior_image")
        self.rows[0] = exposure(7, early, deleted=point(FIRST - M - 1))
        self.reduce()
        self.rows[0] = exposure(7, early)
        late = boot(8, START + M, START + 3 * M, OLDER)
        self.rows.append(exposure(7, late, deleted=point(FIRST - M - 1)))
        self.reduce()

    def test_deletion_and_start_are_different(self):
        self.rows[0] = replace(self.rows[0], deleted=point(START))
        self.gap("deletion")

    def test_prior_image_after_first_attempt(self):
        self.rows.append(exposure(4, boot(4, FIRST + 1, END, OLDER), deleted=point(END + 1)))
        self.gap("prior_image")

    def test_image_review(self):
        self.run = replace(RUN, shadow_digests=frozenset({IMAGE}))
        self.gap("image_unknown")
        self.run = replace(RUN, shadow_digests=frozenset({OLDER}))
        self.gap("release")

    def test_reused_and_uncertain_starts(self):
        for span in (point(START - 1), d.Span(START - 1, START + 1), d.Span(END - 1, END + 1)):
            self.rows[2] = exposure(2, replace(self.b, start=span))
            self.gap("reused_boot")

    def test_short_lived_vm(self):
        short = boot(4, FIRST + M, FIRST + 2 * M)
        self.rows.append(exposure(4, short))
        self.gap("missing_tail")
        self.reports.append(report(4, short, short.end.low, sf.CLOSED, received=END + 3 * H))
        self.assertEqual(len(self.reduce().closures), 3)

    def test_restart_on_same_vm(self):
        new = boot(4, self.a.end.low)
        self.rows[1] = exposure(1, self.a, new)
        self.gap("missing_tail")
        self.reports.append(report(1, new, END + H, 0))
        self.assertEqual(len(self.reduce().closures), 3)
        self.rows[1] = exposure(1, self.a, replace(new, start=point(self.a.end.low + 1)))
        self.gap("process_gap")
        self.rows[1] = exposure(1, self.a, replace(new, boot_id=self.a.boot_id))
        self.gap("boot_conflict")

    def test_missing_process_or_tail(self):
        self.rows[2] = replace(self.rows[2], boots=())
        self.gap("missing_process")
        self.rows[2] = replace(exposure(2, self.b), end=point(END))
        self.gap("process_tail")

    def test_overlapping_vm_exposure(self):
        self.rows.append(exposure(2, boot(5, END - H)))
        self.gap("vm_conflict")

    def test_machine_identity(self):
        self.rows[2] = replace(self.rows[2], machine=d.Machine(2, "example", 2))
        self.gap("machine")

    def test_unexplained_card(self):
        self.reports.append(report(4, boot(4, FIRST), START + H, 0))
        self.gap("unexplained_card")

    def test_card_change(self):
        self.reports[3] = report(2, self.b, END + H, ALL, identity=b"changed")
        self.gap("card_changed")

    def test_authenticated_claims(self):
        original = self.reports[2]
        for field, value in (("machine", machine(3)), ("digest", OLDER), ("binding", b"b" * 32),
                             ("token_hash", b"c" * 32), ("verified_at", original.received + 1)):
            with self.subTest(field=field):
                self.reports[2] = replace(original, claims=replace(original.claims, **{field: value}))
                self.gap("attestation")

    def test_object_integrity(self):
        original = self.reports[2]
        archive, _ = self.inputs()
        scan = archive.collections[0]
        bad = scan.reports[:2] + (replace(original, generation=0),) + scan.reports[3:]
        self.gap("object_metadata", replace(archive, collections=(replace(scan, reports=bad),)))
        for fields, code in (({"name": "other"}, "snapshot"),
                             ({"raw": bytes(sf.MAX_SNAPSHOT_BYTES + 1)}, "object_metadata"),
                             ({"raw": original.raw + b" "}, "snapshot"),
                             ({"raw": original.raw.replace(b"synthetic", b"synThetic")}, "snapshot")):
            self.reports[2] = replace(original, **fields)
            self.gap(code)

    def test_immutable_first_receipt(self):
        original = self.reports[2]
        archive, _ = self.inputs()
        for fields in ({"generation": 2}, {"received": original.received + 1},
                       {"archived": point(original.archived.low + 1)}, {"raw": original.raw + b" "}):
            later = (replace(original, **fields),)
            scan = replace(archive.collections[0], objects=listing(later), reports=later)
            self.gap("object_conflict", replace(archive, collections=archive.collections + (scan,)))

    def test_receipt_clock(self):
        original = self.reports[2]
        for fields in ({"receipt_error": -1}, {"receipt_error": True}, {"archived": None},
                       {"receipt_error": sf.NANOS + 1}, {"archived": point(original.received - 1)}):
            self.reports[2] = replace(original, **fields)
            self.gap("receipt_time")
        self.reports[2] = replace(original, receipt_error=sf.NANOS)
        self.reduce()

    def test_sample_outside_lifetime(self):
        self.reports[2] = report(2, self.b, START + H, OTHER)
        self.gap("sample_time")

    def test_future_sample(self):
        when = END + H
        self.reports[3] = report(2, self.b, when, ALL, received=when - 5 * M - 1)
        self.gap("sample_time")
        self.reports[3] = report(2, self.b, when, ALL, received=when - 5 * M)
        self.reduce()
        self.reports[3] = replace(self.reports[3], receipt_error=1)
        self.gap("sample_time")

    def test_bits_cannot_disappear(self):
        for facts in (FIRST_PAIR, 0):
            self.reports[3] = report(2, self.b, END + H, facts)
            self.gap("fact_conflict")

    def test_same_minute_closure(self):
        early = boot(5, FIRST, START + H)
        self.rows.append(exposure(5, early))
        self.reports += [report(5, early, START + H, sf.CLOSED | ALL),
                         report(5, early, START + H, FIRST_PAIR)]
        self.reduce()
        self.reports[-2] = report(5, early, START + H, sf.CLOSED | OTHER)
        self.gap("fact_conflict")

    def test_closed_never_reopens(self):
        self.reports.append(report(2, self.b, END, sf.CLOSED | ALL))
        self.gap("fact_conflict")

    def test_old_open_yes_is_retained(self):
        when = START + 2 * H
        self.reports[2] = report(2, self.b, when, OTHER, received=when + 2 * H)
        self.assertEqual(self.reduce().witnesses[-1].sample.report, self.reports[2])

    def test_boot_ending_across_the_boundary(self):
        uncertain = replace(self.b, end=d.Span(END - M, END + M))
        self.rows[2] = exposure(2, uncertain)
        self.reports[3] = report(2, self.b, END, ALL | sf.CLOSED)
        self.gap("missing_tail")

    def test_fully_closed_after_end(self):
        self.rows[2] = exposure(2, replace(self.b, end=point(END + 10 * M)))
        self.reports[3] = report(2, self.b, END + 9 * M, ALL | sf.CLOSED, received=END + 3 * H)
        self.assertEqual(self.reduce().closures[-1].report, self.reports[3])

    def test_attestation_time_does_not_narrow_the_interval(self):
        self.reports[3] = report(2, self.b, END, ALL, received=END + 5 * M)
        self.gap("missing_tail")

    def test_abrupt_loss(self):
        del self.reports[1]
        self.gap("missing_tail")

    def test_open_closure_freshness(self):
        when = END + H
        self.reports[3] = report(2, self.b, when, ALL, received=when + 66 * M)
        self.reduce()
        self.reports[3] = replace(self.reports[3], receipt_error=1)
        self.gap("missing_tail")
        self.reports[3] = report(2, self.b, when, ALL, received=when + 66 * M + 1)
        self.gap("missing_tail")

    def test_ending_hour_does_not_close(self):
        self.reports[3] = report(2, self.b, END, ALL)
        self.gap("missing_tail")

    def test_disqualification_through_closure(self):
        self.reports[3] = report(2, self.b, END + H, ALL | sf.DISQUALIFIED)
        self.gap("disqualified")
        self.reports[3] = report(2, self.b, END + H, ALL)
        self.reports.append(report(2, self.b, END + 2 * H, ALL | sf.DISQUALIFIED))
        self.assertTrue(self.reduce().retained[-1].facts & sf.DISQUALIFIED)

    def test_delayed_subset_cannot_clear_a_retained_bad_fact(self):
        self.reports[3] = report(2, self.b, END + H, ALL, received=END + 2 * H + M)
        self.reports.append(report(2, self.b, END + 2 * H, ALL | sf.DISQUALIFIED))
        self.gap("disqualified")

    def test_uncertain_later_disqualification(self):
        arrival = END + 2 * H + M
        self.reports[3] = replace(report(2, self.b, END + H, ALL, received=arrival), receipt_error=1)
        later = report(2, self.b, END + 2 * H, ALL | sf.DISQUALIFIED, received=arrival + 2)
        self.reports.append(replace(later, receipt_error=1))
        self.gap("disqualified")
        self.reports[-1] = later
        self.reduce()

    def test_missing_success(self):
        self.reports[0] = report(1, self.a, START + H, 1)
        self.reports[1] = report(1, self.a, self.a.end.low, sf.CLOSED | 1)
        self.gap("coverage")

    def test_boundary_and_after_end_cannot_date_success(self):
        self.reports[2] = report(2, self.b, END, OTHER)
        self.gap("coverage")
        self.reports[2] = report(2, self.b, START + 2 * H, 0)
        self.gap("coverage")
        self.reports[0] = report(1, self.a, START, FIRST_PAIR, received=START + 3 * M)
        self.reports[1] = report(1, self.a, self.a.end.low, sf.CLOSED | FIRST_PAIR)
        self.reports[2] = report(2, self.b, START + 2 * H, OTHER)
        self.reduce()  # The non-hour closure independently dates the first pair.
        self.assertEqual(self.reduce().witnesses[0].sample.report, self.reports[1])

    def test_forced_cases_are_separate(self):
        self.cases.pop()
        self.gap("stop_cases")

    def test_recovery_on_another_vm(self):
        self.cases[0] = replace(self.cases[0], recovered=self.a.boot_id)
        self.gap("stop_recovery")
        restart = boot(5, self.a.end.low)
        self.rows[1] = exposure(1, self.a, restart)
        self.reports.append(report(1, restart, END + H, 0))
        self.cases[0] = replace(self.cases[0], recovered=restart.boot_id)
        self.gap("stop_recovery")
        self.cases[0] = replace(self.cases[0], recovered=self.old.boot_id)
        self.gap("stop_boot")

    def test_closure_before_the_forced_case(self):
        self.reports[1] = report(1, self.a, START + 70 * M, FIRST_PAIR | sf.CLOSED)
        self.gap("stop_recovery")

    def test_stop_before_verified_receipt(self):
        requested = self.cases[0].stop.low
        self.cases[0] = replace(self.cases[0], stop=d.Span(requested - 1, requested))
        for received, error in ((requested - 2 * M, 0), (requested, 0), (requested + 1, 1)):
            self.reports[1] = replace(report(1, self.a, self.a.end.low, FIRST_PAIR | sf.CLOSED,
                                             received=received), receipt_error=error)
            self.gap("stop_recovery")
        self.reports[1] = report(1, self.a, self.a.end.low, FIRST_PAIR | sf.CLOSED, received=requested + 1)
        self.reduce()

    def test_stop_before_signed_closure(self):
        requested = self.cases[0].stop.low
        self.cases[0] = replace(self.cases[0], stop=d.Span(requested - 1, requested))
        self.reports[1] = report(1, self.a, requested - 6 * M, FIRST_PAIR | sf.CLOSED, received=requested + M)
        self.gap("stop_recovery")
        self.rows[1] = exposure(1, replace(self.a, end=d.Span(self.a.end.low - 1, self.a.end.low + 1)))
        self.reports[1] = report(1, self.a, self.a.end.low + 5 * M, FIRST_PAIR | sf.CLOSED)
        self.gap("stop_recovery")

    def test_stop_spans_process_exit(self):
        at = self.a.end.low
        self.cases[0] = replace(self.cases[0], stop=d.Span(at - M, at))
        self.gap("stop_recovery")
        self.cases[0] = replace(self.cases[0], stop=d.Span(at - M, at - 1))
        self.reduce()

    def test_verified_archive_before_recovery(self):
        when = self.cases[0].recovery.low
        self.cases[0] = replace(self.cases[0], recovery=d.Span(when, when + 1))
        original = self.reports[1]
        self.reports[1] = report(1, self.a, self.a.end.low, FIRST_PAIR | sf.CLOSED, received=when + M)
        self.gap("stop_recovery")
        for archived in (point(when), d.Span(when - 1, when + 1)):
            self.reports[1] = replace(original, archived=archived)
            self.gap("stop_recovery")
        self.reports[1] = replace(original, archived=point(when - 1))
        self.reduce()

    def test_recovery_before_destination_closed(self):
        when = self.cases[0].recovery.low
        self.cases[0] = replace(self.cases[0], recovery=d.Span(when - 1, when))
        self.rows[2] = exposure(2, replace(self.b, end=point(when + 5 * M)))
        self.reports[2:] = [report(2, self.b, START + 2 * H, OTHER | sf.CLOSED)]
        self.gap("recovery_closed")
        for received, error in ((when, 0), (when + 1, 1)):
            self.reports[2] = replace(report(2, self.b, START + 2 * H, OTHER | sf.CLOSED,
                                             received=received), receipt_error=error)
            self.gap("recovery_closed")
        self.reports[2] = report(2, self.b, when - 6 * M, OTHER | sf.CLOSED, received=when + M)
        self.gap("recovery_closed")
        self.reports[2] = report(2, self.b, START + 2 * H, OTHER | sf.CLOSED, received=when + 1)
        self.reduce()
        self.rows[2] = exposure(2, replace(self.b, end=d.Span(when, when + 1)))
        self.gap("stop_recovery")

    def test_stop_before_recovery(self):
        self.cases[0] = replace(self.cases[0], recovery=point(FIRST))
        self.gap("stop_recovery")

    def test_opening_rollout_prior_digest_uncertainty_and_equality(self):
        opening_old = replace(self.old, end=d.Span(START, START + 5 * M))
        for driver_error in (M, 2 * M):
            self.run = replace(RUN, driver_error=driver_error)
            first = self.run.first_create - driver_error
            with self.subTest(driver_error=driver_error):
                for bad_deleted in (point(first), d.Span(first - 5, first)):
                    self.rows[0] = exposure(7, opening_old, deleted=bad_deleted)
                    self.gap("prior_image")
                self.rows[0] = exposure(7, opening_old, deleted=d.Span(first - 5, first - 1))
                evidence = self.reduce()
                self.assertEqual([c.boot for c in evidence.closures], [self.a, self.b])
        self.run = RUN
        self.rows[0] = exposure(7, replace(self.old, end=point(START), digest="sha256:" + "c" * 64),
                                deleted=point(FIRST - M - 1))
        self.gap("image_unknown")

    def test_retained_earlier_and_post_window_boots_need_ledger_not_closure_or_coverage(self):
        early_prior = boot(7, START - H, START + 20 * M, OLDER)
        early_current = boot(8, START + M, START + 20 * M, IMAGE)
        post = self.after
        self.rows[0] = exposure(7, early_prior, deleted=point(START + 25 * M))
        self.rows.append(exposure(8, early_current))
        base_reports = list(self.reports)
        early_open = report(7, early_prior, START, ALL)
        post_open = report(3, post, END + H, ALL)
        self.reports = base_reports + [early_open, post_open]
        evidence = self.reduce()
        self.assertEqual([c.boot for c in evidence.closures], [self.a, self.b])
        self.assertEqual({s.boot for s in evidence.retained}, {self.a, self.b, early_prior, post})
        saved_rows = list(self.rows)
        for index in (0, 3):
            self.rows = [r for i, r in enumerate(saved_rows) if i != index]
            self.gap("unexplained_card")
        self.rows = saved_rows
        no_first_pair = [report(1, self.a, START + H, 0),
                         report(1, self.a, self.a.end.low, sf.CLOSED),
                         *base_reports[2:]]
        for extra in (report(7, early_prior, START + 10 * M, sf.CLOSED | ALL),
                      report(8, early_current, START + 10 * M, sf.CLOSED | ALL),
                      post_open,
                      report(3, post, END + 1, sf.CLOSED | ALL)):
            with self.subTest(boot=extra.name):
                self.reports = no_first_pair + [extra]
                self.gap("coverage")
        self.reports = base_reports
        self.rows[-1] = exposure(8, replace(early_current, end=point(FIRST - M)))
        self.gap("missing_tail")
        self.rows[-1] = exposure(8, early_current)
        self.rows[3] = exposure(3, replace(post, start=point(END)))
        self.gap("prior_image")
        self.rows[3] = exposure(3, replace(post, start=point(END), digest=IMAGE))
        self.gap("reused_boot")

    def test_slow_collection_archive_before_recovery_and_lease_eligibility(self):
        received = START + 115 * M
        archived = d.Span(received + 3 * sf.NANOS, received + 5 * sf.NANOS)
        self.reports[1] = replace(
            report(1, self.a, self.a.end.low, FIRST_PAIR | sf.CLOSED, received=received),
            receipt_error=2 * sf.NANOS, archived=archived)
        self.b = replace(self.b, start=point(START + 100 * M))
        self.rows[2] = exposure(2, self.b)
        for bad_recovery in (point(START + 110 * M), d.Span(archived.low - 1, archived.high + 1),
                             d.Span(archived.low, archived.high), point(archived.high),
                             d.Span(archived.high, archived.high + 1)):
            with self.subTest(recovery=bad_recovery):
                self.cases[0] = replace(self.cases[0], recovery=bad_recovery)
                self.gap("stop_recovery")
        confirmed = d.Span(archived.high + 1, archived.high + 2)
        self.cases[0] = replace(self.cases[0], recovery=confirmed)
        self.reduce()
        self.rows[2] = exposure(2, replace(self.b, start=point(START + 40 * M)))
        self.reduce()
        self.rows[2] = exposure(2, replace(self.b, start=d.Span(archived.high + 1, archived.high + 2)))
        self.gap("stop_recovery")
        self.rows[2] = exposure(2, replace(self.b, start=d.Span(archived.high, archived.high + 1)))
        self.reduce()


if __name__ == "__main__":
    unittest.main()
