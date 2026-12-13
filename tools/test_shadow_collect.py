"""Synthetic provider, archive and verifier doubles. No service calls."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
from types import SimpleNamespace
import unittest

from tools import shadow_collect as c
from tools import shadow_decision as d
from tools import shadow_facts as sf

SECOND = sf.NANOS
START = 17 * SECOND
DEADLINE = START + 240 * SECOND
WHEN = 240 * 60 * SECOND
IMAGE = "sha256:" + "e" * 64


def sample(minute=120, facts=1, *, boot=1, seed=2, token=b"synthetic", generation=3):
    boot = boot.to_bytes(16, "big")
    name = sf.snapshot_name(boot, minute, facts)
    raw = sf.build_snapshot(bytes([seed]) * 32, boot, bytes(sf.XWING_PUBLIC_KEY_BYTES), token, minute, facts)
    return c.Body(name, generation, raw, True, b"response")


def listing(*items, cursor=None, following=None):
    entries = tuple((item.name, item.generation) for item in items)
    return c.Listing(d.ObjectPage(cursor, following, len(entries), entries), b"objects")


def throw():
    raise ValueError("private example")


class Fixture:
    def __init__(self, *items):
        self.mono = START
        self.stamp = c.Stamp(WHEN, 3, b"clock")
        self.inventory = [c.Listing(d.Page(None, None, 1), b"inventory")]
        self.pages = [listing(*items)]
        self.bodies = {(item.name, item.generation): item for item in items}
        self.records = []
        self.calls = []
        self.events = []
        self.fail = set()
        self.delay = {}
        self.first = {}
        self.pending = set()
        self.checkpoint = b"checkpoint"
        self.ack = d.Span(WHEN + 4, WHEN + 6)
        self.replay = []
        self.change = lambda result: result
        self.adjust = lambda moment: moment

    def event(self, event, end, *args):
        self.events.append(event)
        self.calls.append((event, end, args))
        self.mono += self.delay.get(event, 0)
        if event in self.fail:
            throw()

    def monotonic_ns(self):
        if "clock" in self.fail:
            throw()
        return self.mono

    def authenticate_clock(self, proof, end):
        self.event("clock_auth", end, proof)
        if proof != self.captured.stamp.proof:
            throw()
        return self.adjust(self.moment)

    def lookup(self, name, end):
        self.event("lookup", end, name)
        return self.checkpoint

    def authenticate(self, name, checkpoint, end):
        self.event("authenticate", end, name, checkpoint)
        if checkpoint != b"checkpoint" or name in self.pending:
            throw()
        return self.first.get(name)

    def read(self, name, generation, limit, end):
        self.event("read", end, name, generation, limit)
        body = self.bodies[name, generation]
        completed = self.mono
        try:
            self.event("receipt", end)
        except ValueError:
            return c.Captured(body, None)
        if self.stamp is not None:
            self.moment = c.Moment(name, generation, sha256(body.raw).digest(), completed,
                                   self.stamp.received, self.stamp.error)
        self.captured = c.Captured(body, self.stamp)
        return self.captured

    def verify(self, name, generation, raw, stamp, material, end):
        self.event("verify", end, name, generation)
        self.replay.append((name, generation, raw, stamp, material))
        signed = sf.parse_snapshot(raw)
        claims = d.Attestation(d.Machine(1, "example", 2), IMAGE, signed.binding,
                               sha256(signed.token).digest(), stamp.received)
        return self.change(c.Verification(claims, b"policy"))

    def append(self, record, end):
        self.records.append(record)
        if type(record) is c.Pending:
            self.pending.add(record.name)
        self.event(type(record).__name__, end)
        if type(record) is c.Check and not record.gap:
            reading = self.records[-2]
            stamp = reading.stamp
            result = record.verification
            report = d.Report(record.name, record.generation, stamp.received, reading.body.raw, result.claims,
                              stamp.error, self.ack)
            self.first.setdefault(record.name, c.Prior(report, result.material, stamp.proof))
            self.pending.remove(record.name)
        return self.ack

    def rows(self, kind):
        return [r for r in self.records if type(r) is kind]

    def scan(self):
        def pager(label, pages):
            replies = iter(pages)

            def page(cursor, limit, end):
                self.event(label, end, cursor, limit)
                return next(replies)
            return page

        inventory = SimpleNamespace(page=pager("inventory", self.inventory))
        bucket = SimpleNamespace(page=pager("objects", self.pages), read=self.read)
        clock = SimpleNamespace(monotonic_ns=self.monotonic_ns, authenticate=self.authenticate_clock)
        return c.collect(clock=clock, inventory=inventory, bucket=bucket, receipts=self, verifier=self, archive=self)

    def repeat(self):
        self.stamp = c.Stamp(WHEN + 1000, 5, b"later")
        self.ack = d.Span(WHEN + 1010, WHEN + 1020)
        self.records.clear()
        self.events.clear()
        self.calls.clear()
        self.replay.clear()
        self.fail.clear()


class AcquisitionTests(unittest.TestCase):
    def setUp(self):
        self.a = sample()
        self.b = sample(180, 3, token=b"refreshed")
        self.closed = sample(181, 3 | sf.CLOSED)

    def clean(self, f):
        self.assertEqual(f.scan(), c.Outcome(()))
        self.assertEqual(f.records[-1].gaps, ())

    def gap(self, f, code):
        self.assertIn(code, f.scan().gaps)

    def previous(self):
        f = Fixture(self.a)
        self.clean(f)
        f.repeat()
        return f, f.first[self.a.name]

    def test_request_contract(self):
        f = Fixture(self.a)
        f.delay["read"] = 10 * SECOND
        self.clean(f)
        self.assertEqual(f.events, ["Opening", "inventory", "Source", "objects", "Source",
                                    "lookup", "authenticate", "Pending", "read", "receipt",
                                    "Reading", "clock_auth", "verify", "Check", "Summary"])
        for op, end, args in f.calls:
            self.assertEqual(end, START + 10 * SECOND if op in ("read", "receipt") else DEADLINE)
            if op in ("inventory", "objects"):
                self.assertEqual(args, (None, 1000))
            if op == "read":
                self.assertEqual(args, (self.a.name, 3, sf.MAX_SNAPSHOT_BYTES + 1))
            if op == "authenticate":
                self.assertEqual(args, (self.a.name, f.checkpoint))
            if op == "clock_auth":
                self.assertEqual(args, (f.stamp.proof,))
        self.assertEqual(f.records[0], c.Opening(START))
        self.assertEqual(f.rows(c.Source), [c.Source("inventory", None, f.inventory[0]),
                                            c.Source("objects", None, f.pages[0])])
        self.assertEqual(f.rows(c.Pending), [c.Pending(self.a.name, 3, f.checkpoint, None, None)])
        self.assertEqual(f.rows(c.Reading), [c.Reading(self.a.name, 3, self.a, f.stamp, START, 10 * SECOND, ())])
        self.assertEqual(f.replay, [(self.a.name, 3, self.a.raw, f.stamp, None)])
        self.assertEqual(f.records[-1], c.Summary(10 * SECOND, 10 * SECOND, ()))

    def test_both_page_caps(self):
        f = Fixture(self.a)
        chain = [d.Page(bytes([i]) if i else None, bytes([i + 1]) if i < 99 else None, 1000)
                 for i in range(100)]
        f.inventory = [c.Listing(page, b"raw") for page in chain]
        f.pages = [listing(cursor=p.cursor, following=p.following) for p in chain[:-1]]
        f.pages.append(listing(self.a, cursor=chain[-1].cursor))
        self.clean(f)
        self.assertEqual(len(f.rows(c.Source)), 200)
        for source in ("inventory", "pages"):
            g = Fixture(self.a)
            pages = list(getattr(f, source))
            last = pages[-1]
            pages[-1] = replace(last, page=replace(last.page, following=b"another"))
            setattr(g, source, pages)
            self.gap(g, "page_limit")
            self.assertEqual(len(g.rows(c.Source)), 101)
            self.assertEqual(g.events.count("read"), 1)
            self.assertIn("page_limit", g.records[-1].gaps)

    def test_pagination(self):
        first = d.Page(None, b"next", 1)
        for bad, code in (
                (replace(first, cursor=b"wrong"), "page_chain"),
                (replace(first, entries=True), "page_size"),
                (replace(first, entries=-1), "page_size"),
                (replace(first, entries=1001), "page_size"),
                (replace(first, following=b""), "page_cursor"),
                (replace(first, following="next"), "page_cursor"),
                (listing(self.a).page, "page_type")):
            with self.subTest(code=code):
                f = Fixture(self.a)
                f.inventory = [c.Listing(bad, b"raw")]
                self.gap(f, code)
                self.assertEqual(f.rows(c.Source)[0].listing, f.inventory[0])
                self.assertEqual(f.rows(c.Reading)[0].body, self.a)
        f = Fixture()
        f.pages = [listing(following=b"step"), listing(cursor=b"step", following=b"next"),
                   listing(cursor=b"next", following=b"step")]
        self.gap(f, "page_cursor")
        self.assertEqual(f.events.count("objects"), 3)

    def test_object_page(self):
        page = listing(self.a).page
        for bad, code in ((replace(page, listed=()), "object_page"),
                          (replace(page, listed=list(page.listed)), "object_page"),
                          (replace(page, entries=1001), "page_size"),
                          (d.Page(None, None, 1), "page_type")):
            with self.subTest(code=code):
                f = Fixture(self.a)
                f.pages = [c.Listing(bad, b"raw")]
                self.gap(f, code)
                self.assertNotIn("read", f.events)

    def test_object_identity(self):
        for pair in ((), ["object", 1], ("", 1), (b"name", 2), ("object", 0), ("object", True)):
            f = Fixture(self.b)
            page = f.pages[0].page
            f.pages = [c.Listing(replace(page, entries=2, listed=(pair, *page.listed)), b"raw")]
            self.gap(f, "object_identity")
            self.assertEqual(f.rows(c.Reading)[0].body, self.b)

    def test_duplicate_listing(self):
        f = Fixture(self.a)
        f.pages = [listing(self.a, following=b"next"), listing(self.a, cursor=b"next")]
        self.gap(f, "duplicate_listing")
        self.assertEqual(f.events.count("read"), 1)
        self.assertEqual(len(f.rows(c.Source)), 3)
        other = replace(self.a, generation=4)
        f = Fixture(self.a, other)
        self.assertEqual(f.scan().gaps, ("duplicate_listing", "object_conflict"))
        self.assertEqual([r.body for r in f.rows(c.Reading)], [self.a, other])
        self.assertEqual(f.events.count("verify"), 1)

    def test_read_identity(self):
        for body in (replace(self.a, name=self.b.name), replace(self.a, generation=2),
                     replace(self.a, generation=3.0)):
            f = Fixture(self.a)
            f.bodies[self.a.name, 3] = body
            self.gap(f, "read_identity")
            self.assertEqual(f.rows(c.Reading)[0].body, body)
            self.assertNotIn("verify", f.events)

    def test_read_limits(self):
        for edits, code in (({"raw": bytes(sf.MAX_SNAPSHOT_BYTES + 1)}, "size"),
                            ({"raw": bytes(sf.MAX_SNAPSHOT_BYTES)}, "snapshot"),
                            ({"complete": False}, "truncated"), ({"complete": 1}, "truncated"),
                            ({"evidence": b""}, "read"), ({"raw": bytearray(self.a.raw)}, "size")):
            f = Fixture(replace(self.a, **edits))
            self.gap(f, code)
            self.assertEqual(f.rows(c.Reading)[0].body.raw, edits.get("raw", self.a.raw))
            self.assertNotIn("verify", f.events)

    def test_bad_signature_or_path_retained(self):
        data = sf.parse_snapshot(self.a.raw)
        bad = sf.encode_snapshot(data.sample_minute, data.facts, data.boot_id, data.sign_pub,
                                 data.kem_pub, data.token, bytes(64))
        for invalid in (replace(self.a, raw=bad), replace(self.a, raw=self.a.raw + b" "),
                        replace(self.a, name="elsewhere")):
            f = Fixture(invalid, self.b)
            self.gap(f, "snapshot")
            self.assertEqual([r.body for r in f.rows(c.Reading)], [invalid, self.b])
            self.assertEqual([r.gap for r in f.rows(c.Check)], ["snapshot", None])
            self.assertEqual(f.events.count("verify"), 1)

    def test_source_failures(self):
        for label, code in (("inventory", "listing"), ("objects", "listing"),
                            ("lookup", "checkpoint"), ("authenticate", "checkpoint"),
                            ("read", "read"), ("receipt", "receipt"), ("clock_auth", "clock_binding"),
                            ("verify", "attestation")):
            with self.subTest(operation=label):
                f = Fixture(self.a)
                f.fail.add(label)
                self.assertEqual(f.scan(), c.Outcome((code,)))
                self.assertEqual(f.events.count(label), 1)
                self.assertEqual(f.records[-1].gaps, (code,))
                if label in ("lookup", "authenticate"):
                    self.assertEqual(f.rows(c.Pending)[0].gap, "checkpoint")
                    self.assertEqual(f.rows(c.Source)[1].listing, f.pages[0])
                    self.assertNotIn("read", f.events)
                elif label not in ("objects", "read"):
                    self.assertEqual(f.rows(c.Reading)[0].body, self.a)
        f = Fixture(self.a)
        f.pages = [replace(f.pages[0], evidence=b"")]
        self.gap(f, "listing")

    def test_prior_verification_uses_original(self):
        f, prior = self.previous()
        f.pages = [listing(self.b, following=b"next"), listing(self.a, cursor=b"next")]
        f.bodies[self.b.name, 3] = self.b
        self.clean(f)
        self.assertEqual(f.replay, [(self.b.name, 3, self.b.raw, f.stamp, None),
                                    (self.a.name, 3, self.a.raw, c.Stamp(WHEN, 3, b"clock"), b"policy")])
        self.assertEqual(f.rows(c.Pending)[-1].prior, prior)
        self.assertEqual(f.first[self.a.name], prior)
        self.assertEqual(f.rows(c.Reading)[-1].stamp, f.stamp)
        self.assertEqual(f.events.count("authenticate"), 2)

    def test_checkpoint_required(self):
        for bad in (b"", b"other", None):
            f, _ = self.previous()
            f.checkpoint = bad
            self.gap(f, "checkpoint")
            self.assertEqual(f.rows(c.Pending)[0].gap, "checkpoint")
            self.assertNotIn("verify", f.events)
        f = Fixture(self.a)
        f.checkpoint = b""
        f.authenticate = lambda name, checkpoint, end: None
        self.gap(f, "checkpoint")
        f = Fixture(self.a)
        f.first[self.a.name] = {"known": True}
        self.gap(f, "checkpoint")

    def test_prior_identity(self):
        for edits in ({"name": "other"}, {"generation": 4}, {"generation": 3.0}, {"raw": self.a.raw + b" "},
                      {"raw": bytearray(self.a.raw)}):
            f, prior = self.previous()
            f.first[self.a.name] = replace(prior, report=replace(prior.report, **edits))
            self.gap(f, "object_conflict")
            self.assertEqual(f.rows(c.Reading)[0].body, self.a)
            self.assertNotIn("verify", f.events)

    def test_prior_receipt(self):
        for edits in ({"receipt_error": -1}, {"received": True}, {"archived": None},
                      {"archived": d.Span(WHEN + 2, WHEN + 5)},
                      {"archived": d.Span(WHEN + 10, WHEN + 996)}):
            f, prior = self.previous()
            f.first[self.a.name] = replace(prior, report=replace(prior.report, **edits))
            self.gap(f, "prior_receipt")
            self.assertNotIn("verify", f.events)
        for field in ("material", "proof"):
            f, prior = self.previous()
            f.first[self.a.name] = replace(prior, **{field: b""})
            self.gap(f, "prior_receipt")

    def test_replay_unchanged(self):
        f, prior = self.previous()
        f.change = lambda v: replace(v, material=b"different")
        self.gap(f, "prior_verification")
        for machine in (d.Machine(1, "example", 7), d.Machine(True, "example", 2)):
            f, prior = self.previous()
            other = replace(prior.report.claims, machine=machine)
            f.first[self.a.name] = replace(prior, report=replace(prior.report, claims=other))
            self.gap(f, "prior_verification")
        f, _ = self.previous()
        f.change = lambda v: replace(v, claims=None)
        self.gap(f, "attestation")

    def test_refused_first_receipt_does_not_restart(self):
        f = Fixture(self.a)
        f.change = lambda v: replace(v, claims=None)
        self.gap(f, "attestation")
        self.assertEqual(f.rows(c.Check)[0].verification, c.Verification(None, b"policy"))
        f.repeat()
        f.change = lambda v: v
        self.gap(f, "checkpoint")
        self.assertNotIn("verify", f.events)
        self.assertNotIn("read", f.events)

    def test_receipt(self):
        for stamp in (None, c.Stamp(True, 0, b"clock"), c.Stamp(1, 2, b"clock"),
                      c.Stamp(5, -1, b"clock"), c.Stamp(WHEN, 1, b"")):
            f = Fixture(self.a)
            f.stamp = stamp
            self.gap(f, "receipt")
            self.assertEqual(f.rows(c.Reading)[0].body, self.a)
            self.assertNotIn("verify", f.events)

    def test_proof_matches_read_and_clock(self):
        for edits in ({"completed": START - 1}, {"completed": START + SECOND + 1},
                      {"completed": float(START)}, {"received": WHEN + 1}, {"error": 2},
                      {"generation": 4}, {"generation": 3.0}, {"name": self.b.name}, {"raw_hash": bytes(32)}):
            with self.subTest(field=next(iter(edits))):
                f = Fixture(self.a)
                f.delay["read"] = SECOND
                f.adjust = lambda moment: replace(moment, **edits)
                self.gap(f, "clock_binding")
                self.assertEqual(f.rows(c.Reading)[0].body, self.a)
                self.assertEqual(f.rows(c.Check)[0].gap, "clock_binding")
                self.assertNotIn("verify", f.events)
                f.repeat()
                self.gap(f, "checkpoint")
                self.assertEqual(f.rows(c.Pending), [c.Pending(self.a.name, 3, f.checkpoint, None, "checkpoint")])
                self.assertNotIn("read", f.events)

    def test_proof_covers_repeated_read(self):
        f, _ = self.previous()
        f.adjust = lambda moment: replace(moment, received=WHEN)
        self.gap(f, "clock_binding")
        self.assertNotIn("verify", f.events)

    def test_late_capture_and_interruption_keep_reservation(self):
        for delay, expected in (({"receipt": 10 * SECOND + 1}, "read_timeout"),
                                ({"read": 240 * SECOND + 1}, "deadline"),
                                ({"clock_auth": 240 * SECOND + 1}, "deadline")):
            f = Fixture(self.a)
            f.delay.update(delay)
            self.gap(f, expected)
            self.assertEqual(len(f.rows(c.Pending)), 1)
            self.assertEqual(f.events.count("read"), 1)
            self.assertNotIn("verify", f.events)
            f.delay.clear()
            f.repeat()
            self.gap(f, "checkpoint")
            self.assertNotIn("read", f.events)
            self.assertNotIn("verify", f.events)

    def test_missing_stamp_keeps_reservation(self):
        f = Fixture(self.a)
        f.fail.add("receipt")
        self.gap(f, "receipt")
        self.assertEqual(f.rows(c.Reading)[0].body, self.a)
        self.assertIsNone(f.rows(c.Reading)[0].stamp)
        f.repeat()
        self.gap(f, "checkpoint")
        self.assertNotIn("read", f.events)

    def test_attestation(self):
        for edits in ({"machine": None}, {"machine": d.Machine(True, "example", 1)},
                      {"machine": d.Machine(1, "", 2)}, {"machine": d.Machine(1, " example", 2)},
                      {"machine": d.Machine(1, "example", 0)}, {"digest": "sha256:" + "z" * 64},
                      {"verified_at": WHEN + 1}, {"verified_at": float(WHEN)},
                      {"binding": bytes(32)}, {"token_hash": bytes(32)}):
            with self.subTest(field=next(iter(edits))):
                f = Fixture(self.a)
                f.change = lambda v: replace(v, claims=replace(v.claims, **edits))
                self.gap(f, "attestation")
                self.assertEqual(f.rows(c.Check)[0].verification.material, b"policy")
        f = Fixture(self.a)
        f.change = lambda v: replace(v, material=b"")
        self.gap(f, "attestation")

    def test_reverse_order_and_refresh(self):
        f = Fixture(self.closed, self.b, self.a, sample(120, 1, boot=4))
        self.clean(f)
        self.assertEqual(len(f.rows(c.Check)), 4)
        self.clean(Fixture(sample(120, sf.CLOSED | 1), self.a))

    def test_sample_time(self):
        f = Fixture(sample(245, sf.CLOSED))
        self.gap(f, "sample_time")
        self.assertIsNone(f.rows(c.Check)[0].fresh)
        f = Fixture(sample(245, sf.CLOSED))
        f.stamp = replace(f.stamp, received=WHEN + 3)
        f.ack = d.Span(WHEN + 7, WHEN + 9)
        self.clean(f)
        self.assertIsNone(f.rows(c.Check)[0].fresh)

    def test_freshness_at_first_receipt(self):
        f = Fixture(self.a, self.b, self.closed)
        self.clean(f)
        self.assertEqual([r.fresh for r in f.rows(c.Check)], [False, True, None])
        f = Fixture(self.b)
        boundary = WHEN + 6 * 60 * SECOND
        f.stamp = replace(f.stamp, received=boundary - 3)
        f.ack = d.Span(boundary, boundary + 2)
        self.clean(f)
        self.assertIs(f.rows(c.Check)[0].fresh, True)
        f.repeat()
        f.stamp = replace(f.stamp, received=boundary + 100)
        f.ack = d.Span(boundary + 110, boundary + 112)
        self.clean(f)
        self.assertIs(f.rows(c.Check)[0].fresh, True)
        g = Fixture(self.b)
        g.stamp = replace(g.stamp, received=boundary - 2)
        g.ack = f.ack
        self.clean(g)
        self.assertIs(g.rows(c.Check)[0].fresh, False)

    def test_card_change(self):
        f = Fixture(self.a, sample(180, seed=3))
        self.gap(f, "card_changed")
        self.assertEqual(len(f.rows(c.Check)), 2)
        f = Fixture(self.a, self.b)
        f.change = lambda v: v if len(f.replay) == 1 else replace(
            v, claims=replace(v.claims, machine=d.Machine(1, "example", 9)))
        self.gap(f, "card_changed")
        f = Fixture(self.a, self.b)
        f.change = lambda v: v if len(f.replay) == 1 else replace(
            v, claims=replace(v.claims, digest="sha256:" + "d" * 64))
        self.gap(f, "card_changed")

    def test_cleared_and_incomparable(self):
        for later in (sample(180, 0), sample(120, sf.CLOSED | 2)):
            f = Fixture(later, self.a)
            self.gap(f, "fact_conflict")
            self.assertEqual([r.body for r in f.rows(c.Reading)], [later, self.a])

    def test_closed_never_reopens(self):
        f = Fixture(self.b, sample(121, sf.CLOSED | 1))
        self.gap(f, "fact_conflict")

    def test_read_timeout(self):
        f = Fixture(self.a)
        f.delay["read"] = 10 * SECOND + 1
        self.gap(f, "read_timeout")
        self.assertEqual(f.events.count("read"), 1)
        self.assertNotIn("verify", f.events)
        self.assertEqual(f.rows(c.Reading)[0].body, self.a)
        self.assertEqual(f.records[-1].longest_read, 10 * SECOND + 1)

    def test_remaining_budget(self):
        f = Fixture(self.a)
        f.delay.update(Pending=237 * SECOND, read=2 * SECOND, Summary=SECOND)
        self.clean(f)
        self.assertTrue(all(end == DEADLINE for _, end, _ in f.calls))
        self.assertEqual(f.records[-1].elapsed_before_commit, 239 * SECOND)

    def test_deadline(self):
        for label in ("inventory", "objects", "verify", "Reading", "Summary"):
            f = Fixture(self.a)
            f.delay[label] = 240 * SECOND + 1
            self.gap(f, "deadline")
            self.assertEqual(f.events[-1], label)
        f = Fixture(self.a)
        f.delay["Pending"] = 240 * SECOND
        self.gap(f, "deadline")
        self.assertNotIn("read", f.events)

    def test_interrupted_read(self):
        f = Fixture(self.a)
        f.delay.update(Pending=239 * SECOND, read=SECOND)
        self.gap(f, "deadline")
        self.assertEqual(f.events[-2:], ["read", "receipt"])
        f.delay.clear()
        f.repeat()
        self.gap(f, "checkpoint")
        self.assertNotIn("verify", f.events)
        self.assertNotIn("read", f.events)

    def test_clock(self):
        f = Fixture()
        f.delay["inventory"] = -1
        self.gap(f, "clock")
        f = Fixture()
        f.fail.add("clock")
        self.gap(f, "clock")
        f = Fixture()
        f.mono = True
        self.gap(f, "clock")

    def test_archive_uncertainty(self):
        for label in ("Opening", "Source", "Pending", "Reading", "Check", "Summary"):
            f = Fixture(self.a)
            f.fail.add(label)
            self.gap(f, "archive")
            self.assertEqual(f.events[-1], label)
            self.assertEqual(f.events.count(label), 1)
            if label in ("Pending", "Reading", "Check"):
                f.repeat()
                self.gap(f, "checkpoint")
                self.assertNotIn("verify", f.events)
                self.assertNotIn("read", f.events)
        f = Fixture(self.a)
        f.ack = None
        self.gap(f, "archive")

    def test_archive_time(self):
        f = Fixture(self.a)
        f.ack = d.Span(WHEN + 2, WHEN + 3)
        self.gap(f, "archive_time")
        f, _ = self.previous()
        f.ack = d.Span(WHEN + 1004, WHEN + 1010)
        self.gap(f, "archive_time")

    def test_restricted_display(self):
        f, prior = self.previous()
        self.clean(f)
        for row in [*f.records, f.pages[0], f.stamp, self.a, prior, f.rows(c.Check)[0].verification,
                    f.captured, f.moment]:
            with self.subTest(record=type(row).__name__):
                expected = type(row).__name__ + "(<restricted>)"
                self.assertEqual(repr(row), expected)
                self.assertEqual(str([row]), "[" + expected + "]")
        f.fail.add("verify")
        stream = StringIO()
        with redirect_stdout(stream), redirect_stderr(stream):
            result = f.scan()
        self.assertEqual(stream.getvalue(), "")
        self.assertEqual(repr(result), "Outcome(gaps=('attestation',))")

    def test_incomplete(self):
        f = Fixture(self.a)
        result = c.collect(clock=f, inventory=object(), bucket=object(), receipts=f, verifier=f, archive=f)
        self.assertEqual(result, c.Outcome(("incomplete",)))
        self.assertEqual(f.events, ["Opening"])

    def test_slow_collection_closed_snapshot_gates_forced_recovery(self):
        minute = 60 * SECOND
        hour = 60 * minute
        run_start = 41 * hour
        run_end = run_start + 5 * hour
        first_create = run_start + 31 * minute
        all_facts = sf.OK_BITS | sf.SEEN_BITS
        first_pair = (1 << sf.CELLS) | 1
        other = all_facts ^ first_pair

        closed = sample((run_start + 95 * minute) // minute, first_pair | sf.CLOSED, boot=1, seed=2)
        received = run_start + 115 * minute
        ack = d.Span(received + 120 * SECOND, received + 125 * SECOND)
        f = Fixture(closed)
        f.stamp = c.Stamp(received, 2 * SECOND, b"clock")
        f.ack = ack
        f.change = lambda v: replace(v, claims=replace(v.claims, machine=d.Machine(1, "example", 1)))
        f.delay.update(objects=80 * SECOND, read=10 * SECOND, verify=70 * SECOND,
                       Check=70 * SECOND, Summary=10 * SECOND)
        self.clean(f)
        self.assertIsNone(f.rows(c.Check)[0].fresh)
        self.assertEqual(f.records[-1], c.Summary(230 * SECOND, 10 * SECOND, ()))

        late_check = Fixture(closed)
        late_check.stamp = f.stamp
        late_check.ack = ack
        late_check.change = f.change
        late_check.delay.update(objects=80 * SECOND, read=10 * SECOND, verify=70 * SECOND, Check=81 * SECOND)
        self.gap(late_check, "deadline")
        self.assertEqual(late_check.events[-1], "Check")

        closed_report = f.first[closed.name].report
        self.assertEqual(closed_report.archived, ack)

        def peer_report(body, at):
            signed = sf.parse_snapshot(body.raw)
            claims = d.Attestation(d.Machine(1, "example", 2), IMAGE, signed.binding,
                                   sha256(signed.token).digest(), at)
            return d.Report(body.name, body.generation, at, body.raw, claims, 0,
                            d.Span(at + SECOND, at + SECOND))

        b_mid = peer_report(sample((run_start + 2 * hour) // minute, other, boot=2, seed=4),
                            run_start + 2 * hour + SECOND)
        b_tail = peer_report(sample((run_end + hour) // minute, all_facts, boot=2, seed=4),
                             run_end + hour + SECOND)
        reports = (closed_report, b_mid, b_tail)
        pages = (d.ObjectPage(None, None, len(reports), tuple((r.name, r.generation) for r in reports)),)
        collection = d.Collection(240 * SECOND, 1, f.records[-1].longest_read, 0,
                                  (d.Page(None, None, 2),), pages, reports)
        boot_a = d.Boot((1).to_bytes(16, "big"), IMAGE,
                        d.Span(run_start + minute, run_start + minute),
                        d.Span(run_start + 95 * minute, run_start + 95 * minute))
        boot_b = d.Boot((2).to_bytes(16, "big"), IMAGE,
                        d.Span(run_start + 100 * minute, run_start + 100 * minute), None)
        exposures = (d.Exposure(d.Machine(1, "example", 1), boot_a.start, boot_a.end, None, (boot_a,)),
                     d.Exposure(d.Machine(1, "example", 2), boot_b.start, None, None, (boot_b,)))
        index = b"i" * 32
        run = d.Run(1, IMAGE, frozenset({IMAGE}), run_start, run_end, first_create, minute)
        ledger = d.VerifiedLedger(index, run_start, run_end, run_end, exposures)
        stop = d.Span(run_start + 94 * minute, run_start + 94 * minute)

        def archive_with(recovery):
            cases = tuple(d.Recovery(kind, boot_a.boot_id, boot_b.boot_id, stop, recovery) for kind in sf.KINDS)
            return d.VerifiedArchive(index, run, (collection,), cases)

        for bad in (d.Span(run_start + 110 * minute, run_start + 110 * minute),
                    d.Span(ack.low, ack.high + 1),
                    d.Span(ack.high, ack.high + 1)):
            with self.subTest(recovery=bad), self.assertRaisesRegex(d.Gap, "^stop_recovery$"):
                d.reduce_verified(archive_with(bad), ledger)
        evidence = d.reduce_verified(archive_with(d.Span(ack.high + 1, ack.high + 2)), ledger)
        self.assertEqual(len(evidence.witnesses), sf.CELLS)
        self.assertEqual([item.boot for item in evidence.closures], [boot_a, boot_b])
