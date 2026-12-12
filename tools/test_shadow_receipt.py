"""Synthetic checks for the private channel to the receipt verifier."""
from dataclasses import replace
from hashlib import sha256
import unittest

from tools import shadow_collect as c
from tools import shadow_decision as d
from tools import shadow_facts as sf
from tools import shadow_receipt as r
from tools.test_shadow_decision import START, H, boot, point, report


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.vm = d.Machine(1, "us-west1-a", 42)
        self.boot = boot(5, START)
        self.item = report(42, self.boot, START + H, 1)
        self.stamp = c.Stamp(self.item.received, 3, b"clock")
        self.frame = None
        self.calls = []
        self.times = iter([10, 10, 11, 12])
        self.end = 13
        self.verifier = r.ReceiptVerifier(self, self, self)
        self.prior = None
        self.alter = lambda value: value

    def monotonic_ns(self):
        return next(self.times)

    def at_receipt(self, name, generation, boot_id, stamp, deadline_ns):
        self.calls.append(("span", name, generation, boot_id, stamp, deadline_ns))
        return self.vm, self.boot

    def first(self, frame, deadline_ns):
        self.calls.append(("first", deadline_ns))
        self.frame = frame
        return self.alter(self.response(frame))

    def replay(self, frame, prior, deadline_ns):
        self.calls.append(("replay", prior, deadline_ns))
        return self.alter(self.response(frame))

    def response(self, frame):
        claims = self.item.claims
        content = (b"verified1\n1\n4\n8\n" + sha256(frame).digest() + claims.binding + claims.token_hash
                + self.boot.boot_id + b"unit" + b"\npublic\x00")
        return content + sha256(content).digest()

    def verify(self):
        return self.verifier.verify(self.item.name, self.item.generation, self.item.raw,
                                    self.stamp, self.prior, self.end)

    def reject(self, calls):
        self.assertEqual(self.verify(), c.Verification(None, b"receipt_refused"))
        self.assertEqual([op[0] for op in self.calls], calls)

    def test_first_and_replay(self):
        first = self.verify()
        self.assertEqual(first.claims, replace(self.item.claims, machine=self.vm))
        self.assertEqual(self.calls, [("span", self.item.name, 1, self.boot.boot_id,
                                       self.stamp, self.end), ("first", self.end)])
        header = (f"receipt1\n1\n{self.item.received}\n3\n{START}\n-\n42\nus-west1-a\n"
                  f"{self.boot.digest}\n{self.item.name}\n").encode("ascii")
        self.assertEqual(self.frame, header + sha256(b"clock").digest() + self.item.raw)
        self.prior = first.material
        self.times = iter([9, 9, 9, 9])
        self.assertEqual(self.verify(), first)
        self.assertEqual(self.calls[-1], ("replay", first.material, self.end))
        self.assertNotIn("public", repr(first))

    def test_bounds(self):
        self.boot = replace(self.boot, start=d.Span(START, START + 1),
                            end=d.Span(START + H, START + H + 1))
        self.assertIsNotNone(self.verify().claims)
        self.assertEqual(self.frame.split(b"\n", 6)[4:6],
                         [str(START + 1).encode(), str(START + H + 1).encode()])

    def test_invalid_inputs(self):
        for k, options in {
            "item": (dict(name="other"), dict(generation=True), dict(generation=0),
                     dict(generation=1 << 63), dict(raw=self.item.raw[:-1] + b"!"),
                     dict(raw=self.item.raw.replace(b'"facts":"00000001"', b'"facts":"00000003"')),
                     dict(raw=bytearray(self.item.raw)), dict(raw=b"x" * ((96 << 10) + 1))),
            "stamp": (dict(error=True), dict(error=-1), dict(received=0),
                      dict(received=(1 << 63) - 2), dict(proof=b""), dict(proof="text")),
        }.items():
            for i, fields in enumerate(options):
                with self.subTest(k=k, i=i):
                    self.setUp()
                    setattr(self, k, replace(getattr(self, k), **fields))
                    self.reject([])
        for i, prior in enumerate((b"", "data", bytes((67 << 10) + 1))):
            with self.subTest(prior=i):
                self.setUp()
                self.prior = prior
                self.reject([])

    def test_machine(self):
        for k, options in {
            "vm": (dict(instance=0), dict(instance=1 << 64), dict(zone="a" * 99000 + "-a1-a"), dict(zone="us-west1-a\n"),
                   dict(project=True), dict(project=0), dict(project=1 << 64)),
            "boot": (dict(boot_id=b"b" * 16), dict(digest="unknown"),
                     dict(start=point(self.item.received - 2)), dict(end=point(START - 1)),
                     dict(end=point(1 << 63))),
        }.items():
            for i, fields in enumerate(options):
                with self.subTest(k=k, i=i):
                    self.setUp()
                    setattr(self, k, replace(getattr(self, k), **fields))
                    self.reject(["span"])

    def test_deadline(self):
        for times, calls in (([13], []), ([-1], []), ([10, 13], []), ([10, 9], []),
                             ([10, 11, 13], ["span"]), ([10, 11, 10], ["span"]),
                             ([10, 10, 11, 13], ["span", "first"]),
                             ([10, 10, 11, 10], ["span", "first"])):
            with self.subTest(times=times):
                self.setUp()
                self.times = iter(times + [12, 12, 12])
                self.reject(calls)
                self.assertEqual(list(self.times), [12, 12, 12])

    def test_bad_reply(self):
        def flip(buf, i):
            return buf[:i] + bytes([buf[i] ^ 1]) + buf[i+1:]

        for name, mutation in {
            "missing": lambda b: None, "mutable": bytearray,
            "short": lambda b: b"verified1", "oversize": lambda b: b + bytes(67 << 10),
            "truncated": lambda b: b[:-1], "appended": lambda b: b + b"!",
            "issuer": lambda b: flip(b, len(b) - 44), "DER": lambda b: flip(b, len(b) - 33),
            "checksum": lambda b: flip(b, len(b) - 1),
        }.items():
            with self.subTest(case=name):
                self.setUp()
                self.alter = mutation
                self.reject(["span", "first"])

    def test_reframed_reply(self):
        # A complete frame cannot replace any of the semantic checks.
        def alter(data):
            body = mutation(data[:-32])
            return body + sha256(body).digest()

        def flip(buf, i):
            return buf[:i] + bytes([buf[i] ^ 1]) + buf[i+1:]

        for name, mutation in {
            "version": lambda b: b.replace(b"verified1", b"verified2", 1),
            "project": lambda b: b.replace(b"\n1\n", b"\n01\n", 1),
            "spelling": lambda b: b.replace(b"\n4\n", b"\n04\n", 1),
            "zero": lambda b: b.replace(b"\n4\n", b"\n0\n", 1),
            "large": lambda b: b.replace(b"\n4\n", b"\n65537\n", 1) + bytes(65533),
            "empty": lambda b: b[:-8], "one": lambda b: b[:-7], "extra": lambda b: b + b"!",
            "DER spelling": lambda b: b.replace(b"\n8\n", b"\n08\n", 1),
            "DER limit": lambda b: b.replace(b"\n8\n", b"\n2049\n", 1) + bytes(2041),
            "request": lambda b: flip(b, 16), "card": lambda b: flip(b, 48),
            "signed": lambda b: flip(b, 80), "boot": lambda b: flip(b, 112),
        }.items():
            with self.subTest(case=name):
                self.setUp()
                self.alter = alter
                self.reject(["span", "first"])

    def test_other_material(self):
        self.prior = b"earlier"
        self.reject(["span", "replay"])

    def test_error_is_private(self):
        def unavailable(_):
            raise ValueError("keep private")
        self.alter = unavailable
        try:
            self.reject(["span", "first"])
        except ValueError:
            self.fail("worker detail escaped")
