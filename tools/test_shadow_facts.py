"""The shadow fact snapshot: the second implementation against the vectors.

tools/shadow_facts.py is written from the design alone. Here it reproduces
every fixed vector that enclave-go/internal/custody makes, byte for byte, and
reaches the same outcome for each: what is accepted, and at which stage each
refusal happens.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
from pathlib import Path
import re
import shlex
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools import shadow_facts as sf

ROOT = Path(__file__).resolve().parents[1]
TESTDATA = ROOT / "enclave-go/internal/custody/testdata"
VECTORS = TESTDATA / "shadow_facts_vectors.json"


def load_vectors():
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def token_bytes(vector):
    if "text" in vector:
        return vector["text"].encode("ascii")
    return vector["fill"].encode("ascii") * vector["count"]


def apply_edits(base, edits):
    data = bytes(base)
    for edit in edits:
        at, remove = edit["at"], edit["remove"]
        insert = bytes.fromhex(edit.get("insert_hex", ""))
        insert += edit.get("fill", "").encode("ascii") * edit.get("fill_count", 0)
        data = data[:at] + insert + data[at + remove:]
    return data


def snapshot_from_vector(identities, tokens, vector):
    """A snapshot vector's bytes, made by this implementation: its signature
    input, its signature and its spelling."""
    identity = identities[vector["identity"]]
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(identity["sign_seed_hex"]))
    sign_pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    boot_id = bytes.fromhex(identity["boot_id"])
    kem_pub = base64.b64decode(identity["kem_pub_b64"], validate=True)
    token = tokens[vector["token"]]
    facts = int(vector["facts"], 16)
    message = sf.signature_input(sf.card_binding(boot_id, sign_pub, kem_pub), token, vector["sample_minute"], facts)
    return sf.encode_snapshot(vector["sample_minute"], facts, boot_id, sign_pub, kem_pub, token, key.sign(message))


def mutations(base, replacements, stride):
    """The changes of a snapshot the vectors' differential makes, in the
    gateway's order (shadowMutations): for every byte, the byte replaced by
    each replacement and then by itself plus one (modulo 256), each followed
    by the snapshot with that byte put before it, a byte equal to the one in
    place skipped; then the byte removed. Inside the base64 of the hand-off
    key only every stride-th offset is changed."""
    kem = base.index(b'"kem_pub":"') + len(b'"kem_pub":"')
    kem_end = base.index(b'"', kem)
    for i in range(len(base)):
        if kem < i < kem_end and i % stride:
            continue
        for b in bytes(replacements) + bytes([(base[i] + 1) % 256]):
            if b == base[i]:
                continue
            yield base[:i] + bytes([b]) + base[i + 1:]
            yield base[:i] + bytes([b]) + base[i:]
        yield base[:i] + base[i + 1:]


def stage_of(data):
    """Where the second implementation refuses a snapshot: "" when it
    accepts it."""
    try:
        sf.verify_snapshot(data)
    except sf.SnapshotError as refusal:
        return refusal.stage
    return ""


class VectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = load_vectors()
        cls.identities = {i["name"]: i for i in cls.vectors["identities"]}
        cls.tokens = {t["name"]: token_bytes(t) for t in cls.vectors["tokens"]}
        cls.base = snapshot_from_vector(cls.identities, cls.tokens, cls.vectors["snapshots"][0])

    def test_label_and_limits(self):
        self.assertEqual(self.vectors["label"].encode("ascii"), sf.LABEL)
        limits = self.vectors["limits"]
        self.assertEqual(limits["snapshot_bytes"], sf.MAX_SNAPSHOT_BYTES)
        self.assertEqual(limits["token_bytes"], sf.MAX_TOKEN_BYTES)
        self.assertEqual(limits["max_integer"], sf.MAX_INTEGER)

    def test_identities(self):
        step_one = json.loads((TESTDATA / "vectors.json").read_text(encoding="utf-8"))["card"]
        self.assertEqual(set(self.identities), {"a", "b"})
        for name, identity in self.identities.items():
            with self.subTest(identity=name):
                key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(identity["sign_seed_hex"]))
                sign_pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                self.assertEqual(sign_pub.hex(), identity["sign_pub_hex"])
                kem_pub = base64.b64decode(identity["kem_pub_b64"], validate=True)
                self.assertTrue(sf.xwing_public_key_valid(kem_pub))
                binding = sf.card_binding(bytes.fromhex(identity["boot_id"]), sign_pub, kem_pub)
                self.assertEqual(binding.hex(), identity["binding_hex"])
        # Identity a is the card of step 1's vectors.
        a = self.identities["a"]
        self.assertEqual((a["boot_id"], a["sign_pub_hex"], a["kem_pub_b64"], a["binding_hex"]),
                         (step_one["boot_id"], step_one["sign_public_hex"], step_one["kem_public_b64"],
                          step_one["binding_hex"]))

    def test_tokens(self):
        for vector in self.vectors["tokens"]:
            with self.subTest(token=vector["name"]):
                token = token_bytes(vector)
                self.assertEqual(hashlib.sha256(token).hexdigest(), vector["sha256_hex"])
                self.assertTrue(sf.token_valid(token))
        self.assertEqual(len(self.tokens["long"]), sf.MAX_TOKEN_BYTES)

    def test_every_bit_position(self):
        bits = self.vectors["bits"]
        self.assertEqual([b["bit"] for b in bits], list(range(32)))
        for vector in bits:
            bit = vector["bit"]
            with self.subTest(bit=bit):
                if bit < 24:
                    cell = bit % 12
                    self.assertEqual(vector["fact"], "seen" if bit < 12 else "ok")
                    self.assertEqual(vector["operation"], sf.OPERATIONS[cell // 2])
                    self.assertEqual(vector["kind"], sf.KINDS[cell % 2])
                    self.assertEqual(sf.facts_valid(1 << bit), bit < 12)
                    self.assertTrue(sf.facts_valid(1 << bit | 1 << cell))
                elif bit == 24:
                    self.assertEqual((vector["fact"], 1 << bit), ("disqualified", sf.DISQUALIFIED))
                    self.assertTrue(sf.facts_valid(1 << bit))
                elif bit == 25:
                    self.assertEqual((vector["fact"], 1 << bit), ("closed", sf.CLOSED))
                    self.assertTrue(sf.facts_valid(1 << bit))
                else:
                    self.assertEqual(vector["fact"], "reserved")
                    self.assertFalse(sf.facts_valid(1 << bit))
                    self.assertFalse(sf.facts_valid(0x03FFFFFF | 1 << bit))

    def test_snapshots(self):
        names = set()
        for vector in self.vectors["snapshots"]:
            with self.subTest(case=vector["case"]):
                identity = self.identities[vector["identity"]]
                key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(identity["sign_seed_hex"]))
                sign_pub = bytes.fromhex(identity["sign_pub_hex"])
                boot_id = bytes.fromhex(identity["boot_id"])
                kem_pub = base64.b64decode(identity["kem_pub_b64"], validate=True)
                token = self.tokens[vector["token"]]
                facts = int(vector["facts"], 16)
                minute = vector["sample_minute"]
                self.assertEqual(vector["facts"], "%08x" % facts)
                # The signature input, by this implementation.
                message = sf.signature_input(sf.card_binding(boot_id, sign_pub, kem_pub), token, minute, facts)
                self.assertEqual(message.hex(), vector["signature_input_hex"])
                # Ed25519 is deterministic: the same key signs the same bytes.
                signature = key.sign(message)
                self.assertEqual(signature.hex(), vector["signature_hex"])
                snapshot = sf.encode_snapshot(minute, facts, boot_id, sign_pub, kem_pub, token, signature)
                self.assertEqual(len(snapshot), vector["length"])
                self.assertEqual(hashlib.sha256(snapshot).hexdigest(), vector["sha256_hex"])
                if "text" in vector:
                    self.assertEqual(snapshot, vector["text"].encode("ascii"))
                if vector["outcome"] == "accepted":
                    self.assertNotIn("stage", vector)
                    read = sf.verify_snapshot(snapshot)
                    self.assertEqual((read.sample_minute, read.facts, read.boot_id, read.sign_pub, read.kem_pub,
                                      read.token, read.signature), (minute, facts, boot_id, sign_pub, kem_pub,
                                                                    token, signature))
                    self.assertEqual(read.binding.hex(), identity["binding_hex"])
                    self.assertEqual(sf.build_snapshot(bytes.fromhex(identity["sign_seed_hex"]), boot_id, kem_pub,
                                                       token, minute, facts), snapshot)
                    name = sf.snapshot_name(boot_id, minute, facts)
                    self.assertEqual(name, vector["name"])
                    sf.check_name(name, read)
                    names.add(name)
                else:
                    self.assertEqual(vector["outcome"], "refused")
                    self.assertEqual(stage_of(snapshot), vector["stage"])
                    self.assertNotIn("name", vector)
                    with self.assertRaises(ValueError):
                        sf.build_snapshot(bytes.fromhex(identity["sign_seed_hex"]), boot_id, kem_pub, token,
                                          minute, facts)
        self.assertGreater(len(names), 3)

    def test_changes(self):
        self.assertEqual(hashlib.sha256(self.base).hexdigest(), self.vectors["snapshots"][0]["sha256_hex"])
        stages = set()
        for vector in self.vectors["changes"]:
            with self.subTest(case=vector["case"]):
                changed = apply_edits(self.base, vector["edits"])
                self.assertEqual(len(changed), vector["length"])
                self.assertEqual(hashlib.sha256(changed).hexdigest(), vector["sha256_hex"])
                self.assertEqual(stage_of(changed), vector["stage"])
                stages.add(vector["stage"])
        self.assertEqual(stages, {"size", "parse", "verify"})

    def test_the_readers_agree_on_every_change(self):
        # A differential with the gateway's reader: every change of the first
        # snapshot is read or refused by both, change for change.
        vector = self.vectors["mutations"]
        outcomes = hashlib.sha256()
        count = read = 0
        for changed in mutations(self.base, bytes.fromhex(vector["bytes_hex"]), vector["kem_pub_stride"]):
            count += 1
            try:
                sf.parse_snapshot(changed)
            except sf.SnapshotError as refusal:
                self.assertEqual(refusal.stage, "parse")
                outcomes.update(b"0")
                continue
            read += 1
            outcomes.update(b"1")
        self.assertEqual((count, read, outcomes.hexdigest()),
                         (vector["count"], vector["read"], vector["outcomes_sha256"]))

    def test_names(self):
        for vector in self.vectors["names"]:
            with self.subTest(case=vector["case"]):
                boot_id = bytes.fromhex(vector["boot_id"])
                facts = int(vector["facts"], 16)
                built = sf.snapshot_name(boot_id, vector["sample_minute"], facts)
                self.assertEqual(built or "", vector["built"])
                snapshot = sf.Snapshot(vector["sample_minute"], facts, boot_id, b"", b"", b"", b"", b"")
                try:
                    sf.check_name(vector["name"], snapshot)
                    accepted = True
                except sf.SnapshotError as refusal:
                    self.assertEqual(refusal.stage, "name")
                    accepted = False
                self.assertEqual(accepted, vector["accepted"])

    def test_hour_samples(self):
        for vector in self.vectors["hour_samples"]:
            with self.subTest(case=vector["case"]):
                readings = [vector["before_unix"] * sf.NANOS + vector["before_nanos"],
                            vector["after_unix"] * sf.NANOS + vector["after_nanos"]]
                facts = int(vector["facts"], 16)
                got = sf.hour_sample(lambda: readings.pop(0), vector["mark"], lambda: facts)
                self.assertEqual(got is not None, vector["taken"])
                if vector["taken"]:
                    self.assertEqual(got, facts)

    def test_closed_samples(self):
        for vector in self.vectors["closed_samples"]:
            with self.subTest(case=vector["case"]):
                readings = [vector["before_unix"] * sf.NANOS + vector["before_nanos"],
                            vector["after_unix"] * sf.NANOS + vector["after_nanos"]]
                facts = int(vector["facts"], 16)
                got = sf.closed_sample(lambda: readings.pop(0), lambda: facts)
                self.assertEqual(got is not None, vector["taken"])
                if vector["taken"]:
                    self.assertEqual(got, (vector["sample_minute"], facts))

    def test_bounds(self):
        for vector in self.vectors["bounds"]:
            with self.subTest(minute=vector["sample_minute"]):
                got = sf.sample_bounds(vector["sample_minute"])
                self.assertEqual(got is not None, vector["valid"])
                if got is not None:
                    self.assertEqual(got, (vector["earliest_unix"], vector["latest_unix"]))

    def test_freshness(self):
        for vector in self.vectors["freshness"]:
            with self.subTest(case=vector["case"]):
                receipt = vector["receipt_unix"] * sf.NANOS + vector["receipt_nanos"]
                self.assertEqual(sf.snapshot_fresh(vector["sample_minute"], receipt), vector["fresh"])


class ReaderTests(unittest.TestCase):
    """Checks of this implementation's own, beside the vectors."""

    @classmethod
    def setUpClass(cls):
        vectors = load_vectors()
        identities = {i["name"]: i for i in vectors["identities"]}
        tokens = {t["name"]: token_bytes(t) for t in vectors["tokens"]}
        cls.base = snapshot_from_vector(identities, tokens, vectors["snapshots"][0])

    def test_whatever_is_read_is_written_the_same(self):
        # Each change of the differential that is read is written back out
        # and compared.
        read = tried = 0
        for changed in mutations(self.base, b' \n09aA"\\+=', 41):
            tried += 1
            try:
                snapshot = sf.parse_snapshot(changed)
            except sf.SnapshotError:
                continue
            read += 1
            again = sf.encode_snapshot(snapshot.sample_minute, snapshot.facts, snapshot.boot_id,
                                       snapshot.sign_pub, snapshot.kem_pub, snapshot.token, snapshot.signature)
            self.assertEqual(again, changed)
        self.assertTrue(0 < read < tried)

    def test_the_size_is_checked_before_anything_else(self):
        for data in (b" " * (sf.MAX_SNAPSHOT_BYTES + 1), b"\xff" * (sf.MAX_SNAPSHOT_BYTES + 1),
                     self.base + b" " * sf.MAX_SNAPSHOT_BYTES):
            with self.assertRaises(sf.SnapshotError) as refused:
                sf.parse_snapshot(data)
            self.assertEqual(refused.exception.stage, "size")
        with self.assertRaises(sf.SnapshotError) as refused:
            sf.parse_snapshot(b" " * sf.MAX_SNAPSHOT_BYTES)
        self.assertEqual(refused.exception.stage, "parse")

    def test_xwing_key_check(self):
        snapshot = sf.parse_snapshot(self.base)
        key = bytearray(snapshot.kem_pub)
        self.assertTrue(sf.xwing_public_key_valid(bytes(key)))
        for at, value in ((0, b"\x01\x0d\x00"), (1, b"\x10\xd0"), (1149, b"\x00\x10\xd0")):
            changed = bytearray(key)
            changed[at:at + len(value)] = value
            with self.subTest(at=at):
                self.assertFalse(sf.xwing_public_key_valid(bytes(changed)))
        # The largest coefficient, q - 1, is allowed, and so is any seed or
        # X25519 key.
        edge = bytearray(key)
        edge[0:3] = b"\x00\x0d\xd0"
        edge[1152:] = b"\xff" * 64
        self.assertTrue(sf.xwing_public_key_valid(bytes(edge)))
        self.assertFalse(sf.xwing_public_key_valid(bytes(key[:-1])))
        self.assertFalse(sf.xwing_public_key_valid(bytes(key) + b"\x00"))

    def test_hour_sample_loads_once_between_two_readings(self):
        mark = 30_000_000
        start = mark * 60 * sf.NANOS
        for readings, taken, events in (([start, start + 59 * sf.NANOS], True, ["clock", "load", "clock"]),
                                        ([start + 60 * sf.NANOS], False, ["clock"]),
                                        ([start, start + 60 * sf.NANOS], False, ["clock", "load", "clock"])):
            log = []

            def now():
                log.append("clock")
                return readings.pop(0)

            def load():
                log.append("load")
                return 0x0105AFFF

            self.assertEqual(sf.hour_sample(now, mark, load) is not None, taken)
            self.assertEqual(log, events)


_SHELL_OPERATORS = frozenset(("&&", "||", ";", "|", ">", ">>", "<", "&"))


def discovery_pattern(arguments):
    """The file name pattern of the tests a `python -m unittest` command finds
    by discovery, given the words after `unittest`; None when it names its
    tests. A bare command, or one with options only, discovers too."""
    words = []
    for word in shlex.split(arguments, comments=True):
        if word in _SHELL_OPERATORS:
            break
        words.append(word)
    discover = bool(words) and words[0] == "discover"
    if discover:
        words = words[1:]
    pattern, positional, index = "test*.py", [], 0
    while index < len(words):
        word = words[index]
        if word in ("-p", "--pattern") and index + 1 < len(words):
            pattern = words[index + 1]
            index += 2
        elif word.startswith("--pattern="):
            pattern = word.split("=", 1)[1]
            index += 1
        elif word in ("-s", "--start-directory", "-t", "--top-level-directory", "-k"):
            index += 2
        elif word.startswith("-"):
            index += 1
        else:
            positional.append(word)
            index += 1
    if discover:
        return positional[1] if len(positional) > 1 else pattern
    return None if positional else pattern


class WorkflowTests(unittest.TestCase):
    """This module needs cryptography. It runs in ci.yml's job that installs
    the attestation lock, which has it, beside the sealing key checks, and in
    no release or deploy workflow: a release job without cryptography that
    imported a test module needing it once broke every release."""

    def test_only_ci_runs_this_module(self):
        workflows = ROOT / ".github/workflows"
        files = sorted(workflows.glob("*.yml")) + sorted(workflows.glob("*.yaml"))
        self.assertGreater(len(files), 10)
        for path in files:
            text = path.read_text(encoding="utf-8")
            if path.name == "ci.yml":
                self.assertEqual(text.count("shadow_facts"), 1, path.name)
            else:
                self.assertNotIn("shadow_facts", text, path.name)

    def test_no_discovery_picks_this_module_up(self):
        # A `unittest discover` whose pattern matches this module's file name,
        # or a bare `python -m unittest`, which discovers, would import this
        # module wherever it runs, cryptography or not. ci.yml names it.
        workflows = ROOT / ".github/workflows"
        files = sorted(workflows.glob("*.yml")) + sorted(workflows.glob("*.yaml"))
        commands = 0
        for path in files:
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for command in re.split(r"&&|\|\||;", line):
                    found = re.search(r"python3? -m unittest(?![\w.])(.*)", command)
                    if found is None:
                        continue
                    commands += 1
                    pattern = discovery_pattern(found.group(1))
                    if pattern is not None and fnmatch.fnmatchcase("test_shadow_facts.py", pattern):
                        self.fail(f"{path.name}:{number} discovers test_shadow_facts.py")
        self.assertGreater(commands, 30)

    def test_discovery_pattern(self):
        for arguments, want in (
                ("discover -s tools -p 'test_maple*.py'", "test_maple*.py"),
                ("discover -s tools -p test_stage_central_bc.py", "test_stage_central_bc.py"),
                ("discover --pattern=test_*.py", "test_*.py"),
                ("discover tools 'test_s*.py' .", "test_s*.py"),
                ("discover -s tools", "test*.py"),
                ("discover", "test*.py"),
                ("", "test*.py"),
                ("-v", "test*.py"),
                ("-k shadow", "test*.py"),
                ("tools.test_sealing_key_check", None),
                ("-v tools.test_shadow_facts", None),
                ("tools.test_a tools.test_b && echo done", None),
                ("discover -s tools -p 'test_maple*.py' && python3 -m unittest", "test_maple*.py")):
            with self.subTest(arguments=arguments):
                self.assertEqual(discovery_pattern(arguments), want)
        for pattern, matches in (("test*.py", True), ("test_*.py", True), ("test_s*.py", True),
                                 ("test_maple*.py", False), ("test_check_gcp_outbox_monitor.py", False)):
            with self.subTest(pattern=pattern):
                self.assertEqual(fnmatch.fnmatchcase("test_shadow_facts.py", pattern), matches)

    def test_ci_runs_it_where_cryptography_is_installed(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        jobs = re.split(r"(?m)^  (?=[a-z][a-z0-9_-]*:\s*$)", text.split("\njobs:\n", 1)[1])
        job = next(j for j in jobs if j.startswith("trust-tools:"))
        # The step of that name in the job before: this one repeats it.
        self.assertIn("uv export --locked --script tools/verify-attestation.py",
                      text.split("- &attestation-dependencies\n", 1)[1].split("\n      - ", 1)[0])
        install = job.index("- *attestation-dependencies\n")
        line = "python3 -m unittest tools.test_shadow_facts\n"
        self.assertLess(install, job.index(line))
        steps = re.split(r"(?m)^      - ", job)
        step = next(s for s in steps if line in s)
        self.assertIn("python3 -m unittest tools.test_sealing_key_check\n", step)
        lock = (ROOT / "tools/verify-attestation.py").read_text(encoding="utf-8")
        self.assertRegex(lock, r'"cryptography>=[0-9]+"')


if __name__ == "__main__":
    unittest.main()
