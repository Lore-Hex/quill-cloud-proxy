#!/usr/bin/env python3
"""Tests for tools/sealed_batch_formats.py, the second implementation of step 3's formats.

Offline. The vectors of testdata/sealed-batches/ are regenerated and compared
byte for byte; the primitives are checked against published vectors
(testdata/sealed-batches/primitives/) and, where the installed cryptography
has them, against its ML-KEM-768 and X-Wing.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import unittest
from unittest import mock

from tools import sealed_batch_formats as sbf

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "testdata" / "sealed-batches"
PRIMITIVES = VECTORS / "primitives"
STEP1_VECTORS = ROOT / "enclave-go" / "internal" / "custody" / "testdata" / "vectors.json"
X25519 = sbf.SUITE_X25519
XWING = sbf.SUITE_XWING

_GENERATED: dict[str, bytes] | None = None


def generated() -> dict[str, bytes]:
    global _GENERATED
    if _GENERATED is None:
        _GENERATED = sbf.build_vector_files()
    return _GENERATED


def vectors(name: str) -> dict:
    return json.loads((VECTORS / name).read_text())


def b64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def epoch_public(name: str) -> bytes:
    return b64(vectors("epochs.json")["epochs"][name]["result_signing"]["public_b64"])


def require_crypto(test: unittest.TestCase, available: bool, what: str) -> None:
    if available:
        return
    if os.environ.get("TR_REQUIRE_CRYPTO") == "1":
        test.fail(f"TR_REQUIRE_CRYPTO=1 but {what}")
    test.skipTest(what)


def cryptography_mlkem():
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        from cryptography.hazmat.primitives.asymmetric import mlkem
    except ImportError:
        return None
    return mlkem if backend.mlkem_supported() else None


def cryptography_hpke():
    try:
        from cryptography.hazmat.primitives import hpke
    except ImportError:
        return None
    return hpke if hasattr(hpke, "MLKEM768X25519PrivateKey") else None


# ---------------------------------------------------------------------------
# ML-KEM-768
# ---------------------------------------------------------------------------


class MlKemTests(unittest.TestCase):
    def test_c2sp_accumulated_vectors_100_iterations(self) -> None:
        expected = json.loads((PRIMITIVES / "mlkem768-accumulated.json").read_text())["accumulated"]["100"]
        iterations = 100
        source = hashlib.shake_128(b"").digest(iterations * (64 + 32 + 1088))
        position = 0
        sink = []
        for _ in range(iterations):
            seed = source[position:position + 64]
            position += 64
            ek, dk = sbf.mlkem768_keygen(seed)
            sink.append(ek)
            m = source[position:position + 32]
            position += 32
            shared, ciphertext = sbf._mlkem768_encaps_internal(ek, m)
            sink += [ciphertext, shared]
            self.assertEqual(sbf.mlkem768_decapsulate(dk, ciphertext), shared)
            rejected = source[position:position + 1088]
            position += 1088
            sink.append(sbf.mlkem768_decapsulate(dk, rejected))
        self.assertEqual(hashlib.shake_128(b"".join(sink)).digest(32).hex(), expected)

    def test_implicit_rejection_is_j_of_z_and_the_ciphertext(self) -> None:
        ek, dk = sbf.mlkem768_keygen(bytes(range(64)))
        _, ciphertext = sbf._mlkem768_encaps_internal(ek, bytes(32))
        changed = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        self.assertEqual(sbf.mlkem768_decapsulate(dk, changed),
                         hashlib.shake_256(dk[-32:] + changed).digest(32))

    def test_encapsulation_key_checks(self) -> None:
        ek, _ = sbf.mlkem768_keygen(bytes(64))
        sbf.mlkem768_check_encapsulation_key(ek)
        unreduced = bytes([0x01, 0xFD]) + ek[2:]  # first coefficient 0xD01 = 3329 = q
        for bad in (unreduced, ek[:-1], ek + b"\x00"):
            with self.subTest(length=len(bad)), self.assertRaises(sbf.FormatError):
                sbf.mlkem768_check_encapsulation_key(bad)
        with self.assertRaises(sbf.FormatError):
            sbf.mlkem768_encapsulate(unreduced)

    def test_decapsulation_input_checks(self) -> None:
        ek, dk = sbf.mlkem768_keygen(bytes(64))
        _, ciphertext = sbf.mlkem768_encapsulate(ek)
        broken_hash = dk[:2336] + bytes(32) + dk[2368:]
        for key, data in ((dk, ciphertext[:-1]), (dk, ciphertext + b"\x00"), (dk[:-1], ciphertext),
                          (broken_hash, ciphertext)):
            with self.subTest(key=len(key), data=len(data)), self.assertRaises(sbf.FormatError):
                sbf.mlkem768_decapsulate(key, data)

    def test_agrees_with_cryptography(self) -> None:
        mlkem = cryptography_mlkem()
        require_crypto(self, mlkem is not None, "cryptography has no ML-KEM-768 here")
        for trial in range(3):
            seed = hashlib.sha512(b"agreement %d" % trial).digest()
            ek, dk = sbf.mlkem768_keygen(seed)
            theirs = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
            self.assertEqual(theirs.public_key().public_bytes_raw(), ek)
            shared, ciphertext = theirs.public_key().encapsulate()
            self.assertEqual(sbf.mlkem768_decapsulate(dk, ciphertext), shared)
            shared, ciphertext = sbf.mlkem768_encapsulate(ek)
            self.assertEqual(theirs.decapsulate(ciphertext), shared)
            changed = ciphertext[:-1] + bytes([ciphertext[-1] ^ 0x80])
            self.assertEqual(theirs.decapsulate(changed), sbf.mlkem768_decapsulate(dk, changed))


# ---------------------------------------------------------------------------
# HPKE and the published vectors
# ---------------------------------------------------------------------------


def run_hpke_vector(test: unittest.TestCase, vector: dict) -> None:
    kem, kdf, aead = vector["kem_id"], vector["kdf_id"], vector["aead_id"]
    private, public = sbf._kem_derive_key_pair(kem, bytes.fromhex(vector["ikmR"]))
    test.assertEqual(public.hex(), vector["pkRm"])
    test.assertEqual(private.hex(), vector["skRm"])
    info = bytes.fromhex(vector["info"])
    enc, sender, schedule = sbf._hpke_sender(kem, kdf, aead, public, info, bytes.fromhex(vector["ikmE"]))
    test.assertEqual(enc.hex(), vector["enc"])
    for name in ("shared_secret", "key", "base_nonce", "exporter_secret"):
        if name in vector:
            test.assertEqual(getattr(schedule, name).hex(), vector[name], name)
    recipient, _ = sbf._hpke_recipient(kem, kdf, aead, bytes.fromhex(vector["skRm"]), enc, info)
    if "encryptions" in vector:
        for entry in vector["encryptions"]:
            aad, plaintext = bytes.fromhex(entry["aad"]), bytes.fromhex(entry["pt"])
            ciphertext = sender.seal(aad, plaintext)
            test.assertEqual(ciphertext.hex(), entry["ct"])
            test.assertEqual(recipient.open(aad, ciphertext), plaintext)
        for entry in vector["exports"]:
            context = bytes.fromhex(entry["exporter_context"])
            test.assertEqual(sender.export(context, entry["L"]).hex(), entry["exported_value"])
            test.assertEqual(recipient.export(context, entry["L"]).hex(), entry["exported_value"])
        return
    source = hashlib.shake_128(b"").digest(1000 * 2 * 256)
    position = 0
    sink = []
    for _ in range(1000):
        values = []
        for _ in range(2):
            size = source[position]
            values.append(source[position + 1:position + 1 + size])
            position += 1 + size
        ciphertext = sender.seal(values[0], values[1])
        test.assertEqual(recipient.open(values[0], ciphertext), values[1])
        sink.append(ciphertext)
    test.assertEqual(hashlib.shake_128(b"".join(sink)).digest(16).hex(), vector["encryptions_accumulated"])
    source = hashlib.shake_128(b"").digest(1000 * 256)
    position = 0
    sink = []
    for length in range(1000):
        size = source[position]
        context = source[position + 1:position + 1 + size]
        position += 1 + size
        value = sender.export(context, length)
        test.assertEqual(recipient.export(context, length), value)
        sink.append(value)
    test.assertEqual(hashlib.shake_128(b"".join(sink)).digest(16).hex(), vector["exports_accumulated"])


class HpkeTests(unittest.TestCase):
    def test_rfc9180_x25519_hkdf_sha256_aes_256_gcm(self) -> None:
        [vector] = json.loads((PRIMITIVES / "hpke-rfc9180.json").read_text())["vectors"]
        self.assertEqual((vector["kem_id"], vector["kdf_id"], vector["aead_id"]), (0x0020, 1, 2))
        run_hpke_vector(self, vector)

    def test_hpke_pq_mlkem768_and_xwing(self) -> None:
        found = set()
        for vector in json.loads((PRIMITIVES / "hpke-pq.json").read_text())["vectors"]:
            with self.subTest(kem=vector["kem_id"]):
                run_hpke_vector(self, vector)
                found.add(vector["kem_id"])
        self.assertEqual(found, {0x0041, 0x647A})

    def test_suites_are_those_of_appendix_a(self) -> None:
        self.assertEqual({name: (s.kem_id, s.kdf_id, s.aead_id) for name, s in sbf.SUITES.items()},
                         {X25519: (0x0020, 0x0001, 0x0002), XWING: (0x647A, 0x0001, 0x0002)})
        self.assertEqual([(s.enc_bytes, s.public_bytes) for s in sbf.SUITES.values()], [(32, 32), (1120, 1216)])

    def test_a_context_counts_its_messages(self) -> None:
        for suite in (X25519, XWING):
            with self.subTest(suite=suite):
                _, private, public = sbf.generate_key_pair(suite)
                enc, sender = sbf.hpke_sender(suite, public, b"info")
                sealed = [sender.seal(sbf.item_aad(i), b"message %d" % i) for i in range(3)]
                recipient = sbf.hpke_recipient(suite, private, enc, b"info")
                with self.assertRaises(sbf.FormatError):
                    recipient.open(sbf.item_aad(1), sealed[1])  # left out or moved
                self.assertEqual(recipient.sequence, 0)  # a failed open does not advance
                self.assertEqual(recipient.open(sbf.item_aad(0), sealed[0]), b"message 0")
                with self.assertRaises(sbf.FormatError):
                    recipient.open(sbf.item_aad(0), sealed[0])  # repeated
                with self.assertRaises(sbf.FormatError):
                    recipient.open(sbf.item_aad(2), sealed[1])  # another index in the open
                self.assertEqual(recipient.open(sbf.item_aad(1), sealed[1]), b"message 1")
                with self.assertRaises(sbf.FormatError):
                    sbf.hpke_recipient(suite, private, enc, b"other").open(sbf.item_aad(0), sealed[0])
                with self.assertRaises(sbf.FormatError):
                    sender.open(b"", sealed[0])
                with self.assertRaises(sbf.FormatError):
                    recipient.seal(b"", b"x")

    def test_x25519_point_of_small_order_is_refused(self) -> None:
        _, public = sbf.derive_key_pair(X25519, bytes(32))
        for point in (bytes(32), b"\x01" + bytes(31)):
            with self.subTest(point=point.hex()), self.assertRaises(sbf.FormatError):
                sbf.hpke_seal_single(X25519, point, b"", b"x")
        enc, ciphertext = sbf.hpke_seal_single(X25519, public, b"", b"x")
        with self.assertRaises(sbf.FormatError):
            sbf.hpke_open_single(X25519, bytes(32), bytes(32), b"", ciphertext)
        self.assertEqual(len(enc), 32)

    def test_public_keys_are_checked_before_use(self) -> None:
        # A trial encapsulation to each of these keys fails, so each is refused before use.
        _, xwing_public = sbf.derive_key_pair(XWING, bytes(32))
        _, x25519_public = sbf.derive_key_pair(X25519, bytes(32))
        sbf.check_public_key(XWING, xwing_public)
        sbf.check_public_key(X25519, x25519_public)
        p = 2 ** 255 - 19
        small_order = [bytes(32), (1).to_bytes(32, "little"), (p - 1).to_bytes(32, "little"),
                       p.to_bytes(32, "little"), (p + 1).to_bytes(32, "little"), sbf._X25519_ORDER_EIGHT,
                       bytes(31) + b"\x80"]  # 0 with the bit that X25519 ignores
        for point in small_order:
            with self.subTest(x25519=point.hex()), self.assertRaises(sbf.FormatError):
                sbf.check_public_key(X25519, point)
            with self.subTest(xwing_x25519_half=point.hex()), self.assertRaises(sbf.FormatError):
                sbf.check_public_key(XWING, xwing_public[:1184] + point)
        for suite, public in ((XWING, xwing_public[:-1]), (XWING, bytes([1, 0xFD]) + xwing_public[2:]),
                              (X25519, bytes(31)), ("unknown-suite", bytes(32))):
            with self.subTest(suite=suite, size=len(public)), self.assertRaises(sbf.FormatError):
                sbf.check_public_key(suite, public)

    def test_the_trial_matches_an_encapsulation(self) -> None:
        # Whatever the ephemeral key, an encapsulation to a point of small order fails and
        # one to any other point succeeds, as the single trial says.
        for ikm_e in (bytes(32), bytes([7]) * 32, bytes(range(32))):
            for point, usable in ((sbf._X25519_ORDER_EIGHT, False), (bytes(32), False),
                                  (sbf.derive_key_pair(X25519, b"usable")[1], True)):
                with self.subTest(ikm_e=ikm_e[:2].hex(), point=point[:4].hex()):
                    if usable:
                        sbf._kem_encap(0x0020, point, ikm_e)
                    else:
                        with self.assertRaises(sbf.FormatError):
                            sbf._kem_encap(0x0020, point, ikm_e)

    def test_xwing_and_x25519_agree_with_cryptography(self) -> None:
        hpke = cryptography_hpke()
        mlkem = cryptography_mlkem()
        require_crypto(self, hpke is not None and mlkem is not None, "cryptography has no X-Wing HPKE here")
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        for suite, kem in ((X25519, hpke.KEM.X25519), (XWING, hpke.KEM.MLKEM768_X25519)):
            with self.subTest(suite=suite):
                theirs_suite = hpke.Suite(kem, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
                private, public = sbf.derive_key_pair(suite, b"agreement of " + suite.encode())
                if suite == X25519:
                    theirs = X25519PrivateKey.from_private_bytes(private)
                else:
                    expanded = hashlib.shake_256(private).digest(96)
                    theirs = hpke.MLKEM768X25519PrivateKey(mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
                                                           X25519PrivateKey.from_private_bytes(expanded[64:]))
                info = b"an answer's info"
                blob = theirs_suite.encrypt(b"from cryptography", theirs.public_key(), info)
                size = sbf.SUITES[suite].enc_bytes
                self.assertEqual(sbf.hpke_open_single(suite, private, blob[:size], info, blob[size:]),
                                 b"from cryptography")
                enc, ciphertext = sbf.hpke_seal_single(suite, public, info, b"from this module")
                self.assertEqual(theirs_suite.decrypt(enc + ciphertext, theirs, info), b"from this module")


# ---------------------------------------------------------------------------
# Appendix A and step 1
# ---------------------------------------------------------------------------


class CanonicalTests(unittest.TestCase):
    def test_framing(self) -> None:
        self.assertEqual(sbf.canonical("a/b", b"", b"xy", sbf.field_u64(1)),
                         b"a/b\x00" + b"\x00\x00\x00\x00" + b"\x00\x00\x00\x02xy"
                         + b"\x00\x00\x00\x08" + b"\x00" * 7 + b"\x01")
        self.assertEqual(sbf.item_aad(5), b"trustedrouter-sealed-v1/batch-item\x00\x00\x00\x00\x08" + (5).to_bytes(8, "big"))

    def test_field_types_refuse_what_they_cannot_hold(self) -> None:
        for value in (-1, 1 << 64, True, 1.0, None):
            with self.subTest(value=value), self.assertRaises(sbf.FormatError):
                sbf.field_u64(value)
        with self.assertRaises(sbf.FormatError):
            sbf.field_text("café")
        with self.assertRaises(sbf.FormatError):
            sbf.receipt_message("batch_" + "0" * 32, bytes(31))
        with self.assertRaises(sbf.FormatError):
            sbf.receipt_message("batch_" + "A" * 32, bytes(32))


class EpochTests(unittest.TestCase):
    def test_agrees_with_the_step_1_vectors_of_the_gateway(self) -> None:
        # Step 1's own vectors (enclave-go/internal/custody/testdata/vectors.json):
        # the epochs of these vectors are derived the same way.
        epoch = json.loads(STEP1_VECTORS.read_text())["epoch"]
        record = epoch["record"]
        keys = sbf.derive_epoch_keys(bytes.fromhex(epoch["seed_hex"]), sbf.EpochRecord(
            version=record["version"], epoch_id=bytes.fromhex(record["epoch_id"]),
            created_at=record["created_at"], seal_not_after=record["seal_not_after"],
            open_not_after=record["open_not_after"], rule=record["rule"],
            genesis_digest=record["genesis_digest"], genesis_list_issued_at=record["genesis_list_issued_at"]))
        self.assertEqual(keys.x25519_ikm.hex(), epoch["expand_hpke_x25519_hex"])
        self.assertEqual(keys.xwing_ikm.hex(), epoch["expand_hpke_xwing_hex"])
        self.assertEqual(keys.result_signing_seed.hex(), epoch["expand_result_sign_hex"])
        self.assertEqual(keys.x25519_public.hex(), epoch["x25519_public_hex"])
        self.assertEqual(keys.x25519_key_id, epoch["x25519_kid"])
        self.assertEqual(base64.b64encode(keys.xwing_public).decode(), epoch["xwing_public_b64"])
        self.assertEqual(keys.xwing_key_id, epoch["xwing_kid"])
        self.assertEqual(keys.result_signing_public.hex(), epoch["result_sign_public_hex"])

    def test_epochs_of_the_vectors(self) -> None:
        for name, epoch in vectors("epochs.json")["epochs"].items():
            with self.subTest(epoch=name):
                record = epoch["record"]
                parsed = sbf.EpochRecord(
                    version=record["version"], epoch_id=bytes.fromhex(record["epoch_id"]),
                    created_at=record["created_at"], seal_not_after=record["seal_not_after"],
                    open_not_after=record["open_not_after"], rule=record["rule"],
                    genesis_digest=record["genesis_digest"],
                    genesis_list_issued_at=record["genesis_list_issued_at"])
                self.assertEqual(parsed.canonical().hex(), epoch["record_canonical_hex"])
                keys = sbf.derive_epoch_keys(bytes.fromhex(epoch["seed_hex"]), parsed)
                for suite in (X25519, XWING):
                    entry = epoch["suites"][suite]
                    self.assertEqual(sbf.public_key_from_private(suite, bytes.fromhex(entry["private_hex"])),
                                     b64(entry["public_b64"]))
                    self.assertEqual(keys.public_for(suite), b64(entry["public_b64"]))
                    self.assertEqual(sbf.key_id(suite, keys.public_for(suite)), entry["id"])
                self.assertEqual(sbf.ed25519_public_key(bytes.fromhex(epoch["result_signing"]["seed_hex"])),
                                 b64(epoch["result_signing"]["public_b64"]))


# ---------------------------------------------------------------------------
# The header, the batch id
# ---------------------------------------------------------------------------


def header_from_inputs(inputs: dict) -> sbf.Header:
    pool = inputs["pool_as_sent"]
    return sbf.Header(
        suite=inputs["suite"], key_id=inputs["key_id"], endpoint=inputs["endpoint"], model=inputs["model"],
        count=inputs["count"], owner=inputs["owner"], seal_id=bytes.fromhex(inputs["seal_id"]),
        result_suite=inputs["result_suite"], result_public_key=b64(inputs["result_public_b64"]),
        pool=None if pool is None else sbf.PoolTerms.from_create(pool))


class HeaderTests(unittest.TestCase):
    def test_vectors(self) -> None:
        for case in vectors("header-and-id.json")["cases"]:
            with self.subTest(case=case["name"]):
                inputs = case["inputs"]
                self.assertEqual(sbf.owner_hash(inputs["api_key_preimage"]), inputs["owner"])
                header = header_from_inputs(inputs)
                raw = header.encode()
                self.assertEqual(raw.hex(), case["header_hex"])
                self.assertEqual(sbf.parse_header(raw), header)
                self.assertEqual(sbf.header_hash(raw).hex(), case["header_hash_hex"])
                self.assertEqual(sbf.compute_batch_id(raw, b64(case["enc_b64"])), case["batch_id"])
                self.assertEqual(case["batch_id"].startswith("batch_pool_"), case["kind"] == "pool")
                self.assertEqual(header.pool.encode().hex() if header.pool else "", case["pool_block_hex"])
                if case["pool_terms"]:
                    self.assertEqual({n: case["pool_terms"][n] for n in ("on_deadline", "min_privacy")},
                                     {n: inputs["pool_as_sent"].get(n, sbf.POOL_DEFAULTS[n])
                                      for n in ("on_deadline", "min_privacy")})

    def test_refused_inputs(self) -> None:
        refused = vectors("header-and-id.json")["refused_inputs"]
        self.assertGreaterEqual(len(refused), 10)
        for entry in refused:
            with self.subTest(variant=entry["variant"]), self.assertRaises(sbf.FormatError):
                header_from_inputs(entry["inputs"])

    def test_header_bytes_that_are_not_its_one_form(self) -> None:
        raw = bytes.fromhex(vectors("header-and-id.json")["cases"][2]["header_hex"])
        header = sbf.parse_header(raw)
        version_two = raw.replace(b"\x00\x00\x00\x08" + (1).to_bytes(8, "big"),
                                  b"\x00\x00\x00\x08" + (2).to_bytes(8, "big"), 1)
        for name, bad in (("trailing byte", raw + b"\x00"), ("truncated", raw[:-1]),
                          ("another label", raw.replace(b"batch-header", b"batch-headex", 1)),
                          ("version 2", version_two),
                          ("too large", raw + bytes(sbf.MAX_HEADER_BYTES))):
            with self.subTest(name=name), self.assertRaises(sbf.FormatError):
                sbf.parse_header(bad)
        self.assertEqual(header.kind, "pool")

    def test_the_largest_header_fits_its_limits(self) -> None:
        _, public = sbf.derive_key_pair(XWING, bytes(32))
        header = sbf.Header(suite=XWING, key_id="0" * 32, endpoint="/" * 256, model="m" * 1024,
                            count=sbf.MAX_REQUESTS, owner="0" * 64, seal_id=bytes(16), result_suite=XWING,
                            result_public_key=public,
                            pool=sbf.PoolTerms(*(["p" * 128] * 4))).encode()
        self.assertLessEqual(len(header), sbf.MAX_HEADER_BYTES)
        both = len(base64.b64encode(header)) + len(base64.b64encode(bytes(1120)))
        self.assertLess(both, sbf.MAX_SEALED_READ_HEADERS_BYTES)

    def test_batch_id_refuses_an_enc_of_another_suite(self) -> None:
        case = vectors("header-and-id.json")["cases"][0]
        with self.assertRaises(sbf.FormatError):
            sbf.compute_batch_id(bytes.fromhex(case["header_hex"]), bytes(1120))


# ---------------------------------------------------------------------------
# The JSON objects
# ---------------------------------------------------------------------------

PARSERS = {
    "seal block of a create": sbf.parse_seal_block,
    "seal object in the API's answers": sbf.parse_api_seal,
    "stored receipt": sbf.parse_stored_receipt,
    "signed refusal": sbf.parse_signed_refusal,
    "sealed detail of a validation error": sbf.parse_sealed_detail,
    "manifest, v 2": sbf.parse_manifest_v2,
    "stored answer": sbf.parse_stored_answer,
    "answer as returned": sbf.parse_returned_answer,
    "final summary": sbf.parse_final_summary,
    "deletion marker": sbf.parse_deletion_marker,
}


class JsonObjectTests(unittest.TestCase):
    def test_spelling_vectors(self) -> None:
        objects = vectors("spelling.json")["objects"]
        self.assertEqual({o["object"] for o in objects}, set(PARSERS))
        for entry in objects:
            parser = PARSERS[entry["object"]]
            parser(entry["valid_json"].encode())
            names = set()
            for variant in entry["invalid"]:
                names.add(variant["variant"])
                with self.subTest(object=entry["object"], variant=variant["variant"]):
                    with self.assertRaises(sbf.FormatError):
                        parser(b64(variant["json_b64"]))
            self.assertLessEqual({"white_space", "trailing_new_line", "unknown_field", "duplicate_field",
                                  "missing_field", "fields_reordered", "escaped_character"}, names)
            # The integer variants change an integer that is not a constant, and the
            # negative one is not zero: each breaks the rule for integers alone.
            constants = [c for c in (b'"v":1,', b'"version":3,') if c in entry["valid_json"].encode()]
            for variant in entry["invalid"]:
                if variant["variant"].startswith("integer") or variant["variant"] == "negative_integer":
                    raw = b64(variant["json_b64"])
                    for constant in constants:
                        self.assertIn(constant, raw, (entry["object"], variant["variant"]))
                    if variant["variant"] == "negative_integer":
                        self.assertRegex(raw, rb'":-[1-9]')
        integer_objects = {entry["object"] for entry in objects
                           if any(v["variant"] == "negative_integer" for v in entry["invalid"])}
        self.assertEqual(integer_objects, {"seal block of a create", "manifest, v 2", "stored answer",
                                           "answer as returned", "final summary", "deletion marker"})

    def test_size_is_checked_before_a_byte(self) -> None:
        limits = {entry["object"]: entry["limit"] for entry in vectors("spelling.json")["objects"]}
        for name, parser in PARSERS.items():
            if limits[name] > 4 * 1024 * 1024:
                continue
            with self.subTest(object=name):
                with self.assertRaises(sbf.FormatError) as caught:
                    parser(b"\xff" * (limits[name] + 1))
                self.assertEqual(caught.exception.reason, "too_large")
        self.assertEqual(limits["stored receipt"], 4096)
        self.assertEqual(limits["final summary"], 4 * 1024 * 1024)

    def test_values_in_their_spelling_are_still_checked(self) -> None:
        case = vectors("answers.json")["cases"][2]
        summary = case["summary"]["json"].encode()
        sbf.parse_final_summary(summary)
        for name, bad in (
            ("ended_at after finalized_at", summary.replace(b'"ended_at":', b'"ended_at":9', 1)),
            ("kept without a Pool id", summary.replace(case["batch_id"].encode(), b"batch_" + b"0" * 32)),
            ("run not well formed", summary.replace(b'"run":"', b'"run":"x', 1)),
            ("items not ascending", summary.replace(b'"items":"0-1,3"', b'"items":"3,0-1"')),
            ("items adjacent", summary.replace(b'"items":"0-1,3"', b'"items":"0,1,3"')),
            ("status unknown", summary.replace(b'"status":"expired"', b'"status":"done"')
             .replace(b'"status":"completed"', b'"status":"done"')),
        ):
            with self.subTest(name=name), self.assertRaises(sbf.FormatError):
                sbf.parse_final_summary(bad)
        marker = vectors("deletion-marker.json")["markers"][0]["json"].encode()
        for bad in (marker.replace(b'"v":1', b'"v":2'), marker.replace(b'"by":"owner"', b'"by":"admin"')):
            with self.assertRaises(sbf.FormatError):
                sbf.parse_deletion_marker(bad)
        # Every `seal` object of the API's answers holds its receipt.
        api_seal = vectors("receipt-refusal-detail.json")["cases"][0]["api_seal_json"].encode()
        self.assertIn("receipt", sbf.parse_api_seal(api_seal))
        with self.assertRaises(sbf.FormatError):
            sbf.parse_api_seal(api_seal[:api_seal.index(b',"receipt"')] + b"}")

    def test_kept_is_in_the_order_of_the_first_index(self) -> None:
        # Run 9-1 holds 0-1 and run 10-1 holds 2: by name the order would be 10-1, 9-1.
        [case] = [c for c in vectors("answers.json")["cases"] if c["name"] == "pool-x25519-kept-order"]
        summary = case["summary"]["json"].encode()
        kept = sbf.parse_final_summary(summary)["kept"]
        self.assertEqual(kept, [{"run": "9-1", "items": "0-1"}, {"run": "10-1", "items": "2"}])
        self.assertNotEqual([e["run"] for e in kept], sorted(e["run"] for e in kept))
        swapped = summary.replace(b'"kept":[{"run":"9-1","items":"0-1"},{"run":"10-1","items":"2"}]',
                                  b'"kept":[{"run":"10-1","items":"2"},{"run":"9-1","items":"0-1"}]')
        self.assertNotEqual(swapped, summary)
        with self.assertRaises(sbf.FormatError):
            sbf.parse_final_summary(swapped)
        for case in vectors("answers.json")["cases"]:
            kept = sbf.parse_final_summary(case["summary"]["json"].encode()).get("kept", [])
            firsts = [sbf.parse_kept_items(entry["items"])[0][0] for entry in kept]
            self.assertEqual(firsts, sorted(firsts))

    def test_seal_block_lengths_follow_the_suites(self) -> None:
        raw = vectors("sealing.json")["cases"][0]["seal_block_json"].encode()
        block = sbf.parse_seal_block(raw)
        self.assertEqual(sbf.encode_seal_block(block), raw)
        for name, change in (("enc of X-Wing for X25519", {"suite": XWING}),
                             ("result key of the other suite", {"result_suite": XWING}),
                             ("count zero", {"count": 0})):
            with self.subTest(name=name), self.assertRaises(sbf.FormatError):
                values = dict(block.__dict__)
                values.update(change)
                sbf.encode_seal_block(sbf.SealBlock(**values))

    def test_detail_plaintexts(self) -> None:
        cases = vectors("receipt-refusal-detail.json")["detail_plaintexts"]
        self.assertGreaterEqual(len(cases), 25)
        for case in cases:
            with self.subTest(variant=case["variant"]):
                raw, expect = b64(case["plaintext_b64"]), case["expect"]
                if expect["shown"]:
                    self.assertEqual(sbf.parse_detail_plaintext(raw, count=case["count"]),
                                     sbf.DetailPlaintext(expect["index"], expect["rule"], expect["message"]))
                else:
                    with self.assertRaises(sbf.FormatError):
                        sbf.parse_detail_plaintext(raw, count=case["count"])
        by_name = {c["variant"]: c["expect"] for c in cases}
        self.assertEqual(by_name["member_given_twice_the_last_counts"]["index"], 1)
        self.assertFalse(by_name["name_in_another_case"]["shown"])
        self.assertTrue(by_name["index_with_an_exponent"]["shown"])
        self.assertFalse(by_name["index_not_whole"]["shown"])
        # The index is the number's IEEE 754 binary64 value, as every JSON parser gives it.
        self.assertEqual(by_name["index_whose_binary64_value_is_whole"]["index"], 1)
        self.assertEqual(by_name["index_rounding_up_to_a_whole_number"]["index"], 1)
        self.assertEqual(by_name["index_underflowing_to_zero"]["index"], 0)
        for variant in ("index_just_below_a_whole_number", "index_overflowing_to_infinity",
                        "index_integer_overflowing_to_infinity", "index_beyond_count_by_its_exponent"):
            self.assertFalse(by_name[variant]["shown"], variant)
        for variant, case in (("index_whose_binary64_value_is_whole", "1.0000000000000001"),
                              ("index_just_below_a_whole_number", "0.9999999999999999"),
                              ("index_overflowing_to_infinity", "1e400")):
            raw = b64([c for c in cases if c["variant"] == variant][0]["plaintext_b64"])
            self.assertIn(b'"index":' + case.encode() + b",", raw)
        # An escape of a lone surrogate reads as U+FFFD and counts as its 3 bytes; a pair
        # of escapes is the one character it makes.
        replacement, backslash = chr(0xFFFD), b"\x5c"
        plaintexts = {c["variant"]: b64(c["plaintext_b64"]) for c in cases}
        for variant, escapes, message in (
                ("message_with_a_lone_surrogate", b"ud800", "a" + replacement + "b"),
                ("message_with_a_lone_low_surrogate", b"udc00", "a" + replacement + "b"),
                ("message_with_surrogates_in_the_wrong_order", b"udc00" + backslash + b"ud800",
                 "a" + replacement * 2 + "b"),
                ("message_with_a_surrogate_pair", b"ud83d" + backslash + b"ude00", "a" + chr(0x1F600) + "b")):
            self.assertIn(b'"message":"a' + backslash + escapes + b'b"', plaintexts[variant], variant)
            self.assertEqual(by_name[variant]["message"], message, variant)
        for variant, shown, first in (("message_of_4096_bytes_with_a_replacement", True, replacement),
                                      ("message_of_4097_bytes_with_a_replacement", False, replacement),
                                      ("message_of_4096_bytes_with_a_surrogate_pair", True, chr(0x1F600))):
            self.assertEqual(by_name[variant]["shown"], shown, variant)
            message = json.loads(plaintexts[variant])["message"]
            self.assertEqual(len(sbf._lone_surrogates_replaced(message).encode()), 4097 - shown, variant)
            self.assertEqual(sbf._lone_surrogates_replaced(message)[0], first, variant)
            if shown:
                self.assertEqual(by_name[variant]["message"], sbf._lone_surrogates_replaced(message))
        # The bytes themselves must be valid UTF-8, checked before they are parsed, unlike an
        # escape; a byte order mark is not JSON's white space.
        for variant in ("not_utf8", "message_with_an_encoded_surrogate", "message_with_an_overlong_encoding"):
            self.assertFalse(by_name[variant]["shown"], variant)
            with self.assertRaises(UnicodeDecodeError):
                plaintexts[variant].decode("utf-8")
            with self.assertRaises(sbf.FormatError) as caught:
                sbf.parse_detail_plaintext(plaintexts[variant], count=3)
            self.assertEqual(caught.exception.reason, "not_utf8", variant)
        self.assertFalse(by_name["plaintext_with_a_byte_order_mark"]["shown"])
        self.assertTrue(plaintexts["plaintext_with_a_byte_order_mark"].startswith(b"\xef\xbb\xbf"))
        # The writer replaces a lone surrogate the same way.
        written = sbf.encode_detail_plaintext(0, "x", "a" + chr(0xD800) + "b")
        self.assertEqual(sbf.parse_detail_plaintext(written, count=1).message, "a" + replacement + "b")

    def test_detail_plaintext_writer_cuts_to_fit(self) -> None:
        # Where the cut falls is not fixed; that it falls at a character boundary, to at
        # most 4096 bytes and an 8 KiB plaintext, is.
        long = sbf.encode_detail_plaintext(0, "x", "\u00e9" * 3000)
        self.assertLessEqual(len(json.loads(long)["message"].encode()), 4096)
        escaped = sbf.encode_detail_plaintext(0, "x", "\x01" * 4096)
        self.assertLessEqual(len(escaped), 8 * 1024)
        self.assertEqual(sbf.parse_detail_plaintext(escaped, count=1).rule, "x")
        short = sbf.encode_detail_plaintext(2, "duplicate_custom_id", 'a "quoted" text')
        self.assertEqual(sbf.parse_detail_plaintext(short, count=3).message, 'a "quoted" text')

    def test_manifest_v2(self) -> None:
        valid = [o for o in vectors("spelling.json")["objects"] if o["object"] == "manifest, v 2"][0]["valid_json"]
        manifest = sbf.parse_manifest_v2(valid.encode())
        self.assertTrue(manifest["sealed"])
        self.assertEqual(sbf.encode_manifest_v2(manifest), valid.encode())
        value = json.loads(valid)
        for name, change in (("deadline_bound", {"deadline_bound": value["deadline_bound"] + 1}),
                             ("seal without sealed", {"sealed": False}),
                             ("kind", {"kind": "managed"}),
                             ("lifetime zero", {"pool": dict(value["pool"], lifetime_seconds=0)})):
            with self.subTest(name=name), self.assertRaises(sbf.FormatError):
                sbf.encode_manifest_v2(dict(value, **change))
        # Neither step 2's reader nor the design makes these a reader's rule.
        for name, change in (("end_bound", {"end_bound": value["end_bound"] - 1}),
                             ("instant with another finish time", {"pool": dict(value["pool"], instant=True)})):
            with self.subTest(name=name):
                self.assertEqual(sbf.parse_manifest_v2(sbf.encode_manifest_v2(dict(value, **change)))["kind"], "pool")
        unsealed = {k: v for k, v in value.items() if k != "seal"}
        unsealed["sealed"] = False
        self.assertFalse(sbf.parse_manifest_v2(sbf.encode_manifest_v2(unsealed))["sealed"])

    def test_writers_round_trip(self) -> None:
        for case in vectors("answers.json")["cases"]:
            for answer in case["answers"]:
                stored = answer["stored_json"].encode()
                obj = sbf.parse_stored_answer(stored)
                self.assertEqual(sbf.encode_stored_answer(
                    index=obj["index"], run=obj["run"], enc=b64(obj["enc"]), ciphertext=b64(obj["ciphertext"]),
                    sig=b64(obj["sig"]), state=obj["state"]), stored)
                self.assertEqual(sbf.answer_as_returned(stored), answer["returned_json"].encode())
            summary = case["summary"]["json"].encode()
            obj = sbf.parse_final_summary(summary)
            self.assertEqual(sbf.encode_final_summary(
                batch_id=obj["batch_id"], header_hash_=bytes.fromhex(obj["header_hash"]), epoch=obj["epoch"],
                status=obj["status"], count=obj["count"], completed=obj["completed"], failed=obj["failed"],
                created_at=obj["created_at"], finalized_at=obj["finalized_at"], ended_at=obj["ended_at"],
                usage=obj["usage"], kept=obj.get("kept"), sig=b64(obj["sig"])), summary)
            self.assertEqual(sbf.summary_unsigned_bytes(summary), case["summary"]["unsigned_json"].encode())

    def test_kept_items_and_runs(self) -> None:
        self.assertEqual(sbf.parse_kept_items("0-41,43"), [(0, 41), (43, 43)])
        for bad in ("", "1-1", "2-1", "01", "0,0", "3,1", "0,1", "1-2,3", "-1", "1,", "a"):
            with self.subTest(items=bad), self.assertRaises(sbf.FormatError):
                sbf.parse_kept_items(bad)
        runs = sbf.kept_runs_by_index([{"run": "1-1", "items": "0,2"}, {"run": "2-1", "items": "1"}], 3)
        self.assertEqual(runs, ["1-1", "2-1", "1-1"])
        for kept in ([{"run": "1-1", "items": "0"}], [{"run": "1-1", "items": "0-2"}, {"run": "2-1", "items": "1"}],
                     [{"run": "1-1", "items": "0-3"}]):
            with self.subTest(kept=kept), self.assertRaises(sbf.FormatError):
                sbf.kept_runs_by_index(kept, 3)
        # A run is <generation>-<n>: digits only, no leading zeros, n at least 1, each
        # part a decimal integer within int64's range (the gateway writes both as int64).
        largest = 2**63 - 1
        for run in ("0-1", "9-1", "10-1", "1801101300000001-12", f"{largest}-{largest}"):
            self.assertEqual(sbf._check_run(run, allow_empty=False), run)
        for run in ("1-0", "01-1", "1-01", "1", "-1", "1-", "1-1-1", "a-1", "1_1", " 1-1", "",
                    "123456789012345678901234-1", "1" + "0" * 19 + "-1", "1-1" + "0" * 19,
                    f"{largest + 1}-1", f"1-{largest + 1}", "9" * 19 + "-" + "9" * 19,
                    "+1-1", "-1-1", "1--1", "1-+1"):
            with self.subTest(run=run), self.assertRaises(sbf.FormatError):
                sbf._check_run(run, allow_empty=False)
        self.assertEqual(sbf._check_run("", allow_empty=True), "")

    def test_run_names(self) -> None:
        document = vectors("answers.json")
        cases = document["run_names"]
        by_name = {case["variant"]: case for case in cases}
        self.assertEqual(len(by_name), len(cases))
        # At int64's bound: its largest value is read in either part, one more is not.
        largest = 2**63 - 1
        self.assertEqual(largest, 9223372036854775807)
        for variant, run, accepted in (
                ("generation_at_the_largest_int64", f"{largest}-1", True),
                ("n_at_the_largest_int64", f"1-{largest}", True),
                ("parts_at_the_largest_int64", f"{largest}-{largest}", True),
                ("generation_one_above_the_largest_int64", f"{largest + 1}-1", False),
                ("n_one_above_the_largest_int64", f"1-{largest + 1}", False),
                ("generation_of_19_digits_above_int64", "9" * 19 + "-1", False),
                ("n_of_19_digits_above_int64", "1-" + "9" * 19, False),
                ("generation_of_20_digits", "1" + "0" * 19 + "-1", False),
                ("n_of_20_digits", "1-1" + "0" * 19, False),
                ("sign", "+1-1", False),
                ("generation_with_a_minus_sign", "-1-1", False),
                ("n_with_a_minus_sign", "1--1", False),
                ("n_with_a_plus_sign", "1-+1", False),
                ("empty", "", False)):
            self.assertEqual((by_name[variant]["run"], by_name[variant]["expect"]["accepted"]), (run, accepted),
                             variant)
        pool = [c for c in document["cases"] if c["kind"] == "pool"][0]
        stored = pool["answers"][0]["stored_json"].encode()
        summary = pool["summary"]["json"].encode()
        first_run = pool["answers"][0]["run"]
        self.assertIn(b'"run":"' + first_run.encode() + b'"', summary)
        for case in cases:
            run, accepted = case["run"], case["expect"]["accepted"]
            with self.subTest(variant=case["variant"]):
                self.assertEqual(self._accepts(lambda: sbf._check_run(run, allow_empty=False)), accepted)
                self.assertEqual(self._accepts(lambda: sbf.answer_object_name(pool["batch_id"], 0, run)), accepted)
                # The same name in an answer's `run` and in a kept entry's `run`.
                in_answer = stored.replace(b'"run":"' + first_run.encode() + b'"', b'"run":"' + run.encode() + b'"', 1)
                self.assertNotEqual(in_answer == stored, run != first_run)
                if run:
                    self.assertEqual(self._accepts(lambda: sbf.parse_stored_answer(in_answer)), accepted)
                in_kept = summary.replace(b'"run":"' + first_run.encode() + b'"', b'"run":"' + run.encode() + b'"', 1)
                self.assertEqual(self._accepts(lambda: sbf.parse_final_summary(in_kept)), accepted)

    @staticmethod
    def _accepts(read) -> bool:
        try:
            read()
        except sbf.FormatError:
            return False
        return True

    def test_object_names(self) -> None:
        managed, pool = "batch_" + "a" * 32, "batch_pool_" + "b" * 32
        self.assertEqual(sbf.answer_object_name(managed, 7, ""), f"artifacts/{managed}/answers/00000007.json")
        self.assertEqual(sbf.answer_object_name(pool, 49999, "12-3"), f"{pool}/answers/00049999/12-3.json")
        for batch_id, run in ((managed, "12-3"), (pool, ""), (pool, "../x")):
            with self.subTest(run=run), self.assertRaises(sbf.FormatError):
                sbf.answer_object_name(batch_id, 0, run)
        self.assertEqual(sbf.stored_receipt_name(managed), f"accepted/{managed}.json")
        self.assertEqual(sbf.final_summary_name(pool), f"final/{pool}.json")


# ---------------------------------------------------------------------------
# The create, both sides
# ---------------------------------------------------------------------------


class CreateTests(unittest.TestCase):
    def sealing_keys(self, case: dict) -> dict:
        recipient = case["recipient"]
        return {recipient["key_id"]: (recipient["suite"], bytes.fromhex(recipient["private_hex"]))}

    def test_vectors_open(self) -> None:
        for case in vectors("sealing.json")["cases"]:
            with self.subTest(case=case["name"]):
                opened = sbf.open_sealed_create(case["create_body_json"].encode(), owner=case["owner"],
                                                sealing_keys=self.sealing_keys(case))
                self.assertEqual(opened.batch_id, case["batch_id"])
                self.assertEqual([r.decode() for r in opened.requests], [r["plaintext"] for r in case["requests"]])
                self.assertEqual(opened.header.hex(), case["info_hex"])
                self.assertEqual(sbf.parse_sealed_create(case["create_body_json"].encode()).seal,
                                 sbf.parse_seal_block(case["seal_block_json"].encode()))

    def test_bodies_that_must_not_open(self) -> None:
        for case in vectors("sealing.json")["cases"]:
            variants = case["bodies_that_must_not_open"]
            self.assertEqual({v["variant"] for v in variants}, {
                "another_owner", "another_endpoint", "another_model", "another_count", "another_result_key",
                "another_pool", "another_enc", "request_left_out_count_lowered",
                "request_left_out_count_kept_by_a_repeat", "requests_moved", "request_repeated",
                "request_changed_byte"})
            for variant in variants:
                with self.subTest(case=case["name"], variant=variant["variant"]):
                    with self.assertRaises(sbf.FormatError) as caught:
                        sbf.open_sealed_create(variant["body_json"].encode(), owner=variant["owner"],
                                               sealing_keys=self.sealing_keys(case))
                    self.assertEqual(caught.exception.reason, "sealed_request_invalid")
                    self.assertEqual(caught.exception.index, variant["expect"]["first_failing_index"])
            by_name = {v["variant"]: v["expect"]["first_failing_index"] for v in variants}
            self.assertEqual(by_name["request_left_out_count_kept_by_a_repeat"], 1)
            self.assertEqual(by_name["request_repeated"], 1)

    def test_bodies_that_are_refused(self) -> None:
        document = vectors("sealing.json")
        cases = {case["name"]: case for case in document["cases"]}
        refused = document["bodies_that_are_refused"]
        self.assertEqual({entry["variant"] for entry in refused}, {
            "fields_out_of_order", "a_field_name_in_another_case", "an_unknown_field", "a_duplicate_field",
            "a_mix_of_kinds", "an_escape_in_a_request", "white_space_in_the_seal_block", "no_requests",
            "count_differs_from_the_requests",
            "result_key_x25519_all_zero",
            "result_key_x25519_of_small_order",
            "result_key_xwing_mlkem_not_reduced",
            "result_key_xwing_x25519_half_of_small_order"})
        for entry in refused:
            with self.subTest(variant=entry["variant"]):
                body = entry["body_json"].encode()
                with self.assertRaises(sbf.FormatError) as caught:
                    sbf.parse_sealed_create(body)
                self.assertEqual(caught.exception.reason, entry["expect"]["refused"])
                with self.assertRaises(sbf.FormatError) as caught:
                    sbf.open_sealed_create(body, owner=entry["owner"],
                                           sealing_keys=self.sealing_keys(cases[entry["case"]]))
                self.assertEqual(caught.exception.reason, entry["expect"]["refused"])

    def test_public_sealing_round_trip(self) -> None:
        for sealing_suite, result_suite in ((X25519, X25519), (XWING, X25519), (X25519, XWING)):
            with self.subTest(sealing=sealing_suite, result=result_suite):
                _, private, public = sbf.generate_key_pair(sealing_suite)
                _, result_private, result_public = sbf.generate_key_pair(result_suite)
                owner = sbf.owner_hash("a caller")
                requests = [b'{"custom_id":"a","body":{}}', b'{"custom_id":"b","body":{}}']
                sealed = sbf.seal_create(endpoint="/v1/chat/completions", model="m", requests=requests,
                                         sealing_suite=sealing_suite, sealing_public_key=public, owner=owner,
                                         result_suite=result_suite, result_public_key=result_public,
                                         pool={"max_price": "1%", "finish_within": "60s"})
                keys = {sbf.key_id(sealing_suite, public): (sealing_suite, private)}
                opened = sbf.open_sealed_create(sealed.body, owner=owner, sealing_keys=keys)
                self.assertEqual(list(opened.requests), requests)
                self.assertTrue(sealed.batch_id.startswith("batch_pool_"))
                with self.assertRaises(sbf.FormatError) as caught:
                    sbf.open_sealed_create(sealed.body, owner=sbf.owner_hash("another"), sealing_keys=keys)
                self.assertEqual(caught.exception.index, 0)
                with self.assertRaises(sbf.FormatError) as caught:
                    sbf.open_sealed_create(sealed.body, owner=owner, sealing_keys={})
                self.assertEqual(caught.exception.reason, "sealing_key_unknown")
                answer = sbf.seal_answer(batch_id=sealed.batch_id, header_hash_=sealed.header_hash, index=1,
                                         count=2, run="7-1", result_suite=result_suite,
                                         result_public_key=result_public, plaintext=b"answer",
                                         signing_seed=bytes(32))
                info = sbf.answer_info(sealed.batch_id, sealed.header_hash, 1, 2, "7-1")
                self.assertEqual(sbf.hpke_open_single(result_suite, result_private, answer.enc, info,
                                                      answer.ciphertext), b"answer")

    def test_the_stand_in_enclave_checks_the_result_key_itself(self) -> None:
        # Even with a reader that let an unusable result key through, the enclave's own
        # check refuses the create before anything is opened.
        document = vectors("sealing.json")
        cases = {case["name"]: case for case in document["cases"]}
        original = sbf.parse_sealed_create

        def lenient(body: bytes):
            with mock.patch.object(sbf, "_check_result_key", lambda suite, public: None):
                return original(body)

        unusable = [e for e in document["bodies_that_are_refused"] if e["expect"]["refused"] == "result_key_unusable"]
        self.assertEqual(len(unusable), 4)
        for entry in unusable:
            with self.subTest(variant=entry["variant"]):
                with mock.patch.object(sbf, "parse_sealed_create", lenient):
                    lenient(entry["body_json"].encode())
                    with self.assertRaises(sbf.FormatError) as caught:
                        sbf.open_sealed_create(entry["body_json"].encode(), owner=entry["owner"],
                                               sealing_keys=self.sealing_keys(cases[entry["case"]]))
                self.assertEqual(caught.exception.reason, "result_key_unusable")

    def test_white_space_between_the_create_s_tokens_is_as_today(self) -> None:
        body = vectors("sealing.json")["cases"][0]["create_body_json"]
        spaced = body.replace('{"endpoint":', '{ "endpoint" : ', 1).replace('],"', '], "', 1)
        self.assertNotEqual(spaced, body)
        self.assertEqual(sbf.parse_sealed_create(spaced.encode()).requests,
                         sbf.parse_sealed_create(body.encode()).requests)

    def test_create_body_limit_is_10_mib(self) -> None:
        limit = 10 * 1024 * 1024
        self.assertEqual(sbf.MAX_CREATE_BODY_BYTES, limit)

        case = vectors("sealing.json")["cases"][0]
        base = case["create_body_json"].encode()
        self.assertTrue(base.endswith(b"}"))

        # Exact limit and one byte over via legal JSON whitespace in parse_sealed_create.
        exact_spaced = base[:-1] + (b" " * (limit - len(base))) + b"}"
        self.assertEqual(len(exact_spaced), limit)
        parsed_spaced = sbf.parse_sealed_create(exact_spaced)
        self.assertEqual(len(parsed_spaced.requests), len(case["requests"]))
        del exact_spaced

        over_spaced = base[:-1] + (b" " * (limit - len(base) + 1)) + b"}"
        self.assertEqual(len(over_spaced), limit + 1)
        with self.assertRaises(sbf.FormatError) as caught:
            sbf.parse_sealed_create(over_spaced)
        self.assertEqual(caught.exception.reason, "create_too_large")
        del over_spaced

        # Exact limit and one byte over in encode_create_body using a model
        # length variant so the serialized JSON hits the exact byte boundary.
        parsed = sbf.parse_sealed_create(base)
        seal_block = case["seal_block_json"].encode()
        pool = json.loads(base).get("pool")
        fixed = list(parsed.requests[:-1])
        probe = sbf.encode_create_body(
            endpoint=parsed.endpoint, model=parsed.model, seal_block=seal_block,
            pool=pool, ciphertexts=fixed + [bytes(18)],
        )
        overhead = len(probe) - 24
        rem = limit - overhead
        b64_len = (rem // 4) * 4
        exact_model = parsed.model + ("a" * (rem - b64_len))
        ct_last = bytes((b64_len // 4) * 3)

        exact_encoded = sbf.encode_create_body(
            endpoint=parsed.endpoint, model=exact_model, seal_block=seal_block,
            pool=pool, ciphertexts=fixed + [ct_last],
        )
        self.assertEqual(len(exact_encoded), limit)
        self.assertEqual(len(sbf.parse_sealed_create(exact_encoded).requests), parsed.seal.count)
        del exact_encoded

        with self.assertRaises(sbf.FormatError) as caught:
            sbf.encode_create_body(
                endpoint=parsed.endpoint, model=exact_model + "a", seal_block=seal_block,
                pool=pool, ciphertexts=fixed + [ct_last],
            )
        self.assertEqual(caught.exception.reason, "create_too_large")


# ---------------------------------------------------------------------------
# The client's checks, from the vectors
# ---------------------------------------------------------------------------


# What the client's checks make of each variant of answers.json, fixed here and not
# read from the vectors or the module: the number of the check that refuses it.
# Only "valid" is accepted, in any order of its answers (step 3, "What the client checks").
EXPECTED_CHECK = {
    "valid": None,
    "answers_in_another_order": None,
    "summary_signed_by_another_key": 1,
    "summary_changed_after_signing": 1,
    "summary_of_another_batch": 1,
    "summary_of_another_header": 1,
    "summary_of_another_epoch": 1,
    "summary_with_another_count": 1,
    "summary_with_kept_that_does_not_fit": 1,
    "shortened_set": 2,
    "answer_repeated": 2,
    "answer_repeated_in_place_of_another": 2,
    "answer_of_an_index_beyond_count": 2,
    "answer_of_another_batch": 3,
    "answer_of_another_index": 3,
    "answer_of_another_run": 3,
    "changed_byte": 3,
    "answer_with_an_enc_of_another_length": 3,
    "answer_that_does_not_open": 4,
}


def answer_tables(case: dict) -> tuple[dict, dict]:
    summaries = dict(case["extra_summaries"], summary=case["summary"]["json"])
    answers = dict(case["extra_answers"])
    answers.update({f"answer-{a['index']}": a["returned_json"] for a in case["answers"]})
    return summaries, answers


class ClientCheckTests(unittest.TestCase):
    def check_answers(self, case: dict, summary: bytes, answers: list[bytes]) -> list:
        return sbf.check_finished_answers(
            summary, answers, header=b64(case["header_b64"]), enc=b64(case["enc_b64"]), epoch=case["epoch"],
            result_private_key=bytes.fromhex(case["result_key"]["private_hex"]),
            signing_public_key=epoch_public(case["signing_key"]))

    def test_finished_answers_against_the_fixed_table(self) -> None:
        cases = vectors("answers.json")["cases"]
        self.assertEqual({c["name"] for c in cases}, {
            "managed-x25519", "managed-xwing", "pool-x25519", "pool-xwing", "managed-xwing-result-x25519",
            "pool-x25519-kept-order"})
        for case in cases:
            self.assertEqual(sbf.derive_key_pair(case["result_key"]["suite"],
                                                 bytes.fromhex(case["result_key"]["seed_hex"]))[0],
                             bytes.fromhex(case["result_key"]["private_hex"]))
            self.assertEqual([check["variant"] for check in case["client_checks"]], list(EXPECTED_CHECK))
            summaries, answers = answer_tables(case)
            for check in case["client_checks"]:
                with self.subTest(case=case["name"], variant=check["variant"]):
                    want = EXPECTED_CHECK[check["variant"]]
                    self.assertEqual(check["expect"]["accepted"], want is None)
                    summary = summaries[check["summary"]].encode()
                    given = [answers[n].encode() for n in check["answers"]]
                    if want is None:
                        opened = self.check_answers(case, summary, given)
                        self.assertEqual([o.plaintext.decode() for o in opened],
                                         [a["plaintext"] for a in case["answers"]])
                        continue
                    self.assertEqual(check["expect"]["check"], want)
                    with self.assertRaises(sbf.CheckError) as caught:
                        self.check_answers(case, summary, given)
                    self.assertEqual(caught.exception.check, want)
                    self.assertEqual(caught.exception.reason, check["expect"]["reason"])
                    self.assertEqual(caught.exception.index, check["expect"].get("index"))
            # The set, not the order; and a kept that does not fit the job is check 1's.
            by_variant = {check["variant"]: check for check in case["client_checks"]}
            valid, moved = by_variant["valid"]["answers"], by_variant["answers_in_another_order"]["answers"]
            self.assertEqual(sorted(moved), sorted(valid))
            self.assertNotEqual(moved, valid)
            self.assertEqual(by_variant["summary_with_kept_that_does_not_fit"]["expect"]["reason"],
                             "summary_kept" if case["kind"] == "pool" else "summary_spelling")

    def test_decoys_never_carry_the_answer_they_stand_in_for(self) -> None:
        # A client that took a decoy for the answer it stands in for would open other
        # bytes than the real ones, wherever the decoy opens.
        siblings = {c["name"]: c["another_batch"] for c in vectors("receipt-refusal-detail.json")["cases"]}
        opened_decoys = set()
        for case in vectors("answers.json")["cases"]:
            real = {a["index"]: a["plaintext"].encode() for a in case["answers"]}
            private = bytes.fromhex(case["result_key"]["private_hex"])
            sibling = siblings[case["name"]]
            for name, raw in case["extra_answers"].items():
                answer = sbf.parse_returned_answer(raw.encode())
                for batch_id, hh in ((case["batch_id"], bytes.fromhex(case["header_hash_hex"])),
                                     (sibling["batch_id"], bytes.fromhex(sibling["header_hash_hex"]))):
                    for run in {answer["run"], ""} | {a["run"] for a in case["answers"]}:
                        for index in range(case["count"]):
                            info = sbf.answer_info(batch_id, hh, index, case["count"], run)
                            try:
                                opened = sbf.hpke_open_single(case["result_key"]["suite"], private,
                                                              b64(answer["enc"]), info, b64(answer["ciphertext"]))
                            except sbf.FormatError:
                                continue
                            opened_decoys.add((case["name"], name))
                            with self.subTest(case=case["name"], decoy=name, index=index):
                                self.assertNotEqual(opened, real[answer["index"]])
                                if name != "answer-1-moved-to-index-0":
                                    self.assertNotIn(opened, real.values())
        # Every decoy that the result key opens was opened above.
        for case in vectors("answers.json")["cases"]:
            for name in ("answer-1-of-another-batch", "answer-1-moved-to-index-0", "answer-2-of-another-run"):
                self.assertIn((case["name"], name), opened_decoys)

    def test_a_read_response_gives_back_the_stored_bytes(self) -> None:
        for case in vectors("answers.json")["cases"]:
            with self.subTest(case=case["name"]):
                response = case["read_response_json"].encode()
                summary, answers = sbf.read_response_parts(response)
                self.assertEqual(summary, case["summary"]["json"].encode())
                self.assertEqual(answers, [a["returned_json"].encode() for a in case["answers"]])
                opened = self.check_answers(case, summary, answers)
                self.assertEqual([o.plaintext.decode() for o in opened], [a["plaintext"] for a in case["answers"]])
                # The vector with the members of every object in another order and white
                # space: the same parts.
                moved = case["read_response_out_of_order_json"].encode()
                self.assertEqual(json.loads(moved), json.loads(response))
                self.assertNotEqual(list(json.loads(moved)), list(json.loads(response)))
                self.assertIn(b"\n", moved)
                self.assertEqual(sbf.read_response_parts(moved), (summary, answers))
                # Written again with white space and another order of members, and with
                # another member of a batch object: the parts written back are the same.
                document = json.loads(response)
                document = {"object": "batch", **{k: document[k] for k in reversed(list(document))}}
                document["final"] = {k: document["final"][k] for k in sorted(document["final"])}
                again = json.dumps(document, indent=2).encode()
                self.assertEqual(sbf.read_response_parts(again), (summary, answers))

    def test_the_jobs_that_the_gateway_answered(self) -> None:
        """The gateway's Go code made gateway/pool-job.json. This client, made from the
        design documents, finds in it what the file says."""
        for case in vectors("gateway/pool-job.json")["cases"]:
            with self.subTest(case=case["name"]):
                expect = case["expect"]
                sbf.check_create_reply(202, case["create_response_json"].encode(), header=b64(case["header_b64"]),
                                       enc=b64(case["enc_b64"]), signing_public_key=epoch_public(case["signing_key"]))
                summary, answers = sbf.read_response_parts(case["read_response_json"].encode())
                opened = self.check_answers(case, summary, answers)
                self.assertEqual([(o.index, o.run, o.plaintext.decode()) for o in opened],
                                 [(a["index"], a["run"], a["plaintext"]) for a in expect["answers"]])
                said = sbf.parse_final_summary(summary)
                for name in ("status", "completed", "failed", "created_at", "finalized_at", "ended_at"):
                    self.assertEqual(said[name], expect[name], name)
                self.assertEqual(said["usage"], {**expect["usage"], "is_byok": False})

    def test_refusal_answers_and_the_job_file(self) -> None:
        for case in vectors("receipt-refusal-detail.json")["cases"]:
            this = case["this_batch"]
            for refusal in case["refusals"]:
                with self.subTest(case=case["name"], reason=refusal["reason"]):
                    answer = json.loads(refusal["answer_409_json"])
                    self.assertEqual(answer, {"error": {"code": "sealing_key_expired",
                                                        "refusal": json.loads(refusal["json"])}})
                    raw = sbf.refusal_from_answer(refusal["answer_409_json"].encode())
                    self.assertEqual(raw, refusal["json"].encode())
                    moved = refusal["answer_409_out_of_order_json"].encode()
                    self.assertEqual(json.loads(moved), answer)
                    self.assertNotEqual(list(json.loads(moved)["error"]), list(answer["error"]))
                    self.assertNotEqual(list(json.loads(moved)["error"]["refusal"]), list(answer["error"]["refusal"]))
                    self.assertEqual(sbf.refusal_from_answer(moved), raw)
                    self.assertEqual(b64(refusal["job_file_refusal_b64"]), raw)
                    self.assertEqual(sbf.check_refusal(raw, header=b64(this["header_b64"]), enc=b64(this["enc_b64"]),
                                                       signing_public_key=epoch_public("epoch")), refusal["reason"])
            bad = case["refusals"][0]["answer_409_json"].replace("sealing_key_expired", "sealing_key_unknown")
            with self.assertRaises(sbf.FormatError):
                sbf.refusal_from_answer(bad.encode())

    def test_handed_on_answers_are_read_in_any_member_order(self) -> None:
        for case in vectors("receipt-refusal-detail.json")["cases"]:
            with self.subTest(case=case["name"]):
                this = case["this_batch"]
                stored = case["stored_receipt"]
                raw, moved = stored["handed_on_json"].encode(), stored["handed_on_out_of_order_json"].encode()
                self.assertEqual(json.loads(moved), json.loads(raw))
                self.assertNotEqual(list(json.loads(moved)), list(json.loads(raw)))
                self.assertNotEqual(list(json.loads(moved)["seal"]), list(json.loads(raw)["seal"]))
                self.assertIn(b"\n", moved)

                def check(answer: bytes) -> dict:
                    return sbf.check_handed_on_receipt(answer, header=b64(this["header_b64"]), enc=b64(this["enc_b64"]),
                                                       signing_public_key=epoch_public("epoch"))
                self.assertEqual(check(moved), check(raw))

    def test_a_member_given_twice_in_an_answer_counts_its_last(self) -> None:
        # As stock JSON parsers read it; what verifies is written again from the parsed
        # members, so a member given twice cannot change it.
        for case in vectors("receipt-refusal-detail.json")["cases"]:
            this = case["this_batch"]
            view = {"header": b64(this["header_b64"]), "enc": b64(this["enc_b64"]),
                    "signing_public_key": epoch_public("epoch")}
            entries = case["answers_with_a_member_given_twice"]
            self.assertEqual(sorted((e["answer"], e["expect"]["accepted"]) for e in entries),
                             [("409", False), ("409", True), ("handed_on", False), ("handed_on", True)])
            for entry in entries:
                with self.subTest(case=case["name"], variant=entry["variant"]):
                    raw = entry["json"].encode()
                    name = b'"reason":' if entry["answer"] == "409" else b'"receipt":'
                    values = re.findall(re.escape(name) + rb'"([^"]*)"', raw)
                    self.assertEqual(len(values), 2)
                    self.assertNotEqual(values[0], values[1])
                    try:
                        if entry["answer"] == "409":
                            refusal = sbf.refusal_from_answer(raw)
                            self.assertEqual(refusal, sbf._encode_json(
                                sbf._in_order(json.loads(raw)["error"]["refusal"], ["batch_id", "epoch", "reason",
                                                                                    "sig"])).encode())
                            sbf.check_refusal(refusal, **view)
                            self.assertEqual(refusal, case["refusals"][0]["json"].encode())
                        else:
                            sbf.check_handed_on_receipt(raw, **view)
                    except sbf.FormatError as exc:
                        self.assertEqual({"accepted": False, "reason": exc.reason}, entry["expect"])
                    else:
                        self.assertEqual({"accepted": True}, entry["expect"])
                    # The one that is accepted is the one whose last value is the right one.
                    self.assertEqual(entry["expect"]["accepted"], entry["variant"].endswith("_last_right"))
        for case in vectors("answers.json")["cases"]:
            entries = case["reads_with_a_member_given_twice"]
            self.assertEqual([e["expect"]["accepted"] for e in entries], [True, False])
            for entry in entries:
                with self.subTest(case=case["name"], variant=entry["variant"]):
                    raw = entry["json"].encode()
                    values = re.findall(rb'"created_at":([0-9]+)', raw)
                    self.assertEqual(len(values), 2)
                    self.assertNotEqual(values[0], values[1])
                    summary, answers = sbf.read_response_parts(raw)
                    self.assertEqual(json.loads(summary)["created_at"], int(values[-1]))
                    try:
                        self.check_answers(case, summary, answers)
                    except sbf.CheckError as exc:
                        self.assertEqual({"accepted": False, "check": exc.check, "reason": exc.reason},
                                         entry["expect"])
                    else:
                        self.assertEqual({"accepted": True}, entry["expect"])
        # Stored bytes keep their one spelling: there a member given twice is refused, by
        # the rule against it (the comparison with the one spelling would refuse it too).
        stored = vectors("receipt-refusal-detail.json")["cases"][0]["stored_receipt"]["json"].encode()
        with self.assertRaises(sbf.FormatError) as caught:
            sbf.parse_stored_receipt(stored[:-1] + b',"v":1}')
        self.assertEqual(caught.exception.reason, "duplicate_field")

    def test_answers_as_received(self) -> None:
        # Every answer of the API is ordinary JSON read from valid UTF-8 with no byte order
        # mark, names compared exactly (after JSON's escapes are read).
        document = vectors("receipt-refusal-detail.json")
        by_name = {c["name"]: c for c in document["cases"]}
        entries = document["answers_as_received"]
        self.assertEqual({e["case"] for e in entries}, {"managed-x25519", "pool-xwing"})
        results = vectors("answers.json")["cases"]
        for entry in entries:
            with self.subTest(case=entry["case"], variant=entry["variant"]):
                case = by_name[entry["case"]]
                this = case["this_batch"]
                view = {"header": b64(this["header_b64"]), "enc": b64(this["enc_b64"]),
                        "signing_public_key": epoch_public("epoch")}
                raw = b64(entry["body_b64"])
                try:
                    if entry["answer"] == "409":
                        sbf.check_refusal(sbf.refusal_from_answer(raw), **view)
                    elif entry["answer"] == "handed_on":
                        sbf.check_handed_on_receipt(raw, **view)
                    else:
                        private = bytes.fromhex([c for c in results if c["name"] == entry["case"]][0]
                                                ["result_key"]["private_hex"])
                        opened = sbf.open_validation_detail(sbf.detail_from_answer(raw), result_private_key=private,
                                                            **view)
                        self.assertEqual(opened.rule, case["validation_detail"]["rule"])
                except sbf.FormatError as exc:
                    self.assertEqual({"accepted": False, "reason": exc.reason}, entry["expect"])
                else:
                    self.assertEqual({"accepted": True}, entry["expect"])
                self.assertTrue(entry["variant"].startswith(entry["answer"] + "_"))
                variant = entry["variant"][len(entry["answer"]) + 1:]
                if variant == "with_a_byte_that_is_not_utf8":
                    with self.assertRaises(UnicodeDecodeError):
                        raw.decode("utf-8")
                elif variant == "with_a_byte_order_mark":
                    self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
                elif variant == "with_a_member_name_in_another_case":
                    self.assertIsNotNone(re.search(rb'"[A-Z][a-z]+":', raw))
                elif variant == "with_an_escape_in_a_member_name":
                    self.assertIn(b"\x5cu00", raw)
                elif variant.endswith("size_limit"):
                    limit = {"409": sbf.MAX_REFUSAL_ANSWER_BYTES, "handed_on": sbf.MAX_HANDED_ON_BYTES,
                             "400": sbf.MAX_REJECTED_ANSWER_BYTES}[entry["answer"]]
                    self.assertEqual(len(raw), limit + (variant.startswith("one_byte")))
                    # Only white space was added: the one byte over is valid JSON, refused for its size.
                    self.assertEqual(json.loads(raw), json.loads(b64([e for e in entries if e["case"] == entry["case"]
                                                                      and e["variant"] == entry["answer"]
                                                                      + "_with_another_member"][0]["body_b64"])
                                                     .replace(b'"note":"m",', b"", 1)))
        # A member other than those shown is ignored: the same member with a byte that is not
        # UTF-8 is refused for that byte alone.
        bodies = {(e["case"], e["variant"]): b64(e["body_b64"]) for e in entries}
        for (case_name, variant), raw in bodies.items():
            if variant.endswith("_with_another_member"):
                kind = variant[:-len("_with_another_member")]
                self.assertEqual(raw.replace(b'"note":"m"', b'"note":"\xff"', 1),
                                 bodies[(case_name, kind + "_with_a_byte_that_is_not_utf8")])
        accepted = {e["variant"] for e in entries if e["expect"]["accepted"]}
        self.assertEqual(accepted, {"409_with_another_member", "handed_on_with_another_member",
                                    "400_with_another_member", "409_at_its_size_limit", "handed_on_at_its_size_limit",
                                    "409_with_an_escape_in_a_member_name", "handed_on_with_an_escape_in_a_member_name",
                                    "400_with_an_escape_in_a_member_name", "400_in_its_one_spelling",
                                    "400_in_another_order", "400_sig_given_twice_last_right",
                                    "400_at_its_size_limit"})
        self.assertEqual(sbf.MAX_REJECTED_ANSWER_BYTES, 16 * 1024 + 54)

    def test_each_new_case_breaks_only_its_rule(self) -> None:
        # The cases that prove the checks of the review of the Go package: each is right in
        # every way but the one its rule is about, signed by the epoch where the rule is not
        # the signature.
        public = epoch_public("epoch")
        for case in vectors("answers.json")["cases"]:
            with self.subTest(case=case["name"]):
                summaries, answers = answer_tables(case)
                header, count = b64(case["header_b64"]), case["count"]
                hh = bytes.fromhex(case["header_hash_hex"])
                runs = {a["index"]: a["run"] for a in case["answers"]}
                checks = {c["variant"]: c for c in case["client_checks"]}
                # Another header hash: this batch id, epoch and count, signed by the epoch.
                other = json.loads(summaries["summary-of-another-header"])
                plain = json.loads(case["summary"]["json"])
                self.assertEqual({k: v for k, v in other.items() if k not in ("header_hash", "sig")},
                                 {k: v for k, v in plain.items() if k not in ("header_hash", "sig")})
                self.assertNotEqual(other["header_hash"], plain["header_hash"])
                raw = summaries["summary-of-another-header"].encode()
                self.assertTrue(sbf.ed25519_verify(public, b64(other["sig"]),
                                                   sbf.summary_message(case["batch_id"], raw)))
                # A repeated answer in place of another: the count kept, one index missing.
                names = checks["answer_repeated_in_place_of_another"]["answers"]
                self.assertEqual(len(names), count)
                indexes = [json.loads(answers[n])["index"] for n in names]
                self.assertEqual(len(set(indexes)), count - 1)
                # An answer for index `count`, signed by the epoch for that index.
                names = checks["answer_of_an_index_beyond_count"]["answers"]
                self.assertEqual(len(names), count)
                beyond = json.loads(answers["answer-of-index-count"])
                self.assertEqual(beyond["index"], count)
                message = sbf.answer_message(case["batch_id"], hh, count, count, beyond["run"], b64(beyond["enc"]),
                                             b64(beyond["ciphertext"]))
                self.assertTrue(sbf.ed25519_verify(public, b64(beyond["sig"]), message))
                # Answer 1 with an enc of the other suite's length, signed by the epoch over it.
                odd = json.loads(answers["answer-1-with-an-enc-of-another-length"])
                suite_enc = sbf._suite(case["result_key"]["suite"]).enc_bytes
                self.assertNotEqual(len(b64(odd["enc"])), suite_enc)
                self.assertIn(len(b64(odd["enc"])), {32, 1120})
                message = sbf.answer_message(case["batch_id"], hh, 1, count, runs[1], b64(odd["enc"]),
                                             b64(odd["ciphertext"]))
                self.assertTrue(sbf.ed25519_verify(public, b64(odd["sig"]), message))
                self.assertEqual(sbf.parse_header(header).count, count)
        for case in vectors("receipt-refusal-detail.json")["cases"]:
            with self.subTest(case=case["name"]):
                this = case["this_batch"]
                odd = [d for d in case["validation_detail"]["details_that_must_not_be_shown"]
                       if d["variant"] == "enc_of_another_length"][0]
                self.assertEqual(odd["expect"], {"shown": False, "reason": "detail_enc_length"})
                detail = json.loads(odd["detail_json"])
                suite = sbf.parse_header(b64(this["header_b64"])).result_suite
                self.assertNotEqual(len(b64(detail["enc"])), sbf._suite(suite).enc_bytes)
                message = sbf.create_error_message(this["batch_id"], bytes.fromhex(this["header_hash_hex"]),
                                                   b64(detail["enc"]), b64(detail["ciphertext"]))
                self.assertTrue(sbf.ed25519_verify(public, b64(detail["sig"]), message))
        # `sealed` false or missing: the rest of the answer is the plain one.
        for document, key in ((vectors("receipt-refusal-detail.json"), "answers_as_received"),
                              (vectors("answers.json"), "reads_as_received")):
            entries = document[key]
            for entry in entries:
                if entry["variant"].endswith(("not_sealed", "without_sealed")):
                    with self.subTest(variant=entry["variant"], case=entry["case"]):
                        self.assertEqual(entry["expect"], {"accepted": False, "reason": "not_sealed"})
                        value = json.loads(b64(entry["body_b64"]))
                        self.assertNotEqual(value.get("sealed"), True)

    def test_rejected_answers_give_back_the_detail(self) -> None:
        for case in vectors("receipt-refusal-detail.json")["cases"]:
            with self.subTest(case=case["name"]):
                detail = case["validation_detail"]
                answer = detail["answer_400_json"].encode()
                self.assertEqual(json.loads(answer), {"error": {"code": "sealed_request_rejected",
                                                                "detail": json.loads(detail["detail_json"])}})
                self.assertEqual(sbf.detail_from_answer(answer), detail["detail_json"].encode())
                moved = detail["answer_400_out_of_order_json"].encode()
                self.assertNotEqual(list(json.loads(moved)["error"]), list(json.loads(answer)["error"]))
                self.assertEqual(sbf.detail_from_answer(moved), detail["detail_json"].encode())
                with self.assertRaises(sbf.FormatError):
                    sbf.detail_from_answer(answer.replace(b"sealed_request_rejected", b"sealed_request_invalid"))

    def test_reads_as_received(self) -> None:
        cases = {c["name"]: c for c in vectors("answers.json")["cases"]}
        entries = vectors("answers.json")["reads_as_received"]
        self.assertEqual({e["case"] for e in entries}, {"managed-x25519", "pool-xwing"})
        for entry in entries:
            with self.subTest(case=entry["case"], variant=entry["variant"]):
                case = cases[entry["case"]]
                raw = b64(entry["body_b64"])
                try:
                    summary, answers = sbf.read_response_parts(raw)
                    self.check_answers(case, summary, answers)
                except sbf.CheckError as exc:
                    self.assertEqual({"accepted": False, "check": exc.check, "reason": exc.reason}, entry["expect"])
                except sbf.FormatError as exc:
                    self.assertEqual({"accepted": False, "reason": exc.reason}, entry["expect"])
                else:
                    self.assertEqual({"accepted": True}, entry["expect"])
                    # Written back, the parts are those of the plain read.
                    self.assertEqual((summary, answers), sbf.read_response_parts(case["read_response_json"].encode()))
        accepted = {e["variant"] for e in entries if e["expect"]["accepted"]}
        self.assertEqual(accepted, {"with_another_member", "with_an_escape_in_a_member_name", "count_with_a_fraction",
                                    "index_with_an_exponent"})
        by_variant = {e["variant"]: b64(e["body_b64"]) for e in entries if e["case"] == "managed-x25519"}
        self.assertEqual(by_variant["with_another_member"].replace(b'"note":"m"', b'"note":"\xff"', 1),
                         by_variant["with_a_byte_that_is_not_utf8"])
        self.assertIn(b'"index":0e0,', by_variant["index_with_an_exponent"])
        self.assertRegex(by_variant["count_with_a_fraction"].decode(), r'"count":[0-9]+\.0,')
        self.assertRegex(by_variant["created_at_not_whole"].decode(), r'"created_at":[0-9]+\.5,')
        self.assertIn(b'"created_at":-1,', by_variant["created_at_outside_its_range"])

    def test_handed_on_answers_are_read_after_a_size_check(self) -> None:
        case = vectors("receipt-refusal-detail.json")["cases"][0]
        this = case["this_batch"]
        raw = case["stored_receipt"]["handed_on_json"].encode()
        padded = raw[:-1] + b"," + b'"x":"' + b"p" * (4096 - len(raw)) + b'"}'
        self.assertGreater(len(padded), 4096)
        with self.assertRaises(sbf.FormatError) as caught:
            sbf.check_handed_on_receipt(padded, header=b64(this["header_b64"]), enc=b64(this["enc_b64"]),
                                        signing_public_key=epoch_public("epoch"))
        self.assertEqual(caught.exception.reason, "too_large")

    def test_replies_as_received(self) -> None:
        # The create's reply is read under 64 KiB before it is parsed; a 200 with no `status`
        # is a stored receipt handed on, whatever else it holds, under its 4 KiB; a 400 of any
        # code is read under the 16,438 bytes of the rejected answer.
        document = vectors("receipt-refusal-detail.json")
        by_name = {c["name"]: c for c in document["cases"]}
        entries = document["replies_as_received"]
        limits = {"202_at_its_size_limit": 65536, "202_one_byte_over_its_size_limit": 65537,
                  "200_with_a_status_beyond_4_kib": 4097, "200_without_a_status_beyond_4_kib": 4097,
                  "400_of_another_code_at_its_size_limit": 16438,
                  "400_of_another_code_one_byte_over_its_size_limit": 16439}
        self.assertEqual(sbf.MAX_CREATE_REPLY_BYTES, 65536)
        self.assertEqual(sbf.MAX_REJECTED_ANSWER_BYTES, 16438)
        for entry in entries:
            with self.subTest(variant=entry["variant"]):
                this = by_name[entry["case"]]["this_batch"]
                raw = b64(entry["body_b64"])
                try:
                    if entry["answer"] == "create_reply":
                        sbf.check_create_reply(entry["status"], raw, header=b64(this["header_b64"]),
                                               enc=b64(this["enc_b64"]), signing_public_key=epoch_public("epoch"))
                        got = {"accepted": True}
                    else:
                        got = {"accepted": True, "code": sbf.error_from_400(raw)["code"]}
                except sbf.FormatError as exc:
                    got = {"accepted": False, "reason": exc.reason}
                self.assertEqual(got, entry["expect"])
                if entry["variant"] in limits:
                    self.assertEqual(len(raw), limits[entry["variant"]])
                    json.loads(raw)  # only white space was added: refused for its size alone
                value = json.loads(raw)
                if entry["answer"] == "create_reply":
                    self.assertEqual("status" in value, not entry["variant"].startswith("200_without_a_status"))
        self.assertEqual({e["variant"] for e in entries if not e["expect"]["accepted"]},
                         {"202_one_byte_over_its_size_limit", "200_without_a_status_beyond_4_kib",
                          "400_of_another_code_one_byte_over_its_size_limit"})

    def test_a_partial_read_reports_what_does_not_verify(self) -> None:
        document = vectors("answers.json")
        partial = document["partial_read"]
        case = [c for c in document["cases"] if c["name"] == partial["case"]][0]
        this = {"header_b64": case["header_b64"], "enc_b64": case["enc_b64"]}
        raw = partial["read_json"].encode()
        value = json.loads(raw)
        self.assertEqual(partial["status"], 200)
        self.assertEqual((value["sealed"], value["partial"], "final" in value), (True, True, False))
        opened, reported = sbf.check_partial_answers(
            raw, header=b64(this["header_b64"]), enc=b64(this["enc_b64"]),
            result_private_key=bytes.fromhex(case["result_key"]["private_hex"]), signing_public_key=epoch_public("epoch"))
        self.assertEqual([{"index": o.index, "run": o.run, "plaintext": o.plaintext.decode()} for o in opened],
                         partial["expect"]["opened"])
        self.assertEqual(reported, partial["expect"]["reported"])
        self.assertEqual(partial["expect"]["reported"], [{"position": 1, "index": 1, "check": 3,
                                                          "reason": "answer_signature"}])
        self.assertEqual(partial["expect"]["opened"][0]["plaintext"], case["answers"][0]["plaintext"])
        self.assertTrue(partial["expect"]["evidence_of_acceptance"])
        # Not a partial read: with a summary, or without `partial`.
        for changed in (raw[:-1] + b',"final":{}}', raw.replace(b'"partial":true,', b"")):
            with self.assertRaises(sbf.FormatError):
                sbf.check_partial_answers(changed, header=b64(this["header_b64"]), enc=b64(this["enc_b64"]),
                                          result_private_key=bytes.fromhex(case["result_key"]["private_hex"]),
                                          signing_public_key=epoch_public("epoch"))

    def test_receipts_refusals_and_details(self) -> None:
        keys = {name: epoch_public(name) for name in ("epoch", "other-epoch")}
        answers = {c["name"]: c for c in vectors("answers.json")["cases"]}
        for case in vectors("receipt-refusal-detail.json")["cases"]:
            with self.subTest(case=case["name"]):
                this = case["this_batch"]
                batches = {"this_batch": case["this_batch"], "another_batch": case["another_batch"]}
                header, enc = b64(this["header_b64"]), b64(this["enc_b64"])
                hh = bytes.fromhex(this["header_hash_hex"])
                sbf.check_receipt(b64(case["receipt"]["receipt_b64"]), batch_id=this["batch_id"], header_hash_=hh,
                                  signing_public_key=keys["epoch"])
                self.assertEqual(sbf.receipt_message(this["batch_id"], hh).hex(), case["receipt"]["message_hex"])
                for entry in case["receipts_that_must_not_verify"]:
                    with self.assertRaises(sbf.FormatError):
                        sbf.check_receipt(b64(entry["receipt_b64"]), batch_id=entry["batch_id"],
                                          header_hash_=bytes.fromhex(entry["header_hash_hex"]),
                                          signing_public_key=keys[entry["signing_key"]])
                sbf.check_api_seal(case["api_seal_json"].encode(), header=header, enc=enc,
                                   signing_public_key=keys["epoch"])
                stored = sbf.parse_stored_receipt(case["stored_receipt"]["json"].encode())
                self.assertEqual(case["stored_receipt"]["name"], f"accepted/{stored['batch_id']}.json")
                sbf.check_handed_on_receipt(case["stored_receipt"]["handed_on_json"].encode(), header=header,
                                            enc=enc, signing_public_key=keys["epoch"])
                for entry in case["handed_on_that_must_not_be_accepted"]:
                    with self.assertRaises(sbf.FormatError) as caught:
                        sbf.check_handed_on_receipt(entry["handed_on_json"].encode(), header=header, enc=enc,
                                                    signing_public_key=keys["epoch"])
                    self.assertEqual(caught.exception.reason, entry["expect"]["reason"])
                for refusal in case["refusals"]:
                    self.assertEqual(sbf.check_refusal(refusal["json"].encode(), header=header, enc=enc,
                                                       signing_public_key=keys["epoch"]), refusal["reason"])
                for entry in case["refusal_signatures_that_must_not_verify"]:
                    message = sbf.refusal_message(entry["batch_id"], bytes.fromhex(entry["header_hash_hex"]),
                                                  entry["reason"])
                    self.assertFalse(sbf.ed25519_verify(keys[entry["signing_key"]], b64(entry["sig_b64"]), message))
                for entry in case["refusals_that_must_not_be_accepted"]:
                    with self.assertRaises(sbf.FormatError) as caught:
                        sbf.check_refusal(entry["json"].encode(), header=header, enc=enc,
                                          signing_public_key=keys[entry["signing_key"]])
                    self.assertEqual(caught.exception.reason, entry["expect"]["reason"])
                detail = case["validation_detail"]
                private = bytes.fromhex(answers[case["name"]]["result_key"]["private_hex"])
                opened = sbf.open_validation_detail(detail["detail_json"].encode(), header=header, enc=enc,
                                                    result_private_key=private, signing_public_key=keys["epoch"])
                self.assertEqual((opened.index, opened.rule, opened.message),
                                 (detail["index"], detail["rule"], detail["message"]))
                for entry in detail["details_that_must_not_be_shown"]:
                    target = batches[entry["checked_by"]]
                    with self.subTest(detail=entry["variant"]), self.assertRaises(sbf.FormatError) as caught:
                        sbf.open_validation_detail(entry["detail_json"].encode(), header=b64(target["header_b64"]),
                                                   enc=b64(target["enc_b64"]), result_private_key=private,
                                                   signing_public_key=keys["epoch"])
                    with self.subTest(detail=entry["variant"]):
                        self.assertEqual(caught.exception.reason, entry["expect"]["reason"])

    def test_every_label_is_for_one_kind_of_message(self) -> None:
        labels = [value for name, value in vars(sbf).items()
                  if name.startswith("LABEL_") and isinstance(value, str)]
        self.assertEqual(len(labels), len(set(labels)))
        self.assertTrue(all(label.startswith("trustedrouter-sealed-v1/") for label in labels))

    def test_deletion_markers(self) -> None:
        document = vectors("deletion-marker.json")
        for marker in document["markers"]:
            self.assertTrue(sbf.deletion_marker_counts(marker["name"], marker["json"].encode()))
            self.assertEqual(sbf.parse_deletion_marker(marker["json"].encode())["owner"], marker["owner"])
        self.assertIn(sbf.ZERO_OWNER, [m["owner"] for m in document["markers"]])
        for entry in document["markers_that_do_not_count"]:
            with self.subTest(variant=entry["variant"]):
                self.assertFalse(sbf.deletion_marker_counts(entry["name"], entry["json"].encode()))


# ---------------------------------------------------------------------------
# The vector files, and the entry points that fix randomness
# ---------------------------------------------------------------------------


class VectorFileTests(unittest.TestCase):
    def test_vectors_regenerate_byte_for_byte(self) -> None:
        files = generated()
        self.assertEqual(sorted(files), sorted(sbf.VECTOR_FILES))
        for name, data in files.items():
            with self.subTest(file=name):
                self.assertEqual((VECTORS / name).read_bytes(), data,
                                 f"testdata/sealed-batches/{name} is stale: python3 tools/sealed_batch_formats.py generate")
        self.assertEqual(sorted(p.name for p in VECTORS.glob("*.json")), sorted(sbf.VECTOR_FILES))
        self.assertEqual(sorted(p.name for p in PRIMITIVES.iterdir()),
                         ["hpke-pq.json", "hpke-rfc9180.json", "mlkem768-accumulated.json"])
        self.assertEqual([p.name for p in (VECTORS / "gateway").iterdir()], ["pool-job.json"])

    def test_check_command(self) -> None:
        self.assertEqual(sbf.check_vector_files(VECTORS), [])

    def test_readme_names_each_set_and_what_is_left_for_later(self) -> None:
        readme = (VECTORS / "README.md").read_text()
        for name in (*sbf.VECTOR_FILES, "primitives/hpke-rfc9180.json", "primitives/hpke-pq.json",
                     "primitives/mlkem768-accumulated.json", "gateway/pool-job.json", "Key document", "Job file", "Tool",
                     "python3 tools/sealed_batch_formats.py generate"):
            self.assertIn(name, readme)

    def test_no_file_name_names_a_credential(self) -> None:
        names = [p.name for p in (*VECTORS.rglob("*"), ROOT / "tools" / "sealed_batch_formats.py", Path(__file__))]
        for word in ("token", "secret", "key", "password", "credential"):
            self.assertEqual([n for n in names if word in n.lower()], [], word)


class HpkeValueTests(unittest.TestCase):
    """The KEM's output and the key schedule that the vectors carry for each sealed
    message, recomputed from the recipient's side."""

    def schedule(self, suite: str, private: bytes, enc: bytes, info: bytes):
        s = sbf.SUITES[suite]
        return sbf._hpke_recipient(s.kem_id, s.kdf_id, s.aead_id, private, enc, info)[1]

    def assert_values(self, values: dict, schedule) -> None:
        self.assertEqual(values["shared_secret_hex"], schedule.shared_secret.hex())
        self.assertEqual(values["key_hex"], schedule.key.hex())
        self.assertEqual(values["base_nonce_hex"], schedule.base_nonce.hex())
        self.assertEqual(values["exporter_secret_hex"], schedule.exporter_secret.hex())

    def test_creates(self) -> None:
        for case in vectors("sealing.json")["cases"]:
            with self.subTest(case=case["name"]):
                recipient = case["recipient"]
                schedule = self.schedule(recipient["suite"], bytes.fromhex(recipient["private_hex"]),
                                         b64(case["enc_b64"]), bytes.fromhex(case["info_hex"]))
                self.assert_values(case["key_schedule"], schedule)

    def test_answers_and_details(self) -> None:
        details = {c["name"]: c for c in vectors("receipt-refusal-detail.json")["cases"]}
        count = 0
        for case in vectors("answers.json")["cases"]:
            suite = case["result_key"]["suite"]
            private = bytes.fromhex(case["result_key"]["private_hex"])
            hh = bytes.fromhex(case["header_hash_hex"])
            for answer in case["answers"]:
                with self.subTest(case=case["name"], answer=answer["index"]):
                    stored = sbf.parse_stored_answer(answer["stored_json"].encode())
                    self.assertEqual(answer["hpke"]["enc_b64"], stored["enc"])
                    self.assert_values(answer["hpke"], self.schedule(
                        suite, private, b64(stored["enc"]), bytes.fromhex(answer["info_hex"])))
                    count += 1
            for name, values in case["extra_answers_hpke"].items():
                decoy = sbf.parse_returned_answer(case["extra_answers"][name].encode())
                self.assertEqual(values["enc_b64"], decoy["enc"])
                count += 1
            detail = details[case["name"]]["validation_detail"]
            obj = sbf.parse_sealed_detail(detail["detail_json"].encode())
            self.assertEqual(detail["hpke"]["enc_b64"], obj["enc"])
            self.assert_values(detail["hpke"], self.schedule(suite, private, b64(obj["enc"]),
                                                             bytes.fromhex(detail["info_hex"])))
            self.assertEqual(sbf.create_error_info(case["batch_id"], hh).hex(), detail["info_hex"])
            count += 1
            for entry in detail["details_that_must_not_be_shown"]:
                if "hpke" in entry:
                    self.assertEqual(entry["hpke"]["enc_b64"], json.loads(entry["detail_json"])["enc"])
                    count += 1
        self.assertGreater(count, 60)


class RandomnessEntryTests(unittest.TestCase):
    FIXING = {"ikm_e", "eseed", "m", "randomness", "schedule", "shared_secret", "key", "base_nonce"}

    def test_public_functions_and_constructors_take_no_randomness(self) -> None:
        # No public function or public class's constructor lets a caller choose what a
        # message is sealed with. (Header and SealBlock carry a seal id because the
        # header holds one; no public function seals with a given header.)
        functions = [name for name in sbf.__all__ if inspect.isfunction(getattr(sbf, name))]
        classes = [name for name in sbf.__all__ if inspect.isclass(getattr(sbf, name))
                   and not issubclass(getattr(sbf, name), BaseException)]
        for name in ("seal_create", "seal_answer", "seal_validation_detail", "hpke_sender",
                     "hpke_seal_single", "mlkem768_encapsulate", "xwing_encapsulate", "generate_key_pair"):
            self.assertIn(name, functions)
        for name in functions:
            with self.subTest(function=name):
                parameters = set(inspect.signature(getattr(sbf, name)).parameters)
                self.assertEqual(parameters & (self.FIXING | {"seal_id"}), set())
        self.assertGreaterEqual(len(classes), 10)
        for name in classes:
            with self.subTest(constructor=name):
                parameters = set(inspect.signature(getattr(sbf, name)).parameters)
                self.assertEqual(parameters & self.FIXING, set())
        for method in ("seal", "open", "export"):
            parameters = set(inspect.signature(getattr(sbf._HpkeContext, method)).parameters)
            self.assertEqual(parameters & self.FIXING, set())

    def test_an_hpke_context_is_made_only_by_the_functions_that_set_one_up(self) -> None:
        self.assertNotIn("HpkeContext", sbf.__all__)
        self.assertFalse(hasattr(sbf, "HpkeContext"))
        _, _, public = sbf.generate_key_pair(X25519)
        _, context = sbf.hpke_sender(X25519, public, b"info")
        self.assertIs(type(context), sbf._HpkeContext)

    def test_the_cryptography_floor(self) -> None:
        self.assertEqual(sbf.CRYPTOGRAPHY_FLOOR, (42, 0))
        for version in ("42.0.0", "50.0.2", "100.1"):
            sbf._require_cryptography(version)
        for version in ("41.0.7", "3.4.8", "unknown"):
            with self.subTest(version=version), self.assertRaises(ImportError) as caught:
                sbf._require_cryptography(version)
            self.assertIn("cryptography 42.0 or later", str(caught.exception))

    def test_the_entries_that_fix_randomness_are_private(self) -> None:
        for name in ("_seal_create", "_seal_answer", "_seal_validation_detail", "_hpke_sender",
                     "_kem_encap", "_mlkem768_encaps_internal", "_xwing_encaps_derand"):
            with self.subTest(name=name):
                self.assertTrue(callable(getattr(sbf, name)))
                self.assertNotIn(name, sbf.__all__)
        self.assertEqual([n for n in sbf.__all__ if n.startswith("_")], [])
        exported: dict = {}
        exec("from tools.sealed_batch_formats import *", exported)
        self.assertEqual([n for n in exported if n.startswith("_") and n != "__builtins__"], [])

    def test_public_functions_draw_fresh_randomness(self) -> None:
        _, _, public = sbf.generate_key_pair(XWING)
        owner = sbf.owner_hash("a caller")
        made = [sbf.seal_create(endpoint="/v1/chat/completions", model="m", requests=[b"{}"],
                                sealing_suite=XWING, sealing_public_key=public, owner=owner,
                                result_suite=X25519, result_public_key=sbf.derive_key_pair(X25519, bytes(32))[1])
                for _ in range(2)]
        self.assertNotEqual(made[0].enc, made[1].enc)
        self.assertNotEqual(made[0].batch_id, made[1].batch_id)
        self.assertNotEqual(parse_seal_id(made[0]), parse_seal_id(made[1]))
        encs = {sbf.hpke_seal_single(XWING, public, b"", b"x")[0] for _ in range(2)}
        self.assertEqual(len(encs), 2)

    def test_the_module_reads_no_clock_and_no_network(self) -> None:
        tree = ast.parse((ROOT / "tools" / "sealed_batch_formats.py").read_text())
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split(".")[0] for node in ast.walk(tree)
                     if isinstance(node, ast.ImportFrom) and node.module}
        self.assertEqual(imported & {"socket", "http", "urllib", "time", "random", "secrets", "subprocess"}, set())


def parse_seal_id(sealed: sbf.SealedCreate) -> bytes:
    return sbf.parse_header(sealed.header).seal_id


class SealingKeyTests(unittest.TestCase):
    """Step 4, "Getting and checking the sealing key": the Key document set."""

    def inputs(self, document: dict, case: dict) -> dict:
        valid = document["valid"]
        return {"answer": case.get("answer_json", valid["answer_json"]).encode(),
                "custody_list": case.get("custody_list_json", valid["custody_list_json"]).encode(),
                "custody_bundle": case.get("custody_bundle_json", valid["custody_bundle_json"]).encode(),
                "trusted_root": document["trusted_root_json"].encode(), "jwks": document["jwks_json"].encode(),
                "now": document["now"]}

    def test_cases(self) -> None:
        document = vectors("sealing-document.json")
        checks, rules = set(), set()
        for case in document["cases"]:
            with self.subTest(variant=case["variant"]):
                given = self.inputs(document, case)
                expect = case["expect"]
                if expect["accepted"]:
                    result = sbf.check_sealing_key(given.pop("answer"), **given)
                    self.assertEqual((result.epoch["epoch_id"], result.image_digest, result.list_issued_at,
                                      result.integrated_time),
                                     (expect["epoch_id"], expect["image_digest"], expect["list_issued_at"],
                                      expect["integrated_time"]))
                    continue
                with self.assertRaises(sbf.KeyCheckError) as caught:
                    sbf.check_sealing_key(given.pop("answer"), **given)
                self.assertEqual((caught.exception.check, caught.exception.rule, caught.exception.reason),
                                 (expect["check"], expect["rule"], expect["reason"]))
                checks.add(expect["check"])
                rules.add(expect["rule"])
        # One case at least for each check of step 4's table, and for each rule of the six.
        self.assertEqual(checks, {1, 2, 3, 4, 5, 6})
        self.assertEqual(rules, {rule for _, rule, _ in sbf._KEY_RULES})

    def test_each_case_breaks_one_rule(self) -> None:
        document = vectors("sealing-document.json")
        for case in document["cases"]:
            with self.subTest(variant=case["variant"]):
                given = self.inputs(document, case)
                found, _ = sbf._key_findings(given.pop("answer"), **given)
                broken = [rule for rule, (holds, _) in found.items() if holds is False]
                self.assertEqual(broken, [] if case["expect"]["accepted"] else [case["expect"]["rule"]])

    def test_the_seal_window_margin_boundary(self) -> None:
        document = vectors("sealing-document.json")
        cases = {c["variant"]: c for c in document["cases"]}
        now = document["now"]
        for variant, closes, accepted in (("seal_window_closing_60_seconds_after_now", now + 60, False),
                                          ("seal_window_closing_61_seconds_after_now", now + 61, True)):
            answer = json.loads(cases[variant]["answer_json"])
            epochs = json.loads(b64(answer["document"]))["epochs"]
            self.assertEqual([e["seal_not_after"] for e in epochs if e.get("preferred")], [closes])
            self.assertEqual(cases[variant]["expect"]["accepted"], accepted)
        self.assertEqual(document["policy"]["seal_window_margin_seconds"], 60)

    def test_the_reference_check_agrees(self) -> None:
        # tools/sealing_key_check.py numbers its checks 1 to 5; step 4 numbers them 1 to 6 and
        # adds the bundle (verified by cosign in the reference) and the seal window's minute.
        from tools import sealing_key_check as skc
        document = vectors("sealing-document.json")
        keys = {}
        for jwk in json.loads(document["jwks_json"])["keys"]:
            n = int.from_bytes(base64.urlsafe_b64decode(jwk["n"] + "=" * (-len(jwk["n"]) % 4)), "big")
            e = int.from_bytes(base64.urlsafe_b64decode(jwk["e"] + "=" * (-len(jwk["e"]) % 4)), "big")
            keys[jwk["kid"]] = skc.RSAPublicKey(n=n, e=e, kid=jwk["kid"])
        compared = 0
        for case in document["cases"]:
            expect = case["expect"]
            if expect.get("rule", "").startswith("bundle_") or expect.get("check") == 6:
                continue
            with self.subTest(variant=case["variant"]):
                given = self.inputs(document, case)
                bundle = json.loads(given["custody_bundle"])
                integrated = int(bundle["verificationMaterial"]["tlogEntries"][0]["integratedTime"])
                try:
                    skc.check_envelope(given["answer"], custody_list=given["custody_list"],
                                       custody_list_integrated_time=integrated, keys=skc.StaticKeySource(keys),
                                       clock=lambda: document["now"])
                    reason = None
                except skc.CheckError as exc:
                    reason = exc.reason
                self.assertEqual(reason, None if expect["accepted"] else expect["reason"])
                compared += 1
        self.assertGreaterEqual(compared, 40)

    def test_the_production_rules_are_the_reference_check_s(self) -> None:
        # Drift between the vectors' rules and the reference check's compiled ones fails here.
        from tools import sealing_key_check as skc
        policy = vectors("sealing-document.json")["policy"]
        self.assertEqual((policy["issuer"], policy["project_number"], policy["service_account"]),
                         (skc.PRODUCTION_POLICY.issuer, skc.PRODUCTION_POLICY.project_number,
                          skc.PRODUCTION_POLICY.service_account))
        self.assertEqual((policy["custody_signer_identity"], policy["custody_signer_issuer"]),
                         (skc.CUSTODY_LIST_SIGNER_IDENTITY, skc.CUSTODY_LIST_SIGNER_ISSUER))
        self.assertEqual((policy["audience"], policy["att_kind"], tuple(policy["hwmodels"])),
                         (skc.SEALING_KEY_AUDIENCE, skc.EXPECTED_ATT_KIND, skc.ALLOWED_HWMODELS))
        self.assertEqual((policy["custody_list_schema"], policy["custody_list_plane"]),
                         (skc.CUSTODY_LIST_SCHEMA, skc.CUSTODY_LIST_PLANE))
        self.assertEqual(policy["bundle_media_type"], skc.SIGSTORE_BUNDLE_MEDIA_TYPE)

    def test_a_bundle_verifies_only_under_its_root(self) -> None:
        document = vectors("sealing-document.json")
        valid = document["valid"]
        found, integrated = sbf._bundle_findings(
            valid["custody_bundle_json"].encode(), valid["custody_list_json"].encode(),
            document["trusted_root_json"].encode(), identity=sbf.CUSTODY_SIGNER_IDENTITY,
            issuer=sbf.CUSTODY_SIGNER_ISSUER)
        self.assertEqual(set(found.values()), {True})
        self.assertEqual(integrated, json.loads(valid["custody_list_json"])["issued_at"] + 30)
        other = sbf._TestSigstore("other-root").trusted_root()
        found, _ = sbf._bundle_findings(valid["custody_bundle_json"].encode(), valid["custody_list_json"].encode(),
                                        other, identity=sbf.CUSTODY_SIGNER_IDENTITY, issuer=sbf.CUSTODY_SIGNER_ISSUER)
        self.assertIs(found["bundle_chain"], False)
        self.assertIs(found["bundle_log_entry"], False)

    def test_the_test_certificates_carry_key_identifiers(self) -> None:
        # sigstore-python's certificate path check needs each leaf's authority key identifier;
        # the CAs and leaves also carry subject key identifiers. Vectors regenerated without
        # them fail here.
        from cryptography import x509

        def certificate(raw: str) -> x509.Certificate:
            return x509.load_der_x509_certificate(base64.b64decode(raw))

        def extension(cert: x509.Certificate, kind: type) -> object:
            found = cert.extensions.get_extension_for_class(kind)
            self.assertFalse(found.critical)
            return found.value

        document = vectors("sealing-document.json")
        (authority,) = json.loads(document["trusted_root_json"])["certificateAuthorities"]
        (ca,) = [certificate(c["rawBytes"]) for c in authority["certChain"]["certificates"]]
        other = sbf._TestSigstore("other-root").ca
        cas = {ca.subject: ca, other.subject: other}
        self.assertEqual(len(cas), 2)
        for issuer in cas.values():
            self.assertEqual(extension(issuer, x509.SubjectKeyIdentifier),
                             x509.SubjectKeyIdentifier.from_public_key(issuer.public_key()))
        leaves = {}
        for case in [document["valid"], *document["cases"]]:
            material = json.loads(case.get("custody_bundle_json", "{}")).get("verificationMaterial") or {}
            if "certificate" in material:
                raw = material["certificate"]["rawBytes"]
                leaves[raw] = (case.get("variant", "valid"), certificate(raw))
        self.assertGreaterEqual(len(leaves), 7)
        issuers = set()
        for name, leaf in leaves.values():
            with self.subTest(name):
                issuer = cas[leaf.issuer]
                issuers.add(leaf.issuer)
                self.assertEqual(extension(leaf, x509.AuthorityKeyIdentifier).key_identifier,
                                 extension(issuer, x509.SubjectKeyIdentifier).digest)
                self.assertEqual(extension(leaf, x509.SubjectKeyIdentifier),
                                 x509.SubjectKeyIdentifier.from_public_key(leaf.public_key()))
        self.assertEqual(issuers, set(cas))


def assert_design_order(test: unittest.TestCase, job: dict) -> None:
    """A written job file's members in the order of step 4's example, written out here
    rather than taken from the module."""
    orders = {None: ["v", "batch_id", "endpoint", "model", "count", "header", "enc", "result_key", "epoch",
                     "key_evidence", "state", "body", "receipt", "refusal", "replaces", "custom_ids"],
              "result_key": ["suite", "public_key", "private_seed", "external"],
              "epoch": ["id", "result_signing_key", "seal_not_after", "open_not_after"],
              "key_evidence": ["document", "att", "custody_list", "custody_bundle"],
              "replaces": ["batch_id", "header", "enc", "epoch", "job_file"]}
    for name, order in orders.items():
        value = job if name is None else job.get(name)
        if isinstance(value, dict):
            test.assertEqual(list(value), [m for m in order if m in value], name)
    if "replaces" in job:
        test.assertEqual(list(job["replaces"]["epoch"]), ["id", "result_signing_key"])


class JobFileTests(unittest.TestCase):
    """Step 4, "The sealed job file": the Job file set."""

    def test_cases(self) -> None:
        rules = set()
        for case in vectors("job-file.json")["cases"]:
            with self.subTest(variant=case["variant"]):
                raw, expect = case["job_file_json"].encode(), case["expect"]
                if not expect["accepted"]:
                    with self.assertRaises(sbf.JobFileError) as caught:
                        sbf.read_job_file(raw)
                    self.assertEqual((caught.exception.rule, caught.exception.reason), (expect["rule"], expect["reason"]))
                    rules.add(expect["rule"])
                    continue
                written = sbf.encode_job_file(sbf.read_job_file(raw))
                self.assertEqual(written == raw, expect["written_as_read"])
                self.assertEqual(written, expect.get("writer_json", case["job_file_json"]).encode())
                self.assertEqual(sbf.encode_job_file(sbf.read_job_file(written)), written)
                assert_design_order(self, json.loads(written))
        # One file at least that breaks each rule of the reader.
        self.assertEqual(rules, {rule for rule, _ in sbf._JOB_RULES})

    def test_each_case_breaks_one_rule(self) -> None:
        for case in vectors("job-file.json")["cases"]:
            with self.subTest(variant=case["variant"]):
                found, _ = sbf._job_file_findings(case["job_file_json"].encode())
                broken = [rule for rule, holds in found.items() if holds is False]
                self.assertEqual(broken, [] if case["expect"]["accepted"] else [case["expect"]["rule"]])

    def test_every_state_suite_and_form_is_there(self) -> None:
        names = {c["variant"] for c in vectors("job-file.json")["cases"]}
        for suite in ("x25519", "xwing"):
            for kind in ("sealed", "accepted", "refused", "external", "replaces", "seed_not_of_its_public_key"):
                self.assertIn(f"{suite}_{kind}", names)

    def test_the_answer_opens_under_the_file(self) -> None:
        for case in vectors("job-file.json")["cases"]:
            if "answer" not in case:
                continue
            with self.subTest(variant=case["variant"]):
                job = sbf.read_job_file(case["job_file_json"].encode())
                suite = job["result_key"]["suite"]
                if "private_seed" in job["result_key"]:
                    private, public = sbf.derive_key_pair(suite, b64(job["result_key"]["private_seed"]))
                    self.assertEqual(private.hex(), case["result_key"]["private_hex"])
                else:
                    private = bytes.fromhex(case["result_key"]["private_hex"])
                answer = json.loads(case["answer"]["returned_json"])
                header = sbf.parse_header(b64(job["header"]))
                info = sbf.answer_info(job["batch_id"], sbf.header_hash(b64(job["header"])), answer["index"],
                                       header.count, answer["run"])
                plaintext = sbf.hpke_open_single(suite, private, b64(answer["enc"]), info, b64(answer["ciphertext"]))
                self.assertEqual(plaintext.decode(), case["answer"]["plaintext"])

    def test_the_writer_spells_escapes_as_json_dumps_does(self) -> None:
        case = [c for c in vectors("job-file.json")["cases"] if c["variant"] == "custom_ids_that_need_escapes"][0]
        raw = case["job_file_json"].encode()
        self.assertTrue(raw.isascii())
        for escaped in (b'caf\\u00e9 \\"1\\"', b"tab\\tand\\u007f", b"\\ud83d\\ude00"):
            self.assertIn(escaped, raw)
        self.assertTrue(case["expect"]["written_as_read"])

    def test_a_member_given_twice_the_last_counts(self) -> None:
        # As a stock parser reads it; the checks that the parts agree catch a wrong last value.
        cases = {c["variant"]: c for c in vectors("job-file.json")["cases"]}
        first_wrong = cases["with_a_member_given_twice"]
        self.assertEqual(first_wrong["job_file_json"].count('"model":'), 2)
        self.assertTrue(first_wrong["expect"]["accepted"])
        self.assertEqual(json.loads(first_wrong["expect"]["writer_json"])["model"],
                         json.loads(first_wrong["job_file_json"])["model"])
        self.assertEqual(first_wrong["expect"]["writer_json"].count('"model":'), 1)
        last_wrong = cases["with_a_member_given_twice_the_last_wrong"]
        self.assertEqual(last_wrong["job_file_json"].count('"model":'), 2)
        self.assertEqual((last_wrong["expect"]["rule"], last_wrong["expect"]["reason"]),
                         ("header_fields", "job_file_header_mismatch"))
        self.assertEqual((cases["of_a_newer_version"]["expect"]["reason"], cases["of_version_0"]["expect"]["reason"]),
                         ("job_file_newer", "job_file_version"))

    def test_the_client_owner_is_the_exact_key(self) -> None:
        self.assertEqual(sbf.client_owner("abc"), hashlib.sha256(b"abc").hexdigest())
        for refused in (" abc", "abc ", "a\tb", "abc\n", "caf" + chr(0xE9), "", "a b"):
            with self.subTest(key=refused), self.assertRaises(sbf.FormatError):
                sbf.client_owner(refused)


class ToolTests(unittest.TestCase):
    """Step 4, "The command-line tool": the Tool set."""

    def key_inputs(self) -> dict:
        document = vectors("sealing-document.json")
        valid = document["valid"]
        return {"answer": valid["answer_json"].encode(), "custody_list": valid["custody_list_json"].encode(),
                "custody_bundle": valid["custody_bundle_json"].encode(),
                "trusted_root": document["trusted_root_json"].encode(), "jwks": document["jwks_json"].encode(),
                "now": document["now"]}

    def test_create_dry_run(self) -> None:
        for case in vectors("tool.json")["create_dry_run"]:
            with self.subTest(variant=case["variant"]):
                randomness = case["randomness"]
                job_path = case["args"][case["args"].index("--job") + 1]
                made = sbf._tool_create_dry_run(
                    case["requests_jsonl"].encode(), endpoint="/v1/chat/completions",
                    model="meta-llama/llama-3.3-70b-instruct", pool=None, job_file=job_path,
                    api_key=case["api_key"], sealing_suite=case["suite"],
                    result_suite=case["result_suite"], key_inputs=self.key_inputs(),
                    result_seed=bytes.fromhex(randomness["result_seed_hex"]),
                    seal_id=bytes.fromhex(randomness["seal_id_hex"]), ikm_e=bytes.fromhex(randomness["ikm_e_hex"]))
                expect = case["expect"]
                self.assertEqual((made["exit_code"], made["stdout"].decode(), made["job_file"].decode(),
                                  made["body_file"].decode()),
                                 (expect["exit_code"], expect["stdout"], expect["job_file_json"], expect["body_file"]))
                job = sbf.read_job_file(made["job_file"])
                assert_design_order(self, json.loads(made["job_file"]))
                self.assertEqual(job["state"], "sealed")
                self.assertEqual(job["custom_ids"], ["first", "second"])
                # A request's plaintext is its line's exact bytes, without LF or CR LF.
                lines = case["requests_jsonl"].encode().split(b"\n")
                if lines[-1] == b"":
                    lines.pop()
                lines = [line[:-1] if line.endswith(b"\r") else line for line in lines]
                # The printed line is the design's, and names the create's suite and the result key's.
                printed = json.loads(expect["stdout"])
                self.assertEqual(list(printed), ["dry_run", "batch_id", "count", "suite", "result_suite", "job_file",
                                                 "body_file"])
                self.assertEqual((printed["dry_run"], printed["count"], printed["suite"], printed["result_suite"],
                                  printed["job_file"], printed["body_file"]),
                                 (True, len(lines), case["suite"], case["result_suite"], job_path,
                                  job_path.removesuffix(".json") + ".body"))
                self.assertEqual(job["body"], printed["body_file"])
                # Spelled as the job file spells text: ASCII, `&` as it is, others as \u escapes.
                self.assertTrue(expect["stdout"].isascii())
                self.assertNotIn("\\u0026", expect["stdout"])
                if "&" in job_path:
                    self.assertIn('"job_file":"orders&returns.sealed.json"', expect["stdout"])
                if not job_path.isascii():
                    self.assertIn("\\u00e9t\\u00e9-\\u6ce8\\u6587.sealed", expect["stdout"])
                    self.assertIn(b"\\u00e9t\\u00e9-\\u6ce8\\u6587.sealed.body", made["job_file"])
                header = sbf.parse_header(b64(job["header"]))
                self.assertEqual((header.suite, header.result_suite), (case["suite"], case["result_suite"]))
                self.assertEqual([p.encode() for p in expect["plaintexts"]], lines)
                keys = {}
                for epoch in vectors("epochs.json")["epochs"].values():
                    for suite, key in epoch["suites"].items():
                        keys[key["id"]] = (suite, bytes.fromhex(key["private_hex"]))
                opened = sbf.open_sealed_create(made["body_file"],
                                                owner=hashlib.sha256(case["api_key"].encode()).hexdigest(),
                                                sealing_keys=keys)
                self.assertEqual(list(opened.requests), lines)
                self.assertEqual(opened.batch_id, json.loads(expect["stdout"])["batch_id"])

    def test_a_request_line_is_read_as_a_stock_parser_reads_it(self) -> None:
        # Of a member given twice the last, as the gateway reads the opened request; the
        # plaintext stays the line's exact bytes.
        line = b'{"custom_id":"first","custom_id":"second","body":{}}'
        self.assertEqual(sbf._tool_requests(line + b"\n"), [("second", line)])
        for refused in (b'{"custom_id":"a","body":{}', b'{"custom_id":"a","body":NaN}', b"\xef\xbb\xbf" + line):
            with self.subTest(line=refused), self.assertRaises(sbf.FormatError):
                sbf._tool_requests(refused)

    def test_results_and_verify(self) -> None:
        tool = vectors("tool.json")
        job = tool["results"]["job_file_json"].encode()
        for case in tool["results"]["cases"]:
            with self.subTest(command="results", variant=case["variant"]):
                made = sbf.tool_results(job, case["read_response_json"].encode())
                answers = None if made["answers_jsonl"] is None else made["answers_jsonl"].decode()
                self.assertEqual((made["exit_code"], made["stdout"].decode(), answers),
                                 (case["expect"]["exit_code"], case["expect"]["stdout"], case["expect"]["answers_jsonl"]))
                # Why it refused goes to stderr, for a person; the vectors do not pin it.
                self.assertEqual(made["stderr"] != b"", made["exit_code"] != 0)
        for case in tool["verify"]["cases"]:
            with self.subTest(command="verify", variant=case["variant"]):
                made = sbf.tool_verify(job, case["saved_response_json"].encode())
                self.assertEqual((made["exit_code"], made["stdout"].decode()),
                                 (case["expect"]["exit_code"], case["expect"]["stdout"]))
                self.assertEqual(made["stderr"] != b"", made["exit_code"] != 0)
                self.assertNotIn("stderr", case["expect"])
        valid = [c for c in tool["results"]["cases"] if c["variant"] == "valid"][0]
        lines = valid["expect"]["answers_jsonl"].splitlines()
        self.assertEqual([json.loads(line)["custom_id"] for line in lines], ["request-0", "request-1", "request-2"])
        self.assertEqual({c["expect"]["exit_code"] for c in tool["verify"]["cases"] if c["variant"] != "valid"}, {1})
        # The printed lines are the design's; a refused read writes no answers.jsonl at all.
        for command, members in (("results", ["verified", "batch_id", "status", "count", "written"]),
                                 ("verify", ["verified", "batch_id", "status", "count"])):
            for case in tool[command]["cases"]:
                with self.subTest(command=command, variant=case["variant"]):
                    printed = json.loads(case["expect"]["stdout"])
                    accepted = case["variant"] == "valid"
                    self.assertEqual(list(printed), members if accepted else ["verified", "check"])
                    self.assertEqual((printed["verified"], case["expect"]["exit_code"]), (accepted, 0 if accepted else 1))
                    if command == "results" and not accepted:
                        self.assertIsNone(case["expect"]["answers_jsonl"])


class SuiteStructureTests(unittest.TestCase):
    def test_no_duplicate_test_method_definitions(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        duplicates = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                seen: set[str] = set()
                for item in node.body:
                    if isinstance(item, ast.FunctionDef):
                        if item.name in seen:
                            duplicates.append(f"{node.name}.{item.name}")
                        seen.add(item.name)
        self.assertEqual(duplicates, [])


if __name__ == "__main__":
    unittest.main()
