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
import unittest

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
    if kem != 0x0020:  # X25519's private key is listed unclamped and used clamped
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
        _, xwing_public = sbf.derive_key_pair(XWING, bytes(32))
        sbf.check_public_key(XWING, xwing_public)
        for suite, public in ((XWING, xwing_public[:-1]), (XWING, bytes([1, 0xFD]) + xwing_public[2:]),
                              (X25519, bytes(31)), ("unknown-suite", bytes(32))):
            with self.subTest(suite=suite, size=len(public)), self.assertRaises(sbf.FormatError):
                sbf.check_public_key(suite, public)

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
        api_seal = vectors("receipt-refusal-detail.json")["cases"][0]["api_seal_json"].encode()
        without = api_seal[:api_seal.index(b',"receipt"')] + b"}"
        self.assertNotIn("receipt", sbf.parse_api_seal(without))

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

    def test_detail_plaintext(self) -> None:
        parse = sbf.parse_detail_plaintext
        self.assertEqual(parse(b'{"message":"m","index":0,"rule":"x","more":[1.5]}', count=1),
                         sbf.DetailPlaintext(0, "x", "m"))
        self.assertEqual(parse('{"index":0,"rule":"x","message":"café \\"q\\""}'.encode(), count=1).message,
                         'café "q"')
        for name, raw in (("duplicate member", b'{"index":0,"index":0,"rule":"x","message":"m"}'),
                          ("index beyond count", b'{"index":1,"rule":"x","message":"m"}'),
                          ("index with a fraction", b'{"index":0.0,"rule":"x","message":"m"}'),
                          ("index true", b'{"index":true,"rule":"x","message":"m"}'),
                          ("rule too long", b'{"index":0,"rule":"' + b"x" * 65 + b'","message":"m"}'),
                          ("rule with a dash", b'{"index":0,"rule":"a-b","message":"m"}'),
                          ("message not a string", b'{"index":0,"rule":"x","message":null}'),
                          ("message too long", b'{"index":0,"rule":"x","message":"' + b"m" * 4097 + b'"}'),
                          ("not an object", b"[]"), ("not UTF-8", b'{"index":0,"rule":"x","message":"\xff"}')):
            with self.subTest(name=name), self.assertRaises(sbf.FormatError):
                parse(raw, count=1)
        long = sbf.encode_detail_plaintext(0, "x", "é" * 3000)
        self.assertLessEqual(len(json.loads(long)["message"].encode()), 4096)
        escaped = sbf.encode_detail_plaintext(0, "x", "\x01" * 4096)
        self.assertLessEqual(len(escaped), 8 * 1024)
        self.assertEqual(parse(escaped, count=1).rule, "x")

    def test_manifest_v2(self) -> None:
        valid = [o for o in vectors("spelling.json")["objects"] if o["object"] == "manifest, v 2"][0]["valid_json"]
        manifest = sbf.parse_manifest_v2(valid.encode())
        self.assertTrue(manifest["sealed"])
        self.assertEqual(sbf.encode_manifest_v2(manifest), valid.encode())
        value = json.loads(valid)
        for name, change in (("deadline_bound", {"deadline_bound": value["deadline_bound"] + 1}),
                             ("end_bound", {"end_bound": value["end_bound"] - 1}),
                             ("seal without sealed", {"sealed": False}),
                             ("kind", {"kind": "managed"})):
            with self.subTest(name=name), self.assertRaises(sbf.FormatError):
                sbf.encode_manifest_v2(dict(value, **change))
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

    def test_kept_items(self) -> None:
        self.assertEqual(sbf.parse_kept_items("0-41,43"), [(0, 41), (43, 43)])
        for bad in ("", "1-1", "2-1", "01", "0,0", "3,1", "0,1", "1-2,3", "-1", "1,", "a"):
            with self.subTest(items=bad), self.assertRaises(sbf.FormatError):
                sbf.parse_kept_items(bad)
        runs = sbf.kept_runs_by_index([{"run": "1-1", "items": "0,2"}, {"run": "2-0", "items": "1"}], 3)
        self.assertEqual(runs, ["1-1", "2-0", "1-1"])
        for kept in ([{"run": "1-1", "items": "0"}], [{"run": "1-1", "items": "0-2"}, {"run": "2-0", "items": "1"}],
                     [{"run": "1-1", "items": "0-3"}]):
            with self.subTest(kept=kept), self.assertRaises(sbf.FormatError):
                sbf.kept_runs_by_index(kept, 3)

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
            self.assertGreaterEqual(len(variants), 12)
            for variant in variants:
                with self.subTest(case=case["name"], variant=variant["variant"]):
                    with self.assertRaises(sbf.FormatError) as caught:
                        sbf.open_sealed_create(variant["body_json"].encode(), owner=variant["owner"],
                                               sealing_keys=self.sealing_keys(case))
                    expect = variant["expect"]
                    if "first_failing_index" in expect:
                        self.assertEqual(caught.exception.reason, "sealed_request_invalid")
                        self.assertEqual(caught.exception.index, expect["first_failing_index"])
                    else:
                        self.assertEqual(caught.exception.reason, expect["refused"])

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
                                         count=2, run="7-0", result_suite=result_suite,
                                         result_public_key=result_public, plaintext=b"answer",
                                         signing_seed=bytes(32))
                info = sbf.answer_info(sealed.batch_id, sealed.header_hash, 1, 2, "7-0")
                self.assertEqual(sbf.hpke_open_single(result_suite, result_private, answer.enc, info,
                                                      answer.ciphertext), b"answer")

    def test_body_refusals(self) -> None:
        case = vectors("sealing.json")["cases"][0]
        body = case["create_body_json"]
        first_request = '"' + case["requests"][0]["ciphertext_b64"] + '"'
        object_request = body.replace(first_request, '{"custom_id":"a","body":{}}', 1)
        for name, bad, reason in (
            ("a mix of kinds", object_request, "invalid_request"),
            ("fields out of order", body.replace('{"endpoint":"/v1/chat/completions","model":"meta-llama/llama-3.3-70b-instruct",',
                                                 '{"model":"meta-llama/llama-3.3-70b-instruct","endpoint":"/v1/chat/completions",', 1),
             "create_fields"),
            ("an unknown field", body[:-1] + ',"extra":1}', "create_fields"),
            ("white space in the seal block", body.replace('"seal":{"v":1,', '"seal":{"v": 1,', 1), "not_one_spelling"),
            ("an escape in a request", body.replace(first_request, first_request[:1] + "\\u0041" + first_request[2:], 1),
             "invalid_request"),
            ("a duplicate field", body.replace('"model":', '"model":"x","model":', 1), "duplicate_field"),
            ("no requests", body[:body.index('"requests":[')] + '"requests":[]}', "invalid_request"),
        ):
            with self.subTest(name=name):
                self.assertNotEqual(bad, body)
                with self.assertRaises(sbf.FormatError) as caught:
                    sbf.parse_sealed_create(bad.encode())
                self.assertEqual(caught.exception.reason, reason)
        spaced = body.replace('{"endpoint":', '{ "endpoint" : ', 1).replace('],"', '], "', 1)
        self.assertEqual(sbf.parse_sealed_create(spaced.encode()).requests,
                         sbf.parse_sealed_create(body.encode()).requests)


# ---------------------------------------------------------------------------
# The client's checks, from the vectors
# ---------------------------------------------------------------------------


class ClientCheckTests(unittest.TestCase):
    def test_finished_answers(self) -> None:
        public = epoch_public("epoch")
        seen = set()
        for case in vectors("answers.json")["cases"]:
            header, enc = b64(case["header_b64"]), b64(case["enc_b64"])
            private = bytes.fromhex(case["result_key"]["private_hex"])
            self.assertEqual(sbf.derive_key_pair(case["result_key"]["suite"],
                                                 bytes.fromhex(case["result_key"]["seed_hex"]))[0], private)
            summaries = dict(case["extra_summaries"], summary=case["summary"]["json"])
            answers = dict(case["extra_answers"])
            answers.update({f"answer-{a['index']}": a["returned_json"] for a in case["answers"]})
            for check in case["client_checks"]:
                seen.add(check["variant"])
                with self.subTest(case=case["name"], variant=check["variant"]):
                    run = lambda: sbf.check_finished_answers(
                        summaries[check["summary"]].encode(), [answers[n].encode() for n in check["answers"]],
                        header=header, enc=enc, result_private_key=private, signing_public_key=public)
                    expect = check["expect"]
                    if expect["accepted"]:
                        opened = run()
                        self.assertEqual([o.plaintext.decode() for o in opened],
                                         [a["plaintext"] for a in case["answers"]])
                        continue
                    with self.assertRaises(sbf.CheckError) as caught:
                        run()
                    self.assertEqual((caught.exception.check, caught.exception.reason),
                                     (expect["check"], expect["reason"]))
                    self.assertEqual(caught.exception.index, expect.get("index"))
        self.assertLessEqual({"valid", "answer_of_another_batch", "answer_of_another_index",
                              "answer_of_another_run", "changed_byte", "shortened_set",
                              "summary_signed_by_another_key", "answer_that_does_not_open"}, seen)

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
                    with self.assertRaises(sbf.FormatError) as caught:
                        sbf.open_validation_detail(entry["detail_json"].encode(), header=b64(target["header_b64"]),
                                                   enc=b64(target["enc_b64"]), result_private_key=private,
                                                   signing_public_key=keys["epoch"])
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

    def test_check_command(self) -> None:
        self.assertEqual(sbf.check_vector_files(VECTORS), [])

    def test_readme_names_each_set_and_what_is_left_for_later(self) -> None:
        readme = (VECTORS / "README.md").read_text()
        for name in (*sbf.VECTOR_FILES, "primitives/hpke-rfc9180.json", "primitives/hpke-pq.json",
                     "primitives/mlkem768-accumulated.json", "Key document", "Job file", "Tool",
                     "python3 tools/sealed_batch_formats.py generate"):
            self.assertIn(name, readme)

    def test_no_file_name_names_a_credential(self) -> None:
        names = [p.name for p in (*VECTORS.rglob("*"), ROOT / "tools" / "sealed_batch_formats.py", Path(__file__))]
        for word in ("token", "secret", "key", "password", "credential"):
            self.assertEqual([n for n in names if word in n.lower()], [], word)


class RandomnessEntryTests(unittest.TestCase):
    FIXING = {"ikm_e", "eseed", "seal_id", "m", "randomness"}

    def test_public_functions_take_no_randomness(self) -> None:
        # Data classes such as Header carry a seal id because the header holds
        # one; no public function lets a caller choose what it seals with.
        functions = [name for name in sbf.__all__ if inspect.isfunction(getattr(sbf, name))]
        for name in ("seal_create", "seal_answer", "seal_validation_detail", "hpke_sender",
                     "hpke_seal_single", "mlkem768_encapsulate", "xwing_encapsulate", "generate_key_pair"):
            self.assertIn(name, functions)
        for name in functions:
            with self.subTest(name=name):
                self.assertEqual(set(inspect.signature(getattr(sbf, name)).parameters) & self.FIXING, set())
        for method in ("seal", "open", "export"):
            parameters = set(inspect.signature(getattr(sbf.HpkeContext, method)).parameters)
            self.assertEqual(parameters & self.FIXING, set())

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
