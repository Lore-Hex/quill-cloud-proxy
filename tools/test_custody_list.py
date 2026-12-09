#!/usr/bin/env python3
"""tools/write-custody-list.py: every command, every refusal, and the one
property the custody list exists for: a digest that is neither the incoming
one nor in the previous custody list cannot enter a list.

No network, no cloud CLI, no cosign. Run: python3 tools/test_custody_list.py
"""
from __future__ import annotations

import argparse
import ast
import base64
import contextlib
import hashlib
import importlib.util
import inspect
import io
import itertools
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "write-custody-list.py"
FIXTURE = ROOT / "tools" / "testdata" / "custody-accepted.json"
STAGE_D_FIXTURE = ROOT / "tools" / "testdata" / "stage-d-accepted.json"
REAL_BUNDLE = ROOT / "trust-page" / "gcp" / "stage-d-accepted.json.bundle"
SPEC = importlib.util.spec_from_file_location("write_custody_list", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
custody = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(custody)

DIGEST_A = "sha256:8ce7f0f3" + "0" * 54 + "aa"
DIGEST_B = "sha256:b1c0f84d" + "0" * 54 + "bb"
DIGEST_C = "sha256:" + "c" * 64
# Never the incoming digest and never in a previous custody list below.
STRAY = "sha256:" + "5" * 64
DAY = 24 * 3600
EARLIER = 1788463800
NOW = 1788471000
MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"


def a_list(digests: list[str], issued_at: int = EARLIER, lifetime: int = 14 * DAY) -> dict:
    return {
        "schema": "tr.custody-accepted/1",
        "plane": "gcp",
        "issued_at": issued_at,
        "expires_at": issued_at + lifetime,
        "image_digests": sorted(digests),
    }


def expected_bytes(digests: list[str], issued_at: int) -> bytes:
    """The document as the design gives it, written out by hand."""
    lines = ",\n".join(f'    "{digest}"' for digest in sorted(digests))
    return (
        "{\n"
        '  "schema": "tr.custody-accepted/1",\n'
        '  "plane": "gcp",\n'
        f'  "issued_at": {issued_at},\n'
        f'  "expires_at": {issued_at + 14 * DAY},\n'
        '  "image_digests": [\n'
        f"{lines}\n"
        "  ]\n"
        "}\n"
    ).encode()


def a_bundle(integrated_time: object = str(NOW + 30), **changes: object) -> bytes:
    bundle: dict = {
        "mediaType": MEDIA_TYPE,
        "verificationMaterial": {
            "certificate": {"rawBytes": "AA=="},
            "tlogEntries": [{"logIndex": "1", "integratedTime": integrated_time}],
        },
        "messageSignature": {"messageDigest": {"algorithm": "SHA2_256", "digest": "AA=="}, "signature": "AA=="},
    }
    bundle.update(changes)
    return json.dumps(bundle).encode()


class Scratch(unittest.TestCase):
    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.dir = Path(self._directory.name)
        self.out = self.dir / "out" / "custody-accepted.json"

    def write(self, name: str, payload: object) -> Path:
        path = self.dir / name
        path.write_bytes(payload if isinstance(payload, bytes) else json.dumps(payload, indent=2).encode() + b"\n")
        return path

    def cli(self, *args: object) -> tuple[int, str]:
        """The command line, in this process: (exit status, stderr)."""
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
            try:
                status = custody.main([str(arg) for arg in args])
            except SystemExit as exc:
                status = int(exc.code or 0)
        return status, stderr.getvalue()

    def assert_refused(self, *args: object, status: int = 1, reason: str = "") -> None:
        got, stderr = self.cli(*args)
        self.assertEqual(got, status, stderr)
        self.assertIn(reason, stderr)
        self.assertFalse(self.out.exists(), "a refusal left a list behind")
        if self.out.parent.exists():
            self.assertEqual(list(self.out.parent.iterdir()), [], "a refusal left a file behind")


class WritingCommands(Scratch):
    def test_the_first_list_names_the_incoming_digest_alone(self) -> None:
        self.assertEqual(self.cli("transitional", "--incoming", DIGEST_B, "--first", "--out", self.out, "--now", EARLIER)[0], 0)
        self.assertEqual(self.out.read_bytes(), expected_bytes([DIGEST_B], EARLIER))

    def test_a_transitional_list_is_the_incoming_digest_and_the_previous_list(self) -> None:
        prior = self.write("prior.json", expected_bytes([DIGEST_B], EARLIER))
        self.assertEqual(self.cli("transitional", "--incoming", DIGEST_A, "--prior", prior, "--out", self.out, "--now", NOW)[0], 0)
        self.assertEqual(self.out.read_bytes(), expected_bytes([DIGEST_A, DIGEST_B], NOW))
        # The same bytes as the fixture other repositories parse.
        self.assertEqual(self.out.read_bytes(), FIXTURE.read_bytes())

    def test_a_transitional_list_for_a_digest_already_listed_adds_nothing(self) -> None:
        prior = self.write("prior.json", a_list([DIGEST_A, DIGEST_B]))
        self.assertEqual(self.cli("transitional", "--incoming", DIGEST_A, "--prior", prior, "--out", self.out, "--now", NOW)[0], 0)
        self.assertEqual(self.out.read_bytes(), expected_bytes([DIGEST_A, DIGEST_B], NOW))

    def test_a_final_list_names_the_incoming_digest_alone(self) -> None:
        self.assertEqual(self.cli("final", "--incoming", DIGEST_A, "--prior", FIXTURE, "--out", self.out, "--now", NOW + 60)[0], 0)
        self.assertEqual(self.out.read_bytes(), expected_bytes([DIGEST_A], NOW + 60))

    def test_a_reissue_keeps_the_digests_and_takes_the_new_time(self) -> None:
        self.assertEqual(self.cli("reissue", "--prior", FIXTURE, "--out", self.out, "--now", NOW + DAY)[0], 0)
        self.assertEqual(self.out.read_bytes(), expected_bytes([DIGEST_A, DIGEST_B], NOW + DAY))

    def test_a_prune_keeps_exactly_the_named_digests(self) -> None:
        prior = self.write("prior.json", a_list([DIGEST_A, DIGEST_B, DIGEST_C]))
        self.assertEqual(
            self.cli("prune", "--prior", prior, "--keep", DIGEST_C, "--keep", DIGEST_A, "--out", self.out, "--now", NOW)[0], 0)
        self.assertEqual(self.out.read_bytes(), expected_bytes([DIGEST_A, DIGEST_C], NOW))

    def test_every_written_list_is_valid_for_exactly_fourteen_days_and_validates(self) -> None:
        prior = self.write("prior.json", a_list([DIGEST_A, DIGEST_B]))
        for index, command in enumerate((
            ["transitional", "--incoming", DIGEST_C, "--first"],
            ["transitional", "--incoming", DIGEST_C, "--prior", prior],
            ["final", "--incoming", DIGEST_A, "--prior", prior],
            ["reissue", "--prior", prior],
            ["prune", "--prior", prior, "--keep", DIGEST_B],
        )):
            with self.subTest(command=command):
                out = self.dir / f"written-{index}.json"
                self.assertEqual(self.cli(*command, "--out", out, "--now", NOW + index)[0], 0)
                written = json.loads(out.read_bytes())
                self.assertEqual(list(written), ["schema", "plane", "issued_at", "expires_at", "image_digests"])
                self.assertEqual(written["issued_at"], NOW + index)
                self.assertEqual(written["expires_at"] - written["issued_at"], 14 * DAY)
                self.assertEqual(self.cli("validate", out)[0], 0)
                self.assertEqual(out.read_bytes(), (json.dumps(written, indent=2) + "\n").encode())

    def test_a_previous_list_that_has_expired_is_still_built_on(self) -> None:
        # The choice the tool's header explains: a release must be able to
        # follow a lapse, and a re-issue after one adds no digest.
        prior = self.write("prior.json", a_list([DIGEST_A, DIGEST_B]))
        long_after = EARLIER + 400 * DAY
        for index, command in enumerate((
            ["transitional", "--incoming", DIGEST_C, "--prior", prior],
            ["final", "--incoming", DIGEST_A, "--prior", prior],
            ["reissue", "--prior", prior],
            ["prune", "--prior", prior, "--keep", DIGEST_B],
        )):
            with self.subTest(command=command[0]):
                out = self.dir / f"after-a-lapse-{index}.json"
                self.assertEqual(self.cli(*command, "--out", out, "--now", long_after)[0], 0)
                self.assertEqual(json.loads(out.read_bytes())["issued_at"], long_after)

    def test_the_command_line_runs_as_a_program(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "transitional", "--incoming", DIGEST_A, "--prior", str(FIXTURE),
             "--out", str(self.out), "--now", str(NOW + 1)],
            capture_output=True, text=True, env={"PATH": os.environ["PATH"]},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.out.read_bytes(), expected_bytes([DIGEST_A, DIGEST_B], NOW + 1))
        refused = subprocess.run(
            [sys.executable, str(SCRIPT), "final", "--incoming", DIGEST_C, "--prior", str(FIXTURE),
             "--out", str(self.dir / "refused.json"), "--now", str(NOW + 1)],
            capture_output=True, text=True, env={"PATH": os.environ["PATH"]},
        )
        self.assertEqual(refused.returncode, 1)
        self.assertIn("write-custody-list: refused:", refused.stderr)
        self.assertFalse((self.dir / "refused.json").exists())

    def test_a_refused_write_leaves_the_list_that_was_there(self) -> None:
        self.out.parent.mkdir()
        self.out.write_bytes(FIXTURE.read_bytes())
        status, _ = self.cli("final", "--incoming", DIGEST_C, "--prior", FIXTURE, "--out", self.out, "--now", NOW + 1)
        self.assertEqual(status, 1)
        self.assertEqual(self.out.read_bytes(), FIXTURE.read_bytes())
        self.assertEqual([path.name for path in self.out.parent.iterdir()], [self.out.name])

    def test_a_write_that_fails_part_way_leaves_nothing(self) -> None:
        real_replace = os.replace
        try:
            os.replace = lambda *_: (_ for _ in ()).throw(OSError("no rename today"))  # type: ignore[assignment]
            with self.assertRaises(OSError):
                custody.write_list(self.out, a_list([DIGEST_A]))
        finally:
            os.replace = real_replace  # type: ignore[assignment]
        self.assertEqual(list(self.out.parent.iterdir()), [])


class Refusals(Scratch):
    """Each case breaks one rule and nothing else."""

    def test_transitional_takes_exactly_one_of_prior_and_first(self) -> None:
        self.assert_refused("transitional", "--incoming", DIGEST_A, "--prior", FIXTURE, "--first",
                            "--out", self.out, "--now", NOW + 1, status=2, reason="not allowed with")
        self.assert_refused("transitional", "--incoming", DIGEST_A, "--out", self.out, "--now", NOW + 1,
                            status=2, reason="one of the arguments --prior --first is required")

    def test_the_runner_refuses_a_transitional_request_with_neither_or_both(self) -> None:
        # The parser already refuses these; the runner does not rely on it.
        for prior, first in ((None, None), (FIXTURE, True)):
            with self.subTest(prior=prior, first=first), \
                    self.assertRaisesRegex(ValueError, "exactly one of --prior and --first"):
                custody.run(argparse.Namespace(command="transitional", incoming=DIGEST_C, prior=prior, first=first,
                                               out=self.out, now=NOW + 1))
        self.assertFalse(self.out.exists())

    def test_final_needs_the_incoming_digest_in_the_previous_list(self) -> None:
        self.assert_refused("final", "--incoming", DIGEST_C, "--prior", FIXTURE, "--out", self.out, "--now", NOW + 1,
                            reason="the transitional list of this release was not published")

    def test_only_transitional_can_start_without_a_previous_list(self) -> None:
        for command in (["final", "--incoming", DIGEST_A], ["reissue"], ["prune", "--keep", DIGEST_A]):
            with self.subTest(command=command[0]):
                self.assert_refused(*command, "--out", self.out, "--now", NOW + 1, status=2,
                                    reason="the following arguments are required: --prior")
                self.assert_refused(*command, "--prior", FIXTURE, "--first", "--out", self.out, "--now", NOW + 1,
                                    status=2, reason="unrecognized arguments: --first")
        for command in ("final", "reissue", "prune"):
            with self.subTest(function=command), self.assertRaisesRegex(ValueError, "needs the previous custody list"):
                custody.build_list(
                    command, now=NOW,
                    incoming=DIGEST_A if command == "final" else None,
                    keep=[DIGEST_A] if command == "prune" else None,
                )

    def test_the_issue_time_must_be_later_than_the_previous_lists(self) -> None:
        for command in (
            ["transitional", "--incoming", DIGEST_C, "--prior", FIXTURE],
            ["final", "--incoming", DIGEST_A, "--prior", FIXTURE],
            ["reissue", "--prior", FIXTURE],
            ["prune", "--prior", FIXTURE, "--keep", DIGEST_A],
        ):
            for now in (NOW, NOW - 1, 1):
                with self.subTest(command=command[0], now=now):
                    self.assert_refused(*command, "--out", self.out, "--now", now,
                                        reason="is not later than the previous custody list's")
            with self.subTest(command=command[0], now="one second later"):
                self.assertEqual(self.cli(*command, "--out", self.dir / "later.json", "--now", NOW + 1)[0], 0)

    def test_a_list_never_holds_more_than_sixty_four_digests(self) -> None:
        full = ["sha256:" + f"{index:064x}" for index in range(64)]
        prior = self.write("full.json", a_list(full))
        self.assert_refused("transitional", "--incoming", DIGEST_C, "--prior", prior, "--out", self.out, "--now", NOW,
                            reason="would hold 65 digests, more than 64; prune abandoned candidates first")
        # A digest the full list already names still fits, as does a re-issue.
        self.assertEqual(self.cli("transitional", "--incoming", full[7], "--prior", prior,
                                  "--out", self.dir / "same.json", "--now", NOW)[0], 0)
        self.assertEqual(self.cli("reissue", "--prior", prior, "--out", self.dir / "again.json", "--now", NOW)[0], 0)
        self.assertEqual(len(json.loads((self.dir / "again.json").read_bytes())["image_digests"]), 64)
        # The longest list the tool writes is well inside the 16 KiB a gateway reads.
        self.assertLess((self.dir / "again.json").stat().st_size, 6 * 1024)

    def test_prune_only_removes(self) -> None:
        self.assert_refused("prune", "--prior", FIXTURE, "--keep", DIGEST_A, "--keep", DIGEST_C,
                            "--out", self.out, "--now", NOW + 1, reason="prune only removes")
        self.assert_refused("prune", "--prior", FIXTURE, "--keep", DIGEST_A, "--keep", DIGEST_A,
                            "--out", self.out, "--now", NOW + 1, reason="more than once")
        self.assert_refused("prune", "--prior", FIXTURE, "--out", self.out, "--now", NOW + 1,
                            status=2, reason="--keep")
        with self.assertRaisesRegex(ValueError, "at least one"):
            custody.build_list("prune", now=NOW + 1, prior=json.loads(FIXTURE.read_bytes()), keep=[])

    def test_an_incoming_digest_is_one_whole_lowercase_sha256(self) -> None:
        for value in (
            "sha256:" + "A" * 64, "sha256:" + "a" * 63, "sha256:" + "a" * 65, "sha512:" + "a" * 64,
            "a" * 64, f" {DIGEST_A}", f"{DIGEST_A} ", f"{DIGEST_A}\n", f"{DIGEST_A},{DIGEST_B}",
            f"{DIGEST_A}\n{DIGEST_B}", f"registry.example/image@{DIGEST_A}", "",
        ):
            with self.subTest(value=value):
                self.assert_refused("transitional", "--incoming", value, "--first", "--out", self.out, "--now", NOW,
                                    status=2, reason="not an OCI image digest")
                with self.assertRaisesRegex(ValueError, "invalid OCI image digest"):
                    custody.build_list("transitional", now=NOW, incoming=value)

    def test_an_option_given_twice_is_refused_not_replaced(self) -> None:
        base = ["transitional", "--incoming", DIGEST_A, "--prior", FIXTURE, "--out", self.out, "--now", NOW + 1]
        for extra in (["--incoming", DIGEST_B], ["--prior", FIXTURE], ["--out", self.dir / "other.json"],
                      ["--now", NOW + 2]):
            with self.subTest(option=extra[0]):
                self.assert_refused(*base, *extra, status=2, reason=f"{extra[0]} may be given once")
                self.assertFalse((self.dir / "other.json").exists())
        self.assert_refused("transitional", "--incoming", DIGEST_A, "--first", "--first", "--out", self.out,
                            "--now", NOW, status=2, reason="--first may be given once")

    def test_an_option_is_never_guessed_from_a_prefix(self) -> None:
        self.assert_refused("transitional", "--inc", DIGEST_A, "--first", "--out", self.out, "--now", NOW,
                            status=2, reason="--incoming")
        self.assert_refused("reissue", "--pri", FIXTURE, "--out", self.out, "--now", NOW + 1, status=2, reason="--prior")

    def test_the_time_is_plain_unix_seconds(self) -> None:
        for value in ("+1788471001", "-1", "1788471001.0", " 1788471001", "1_788_471_001", "0x6a9b", "", "now",
                      "١٧٨٨", "1" * 17):
            with self.subTest(value=value):
                self.assert_refused("reissue", "--prior", FIXTURE, "--out", self.out, f"--now={value}",
                                    status=2, reason="not whole Unix seconds")
        self.assert_refused("transitional", "--incoming", DIGEST_A, "--first", "--out", self.out, "--now", 0,
                            reason="--now must be whole Unix seconds")
        for value in (True, 1.5, "1788471000", None, 2**53):
            with self.subTest(function_value=value), self.assertRaisesRegex(ValueError, "--now"):
                custody.build_list("transitional", now=value, incoming=DIGEST_A)

    def test_an_invalid_previous_list_is_never_built_on(self) -> None:
        cases = {
            "an unknown key": {**a_list([DIGEST_A]), "kind": "final"},
            "a Stage D policy": json.loads(STAGE_D_FIXTURE.read_bytes()),
            "another plane": {**a_list([DIGEST_A]), "plane": "aws"},
            "no digests": {**a_list([DIGEST_A]), "image_digests": []},
        }
        for name, payload in cases.items():
            prior = self.write("invalid.json", payload)
            for command in (
                ["transitional", "--incoming", DIGEST_A, "--prior", prior],
                ["final", "--incoming", DIGEST_A, "--prior", prior],
                ["reissue", "--prior", prior],
                ["prune", "--prior", prior, "--keep", DIGEST_A],
            ):
                with self.subTest(prior=name, command=command[0]):
                    self.assert_refused(*command, "--out", self.out, "--now", NOW + 1)
        self.assert_refused("reissue", "--prior", self.dir / "absent.json", "--out", self.out, "--now", NOW,
                            reason="is not a regular file")
        self.assert_refused("reissue", "--prior", self.dir, "--out", self.out, "--now", NOW,
                            reason="is not a regular file")


class Validation(Scratch):
    def assert_invalid(self, payload: object, reason: str) -> None:
        with self.assertRaisesRegex(ValueError, reason):
            custody.validate_list(payload)

    def test_the_fixture_and_the_boundaries_are_valid(self) -> None:
        custody.validate_list(json.loads(FIXTURE.read_bytes()))
        custody.validate_list(a_list([DIGEST_A], lifetime=1))
        custody.validate_list(a_list([DIGEST_A], lifetime=15 * DAY))
        custody.validate_list(a_list(["sha256:" + f"{index:064x}" for index in range(64)]))
        custody.validate_list(a_list([DIGEST_A], issued_at=0))
        self.assertEqual(self.cli("validate", FIXTURE)[0], 0)

    def test_exactly_the_five_keys(self) -> None:
        self.assert_invalid({**a_list([DIGEST_A]), "sequence": 7}, "unknown custody list keys")
        for key in ("schema", "plane", "issued_at", "expires_at", "image_digests"):
            with self.subTest(missing=key):
                payload = a_list([DIGEST_A])
                del payload[key]
                self.assert_invalid(payload, "missing custody list keys")
        for payload in ([a_list([DIGEST_A])], "a list", None, 7):
            with self.subTest(payload=type(payload).__name__):
                self.assert_invalid(payload, "must be a JSON object")

    def test_the_schema_and_the_plane_are_fixed(self) -> None:
        for key, value in (("schema", "tr.custody-accepted/2"), ("schema", "tr.stage-d-accepted/1"),
                           ("schema", None), ("plane", "aws"), ("plane", "GCP"), ("plane", ["gcp"])):
            with self.subTest(key=key, value=value):
                self.assert_invalid({**a_list([DIGEST_A]), key: value}, "schema or plane is invalid")

    def test_times_are_integers_and_nothing_like_one(self) -> None:
        for key in ("issued_at", "expires_at"):
            for value in (True, False, float(EARLIER), str(EARLIER), None, [EARLIER], -1, 2**53 + 1):
                with self.subTest(key=key, value=value):
                    self.assert_invalid({**a_list([DIGEST_A]), key: value}, f"{key} must be integer Unix seconds")
        # A bool where an int is expected, with the arithmetic still working out.
        self.assert_invalid({**a_list([DIGEST_A]), "issued_at": True, "expires_at": 2}, "issued_at must be integer")
        self.assert_invalid({**a_list([DIGEST_A]), "issued_at": 0, "expires_at": True}, "expires_at must be integer")

    def test_a_list_is_valid_for_one_second_up_to_fifteen_days(self) -> None:
        for lifetime in (0, -1, -14 * DAY, 15 * DAY + 1, 400 * DAY):
            with self.subTest(lifetime=lifetime):
                self.assert_invalid(a_list([DIGEST_A], lifetime=lifetime), "valid for 1 second up to 15 days")

    def test_digests_are_a_sorted_array_without_repeats_of_one_to_sixty_four(self) -> None:
        for value, reason in (
            ([], "non-empty array"),
            ((DIGEST_A,), "non-empty array"),
            ({DIGEST_A: True}, "non-empty array"),
            (DIGEST_A, "non-empty array"),
            (None, "non-empty array"),
            (["sha256:" + f"{index:064x}" for index in range(65)], "more than 64"),
            ([DIGEST_A, DIGEST_A], "sorted and unique"),
            ([DIGEST_B, DIGEST_A], "sorted and unique"),
            ([DIGEST_A, "sha256:" + "B" * 64], "invalid OCI image digest"),
            ([DIGEST_A, 7], "invalid OCI image digest"),
            ([DIGEST_A + "\n"], "invalid OCI image digest"),
            ([[DIGEST_A]], "invalid OCI image digest"),
        ):
            with self.subTest(value=str(value)[:40]):
                self.assert_invalid({**a_list([DIGEST_A]), "image_digests": value}, reason)

    def test_a_file_is_one_strict_json_document_of_bounded_size(self) -> None:
        good = FIXTURE.read_text()
        cases = {
            "a repeated key": (good.replace('"plane": "gcp",', '"plane": "aws",\n  "plane": "gcp",'), "repeats a JSON key"),
            "something after the document": (good + "{}\n", "is not one JSON value"),
            "a second document": (good + good, "is not one JSON value"),
            "NaN for a time": (good.replace("1788471000", "NaN"), "non-finite number"),
            "Infinity for a time": (good.replace("1789680600", "Infinity"), "non-finite number"),
            "a float time": (good.replace("1788471000", "1788471000.0"), "issued_at must be integer"),
            "an exponent time": (good.replace("1788471000", "1788471e3"), "issued_at must be integer"),
            "a string time": (good.replace("1788471000", '"1788471000"'), "issued_at must be integer"),
            "a boolean time": (good.replace("1788471000", "true"), "issued_at must be integer"),
            "a byte order mark": ("﻿" + good, "is not one JSON value"),
            "nothing": ("", "is not one JSON value"),
            "an array": ("[" + good + "]", "must be a JSON object"),
        }
        for name, (text, reason) in cases.items():
            with self.subTest(case=name):
                path = self.write("candidate.json", text.encode())
                with self.assertRaisesRegex(ValueError, reason):
                    custody.read_list(path)
                self.assertEqual(self.cli("validate", path)[0], 1)
        with self.assertRaisesRegex(ValueError, "is not UTF-8"):
            custody.read_list(self.write("latin.json", good.encode().replace(b"gcp", b"gc\xff")))
        # 16 KiB, the most a gateway reads: one byte more is refused.
        padded = self.write("padded.json", good.encode() + b" " * (16 * 1024 - len(good.encode()) + 1))
        self.assertEqual(padded.stat().st_size, 16385)
        with self.assertRaisesRegex(ValueError, "is larger than 16384 bytes"):
            custody.read_list(padded)
        self.assertEqual(self.cli("validate", padded)[0], 1)
        # Exactly at the limit is read.
        at_limit = self.write("limit.json", good.encode() + b" " * (16 * 1024 - len(good.encode())))
        custody.read_list(at_limit)
        self.assertEqual(self.cli("validate", at_limit)[0], 0)
        # The deepest nesting that fits in the size limit is refused however
        # far the parser of the day follows it.
        for deep in (b"[" * 16384, b"[" * 8192 + b"]" * 8192):
            with self.assertRaisesRegex(ValueError, "nested too deeply|is not one JSON value|must be a JSON object"):
                custody.read_list(self.write("deep.json", deep))


class NoOtherInput(Scratch):
    """Requirement: a digest that is neither the incoming digest nor in the
    previous custody list cannot appear in a list, whatever the arguments."""

    def test_no_argument_combination_admits_a_stray_digest(self) -> None:
        prior = self.write("prior.json", a_list([DIGEST_B]))
        stage_d = json.loads(STAGE_D_FIXTURE.read_bytes())
        stage_d["image_digests"] = sorted([*stage_d["image_digests"], STRAY])
        stage_d_policy = self.write("stage-d-accepted.json", stage_d)
        with_extra_key = self.write("extra.json", {**a_list([DIGEST_B]), "running_digests": [STRAY]})
        running = self.dir / "running-digests.txt"
        running.write_text(STRAY + "\n")
        out = self.dir / "combination.json"
        pieces = {
            # What the tool takes.
            "incoming A": ["--incoming", DIGEST_A], "incoming B": ["--incoming", DIGEST_B],
            "prior": ["--prior", prior], "first": ["--first"], "keep B": ["--keep", DIGEST_B],
            # Every way a caller might try to hand it one more digest.
            "incoming STRAY": ["--incoming", STRAY], "incoming=STRAY": [f"--incoming={STRAY}"],
            "incoming A,STRAY": ["--incoming", f"{DIGEST_A},{STRAY}"], "keep STRAY": ["--keep", STRAY],
            "prior: a Stage D policy": ["--prior", stage_d_policy],
            "prior: one more key": ["--prior", with_extra_key],
            "running digest": ["--running-digest", STRAY], "running digest file": ["--running-digest-file", running],
            "accepted policy": ["--accepted-policy", stage_d_policy], "a bare digest": [STRAY],
        }
        # The only selections that write a list, and what each may hold: the
        # one incoming digest given, and the previous list's digest B.
        writes = {
            ("transitional", "incoming A", "prior"): {DIGEST_A, DIGEST_B},
            ("transitional", "first", "incoming A"): {DIGEST_A},
            ("transitional", "incoming B", "prior"): {DIGEST_B},
            ("transitional", "first", "incoming B"): {DIGEST_B},
            ("transitional", "incoming STRAY", "prior"): {STRAY, DIGEST_B},
            ("transitional", "first", "incoming STRAY"): {STRAY},
            ("transitional", "incoming=STRAY", "prior"): {STRAY, DIGEST_B},
            ("transitional", "first", "incoming=STRAY"): {STRAY},
            ("final", "incoming B", "prior"): {DIGEST_B},
            ("reissue", "prior"): {DIGEST_B},
            ("prune", "keep B", "prior"): {DIGEST_B},
        }
        # The surroundings name the stray digest too; none of them is read.
        carried = {name: STRAY for name in ("DIGEST", "IMAGE_DIGEST", "RUNNING_DIGESTS", "CUSTODY_PRUNE_KEEP",
                                            "INCOMING", "KEEP", "PRIOR")}
        real_stdin, real_cwd, real_env = sys.stdin, os.getcwd(), dict(os.environ)
        wrote, refused = {}, 0
        try:
            os.environ.update(carried)
            os.chdir(self.dir)
            for command in ("transitional", "final", "reissue", "prune"):
                for size in range(0, 5):
                    for chosen in itertools.combinations(pieces, size):
                        # Each selection in the order written and in reverse:
                        # which of two values came first must not matter.
                        for order in (chosen, chosen[::-1]) if size > 1 else (chosen,):
                            arguments = [str(part) for name in order for part in pieces[name]]
                            out.unlink(missing_ok=True)
                            sys.stdin = io.StringIO(STRAY + "\n")
                            status, _ = self.cli(command, *arguments, "--out", out, "--now", NOW)
                            if status != 0:
                                refused += 1
                                self.assertFalse(out.exists(), arguments)
                                continue
                            wrote[(command, *sorted(chosen))] = set(json.loads(out.read_bytes())["image_digests"])
        finally:
            sys.stdin = real_stdin
            os.chdir(real_cwd)
            os.environ.clear()
            os.environ.update(real_env)
        self.assertEqual(wrote, writes)
        # The stray digest is in a list only where it was THE incoming digest.
        for selection, digests in wrote.items():
            self.assertEqual(STRAY in digests, any("incoming" in name and "STRAY" in name for name in selection))
        self.assertGreater(refused, 10000)

    def test_a_previous_list_is_one_file_and_a_stray_one_is_refused_whole(self) -> None:
        stage_d = json.loads(STAGE_D_FIXTURE.read_bytes())
        for name, payload in (
            ("a Stage D policy", stage_d),
            ("a custody list with one more key", {**a_list([DIGEST_B]), "running_digests": [STRAY]}),
            ("a custody list inside an object", {"custody": a_list([STRAY])}),
            ("two custody lists", [a_list([DIGEST_B]), a_list([STRAY])]),
        ):
            with self.subTest(prior=name):
                prior = self.write("stray.json", payload)
                self.assert_refused("transitional", "--incoming", DIGEST_A, "--prior", prior, "--out", self.out,
                                    "--now", NOW)

    def test_the_builder_has_two_sources_of_digests(self) -> None:
        self.assertEqual(list(inspect.signature(custody.build_list).parameters),
                         ["command", "now", "incoming", "prior", "keep"])
        # keep can only choose among the previous list's digests.
        with self.assertRaisesRegex(ValueError, "prune only removes"):
            custody.build_list("prune", now=NOW, prior=a_list([DIGEST_B]), keep=[DIGEST_B, STRAY])
        # An argument that belongs to another command is refused, not ignored.
        with self.assertRaisesRegex(ValueError, "takes an incoming digest exactly when"):
            custody.build_list("reissue", now=NOW, prior=a_list([DIGEST_B]), incoming=STRAY)
        with self.assertRaisesRegex(ValueError, "only prune takes digests to keep"):
            custody.build_list("transitional", now=NOW, incoming=DIGEST_A, keep=[STRAY])
        with self.assertRaisesRegex(ValueError, "invalid custody list command"):
            custody.build_list("bootstrap", now=NOW, incoming=STRAY)

    def test_the_tool_reads_no_environment_no_network_and_runs_nothing(self) -> None:
        source = SCRIPT.read_text()
        tree = ast.parse(source)
        imported = sorted(
            {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
            | {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        )
        self.assertEqual(imported, ["__future__", "argparse", "base64", "binascii", "datetime", "hashlib",
                                    "json", "os", "pathlib", "re", "sys", "tempfile", "typing"])
        # Of os, only what writing one file takes. Of sys, only exit, stderr and stdin (for decode-b64).
        used = sorted({
            f"{node.value.id}.{node.attr}" for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ("os", "sys")
        })
        self.assertEqual(used, ["os.chmod", "os.fdopen", "os.fsync", "os.replace", "os.unlink",
                                "sys.exit", "sys.stderr", "sys.stdin"])
        # Outside its header, the tool names nothing a deploy observes.
        code = "\n".join(line for line in source.split('"""', 2)[2].splitlines()
                         if not line.lstrip().startswith("#"))
        for word in ("running", "stage-d", "stage_d", "template", "metadata", "gcloud"):
            with self.subTest(word=word):
                self.assertNotIn(word, code.lower())

    def test_random_inputs_give_exactly_the_documented_set(self) -> None:
        rng = random.Random(20261208)
        pool = ["sha256:" + f"{rng.getrandbits(256):064x}" for _ in range(90)]
        for _ in range(400):
            previous = rng.sample(pool, rng.randint(1, 64))
            prior = a_list(previous, issued_at=rng.randint(0, NOW - 1))
            incoming = rng.choice(pool)
            union = set(previous) | {incoming}
            if len(union) <= 64:
                self.assertEqual(
                    custody.build_list("transitional", now=NOW, incoming=incoming, prior=prior)["image_digests"],
                    sorted(union))
            else:
                with self.assertRaisesRegex(ValueError, "more than 64"):
                    custody.build_list("transitional", now=NOW, incoming=incoming, prior=prior)
            self.assertEqual(custody.build_list("transitional", now=NOW, incoming=incoming)["image_digests"], [incoming])
            if incoming in previous:
                self.assertEqual(
                    custody.build_list("final", now=NOW, incoming=incoming, prior=prior)["image_digests"], [incoming])
            else:
                with self.assertRaisesRegex(ValueError, "was not published"):
                    custody.build_list("final", now=NOW, incoming=incoming, prior=prior)
            self.assertEqual(custody.build_list("reissue", now=NOW, prior=prior)["image_digests"], sorted(previous))
            kept = rng.sample(previous, rng.randint(1, len(previous)))
            self.assertEqual(custody.build_list("prune", now=NOW, prior=prior, keep=kept)["image_digests"], sorted(kept))


class IssueTimes(Scratch):
    def test_issue_times_only_rise_along_a_chain_of_lists(self) -> None:
        current = self.dir / "current.json"
        self.assertEqual(self.cli("transitional", "--incoming", DIGEST_B, "--first", "--out", current, "--now", 1000)[0], 0)
        steps = (
            (["transitional", "--incoming", DIGEST_A, "--prior", current], 1001, 0),
            (["final", "--incoming", DIGEST_A, "--prior", current], 1001, 1),   # the same second: refused
            (["final", "--incoming", DIGEST_A, "--prior", current], 1002, 0),
            (["reissue", "--prior", current], 1000, 1),                          # an earlier clock: refused
            (["reissue", "--prior", current], 90000, 0),
            (["transitional", "--incoming", DIGEST_C, "--prior", current], 90000, 1),
            (["transitional", "--incoming", DIGEST_C, "--prior", current], 90001, 0),
            (["prune", "--prior", current, "--keep", DIGEST_C], 90001, 1),
            (["prune", "--prior", current, "--keep", DIGEST_C], 90002, 0),
        )
        issued = [1000]
        for command, now, expected in steps:
            with self.subTest(command=command[0], now=now):
                before = current.read_bytes()
                status, _ = self.cli(*command, "--out", current, "--now", now)
                self.assertEqual(status, expected)
                if expected:
                    self.assertEqual(current.read_bytes(), before)
                else:
                    # The time written is the time given, never another.
                    self.assertEqual(json.loads(current.read_bytes())["issued_at"], now)
                    issued.append(now)
        self.assertEqual(issued, sorted(set(issued)))
        self.assertEqual(json.loads(current.read_bytes())["image_digests"], [DIGEST_C])


class LogTime(Scratch):
    def test_a_list_issued_before_or_just_after_its_log_time_passes(self) -> None:
        payload = a_list([DIGEST_A], issued_at=NOW)
        for logged in (NOW + 30, NOW, NOW - 300):
            with self.subTest(logged=logged):
                self.assertEqual(custody.check_log_time(payload, a_bundle(str(logged))), logged)
        self.assertEqual(custody.check_log_time(payload, a_bundle(NOW)), NOW)

    def test_a_list_issued_more_than_300_seconds_after_its_log_time_is_refused(self) -> None:
        payload = a_list([DIGEST_A], issued_at=NOW)
        for logged in (NOW - 301, NOW - 3600, 1):
            with self.subTest(logged=logged), self.assertRaisesRegex(ValueError, "the clock that issued it is wrong"):
                custody.check_log_time(payload, a_bundle(str(logged)))
        document = self.write("list.json", expected_bytes([DIGEST_A], NOW))
        late = self.write("late.bundle", a_bundle(str(NOW - 301)))
        self.assertEqual(self.cli("check-log-time", "--bundle", late, document)[0], 1)
        fine = self.write("fine.bundle", a_bundle(str(NOW - 300)))
        self.assertEqual(self.cli("check-log-time", "--bundle", fine, document)[0], 0)

    def test_only_a_new_format_message_signature_bundle_with_one_log_entry_is_read(self) -> None:
        payload = a_list([DIGEST_A], issued_at=NOW)
        entry = {"integratedTime": str(NOW)}
        cases = {
            "a legacy bundle": json.dumps({"base64Signature": "AA==", "cert": "AA==", "rekorBundle": {
                "Payload": {"integratedTime": NOW}}}).encode(),
            "another media type": a_bundle(mediaType="application/vnd.dev.sigstore.bundle+json;version=0.1"),
            "an envelope, not a message signature": a_bundle(messageSignature=None, dsseEnvelope={"payload": "AA=="}),
            "no log entry": a_bundle(verificationMaterial={"tlogEntries": []}),
            "two log entries": a_bundle(verificationMaterial={"tlogEntries": [entry, entry]}),
            "no verification material": a_bundle(verificationMaterial=None),
            "an entry without a time": a_bundle(None),
            "a time that is not a number": a_bundle("soon"),
            "a signed time": a_bundle("+" + str(NOW)),
            "a fractional time": a_bundle(float(NOW)),
            "a boolean time": a_bundle(True),
            "time zero": a_bundle("0"),
            "a repeated key": a_bundle().replace(b'{"mediaType"', b'{"mediaType": "x", "mediaType"', 1),
            "not json": b"not a bundle\n",
            "an array": b"[]",
        }
        for name, bundle in cases.items():
            with self.subTest(bundle=name), self.assertRaises(ValueError):
                custody.check_log_time(payload, bundle)

    def test_a_bundle_is_at_most_64_kib(self) -> None:
        # The most a gateway reads: a list whose bundle is larger is of no use.
        document = self.write("list.json", expected_bytes([DIGEST_A], NOW))
        fine = a_bundle(str(NOW))
        at_limit = self.write("limit.bundle", fine + b" " * (64 * 1024 - len(fine)))
        self.assertEqual(at_limit.stat().st_size, 65536)
        self.assertEqual(self.cli("check-log-time", "--bundle", at_limit, document)[0], 0)
        over = self.write("over.bundle", fine + b" " * (64 * 1024 - len(fine) + 1))
        status, stderr = self.cli("check-log-time", "--bundle", over, document)
        self.assertEqual(status, 1)
        self.assertIn("is larger than 65536 bytes", stderr)
        self.assertEqual(self.cli("check-log-time", "--bundle", self.dir / "absent.bundle", document)[0], 1)

    def test_a_bundle_the_signer_really_wrote_is_read(self) -> None:
        # The Stage D policy's committed bundle: the same signer, format and
        # cosign release that signs the custody list.
        logged = custody.integrated_time(REAL_BUNDLE.read_bytes())
        self.assertGreater(logged, 1700000000)
        self.assertLess(logged, 2**33)


class Freshness(Scratch):
    def test_a_young_short_list_is_fresh(self) -> None:
        self.assertEqual(custody.freshness_problems(a_list([DIGEST_A], issued_at=NOW), NOW + 3 * DAY), [])
        self.assertEqual(custody.freshness_problems(a_list([DIGEST_A], issued_at=NOW), NOW - 300), [])
        sixteen = ["sha256:" + f"{index:064x}" for index in range(16)]
        self.assertEqual(custody.freshness_problems(a_list(sixteen, issued_at=NOW), NOW), [])
        document = self.write("list.json", expected_bytes([DIGEST_A], NOW))
        self.assertEqual(self.cli("check-fresh", document, "--now", NOW + 3 * DAY)[0], 0)

    def test_a_list_older_than_three_days_is_stale(self) -> None:
        problems = custody.freshness_problems(a_list([DIGEST_A], issued_at=NOW), NOW + 3 * DAY + 1)
        self.assertEqual(len(problems), 1)
        self.assertIn("more than three days", problems[0])
        self.assertIn("reissue-custody-list.yml", problems[0])
        document = self.write("list.json", expected_bytes([DIGEST_A], NOW))
        status, stderr = self.cli("check-fresh", document, "--now", NOW + 3 * DAY + 1)
        self.assertEqual(status, 1)
        self.assertIn("more than three days", stderr)

    def test_a_list_of_more_than_sixteen_digests_points_at_the_prune_workflow(self) -> None:
        seventeen = ["sha256:" + f"{index:064x}" for index in range(17)]
        problems = custody.freshness_problems(a_list(seventeen, issued_at=NOW), NOW)
        self.assertEqual(len(problems), 1)
        self.assertIn("names 17 digests, more than 16", problems[0])
        self.assertIn("prune-custody-list.yml", problems[0])

    def test_a_list_that_claims_a_time_ahead_of_the_clock_is_reported(self) -> None:
        problems = custody.freshness_problems(a_list([DIGEST_A], issued_at=NOW), NOW - 301)
        self.assertEqual(len(problems), 1)
        self.assertIn("ahead of the clock", problems[0])

    def test_a_list_that_has_expired_is_reported_however_young(self) -> None:
        # Not a list this tool writes: one given a life of an hour.
        short = a_list([DIGEST_A], issued_at=NOW, lifetime=3600)
        self.assertEqual(custody.freshness_problems(short, NOW + 3599), [])
        for now in (NOW + 3600, NOW + 7200):
            with self.subTest(now=now):
                problems = custody.freshness_problems(short, now)
                self.assertEqual(len(problems), 1)
                self.assertIn(f"expired {now - NOW - 3600} seconds ago", problems[0])
        status, stderr = self.cli("check-fresh", self.write("short.json", short), "--now", NOW + 3600)
        self.assertEqual(status, 1)
        self.assertIn("the newest custody list expired 0 seconds ago", stderr)


class Clock(Scratch):
    def test_a_clock_within_sixty_seconds_of_the_outside_one_passes(self) -> None:
        for outside in (NOW, NOW - 60, NOW + 60):
            with self.subTest(outside=outside):
                self.assertEqual(custody.check_clock(NOW, outside), NOW - outside)

    def test_a_clock_more_than_sixty_seconds_off_is_refused_either_way(self) -> None:
        for outside in (NOW - 61, NOW + 61, NOW + 3600, 1):
            with self.subTest(outside=outside), self.assertRaisesRegex(ValueError, "written only by a right clock"):
                custody.check_clock(NOW, outside)
        for now, outside in ((True, 1), (NOW, None), (float(NOW), NOW), (str(NOW), NOW), (0, 0)):
            with self.subTest(now=now, outside=outside), self.assertRaisesRegex(ValueError, "whole Unix seconds"):
                custody.check_clock(now, outside)

    def test_an_http_date_is_read_in_the_one_form_servers_write(self) -> None:
        self.assertEqual(custody.parse_http_date("Thu, 03 Sep 2026 21:30:00 GMT"), NOW)
        self.assertEqual(custody.parse_http_date(" Thu, 01 Jan 1970 00:00:01 GMT"), 1)
        for value in (
            "Fri, 03 Sep 2026 21:30:00 GMT",        # the wrong weekday
            "Thu, 03 Sep 2026 21:30:00 UTC", "Thu, 03 Sep 2026 21:30:00 +0000", "Thu, 03 Sep 2026 21:30:00",
            "Thursday, 03-Sep-26 21:30:00 GMT", "Thu Sep  3 21:30:00 2026", "2026-09-03T21:30:00Z",
            "Thu, 3 Sep 2026 21:30:00 GMT", "Thu, 31 Sep 2026 21:30:00 GMT", "Thu, 03 Sep 2026 24:30:00 GMT",
            "Thu, 03 Sep 2026 21:30:00 GMT, Thu, 03 Sep 2026 21:30:00 GMT", "1788471000", "",
        ):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "HTTP date"):
                custody.parse_http_date(value)

    def test_the_outside_time_is_the_one_date_header_of_a_response(self) -> None:
        headers = (b"HTTP/2 200 \r\nserver: github.com\r\ndate: Thu, 03 Sep 2026 21:30:00 GMT\r\n"
                   b"x-last-modified-date: none\r\n\r\n")
        self.assertEqual(custody.outside_time(headers), NOW)
        self.assertEqual(custody.outside_time(headers.replace(b"date:", b"Date:")), NOW)
        for name, block in (
            ("no Date header", b"HTTP/2 200 \r\nserver: github.com\r\n\r\n"),
            ("two Date headers", headers + b"date: Thu, 03 Sep 2026 21:30:00 GMT\r\n"),
            ("nothing", b""),
        ):
            with self.subTest(block=name), self.assertRaisesRegex(ValueError, "Date headers, not one"):
                custody.outside_time(block)

    def test_the_command_compares_the_given_time_with_the_headers(self) -> None:
        headers = self.write("headers", b"HTTP/2 403 \r\ndate: Thu, 03 Sep 2026 21:30:00 GMT\r\n\r\n")
        self.assertEqual(self.cli("check-clock", "--now", NOW + 60, "--headers", headers)[0], 0)
        status, stderr = self.cli("check-clock", "--now", NOW + 61, "--headers", headers)
        self.assertEqual(status, 1)
        self.assertIn("61 seconds apart", stderr)
        self.assertEqual(self.cli("check-clock", "--now", NOW, "--headers", self.dir / "absent")[0], 1)
        self.assertEqual(self.cli("check-clock", "--now", NOW, "--headers", self.write("empty", b""))[0], 1)


COMMIT_1 = "1" * 40
RUN_1 = "1234567890"


def a_statement(
    kind: str,
    list_raw: bytes,
    *,
    prior_raw: bytes | None = None,
    incoming: str | None = None,
    source_commit: str = COMMIT_1,
    run_id: str = RUN_1,
    created_at: int = NOW,
) -> dict:
    payload: dict = {
        "schema": "tr.custody-proposal/1",
        "plane": "gcp",
        "kind": kind,
        "prior_sha256": "none" if prior_raw is None else hashlib.sha256(prior_raw).hexdigest(),
        "list_sha256": hashlib.sha256(list_raw).hexdigest(),
        "source_commit": source_commit,
        "run_id": run_id,
        "created_at": created_at,
    }
    if incoming is not None:
        payload["incoming"] = incoming
    return payload


class Statement(Scratch):
    def test_statement_writes_sorted_json_for_every_kind(self) -> None:
        prior_raw = expected_bytes([DIGEST_A, DIGEST_B], EARLIER)
        prior_file = self.write("prior.json", prior_raw)
        cases = (
            ("transitional", DIGEST_C, None, expected_bytes([DIGEST_C], NOW)),
            ("transitional", DIGEST_C, prior_file, expected_bytes([DIGEST_A, DIGEST_B, DIGEST_C], NOW)),
            ("final", DIGEST_A, prior_file, expected_bytes([DIGEST_A], NOW)),
            ("reissue", None, prior_file, expected_bytes([DIGEST_A, DIGEST_B], NOW)),
            ("prune", None, prior_file, expected_bytes([DIGEST_B], NOW)),
        )
        for index, (kind, incoming, prior, list_raw) in enumerate(cases):
            with self.subTest(kind=kind, has_prior=prior is not None):
                list_file = self.write(f"list-{index}.json", list_raw)
                stmt_out = self.dir / f"stmt-{index}.json"
                args: list[object] = [
                    "statement", "--kind", kind, "--list", list_file,
                    "--source-commit", COMMIT_1, "--run-id", RUN_1, "--now", NOW, "--out", stmt_out,
                ]
                if incoming is not None:
                    args += ["--incoming", incoming]
                if prior is not None:
                    args += ["--prior", prior]
                else:
                    args += ["--first"]
                status, stderr = self.cli(*args)
                self.assertEqual(status, 0, stderr)
                raw = stmt_out.read_bytes()
                parsed = json.loads(raw)
                self.assertEqual(raw, (json.dumps(parsed, sort_keys=True, indent=2) + "\n").encode())
                self.assertEqual(list(parsed), sorted(parsed))
                self.assertEqual("incoming" in parsed, kind in ("transitional", "final"))
                self.assertEqual(parsed["prior_sha256"],
                                 "none" if prior is None else hashlib.sha256(prior_raw).hexdigest())
                self.assertEqual(parsed["list_sha256"], hashlib.sha256(list_raw).hexdigest())
                self.assertEqual(self.cli("validate-statement", stmt_out)[0], 0)

    def test_statement_validation_refuses_every_schema_and_type_violation(self) -> None:
        prior_raw = expected_bytes([DIGEST_A], EARLIER)
        list_raw = expected_bytes([DIGEST_A, DIGEST_B], NOW)
        good = a_statement("transitional", list_raw, prior_raw=prior_raw, incoming=DIGEST_B)
        custody.validate_statement(good)
        bad_cases = {
            "not an object": [],
            "unknown key": {**good, "extra": 1},
            "bad kind": {**good, "kind": "bootstrap"},
            "incoming on reissue": {**a_statement("reissue", list_raw, prior_raw=prior_raw), "incoming": DIGEST_A},
            "incoming on prune": {**a_statement("prune", list_raw, prior_raw=prior_raw), "incoming": DIGEST_A},
            "missing incoming on transitional": {k: v for k, v in good.items() if k != "incoming"},
            "missing incoming on final": {k: v for k, v in a_statement("final", list_raw, prior_raw=prior_raw, incoming=DIGEST_A).items() if k != "incoming"},
            "wrong schema": {**good, "schema": "tr.custody-proposal/2"},
            "wrong plane": {**good, "plane": "aws"},
            "bad incoming digest": {**good, "incoming": "sha256:short"},
            "prior none on final": a_statement("final", list_raw, prior_raw=None, incoming=DIGEST_A),
            "prior none on reissue": a_statement("reissue", list_raw, prior_raw=None),
            "prior none on prune": a_statement("prune", list_raw, prior_raw=None),
            "bad prior_sha256": {**good, "prior_sha256": "A" * 64},
            "bad list_sha256": {**good, "list_sha256": "1" * 63},
            "bad source_commit": {**good, "source_commit": "1" * 39},
            "non-digit run_id": {**good, "run_id": "offline"},
            "int run_id": {**good, "run_id": 12345},
            "zero created_at": {**good, "created_at": 0},
            "bool created_at": {**good, "created_at": True},
            "float created_at": {**good, "created_at": float(NOW)},
            "string created_at": {**good, "created_at": str(NOW)},
        }
        for name, payload in bad_cases.items():
            with self.subTest(case=name), self.assertRaises(ValueError):
                custody.validate_statement(payload)
        for key in ("schema", "plane", "prior_sha256", "list_sha256", "source_commit", "run_id", "created_at"):
            with self.subTest(missing=key), self.assertRaises(ValueError):
                custody.validate_statement({k: v for k, v in good.items() if k != key})
        # Duplicate key and > 4 KiB size limit on file read.
        good_bytes = custody.encoded_statement(good)
        dup = self.write("dup-stmt.json", good_bytes.replace(b'"plane": "gcp",', b'"plane": "aws",\n  "plane": "gcp",'))
        self.assertEqual(self.cli("validate-statement", dup)[0], 1)
        at_limit = self.write("stmt-4k.json", good_bytes + b" " * (4096 - len(good_bytes)))
        self.assertEqual(self.cli("validate-statement", at_limit)[0], 0)
        over_limit = self.write("stmt-over.json", good_bytes + b" " * (4096 - len(good_bytes) + 1))
        self.assertEqual(self.cli("validate-statement", over_limit)[0], 1)


class CheckProposal(Scratch):
    def test_every_kind_passes_when_valid_and_refuses_rule_violations(self) -> None:
        prior_raw = expected_bytes([DIGEST_A, DIGEST_B], EARLIER)
        prior_file = self.write("prior.json", prior_raw)
        # Valid first transitional, normal transitional, final, reissue, prune.
        first_raw = expected_bytes([DIGEST_A], NOW)
        custody.check_proposal(
            a_statement("transitional", first_raw, prior_raw=None, incoming=DIGEST_A),
            list_raw=first_raw, prior_raw=None,
        )
        trans_raw = expected_bytes([DIGEST_A, DIGEST_B, DIGEST_C], NOW)
        custody.check_proposal(
            a_statement("transitional", trans_raw, prior_raw=prior_raw, incoming=DIGEST_C),
            list_raw=trans_raw, prior_raw=prior_raw,
        )
        final_raw = expected_bytes([DIGEST_A], NOW)
        custody.check_proposal(
            a_statement("final", final_raw, prior_raw=prior_raw, incoming=DIGEST_A),
            list_raw=final_raw, prior_raw=prior_raw,
        )
        reissue_raw = expected_bytes([DIGEST_A, DIGEST_B], NOW)
        custody.check_proposal(
            a_statement("reissue", reissue_raw, prior_raw=prior_raw),
            list_raw=reissue_raw, prior_raw=prior_raw,
        )
        prune_raw = expected_bytes([DIGEST_B], NOW)
        custody.check_proposal(
            a_statement("prune", prune_raw, prior_raw=prior_raw),
            list_raw=prune_raw, prior_raw=prior_raw,
        )

        # Violations: each breaks one rule.
        bad = (
            ("transitional drops prior", a_statement("transitional", expected_bytes([DIGEST_C], NOW), prior_raw=prior_raw, incoming=DIGEST_C),
             expected_bytes([DIGEST_C], NOW), prior_raw),
            ("transitional adds stray", a_statement("transitional", expected_bytes([DIGEST_A, DIGEST_B, DIGEST_C, STRAY], NOW), prior_raw=prior_raw, incoming=DIGEST_C),
             expected_bytes([DIGEST_A, DIGEST_B, DIGEST_C, STRAY], NOW), prior_raw),
            ("first transitional adds stray", a_statement("transitional", expected_bytes([DIGEST_A, STRAY], NOW), prior_raw=None, incoming=DIGEST_A),
             expected_bytes([DIGEST_A, STRAY], NOW), None),
            ("final keeps extra digest", a_statement("final", expected_bytes([DIGEST_A, DIGEST_B], NOW), prior_raw=prior_raw, incoming=DIGEST_A),
             expected_bytes([DIGEST_A, DIGEST_B], NOW), prior_raw),
            ("final incoming absent from prior", a_statement("final", expected_bytes([DIGEST_C], NOW), prior_raw=prior_raw, incoming=DIGEST_C),
             expected_bytes([DIGEST_C], NOW), prior_raw),
            ("reissue adds digest", a_statement("reissue", expected_bytes([DIGEST_A, DIGEST_B, STRAY], NOW), prior_raw=prior_raw),
             expected_bytes([DIGEST_A, DIGEST_B, STRAY], NOW), prior_raw),
            ("reissue removes digest", a_statement("reissue", expected_bytes([DIGEST_A], NOW), prior_raw=prior_raw),
             expected_bytes([DIGEST_A], NOW), prior_raw),
            ("prune adds unlisted digest", a_statement("prune", expected_bytes([DIGEST_A, STRAY], NOW), prior_raw=prior_raw),
             expected_bytes([DIGEST_A, STRAY], NOW), prior_raw),
            ("list_sha256 mismatch", a_statement("reissue", reissue_raw, prior_raw=prior_raw),
             expected_bytes([DIGEST_A, DIGEST_B], NOW + 1), prior_raw),
            ("prior_sha256 mismatch", a_statement("reissue", reissue_raw, prior_raw=expected_bytes([DIGEST_A], EARLIER)),
             reissue_raw, prior_raw),
            ("issue time not later than prior", a_statement("reissue", expected_bytes([DIGEST_A, DIGEST_B], EARLIER), prior_raw=prior_raw),
             expected_bytes([DIGEST_A, DIGEST_B], EARLIER), prior_raw),
            ("validity 15 days not 14", a_statement("reissue", (json.dumps(a_list([DIGEST_A, DIGEST_B], NOW, lifetime=15 * DAY), indent=2) + "\n").encode(), prior_raw=prior_raw),
             (json.dumps(a_list([DIGEST_A, DIGEST_B], NOW, lifetime=15 * DAY), indent=2) + "\n").encode(), prior_raw),
            ("validity 1 day not 14", a_statement("reissue", (json.dumps(a_list([DIGEST_A, DIGEST_B], NOW, lifetime=DAY), indent=2) + "\n").encode(), prior_raw=prior_raw),
             (json.dumps(a_list([DIGEST_A, DIGEST_B], NOW, lifetime=DAY), indent=2) + "\n").encode(), prior_raw),
        )
        for name, stmt, list_raw, prior in bad:
            with self.subTest(case=name), self.assertRaises(ValueError):
                custody.check_proposal(stmt, list_raw=list_raw, prior_raw=prior)

        # CLI check-proposal works end-to-end.
        stmt_file = self.write("stmt.json", custody.encoded_statement(
            a_statement("reissue", reissue_raw, prior_raw=prior_raw)))
        list_file = self.write("list.json", reissue_raw)
        self.assertEqual(self.cli("check-proposal", "--statement", stmt_file, "--list", list_file, "--prior", prior_file)[0], 0)
        bad_list = self.write("bad-list.json", expected_bytes([DIGEST_A, DIGEST_B, STRAY], NOW))
        bad_stmt = self.write("bad-stmt.json", custody.encoded_statement(
            a_statement("reissue", bad_list.read_bytes(), prior_raw=prior_raw)))
        self.assertEqual(self.cli("check-proposal", "--statement", bad_stmt, "--list", bad_list, "--prior", prior_file)[0], 1)


class CheckProposalTime(Scratch):
    def test_statement_age_and_list_times_are_bounded(self) -> None:
        list_raw = expected_bytes([DIGEST_A], NOW)
        payload = json.loads(list_raw)
        stmt = a_statement("transitional", list_raw, incoming=DIGEST_A, created_at=NOW)
        # Same second, 3600s later, and list 300s ahead all pass.
        custody.check_proposal_time(stmt, payload, NOW)
        custody.check_proposal_time(stmt, payload, NOW + 3600)
        custody.check_proposal_time(a_statement("transitional", list_raw, incoming=DIGEST_A, created_at=NOW - 300), payload, NOW - 300)
        # Refusals.
        with self.assertRaisesRegex(ValueError, "more than 3600"):
            custody.check_proposal_time(stmt, payload, NOW + 3601)
        with self.assertRaisesRegex(ValueError, "ahead of the clock"):
            custody.check_proposal_time(stmt, payload, NOW - 1)
        with self.assertRaisesRegex(ValueError, "expired"):
            custody.check_proposal_time(
                a_statement("transitional", list_raw, incoming=DIGEST_A, created_at=NOW + 14 * DAY),
                payload, NOW + 14 * DAY,
            )
        with self.assertRaisesRegex(ValueError, "more than 300 seconds ahead"):
            custody.check_proposal_time(
                a_statement("transitional", list_raw, incoming=DIGEST_A, created_at=NOW - 301),
                payload, NOW - 301,
            )


class DecodeBase64AndBundle(Scratch):
    def test_strict_base64_roundtrips_all_alphabet_chars_and_limits(self) -> None:
        # Contains all 256 byte values so standard base64 emits every symbol A-Z a-z 0-9 + / =.
        all_bytes = bytes(range(256))
        encoded = base64.b64encode(all_bytes)
        for char in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=":
            self.assertIn(char, encoded)
        self.assertEqual(custody.decode_strict_base64(encoded, 256, "test"), all_bytes)
        # Maximum limits: 16 KiB, 4 KiB, 64 KiB pass; +1 byte fails.
        for limit in (4096, 16384, 65536):
            data = (all_bytes * (limit // 256 + 1))[:limit]
            self.assertEqual(custody.decode_strict_base64(base64.b64encode(data), limit, "exact"), data)
            over = base64.b64encode(data + b"x")
            with self.assertRaisesRegex(ValueError, "limit|outside"):
                custody.decode_strict_base64(over, limit, "over")
        # Refusals: empty, line breaks, whitespace, wrong alphabet, bad padding, non-canonical padding bits.
        for name, bad in (
            ("empty", b""),
            ("newline inside", encoded[:16] + b"\n" + encoded[16:]),
            ("trailing newline", encoded + b"\n"),
            ("carriage return", encoded + b"\r"),
            ("space", b" " + encoded),
            ("url-safe alphabet", base64.urlsafe_b64encode(all_bytes)),
            ("bad length", b"AAA"),
            ("non-canonical pad bit", b"AB=="),
        ):
            with self.subTest(case=name), self.assertRaises(ValueError):
                custody.decode_strict_base64(bad, 1024, name)

    def test_bundle_certificate_der_rejects_public_key_and_missing_cert(self) -> None:
        self.assertEqual(custody.bundle_certificate_der(a_bundle()), b"\x00")
        no_cert = a_bundle(verificationMaterial={"tlogEntries": [{"integratedTime": str(NOW)}]})
        pub_key = a_bundle(verificationMaterial={
            "publicKey": {"hint": "k"},
            "certificate": {"rawBytes": "AA=="},
            "tlogEntries": [{"integratedTime": str(NOW)}],
        })
        bad_b64 = a_bundle(verificationMaterial={
            "certificate": {"rawBytes": "not-base64!!!"},
            "tlogEntries": [{"integratedTime": str(NOW)}],
        })
        for name, raw in (("no cert", no_cert), ("publicKey present", pub_key), ("bad base64", bad_b64)):
            with self.subTest(case=name), self.assertRaises(ValueError):
                custody.bundle_certificate_der(raw)


if __name__ == "__main__":
    unittest.main()
