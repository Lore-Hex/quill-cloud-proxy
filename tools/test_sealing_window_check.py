"""Tests for tools/sealing_window_check.py. No network, no GitHub."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from tools import release_custody
from tools import sealing_key_check as skc
from tools import sealing_window_check as window
from tools import test_sealing_key_check as fixtures

ROOT = Path(__file__).resolve().parents[1]
NOW = fixtures.NOW
HOUR = 3600
REGIONS = ("us-central1", "europe-west4", "us-east4", "us-west1")
FIRST_HOST, SECOND_HOST = release_custody.TRUST_HOSTS


def listing(age: int = 600) -> release_custody.VerifiedList:
    issued = NOW - age
    raw = fixtures._make_custody_list_bytes(issued_at=issued, expires_at=issued + 14 * 86400)
    return release_custody.VerifiedList(raw, issued + 10, skc.parse_custody_list(raw))


def answer(*left: int, listed: release_custody.VerifiedList | None = None,
           pending: bool = False, **envelope) -> skc.FetchResponse:
    """A gateway's signed answer whose keys can be sealed to for `left` seconds."""
    document = fixtures._make_document_bytes(
        custody_list_bytes=(listed or listing()).raw,
        epochs=[fixtures._make_epoch_dict(epoch_id=f"{number:032x}", created_at=NOW - 8 * 86400,
                                          seal_not_after=NOW + seconds, preferred=number == 0)
                for number, seconds in enumerate(left)],
        pending=[fixtures._make_held_summary_dict(fixtures.EPOCH_PENDING, NOW + 40 * 86400)]
        if pending else [])
    return skc.FetchResponse(200, fixtures._make_envelope_bytes(document_bytes=document, **envelope))


GOOD = 100 * HOUR


class LookTests(unittest.TestCase):
    """What one look at the lists and the gateways finds."""

    def look(self, fleet: dict[str, list], lists: dict | None = None) -> list[str]:
        """`fleet` holds each region's answers; a region that is left out is well."""
        fleet = {**{region: [answer(GOOD)] for region in REGIONS}, **fleet}
        replies, names = {}, {}
        for number, (region, answers) in enumerate(fleet.items()):
            names[f"api-{region}.quillrouter.com"] = ips = []
            for index, reply in enumerate(answers):
                ips.append(f"203.0.113.{number * 16 + index}")
                replies[ips[-1]] = reply
        lists = {FIRST_HOST: listing(), SECOND_HOST: listing()} if lists is None else lists

        def resolve(name, port, family, kind):
            self.assertEqual((port, family, kind), (443, socket.AF_INET, socket.SOCK_STREAM))
            if not names[name]:
                raise socket.gaierror("no address")
            return [(family, kind, 6, "", (ip, port)) for ip in names[name] * 2]

        def fetch(ip, host):
            self.assertEqual(host, "api.trustedrouter.com")
            self.asked.append(ip)
            if isinstance(replies[ip], Exception):
                raise replies[ip]
            return replies[ip]

        self.asked, self.output = [], io.StringIO()
        keys = skc.StaticKeySource({fixtures._KEY_PRIMARY.kid: fixtures._KEY_PRIMARY.public})
        with (mock.patch.object(release_custody, "list_attempt", lists.__getitem__),
              mock.patch.object(socket, "getaddrinfo", resolve),
              mock.patch.object(skc, "fetch_sealing_key", fetch),
              mock.patch.object(skc, "GoogleKeys", lambda issuer: keys),
              contextlib.redirect_stdout(self.output)):
            return window.look(fixtures.FIXED_CLOCK)

    def test_every_gateway_is_asked_once_and_nothing_is_wrong(self) -> None:
        self.assertEqual(self.look({"us-west1": [answer(GOOD), answer(GOOD)]}), [])
        self.assertEqual(len(self.asked), 5)
        self.assertEqual(len(set(self.asked)), 5)
        self.assertEqual(self.output.getvalue().count("newest key good for 100.0 hours"), 5)

    def test_a_key_needs_twelve_hours(self) -> None:
        self.assertEqual(self.look({"us-east4": [answer(12 * HOUR)]}), [])
        self.assertEqual(self.look({"us-east4": [answer(12 * HOUR - 1)]}),
                         ["us-east4: the newest key can be sealed to for 12.0 hours more"])
        self.assertEqual(self.look({region: [answer(11 * HOUR)] for region in REGIONS}),
                         [f"{region}: the newest key can be sealed to for 11.0 hours more"
                          for region in REGIONS])

    def test_a_key_whose_window_has_closed(self) -> None:
        self.assertEqual(self.look({"us-east4": [answer(-2 * HOUR)]}),
                         ["us-east4: the newest key can be sealed to for -2.0 hours more"])

    def test_the_newest_key_counts(self) -> None:
        self.assertEqual(self.look({"us-east4": [answer(HOUR, GOOD)]}), [])
        self.assertEqual(self.look({"us-east4": [answer(GOOD, HOUR)]}), [])

    def test_a_key_that_is_not_handed_out_yet_does_not_count(self) -> None:
        self.assertEqual(self.look({"us-east4": [answer(HOUR, pending=True)]}),
                         ["us-east4: the newest key can be sealed to for 1.0 hours more"])

    def test_one_good_gateway_is_enough_for_a_region(self) -> None:
        refused = skc.FetchResponse(503)
        self.assertEqual(self.look({"us-east4": [answer(HOUR), refused, answer(GOOD), answer()]}), [])

    def test_a_region_whose_gateways_hand_out_nothing_that_verifies(self) -> None:
        unsigned = skc.FetchResponse(200, b"{}")
        for name, reply, said in (
                ("no key", answer(), "no key"),
                ("refused", skc.FetchResponse(503), "HTTP 503"),
                ("not served", skc.FetchResponse(404), "HTTP 404"),
                ("not an answer", unsigned, "envelope_missing_field"),
                ("another signer", answer(GOOD, key=fixtures._KEY_OTHER), "unknown_kid"),
                ("an image that is not listed", answer(GOOD, image_digest=fixtures.DIGEST_UNLISTED),
                 "image_digest_not_in_custody_list"),
                ("wrong certificate", ssl.SSLCertVerificationError("x"), "SSLCertVerificationError"),
                ("too slow", TimeoutError("x"), "TimeoutError"),
                ("too big", skc.CheckError("envelope_too_large"), "envelope_too_large")):
            with self.subTest(name):
                self.assertEqual(self.look({"us-east4": [reply, reply]}),
                                 ["us-east4: none of 2 gateways hands out a key that verifies"])
                self.assertEqual(self.output.getvalue().count(f": {said}\n"), 2)

    def test_a_region_without_gateways_is_left_out(self) -> None:
        self.assertEqual(self.look({"us-east4": []}), [])
        self.assertIn("us-east4: public DNS names no gateway\n", self.output.getvalue())
        self.assertEqual(self.look({region: [] for region in REGIONS}),
                         ["public DNS names no gateway"])

    def test_the_list_may_be_three_days_old(self) -> None:
        for age, problems in ((3 * 86400, []),
                              (3 * 86400 + 1, ["the newest custody list was issued 72.0 hours ago"])):
            old = listing(age)
            fleet = {region: [answer(GOOD, listed=old)] for region in REGIONS}
            with self.subTest(age):
                self.assertEqual(self.look(fleet, {FIRST_HOST: old, SECOND_HOST: old}), problems)

    def test_the_newer_list_counts(self) -> None:
        failure = release_custody.ListFailure("host_unavailable")
        for other in (listing(4 * 86400), failure):
            for lists in ({FIRST_HOST: listing(), SECOND_HOST: other},
                          {FIRST_HOST: other, SECOND_HOST: listing()}):
                self.assertEqual(self.look({}, lists), [])
        self.assertIn("no custody list (host_unavailable)", self.output.getvalue())

    def test_no_list_verifies(self) -> None:
        failure = release_custody.ListFailure("verification_failed")
        self.assertEqual(self.look({}, {FIRST_HOST: failure, SECOND_HOST: failure}),
                         ["no trust host serves a custody list that verifies"])
        self.assertEqual(self.asked, [])

    def test_the_limits_are_those_of_the_design(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "write_custody_list", ROOT / "tools" / "write-custody-list.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(window.MAX_LIST_AGE_SECONDS, module.MAX_AGE_SECONDS)
        design = (ROOT / "docs/design/sealed-batches-first-launch.md").read_text(encoding="utf-8")
        self.assertIn("newest epoch has less than twelve hours of seal window left",
                      " ".join(design.split()))
        self.assertEqual(window.MIN_SEAL_SECONDS, 12 * HOUR)


class CommandTests(unittest.TestCase):
    def check(self, looks: list[list[str]]) -> tuple[int, list[str], str]:
        """Exit code, the saved result and the output of `check` for what each look finds."""
        self.pauses = []
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "result.json"
            with (mock.patch.object(window, "look", mock.Mock(side_effect=looks)) as look,
                  mock.patch.object(window.time, "sleep", self.pauses.append),
                  contextlib.redirect_stdout(output)):
                code = window.main(["check", "--output", str(result)])
            self.assertEqual(look.call_count, len(looks))
            return code, json.loads(result.read_text(encoding="utf-8")), output.getvalue()

    def test_a_good_look_ends_the_check(self) -> None:
        self.assertEqual(self.check([[]])[:2], (0, []))
        self.assertEqual(self.pauses, [])
        self.assertEqual(self.check([["one"], ["two"], ["three"], []])[:2], (0, []))
        self.assertEqual(self.pauses, [600, 600, 600])

    def test_four_bad_looks_fail_with_what_the_last_one_found(self) -> None:
        code, saved, output = self.check([["one"], ["two"], ["three"], ["four", "five"]])
        self.assertEqual((code, saved), (1, ["four", "five"]))
        self.assertEqual(self.pauses, [600, 600, 600])
        self.assertEqual(re.findall("^::error::(.*)$", output, re.MULTILINE), ["four", "five"])

    def report(self, problems: list[str] | None, issues: list[tuple[int, str]]) -> list[list[str]]:
        """What `report` asks of GitHub, beside the one search for its open issue."""
        calls = []

        def run(command, **options):
            self.assertTrue(options["check"])
            self.assertEqual(command[0], "gh")
            self.assertEqual(command[-2:], ["--repo", "Lore-Hex/quill-cloud-proxy"])
            calls.append(command[1:-2])
            rows = [{"number": number, "title": title} for number, title in issues]
            return mock.Mock(stdout=json.dumps(rows) if command[1:3] == ["issue", "list"] else "url\n")

        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "result.json"
            if problems is not None:
                result.write_text(json.dumps(problems), encoding="utf-8")
            with (mock.patch.object(window.subprocess, "run", run),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(window.main(["report", "--result", str(result), "--run-url", "RUN"]), 0)
        search = calls.pop(0)
        self.assertEqual(search[:2], ["issue", "list"])
        self.assertEqual(search[search.index("--app") + 1], "github-actions")
        self.assertEqual(search[search.index("--state") + 1], "open")
        return calls

    def test_a_failure_opens_one_issue(self) -> None:
        (call,) = self.report(["one", "two"], [(7, "Another title")])
        self.assertEqual(call[:4], ["issue", "create", "--title", window.ISSUE_TITLE])
        self.assertEqual(call[4], "--body")
        self.assertIn("\n* one\n* two\n", call[5])
        self.assertTrue(call[5].endswith("\nRun: RUN\n"))
        self.assertEqual(self.report(["one"], [(7, "Another title"), (8, window.ISSUE_TITLE)]), [])

    def test_a_check_without_a_result_opens_the_issue(self) -> None:
        (call,) = self.report(None, [])
        self.assertIn("\n* the check broke off; its log says where\n", call[5])

    def test_a_pass_closes_the_issue(self) -> None:
        self.assertEqual(self.report([], [(7, "Another title")]), [])
        self.assertEqual(self.report([], [(7, "Another title"), (8, window.ISSUE_TITLE)]),
                         [["issue", "close", "8", "--comment", "Passing again: RUN"]])


class RepositoryTests(unittest.TestCase):
    def test_the_regions_are_those_of_the_releases(self) -> None:
        with mock.patch.object(socket, "getaddrinfo", side_effect=socket.gaierror):
            self.assertEqual(sorted(window.gateways()), sorted(REGIONS))

    def test_the_workflow_looks_every_hour_and_reports_a_failure(self) -> None:
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/check-sealing-window.yml").read_text(encoding="utf-8"))
        # PyYAML reads the key "on" as true.
        self.assertRegex(workflow[True]["schedule"][0]["cron"], r"^\d+ \* \* \* \*$")
        self.assertEqual(workflow["permissions"], {})
        (job,) = workflow["jobs"].values()
        self.assertEqual(job["permissions"], {"contents": "read", "issues": "write"})
        self.assertIn("github.ref == 'refs/heads/main'", job["if"])
        waits = (window.LOOKS - 1) * window.PAUSE_SECONDS
        self.assertGreaterEqual(job["timeout-minutes"] * 60, waits + window.LOOKS * 5 * 60)
        checking, reporting = job["steps"][-2:]
        self.assertIn("sealing_window_check.py check ", checking["run"])
        self.assertNotIn("continue-on-error", checking)
        self.assertIn("sealing_window_check.py report ", reporting["run"])
        self.assertIn("!cancelled()", reporting["if"])

    def test_the_issue_names_files_that_exist(self) -> None:
        for name in re.findall(r"\b(?:tools|docs/runbooks)/[a-z_-]+\.(?:py|md)", window.ISSUE_BODY):
            self.assertTrue((ROOT / name).is_file(), name)
        for name in re.findall(r"\b[a-z-]+\.yml", window.ISSUE_BODY):
            self.assertTrue((ROOT / ".github/workflows" / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
