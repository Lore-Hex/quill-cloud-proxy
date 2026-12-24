"""Tests for tools/sealing_window_check.py. No network."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import re
import socket
import ssl
import subprocess
import threading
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
GOOD = 100 * HOUR
API = "198.51.100.1"
HOSTS = release_custody.TRUST_HOSTS


def listing(age: int = 600) -> release_custody.VerifiedList:
    issued = NOW - age
    raw = fixtures._make_custody_list_bytes(issued_at=issued, expires_at=issued + 14 * 86400)
    return release_custody.VerifiedList(raw, issued + 10, skc.parse_custody_list(raw))


def answer(*left: int, preferred: int | None = 0, pending: bool = False,
           listed: release_custody.VerifiedList | None = None, **envelope) -> skc.FetchResponse:
    """A gateway's signed answer whose keys can be sealed to for `left` seconds."""
    document = fixtures._make_document_bytes(
        custody_list_bytes=(listed or listing()).raw,
        epochs=[fixtures._make_epoch_dict(epoch_id=f"{number:032x}", created_at=NOW - 8 * 86400,
                                          seal_not_after=NOW + seconds, preferred=number == preferred)
                for number, seconds in enumerate(left)],
        pending=[fixtures._make_held_summary_dict(fixtures.EPOCH_PENDING, NOW + 40 * 86400)]
        if pending else [])
    return skc.FetchResponse(200, fixtures._make_envelope_bytes(document_bytes=document, **envelope))


def marker(addresses, at: int = NOW - 60) -> str:
    digest = hashlib.sha256("\n".join(sorted(addresses)).encode()).hexdigest()[:16]
    return f'"v2 at={at} set={digest}"\n'


class LookTests(unittest.TestCase):
    """What one look at the list and the gateways finds."""

    def look(self, *replies, api=None, lists=None, txt=None, names=True) -> list[str]:
        """`replies`: what each gateway of the membership record answers; `api`: what
        answers behind the API's name; `lists`: each trust host's list, or a word for
        why it has none; `txt`: the record's marker; `names`: whether the record names
        any address. An exception in place of an answer is raised."""
        gateways = {f"203.0.113.{number}": reply for number, reply in enumerate(replies or [answer(GOOD)], 1)}
        served = {API: api or answer(GOOD), **gateways}
        lists = [listing(), listing()] if lists is None else lists
        self.asked, self.output = [], io.StringIO()

        def result(value):
            if isinstance(value, Exception):
                raise value
            return value

        def resolve(*query):
            self.assertEqual(query, ("api.trustedrouter.com", 443, socket.AF_INET, socket.SOCK_STREAM))
            result(served[API])
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (API, 443))] * 2

        def dig(command, **options):
            self.assertEqual((command[0], command[-1]), ("dig", "_gateway-vms.api.trustedrouter.com"))
            self.assertTrue(options["check"] and options["timeout"])
            text = {"A": "".join(f"{ip}\n" for ip in reversed(gateways) if names),
                    "TXT": marker(gateways) if txt is None else result(txt)}[command[-2]]
            return subprocess.CompletedProcess(command, 0, stdout=text)

        def fetch(ip, host):
            self.assertEqual(host, "api.trustedrouter.com")
            self.asked.append(ip)
            return result(served[ip])

        keys = skc.StaticKeySource({fixtures._KEY_PRIMARY.kid: fixtures._KEY_PRIMARY.public})
        with (mock.patch.object(window, "custody_lists", lambda clock: dict(zip(HOSTS, lists, strict=True))),
              mock.patch.object(socket, "getaddrinfo", resolve),
              mock.patch.object(subprocess, "run", dig),
              mock.patch.object(skc, "fetch_sealing_key", fetch),
              mock.patch.object(skc, "GoogleKeys", lambda issuer: keys),
              contextlib.redirect_stdout(self.output)):
            self.wrong = window.look(fixtures.FIXED_CLOCK)
        # What answers behind the API's name can be the balancer, and the log is public.
        self.assertNotIn(API, self.output.getvalue() + "".join(self.wrong.values()))
        return list(self.wrong.values())

    def test_every_address_is_asked_once_and_nothing_is_wrong(self) -> None:
        self.assertEqual(self.look(answer(GOOD), answer(GOOD), answer(GOOD)), [])
        self.assertEqual(sorted(self.asked), [API, "203.0.113.1", "203.0.113.2", "203.0.113.3"])
        self.assertEqual(
            sorted(re.findall("^(.*): the preferred key can be sealed to for 100.0 hours more$",
                              self.output.getvalue(), re.MULTILINE)),
            ["203.0.113.1", "203.0.113.2", "203.0.113.3", "api.trustedrouter.com"])

    def test_the_preferred_key_needs_twelve_hours_at_every_address(self) -> None:
        self.assertEqual(self.look(answer(12 * HOUR), api=answer(12 * HOUR)), [])
        short = "the preferred key can be sealed to for {} hours more"
        self.assertEqual(self.look(answer(GOOD), answer(12 * HOUR - 1), answer(GOOD)),
                         ["1 of 4 addresses: " + short.format("12.0")])
        self.assertEqual(self.look(answer(11 * HOUR), answer(9 * HOUR)),
                         ["2 of 3 addresses: " + short.format("9.0")])
        self.assertEqual(self.look(api=answer(HOUR)), ["1 of 2 addresses: " + short.format("1.0")])

    def test_another_key_does_not_help(self) -> None:
        self.assertEqual(self.look(answer(HOUR, GOOD)),
                         ["1 of 2 addresses: the preferred key can be sealed to for 1.0 hours more"])
        self.assertEqual(self.look(answer(HOUR, GOOD, preferred=1)), [])
        self.assertEqual(self.look(answer(HOUR, pending=True)),
                         ["1 of 2 addresses: the preferred key can be sealed to for 1.0 hours more"])
        self.assertEqual(self.look(answer(GOOD, preferred=None)), ["203.0.113.1: no preferred key"])

    def test_a_gateway_that_gives_no_answer_that_verifies(self) -> None:
        for reply, said in (
                (answer(), "no preferred key"),
                (skc.FetchResponse(503), "HTTP 503"),
                (skc.FetchResponse(200, b"{}"), "envelope_missing_field"),
                (answer(GOOD, key=fixtures._KEY_OTHER), "unknown_kid"),
                (answer(GOOD, image_digest=fixtures.DIGEST_UNLISTED), "image_digest_not_in_custody_list"),
                (ssl.SSLCertVerificationError("x"), "SSLCertVerificationError"),
                (TimeoutError("x"), "TimeoutError"),
                (skc.CheckError("envelope_too_large"), "envelope_too_large")):
            with self.subTest(said):
                self.assertEqual(self.look(answer(GOOD), reply), [f"203.0.113.2: {said}"])
                self.assertEqual(self.look(api=reply), [f"api.trustedrouter.com: {said}"])

    def test_what_two_looks_find_can_be_compared(self) -> None:
        # A short key is one finding, wherever it is. An answer is missing at one address.
        for replies in ((answer(HOUR), answer(GOOD)), (answer(GOOD), answer(2 * HOUR))):
            self.look(*replies)
            self.assertEqual(list(self.wrong), ["key"])
        missing, old = skc.FetchResponse(503), listing(4 * 86400)
        self.look(missing, answer(GOOD, listed=old), api=missing, lists=[old, old])
        self.assertEqual(list(self.wrong), ["list", API, "203.0.113.1"])
        self.look(answer(GOOD), missing, txt="")
        self.assertEqual(list(self.wrong), ["_gateway-vms.api.trustedrouter.com"])

    def test_the_name_of_the_api_has_to_resolve(self) -> None:
        self.assertEqual(self.look(api=socket.gaierror("x")), ["api.trustedrouter.com: gaierror"])
        self.assertEqual(self.asked, ["203.0.113.1"])

    def test_the_membership_record_has_to_be_kept_up(self) -> None:
        one = ["203.0.113.1"]
        name = "_gateway-vms.api.trustedrouter.com: "
        differ = name + "the membership record and its marker do not agree"
        for good in (NOW - 15 * 60, NOW + 5 * 60):
            self.assertEqual(self.look(txt=marker(one, good)), [])
        for txt, said in (
                (marker(one, NOW - 15 * 60 - 1), name + "the membership record is not kept up"),
                (marker(one, NOW + 5 * 60 + 1), name + "the membership record is not kept up"),
                (marker([*one, "203.0.113.9"]), differ), (marker([]), differ), ("", differ),
                (marker(one) * 2, differ), ("other.example.\n" + marker(one), differ),
                (marker(one).replace("v2", "v1"), differ),
                (subprocess.CalledProcessError(9, "dig"), name + "CalledProcessError")):
            with self.subTest(txt=txt):
                self.assertEqual(self.look(txt=txt), [said])
                self.assertEqual(self.asked, [API])
        self.assertEqual(self.look(txt=marker([]), names=False), [differ])

    def test_the_list_may_be_three_days_old(self) -> None:
        for age, found in ((3 * 86400, []),
                           (3 * 86400 + 1, ["the newest custody list was issued 72.0 hours ago"])):
            old = listing(age)
            with self.subTest(age):
                self.assertEqual(self.look(answer(GOOD, listed=old), api=answer(GOOD, listed=old),
                                           lists=[old, old]), found)

    def test_the_newest_list_that_verifies_counts(self) -> None:
        for other in (listing(4 * 86400), "custody_list_signature"):
            self.assertEqual(self.look(lists=[listing(), other]), [])
            self.assertEqual(self.look(lists=[other, listing()]), [])
        self.assertIn(f"{HOSTS[0]}: no custody list (custody_list_signature)\n", self.output.getvalue())
        self.assertEqual(self.look(lists=["TimeoutError", "TimeoutError"]),
                         ["no trust host serves a custody list that verifies and is within its times"])
        self.assertEqual((self.asked, list(self.wrong)), ([], ["list"]))


class RuleTests(unittest.TestCase):
    def test_the_preferred_key_is_judged_as_in_the_shared_vectors(self) -> None:
        """Each case that is about more than the list's signature: with the minute's
        margin of a client in place of the twelve hours, the check takes the answers
        that a client takes, and no other."""
        vectors = json.loads((ROOT / "testdata/sealed-batches/sealing-document.json").read_text(encoding="utf-8"))
        keys = skc.StaticKeySource({key["kid"]: skc.parse_rsa_jwk(key)
                                    for key in json.loads(vectors["jwks_json"])["keys"]})
        judged = set()
        for case in vectors["cases"]:
            given, rule = {**vectors["valid"], **case}, case["expect"].get("rule", "accepted")
            if rule.startswith("bundle_"):
                continue  # cosign judges the list's signature, before any gateway is asked.
            listed = release_custody.VerifiedList(
                given["custody_list_json"].encode(),
                skc._extract_bundle_integrated_time(given["custody_bundle_json"].encode()), None)
            reply = skc.FetchResponse(200, given["answer_json"].encode())
            with (self.subTest(case["variant"]),
                  mock.patch.object(skc, "fetch_sealing_key", lambda ip, host: reply)):
                try:
                    left = window.seal_seconds(API, listed, keys, lambda: vectors["now"])
                except skc.CheckError:
                    left = 0
                self.assertEqual(left > vectors["policy"]["seal_window_margin_seconds"],
                                 case["expect"]["accepted"])
            judged.add(rule)
        self.assertGreater(len(judged), 30)
        self.assertLessEqual({"accepted", "preferred_epoch", "seal_window_margin", "document_form"}, judged)

    def custody_lists(self, served: dict[str, object], logged: int = NOW - 500) -> dict:
        """`served`: what each address answers: bytes, a status, or how to read it."""
        self.asked = []

        def opened(url, timeout):
            self.asked.append(url)
            self.assertLessEqual(timeout, 10)
            given = served[url]
            read = given if callable(given) else io.BytesIO(given if isinstance(given, bytes) else b"x").read
            return contextlib.nullcontext(mock.Mock(status=given if isinstance(given, int) else 200, read=read))

        def verify(listed, bundle):
            self.assertEqual(bundle.read_bytes(), b"bundle")
            return listed.read_bytes(), logged

        with (mock.patch.object(window.urllib.request, "build_opener",
                                lambda *handlers: mock.Mock(open=opened)),
              mock.patch.object(skc, "verify_custody_list_files", verify)):
            return window.custody_lists(fixtures.FIXED_CLOCK)

    def test_the_list_is_fetched_as_a_gateway_fetches_it(self) -> None:
        path, good = "/gcp/custody-accepted.json", listing()
        served = {HOSTS[0] + path: good.raw, HOSTS[0] + path + ".bundle": b"bundle",
                  HOSTS[1] + path: good.raw, HOSTS[1] + path + ".bundle": b"bundle"}
        taken = release_custody.VerifiedList(good.raw, NOW - 500, good.parsed)
        self.assertEqual(self.custody_lists(served), {HOSTS[0]: taken, HOSTS[1]: taken})
        # Plain addresses, with no request object that could carry a cache header.
        self.assertEqual(sorted(self.asked), sorted(served))
        never = threading.Event()
        self.addCleanup(never.set)
        for name, given, said in (
                (path, 206, "unexpected_response"),
                (path, b" " * (skc.MAX_CUSTODY_LIST_BYTES + 1), "unexpected_response"),
                (path + ".bundle", b" " * (skc.MAX_CUSTODY_BUNDLE_BYTES + 1), "unexpected_response"),
                # No single wait is long, but the last byte comes too late.
                (path, lambda limit: never.wait(5), "no answer in time")):
            with self.subTest(name=name, said=said), mock.patch.object(window, "FILE_SECONDS", 0.5):
                self.assertEqual(self.custody_lists({**served, HOSTS[0] + name: given}),
                                 {HOSTS[0]: said, HOSTS[1]: taken})
        self.assertEqual(window.FILE_SECONDS, 10)

    def test_a_list_that_is_not_within_its_times_is_not_taken(self) -> None:
        def taken(issued: int, expires: int, logged: int) -> bool:
            raw = fixtures._make_custody_list_bytes(issued_at=issued, expires_at=expires)
            served = {host + path: data for host in HOSTS
                      for path, data in zip(window.LIST_FILES, (raw, b"bundle"), strict=True)}
            found = self.custody_lists(served, logged)[HOSTS[0]]
            return found != "not within its times" and found.raw == raw

        later = NOW + 86400
        for issued, expires, logged, good in (
                (NOW - 600, later, NOW - 600, True),
                (NOW - 600, NOW + 1, NOW - 600, True), (NOW - 600, NOW, NOW - 600, False),
                (NOW - 600, later, NOW - 900, True), (NOW - 600, later, NOW - 901, False),
                (NOW + 300, later, NOW + 300, True), (NOW + 301, later, NOW + 301, False)):
            with self.subTest(issued=issued - NOW, expires=expires - NOW, logged=logged - NOW):
                self.assertEqual(taken(issued, expires, logged), good)

    def test_a_call_that_hangs_holds_nothing_up(self) -> None:
        never = threading.Event()
        self.addCleanup(never.set)
        self.assertEqual(window.ask({"slow": never.wait, "quick": lambda: 7}, 0.2),
                         {"slow": "no answer in time", "quick": 7})


class CommandTests(unittest.TestCase):
    def run_main(self, *looks: dict[str, str]) -> tuple[int, str]:
        self.pauses, output = [], io.StringIO()
        with (mock.patch.object(window, "look", mock.Mock(side_effect=looks)) as look,
              mock.patch.object(window.time, "sleep", self.pauses.append),
              contextlib.redirect_stdout(output)):
            code = window.main()
        self.assertEqual(look.call_count, len(looks))
        return code, output.getvalue()

    def test_a_good_look_ends_it(self) -> None:
        self.assertEqual(self.run_main({})[0], 0)
        self.assertEqual(self.pauses, [])
        code, output = self.run_main({"key": "one"}, {"key": "two"}, {"key": "three", "list": "four"}, {})
        self.assertEqual((code, self.pauses), (0, [600, 600, 600]))
        self.assertIn("\n  - three\n  - four\n", output)
        self.assertNotIn("::error::", output)

    def test_it_fails_for_what_the_last_two_looks_found(self) -> None:
        code, output = self.run_main({"x": "one"}, {"y": "two"}, {"key": "three", "list": "four", "z": "five"},
                                     {"key": "six", "y": "seven", "list": "eight"})
        self.assertEqual((code, self.pauses), (1, [600, 600, 600]))
        self.assertEqual(re.findall("^::error::(.*)$", output, re.MULTILINE), ["six", "eight"])
        self.assertIn("\n  - seven\n", output)
        self.assertIn(window.WHAT_TO_DO, output)

    def test_unrelated_findings_do_not_fail_it(self) -> None:
        code, output = self.run_main({"x": "one"}, {"y": "two"}, {"x": "three"}, {"y": "four"})
        self.assertEqual((code, self.pauses), (0, [600, 600, 600]))
        self.assertNotIn("::error::", output)


class RepositoryTests(unittest.TestCase):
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

    def test_the_membership_record_is_the_one_that_the_dns_job_writes(self) -> None:
        source = (ROOT / "tools/reconcile-enclave-dns.py").read_text(encoding="utf-8")
        self.assertIn('MEMBERSHIP_PREFIX = "_gateway-vms."\n', source)
        self.assertIn('re.compile(r"v2 at=([0-9]{1,12}) set=([0-9a-f]{16})")', source)

    def test_the_workflow_looks_every_hour_and_only_reads(self) -> None:
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/check-sealing-window.yml").read_text(encoding="utf-8"))
        # PyYAML reads the key "on" as true.
        self.assertRegex(workflow[True]["schedule"][0]["cron"], r"^\d+ \* \* \* \*$")
        self.assertEqual(workflow["permissions"], {})
        (job,) = workflow["jobs"].values()
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertIn("github.ref == 'refs/heads/main'", job["if"])
        waits = (window.LOOKS - 1) * window.PAUSE_SECONDS
        self.assertGreaterEqual(job["timeout-minutes"] * 60, waits + window.LOOKS * 5 * 60)
        self.assertEqual(job["steps"][-1]["run"], "python3 tools/sealing_window_check.py")
        for step in job["steps"]:
            self.assertFalse({"if", "continue-on-error"} & step.keys())

    def test_what_to_do_names_files_that_exist(self) -> None:
        names = re.findall(r"\b(?:tools|docs/runbooks)/[a-z_-]+\.(?:py|md)", window.WHAT_TO_DO)
        names += [".github/workflows/" + name for name in re.findall(r"[a-z0-9-]+\.yml", window.WHAT_TO_DO)]
        self.assertEqual(len(names), 6)
        for name in names:
            self.assertTrue((ROOT / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
