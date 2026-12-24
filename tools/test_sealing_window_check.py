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
        answers behind the API's name; `lists`: each trust host's list; `txt`: the
        record's marker; `names`: whether the record names any address. An exception
        in place of an answer is raised."""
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
        with (mock.patch.object(window, "custody_list", lambda host: result(lists[HOSTS.index(host)])),
              mock.patch.object(socket, "getaddrinfo", resolve),
              mock.patch.object(subprocess, "run", dig),
              mock.patch.object(skc, "fetch_sealing_key", fetch),
              mock.patch.object(skc, "GoogleKeys", lambda issuer: keys),
              contextlib.redirect_stdout(self.output)):
            return window.look(fixtures.FIXED_CLOCK)

    def test_every_address_is_asked_once_and_nothing_is_wrong(self) -> None:
        self.assertEqual(self.look(answer(GOOD), answer(GOOD), answer(GOOD)), [])
        self.assertEqual(sorted(self.asked), [API, "203.0.113.1", "203.0.113.2", "203.0.113.3"])
        self.assertEqual(self.output.getvalue().count("can be sealed to for 100.0 hours more"), 4)

    def test_the_preferred_key_needs_twelve_hours_at_every_address(self) -> None:
        self.assertEqual(self.look(answer(12 * HOUR), api=answer(12 * HOUR)), [])
        short = "the preferred key can be sealed to for {} hours more"
        self.assertEqual(self.look(answer(GOOD), answer(12 * HOUR - 1), answer(GOOD)),
                         ["1 of 4 addresses: " + short.format("12.0")])
        self.assertEqual(self.look(answer(11 * HOUR), answer(11 * HOUR)),
                         ["2 of 3 addresses: " + short.format("11.0")])
        self.assertEqual(self.look(api=answer(HOUR)), ["1 of 2 addresses: " + short.format("1.0")])

    def test_another_key_does_not_help(self) -> None:
        self.assertEqual(self.look(answer(HOUR, GOOD)),
                         ["1 of 2 addresses: the preferred key can be sealed to for 1.0 hours more"])
        self.assertEqual(self.look(answer(HOUR, GOOD, preferred=1)), [])
        self.assertEqual(self.look(answer(HOUR, pending=True)),
                         ["1 of 2 addresses: the preferred key can be sealed to for 1.0 hours more"])
        self.assertEqual(self.look(answer(GOOD, preferred=None)), ["1 of 2 addresses: no preferred key"])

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
                self.assertEqual(self.look(answer(GOOD), reply, reply), [f"2 of 4 addresses: {said}"])

    def test_the_name_of_the_api_has_to_resolve(self) -> None:
        self.assertEqual(self.look(api=socket.gaierror("x")), ["api.trustedrouter.com: gaierror"])
        self.assertEqual(self.asked, ["203.0.113.1"])

    def test_the_membership_record_has_to_be_kept_up(self) -> None:
        one = ["203.0.113.1"]
        name = "_gateway-vms.api.trustedrouter.com: "
        differ = name + "the membership record and its marker do not agree"
        self.assertEqual(self.look(txt=marker(one, NOW - 15 * 60)), [])
        for txt, said in (
                (marker(one, NOW - 15 * 60 - 1), name + "the membership record is not kept up"),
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
        for other in (listing(4 * 86400), skc.CheckError("custody_list_signature")):
            self.assertEqual(self.look(lists=[listing(), other]), [])
            self.assertEqual(self.look(lists=[other, listing()]), [])
        self.assertIn(f"{HOSTS[0]}: no custody list (custody_list_signature)\n", self.output.getvalue())
        self.assertEqual(self.look(lists=[TimeoutError(), TimeoutError()]),
                         ["no trust host serves a custody list that verifies"])
        self.assertEqual(self.asked, [])


class RuleTests(unittest.TestCase):
    def test_it_refuses_what_a_client_refuses(self) -> None:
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

    def test_the_list_is_fetched_as_a_client_fetches_it(self) -> None:
        good, asked = listing(), []
        files = {HOSTS[0] + "/gcp/custody-accepted.json": good.raw,
                 HOSTS[0] + "/gcp/custody-accepted.json.bundle": b"bundle"}

        def opened(url, timeout):
            asked.append(url)
            self.assertLessEqual(timeout, 10)
            return contextlib.nullcontext(mock.Mock(status=self.status, read=io.BytesIO(files[url]).read))

        def verify(listed, bundle):
            self.assertEqual(bundle.read_bytes(), b"bundle")
            return listed.read_bytes(), good.integrated_time

        with (mock.patch.object(window.urllib.request, "build_opener",
                                lambda *handlers: mock.Mock(open=opened)),
              mock.patch.object(skc, "verify_custody_list_files", verify)):
            self.status = 200
            self.assertEqual(window.custody_list(HOSTS[0]), good)
            # Plain addresses, with no request object that could carry a cache header.
            self.assertEqual(asked, list(files))
            self.status = 206
            with self.assertRaisesRegex(skc.CheckError, "unexpected_response"):
                window.custody_list(HOSTS[0])
            self.status, files[asked[0]] = 200, b" " * (skc.MAX_CUSTODY_LIST_BYTES + 1)
            with self.assertRaisesRegex(skc.CheckError, "unexpected_response"):
                window.custody_list(HOSTS[0])

    def test_a_call_that_hangs_holds_nothing_up(self) -> None:
        never = threading.Event()
        self.addCleanup(never.set)
        self.assertEqual(window.ask({"slow": never.wait, "quick": lambda: 7}, 0.2),
                         {"slow": "no answer in time", "quick": 7})


class CommandTests(unittest.TestCase):
    def run_main(self, *looks: list[str]) -> tuple[int, str]:
        self.pauses, output = [], io.StringIO()
        with (mock.patch.object(window, "look", mock.Mock(side_effect=looks)) as look,
              mock.patch.object(window.time, "sleep", self.pauses.append),
              contextlib.redirect_stdout(output)):
            code = window.main()
        self.assertEqual(look.call_count, len(looks))
        return code, output.getvalue()

    def test_a_good_look_ends_it(self) -> None:
        self.assertEqual(self.run_main([])[0], 0)
        self.assertEqual(self.pauses, [])
        code, output = self.run_main(["one"], ["two"], ["three"], [])
        self.assertEqual((code, self.pauses), (0, [600, 600, 600]))
        self.assertIn("\n  - three\n", output)
        self.assertNotIn("::error::", output)

    def test_four_bad_looks_fail_with_what_the_last_one_found(self) -> None:
        code, output = self.run_main(["one"], ["two"], ["three"], ["four", "five"])
        self.assertEqual((code, self.pauses), (1, [600, 600, 600]))
        self.assertEqual(re.findall("^::error::(.*)$", output, re.MULTILINE), ["four", "five"])
        self.assertIn(window.WHAT_TO_DO, output)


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
