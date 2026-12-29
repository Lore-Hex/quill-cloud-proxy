"""Tests for tools/sealing_window_check.py. No network."""
from __future__ import annotations

import contextlib
import hashlib
import http.client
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
NAME, RECORD = "api.trustedrouter.com", "_gateway-vms.api.trustedrouter.com"
HOSTS = release_custody.TRUST_HOSTS
VECTORS = json.loads((ROOT / "testdata/sealed-batches/sealing-document.json").read_text(encoding="utf-8"))
# Keys that a client takes: each has the form of its suite, and its id is made from it.
KEYS = json.loads(VECTORS["valid"]["document_json"])["epochs"][0]["keys"]


def listing(age: int = 600) -> release_custody.VerifiedList:
    issued = NOW - age
    raw = fixtures._make_custody_list_bytes(issued_at=issued, expires_at=issued + 14 * 86400)
    return release_custody.VerifiedList(raw, issued + 10, skc.parse_custody_list(raw))


def answer(*left: int, preferred: int | None = 0, beside: str = "",
           listed: release_custody.VerifiedList | None = None, **envelope) -> skc.FetchResponse:
    """A gateway's signed answer whose keys can be sealed to for `left` seconds.
    `beside`: the member of the answer that has one more key, for no new batch."""
    document = fixtures._make_document_bytes(
        custody_list_bytes=(listed or listing()).raw,
        epochs=[fixtures._make_epoch_dict(epoch_id=f"{number:032x}", created_at=NOW - 8 * 86400,
                                          seal_not_after=NOW + seconds, preferred=number == preferred,
                                          extra={"keys": KEYS})
                for number, seconds in enumerate(left)],
        **{beside: [fixtures._make_held_summary_dict(fixtures.EPOCH_PENDING, NOW + 30 * 86400)]}
        if beside else {})
    return skc.FetchResponse(200, fixtures._make_envelope_bytes(document_bytes=document, **envelope))


def marker(addresses, at: int = NOW - 60) -> str:
    digest = hashlib.sha256("\n".join(sorted(addresses)).encode()).hexdigest()[:16]
    return f'"v2 at={at} set={digest}"\n'


def run_main(case: unittest.TestCase, *looks: dict[str, str]) -> tuple[int, str, list[int]]:
    """What the command does when its looks find these: its exit code, its log and its pauses."""
    pauses, output = [], io.StringIO()
    with (mock.patch.object(window, "look", mock.Mock(side_effect=looks)) as look,
          mock.patch.object(window.time, "sleep", pauses.append),
          contextlib.redirect_stdout(output)):
        code = window.main()
    case.assertEqual(look.call_count, len(looks))
    # A subject can be an address that is not for the public log.
    for subject in {subject for found in looks for subject in found}:
        case.assertNotIn(subject, output.getvalue())
    return code, output.getvalue(), pauses


class LookTests(unittest.TestCase):
    """What one look at the list and the gateways finds."""

    def look(self, *replies, api=None, lists=None, txt=None, names=True) -> list[str]:
        """`replies`: what each gateway of the membership record answers; `api`: what
        answers behind the API's name, at an address of its own, or the addresses of
        gateways that do; `lists`: each trust host's list, or a word for why it has
        none; `txt`: the record's marker; `names`: whether the record names any
        address. An exception in place of an answer is raised."""
        gateways = {f"203.0.113.{number}": reply for number, reply in enumerate(replies or [answer(GOOD)], 1)}
        behind = api if isinstance(api, list) else [API]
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
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in behind] * 2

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
            self.seen = window.look(fixtures.FIXED_CLOCK)
        # What answers behind the API's name can be the balancer, and the log is public.
        self.assertNotIn(API, self.output.getvalue() + str([*self.seen.values()]))
        return [said for said in self.seen.values() if said]

    def test_every_address_is_asked_once_and_nothing_is_wrong(self) -> None:
        self.assertEqual(self.look(answer(GOOD), answer(GOOD), answer(GOOD)), [])
        self.assertEqual(sorted(self.asked), [API, "203.0.113.1", "203.0.113.2", "203.0.113.3"])
        self.assertEqual(
            sorted(re.findall("^(.*): its key for new batches is good for 100.0 hours more$",
                              self.output.getvalue(), re.MULTILINE)),
            ["203.0.113.1", "203.0.113.2", "203.0.113.3", NAME])

    def test_the_preferred_key_needs_three_days_at_every_address(self) -> None:
        self.assertEqual(self.look(answer(72 * HOUR), api=answer(72 * HOUR)), [])
        said = "{}: its key for new batches is good for {} hours more"
        self.assertEqual(self.look(answer(GOOD), answer(72 * HOUR - 1), answer(GOOD)),
                         [said.format("203.0.113.2", "72.0")])
        self.assertEqual(self.look(answer(71 * HOUR), answer(9 * HOUR)),
                         [said.format("203.0.113.1", "71.0"), said.format("203.0.113.2", "9.0")])
        self.assertEqual(self.look(api=answer(HOUR)), [said.format(NAME, "1.0")])

    def test_another_key_does_not_help(self) -> None:
        def hours(reply) -> list[str]:
            return re.findall("^203.0.113.1: its key for new batches is good for (.*) hours more$",
                              "\n".join(self.look(reply)), re.MULTILINE)

        self.assertEqual(hours(answer(HOUR, GOOD)), ["1.0"])
        self.assertEqual(self.look(answer(HOUR, GOOD, preferred=1)), [])
        self.assertEqual(hours(answer(HOUR, beside="pending")), ["1.0"])
        self.assertEqual(hours(answer(GOOD, preferred=None)), ["0.0"])
        # A key that has run out only opens old batches; one that is new may still be waiting.
        self.assertEqual(hours(answer(beside="open_only")), ["0.0"])
        self.assertEqual(hours(answer(beside="pending")), ["0.0"])

    def test_a_gateway_that_gives_no_answer_that_verifies(self) -> None:
        for reply, said in (
                (skc.FetchResponse(503), "HTTP 503"),
                (skc.FetchResponse(200, b"{}"), "envelope_missing_field"),
                (answer(GOOD, key=fixtures._KEY_OTHER), "unknown_kid"),
                (answer(GOOD, image_digest=fixtures.DIGEST_UNLISTED), "image_digest_not_in_custody_list"),
                (ssl.SSLCertVerificationError("x"), "SSLCertVerificationError"),
                (TimeoutError("x"), "TimeoutError"),
                (skc.CheckError("envelope_too_large"), "envelope_too_large")):
            with self.subTest(said):
                self.assertEqual(self.look(answer(GOOD), reply), [f"203.0.113.2: {said}"])
                self.assertEqual(self.look(api=reply), [f"{NAME}: {said}"])

    def test_what_a_look_saw_good_and_what_it_could_not_tell(self) -> None:
        one, two, good, missing = "203.0.113.1", "203.0.113.2", answer(GOOD), skc.FetchResponse(503)

        def seen(*replies, **options) -> dict[str, bool]:
            self.look(*replies, **options)
            return {what: not wrong for what, wrong in self.seen.items()}

        well = dict.fromkeys(("list", NAME, RECORD, API, one, two), True)
        self.assertEqual(seen(good, good), well)
        # Whatever is wrong with a gateway's answer, it is wrong with this gateway alone.
        for reply in (answer(HOUR), answer(GOOD, preferred=None), missing):
            self.assertEqual(seen(good, reply), {**well, two: False})
            self.assertEqual(seen(good, good, api=reply), {**well, API: False})
        self.assertEqual(seen(missing, answer(HOUR)), {**well, one: False, two: False})
        self.assertEqual(seen(good, good, api=socket.gaierror("x")),
                         {what: what != NAME for what in well if what != API})
        self.assertEqual(seen(good, good, txt=""), {"list": True, NAME: True, RECORD: False, API: True})
        self.assertEqual(seen(good, good, lists=["TimeoutError", "TimeoutError"]), {"list": False})
        old = listing(4 * 86400)
        self.assertEqual(seen(*[answer(GOOD, listed=old)] * 2, api=answer(GOOD, listed=old), lists=[old, old]),
                         {**well, "list": False})

    def test_a_gateway_goes_by_its_address_whichever_name_gave_it(self) -> None:
        one, two, good, bad = "203.0.113.1", "203.0.113.2", answer(GOOD), skc.FetchResponse(503)
        for reply, said in ((good, []), (bad, [f"{two}: HTTP 503"])):
            self.assertEqual(self.look(good, reply, api=[two, one]), said)
            self.assertEqual(sorted(self.asked), [one, two])
            self.assertEqual(self.seen[two], "".join(said))
        # Without the record it is not known to be a gateway, and the log does not name it.
        for reply, said in ((good, ""), (bad, f"{NAME}: HTTP 503")):
            self.look(good, reply, api=[two], txt="")
            self.assertEqual((self.asked, self.seen[two]), ([two], said))
            self.assertNotIn(two, self.output.getvalue())

    def test_a_gateway_is_followed_from_look_to_look(self) -> None:
        """Four looks each, in which one gateway is found under changing names, or not
        at all, and something else is wrong when it is not."""
        two, three, stale = "203.0.113.2", "203.0.113.3", listing(4 * 86400)
        good, old, lost = answer(GOOD), answer(GOOD, listed=stale), skc.FetchResponse(503)
        both, no_record = {"api": ["203.0.113.1", two]}, {"api": [two], "txt": ""}
        no_name, no_list = {"api": socket.gaierror("x")}, {"lists": ["TimeoutError", "TimeoutError"]}
        without = {"api": ["203.0.113.1"], "lists": [stale, stale]}
        for looks, lasting in (
                # Short of time, gone from both names, then back behind the API's name alone.
                ((([old, answer(HOUR, listed=stale)], {**both, "lists": [stale, stale]}), ([old], without),
                  ([old], without), ([good, answer(HOUR)], no_record)), ["key for new batches is good for 1.0"]),
                # Three looks that each miss something, then an answer that is lost.
                ((([good, good], no_list), ([good, good], no_name), ([good, answer(HOUR)], no_record),
                  ([good, lost], both)), [f"{two}: HTTP 503"]),
                # Seen good behind the API's name, although the record could not be read.
                ((([good, lost], both), ([good, lost], both), ([good, good], no_record), ([good], no_list)), []),
                # Short of time in two looks, then seen good under one name and under the other.
                ((([good, answer(HOUR)], both), ([good, answer(HOUR)], both), ([good, good], {**both, "txt": ""}),
                  ([good, good], no_name)), []),
                # Four looks with a fault each: another gateway without a key is another fault.
                ((([good, good], no_list), ([good, good], no_name), ([good, answer(HOUR)], both),
                  ([good, good, answer(beside="pending")], {"api": ["203.0.113.1", three], "txt": ""})), [])):
            seen = []
            for replies, options in looks:
                self.look(*replies, **options)
                seen.append({f"<{subject}>": said for subject, said in self.seen.items()})
            with self.subTest(lasting=lasting):
                code, output, _ = run_main(self, *seen)
                errors = re.findall("^::error::(.*)$", output, re.MULTILINE)
                self.assertEqual((code, len(errors)), (len(lasting), len(lasting)))
                for error, said in zip(errors, lasting, strict=True):
                    self.assertIn(said, error)

    def test_the_name_of_the_api_has_to_resolve(self) -> None:
        self.assertEqual(self.look(api=socket.gaierror("x")), [f"{NAME}: gaierror"])
        self.assertEqual(self.asked, ["203.0.113.1"])

    def test_the_membership_record_has_to_be_kept_up(self) -> None:
        one = ["203.0.113.1"]
        name = RECORD + ": "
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
        self.assertEqual(self.asked, [])


class RuleTests(unittest.TestCase):
    def test_the_preferred_key_is_judged_as_in_the_shared_vectors(self) -> None:
        """Each case that is not about the list's bundle: with the minute's margin of a
        client in place of the three days, the check takes the answers that a
        client takes, and no other."""
        keys = skc.StaticKeySource({key["kid"]: skc.parse_rsa_jwk(key)
                                    for key in json.loads(VECTORS["jwks_json"])["keys"]})
        judged = set()
        for case in VECTORS["cases"]:
            given, rule = {**VECTORS["valid"], **case}, case["expect"].get("rule", "accepted")
            if rule.startswith("bundle_"):
                continue  # The bundle is judged before any gateway is asked.
            listed = release_custody.VerifiedList(
                given["custody_list_json"].encode(),
                skc._extract_bundle_integrated_time(given["custody_bundle_json"].encode()), None)
            reply = skc.FetchResponse(200, given["answer_json"].encode())
            with (self.subTest(case["variant"]),
                  mock.patch.object(skc, "fetch_sealing_key", lambda ip, host: reply)):
                try:
                    left = window.seal_seconds(API, listed, keys, lambda: VECTORS["now"])
                except skc.CheckError:
                    left = 0
                self.assertEqual(left > VECTORS["policy"]["seal_window_margin_seconds"],
                                 case["expect"]["accepted"])
            judged.add(rule)
        self.assertGreater(len(judged), 30)
        self.assertLessEqual({"accepted", "preferred_epoch", "seal_window_margin", "document_form"}, judged)

    def custody_lists(self, served: dict[str, object], logged: int = NOW - 500) -> dict:
        """`served`: what each address answers: bytes, these and the length that the
        answer gives, a status, or how to read it."""
        self.asked = []

        def opened(url, timeout):
            self.asked.append(url)
            self.assertLessEqual(timeout, 10)
            given = served[url]
            body, length = given if isinstance(given, tuple) else (given, None)
            head = f"HTTP/1.1 {given if isinstance(given, int) else 200} said\r\n"
            head += f"Content-Length: {length}\r\n\r\n" if length else "\r\n"
            wire = io.BytesIO(head.encode() + (body if isinstance(body, bytes) else b"x"))
            response = http.client.HTTPResponse(mock.Mock(makefile=lambda mode: wire))
            response.begin()
            if callable(body):
                response.read = body
            return response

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
        for spelling in "{}", "0{}", "{} ":
            whole = {url: (data, spelling.format(len(data))) for url, data in served.items()}
            self.assertEqual(self.custody_lists(whole), {HOSTS[0]: taken, HOSTS[1]: taken})
        # Plain addresses, with no request object that could carry a cache header.
        self.assertEqual(sorted(self.asked), sorted(served))
        never = threading.Event()
        self.addCleanup(never.set)
        for name, given, said in (
                (path, 206, "unexpected_response"),
                # The connection ended one byte too early.
                (path, (good.raw, str(len(good.raw) + 1)), "unexpected_response"),
                (path + ".bundle", (b"bundle", "7"), "unexpected_response"),
                (path + ".bundle", (b"", "6"), "unexpected_response"),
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
        code, output, self.pauses = run_main(self, *looks)
        return code, output

    def test_a_good_look_ends_it(self) -> None:
        good = {"<a>": "", "<b>": ""}
        self.assertEqual(self.run_main(good)[0], 0)
        self.assertEqual(self.pauses, [])
        code, output = self.run_main({"<a>": "", "<b>": "one"}, {"<a>": "", "<b>": "two"},
                                     {"<b>": "three", "<a>": "four"}, good)
        self.assertEqual((code, self.pauses), (0, [600, 600, 600]))
        self.assertIn("\n  - three\n  - four\n", output)
        self.assertNotIn("::error::", output)

    def test_it_fails_for_what_was_found_twice_and_not_seen_good_since(self) -> None:
        a, b, c, d = "<a>", "<b>", "<c>", "<d>"
        for looks, lasting in (
                # The same gateway each time, whatever was wrong with its answer.
                ([{a: "one", b: ""}, {a: "two", b: ""}, {a: "three", b: ""}, {a: "four", b: "five"}], ["four"]),
                # A look that could not ask it does not clear it, wherever it comes.
                ([{a: "one"}, {a: "two"}, {a: "three"}, {b: "four"}], ["three"]),
                ([{a: "one"}, {b: "two"}, {a: "three", b: ""}, {b: "four"}], ["three"]),
                ([{b: "one"}, {b: "", a: "two"}, {b: "", c: "three"}, {b: "", a: "four"}], ["four"]),
                # Found before and after a good look, and found once: neither has lasted.
                ([{a: "one", b: ""}, {a: "", b: "two"}, {a: "three", b: ""}, {a: "", b: "four"}], []),
                ([{a: "one", b: ""}, {a: "two", b: ""}, {a: "", b: "three"}, {a: "four", b: ""}], []),
                ([{a: "one"}, {b: "two"}, {c: "three"}, {d: "four"}], [])):
            with self.subTest(looks=looks):
                code, output = self.run_main(*looks)
                self.assertEqual((code, self.pauses), (int(bool(lasting)), [600, 600, 600]))
                self.assertEqual(re.findall("^::error::(.*)$", output, re.MULTILINE), lasting)
                self.assertEqual(window.WHAT_TO_DO in output, bool(lasting))


class RepositoryTests(unittest.TestCase):
    def test_the_limits_are_those_of_the_design(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "write_custody_list", ROOT / "tools" / "write-custody-list.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(window.MAX_LIST_AGE_SECONDS, module.MAX_AGE_SECONDS)
        design = (ROOT / "docs/design/sealed-batches-first-launch.md").read_text(encoding="utf-8")
        self.assertIn("epoch that an instance prefers has less than three days of seal window left.",
                      " ".join(design.split()))
        self.assertEqual(window.MIN_SEAL_SECONDS, 72 * HOUR)

    def test_keys_that_are_made_in_time_raise_no_alarm(self) -> None:
        """The next key is due when the newest has four days left. A gateway that has just
        started can prefer the one before until the new one is half a day old. That
        leaves half a day for a release that is under way when a key is due."""
        source = (ROOT / "enclave-go/internal/custody/limits.go").read_text(encoding="utf-8")

        def hours(name: str, unit: str) -> int:
            return int(re.search(rf"^\t{name} int64 = (\d+) \* {unit}60 \* 60$", source, re.MULTILINE)[1])

        due, old = hours("rotationMarginSeconds", r"24 \* ") * 24, hours("oldEpochSeconds", "")
        self.assertEqual((due, old), (96, 12))
        self.assertEqual((due - old) * HOUR - window.MIN_SEAL_SECONDS, 12 * HOUR)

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
