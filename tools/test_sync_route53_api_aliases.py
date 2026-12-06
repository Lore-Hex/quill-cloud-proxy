#!/usr/bin/env python3

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import traceback
import unittest
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("sync-route53-api-aliases.py")
SPEC = importlib.util.spec_from_file_location("sync_route53_api_aliases", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
SYNC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SYNC)
# The script before the gateway balancer's step 4: with the setting off the
# copy still behaves as it did (tools/test_sync_route53_balancer.py,
# TodaysCopyTests, checks that this file is that script).
BEFORE_PATH = Path(__file__).parent / "testdata/before-step4/sync-route53-api-aliases.py"
BEFORE_SPEC = importlib.util.spec_from_file_location("sync_route53_api_aliases_before_step4_here", BEFORE_PATH)
assert BEFORE_SPEC is not None and BEFORE_SPEC.loader is not None
BEFORE = importlib.util.module_from_spec(BEFORE_SPEC)
BEFORE_SPEC.loader.exec_module(BEFORE)

# Nobody's hosts, as in tools/test_sync_route53_balancer.py: the shared address
# space of RFC 6598. The copy refuses the documentation ranges of RFC 5737,
# which `ipaddress` calls private. LB stands in for the gateway load
# balancer's address and is not it.
VM_A, VM_B, LB = "100.64.1.11", "100.64.1.12", "100.64.1.200"
DRAIN_RECORD = "_rollout-drain.api.trustedrouter.com."
MIXED, OFF = '"v3;balancer=mixed"', '"v2"'


class Route53AliasSyncTests(unittest.TestCase):
    def test_delegation_failure_still_reconciles_ordinary_aliases(self) -> None:
        with (
            mock.patch.object(SYNC, "parse_args", return_value=mock.Mock(apply=True)),
            mock.patch.object(SYNC, "provision_confidential_challenge_delegations", side_effect=RuntimeError("DNS unavailable")),
            mock.patch.object(SYNC, "source_ips", return_value=["34.1.1.1", "34.1.1.2"]),
            mock.patch.object(SYNC, "current_alias_ips", return_value=[]),
            mock.patch.object(SYNC, "apply_alias") as publish,
        ):
            self.assertEqual(SYNC.main(), 1)
        self.assertEqual(publish.call_count, len(SYNC.ALIASES))

    def test_certificate_delegations_never_publish_api_membership(self) -> None:
        with (
            mock.patch.object(SYNC, "current_alias_record", return_value=None),
            mock.patch.object(SYNC, "run_json", return_value={}) as run,
        ):
            SYNC.provision_confidential_challenge_delegations(apply=True)
        self.assertEqual(run.call_count, 4)
        for call in run.call_args_list:
            command = call.args[0]
            batch = json.loads(command[command.index("--change-batch") + 1])
            record = batch["Changes"][0]["ResourceRecordSet"]
            self.assertEqual(record["Type"], "CNAME")
            owner = record["Name"].split(".")[3]
            tier = record["Name"].split(".")[2]
            self.assertIn(tier, {"confidential", "trusted"})
            self.assertEqual(record["Name"], f"_acme-challenge.api.{tier}.{owner}.com.")
            self.assertEqual(record["ResourceRecords"], [{"Value": f"_acme-challenge.api-{tier}-{owner}.trustedrouter.com."}])

    def test_certificate_delegations_are_idempotent(self) -> None:
        def current(alias, record_type):
            self.assertEqual(record_type, "CNAME")
            owner = alias.name.split(".")[3]
            tier = alias.name.split(".")[2]
            return {"ResourceRecords": [{"Value": f"_acme-challenge.api-{tier}-{owner}.trustedrouter.com."}]}
        with (
            mock.patch.object(SYNC, "current_alias_record", side_effect=current),
            mock.patch.object(SYNC, "run_json") as run,
        ):
            SYNC.provision_confidential_challenge_delegations(apply=True)
        run.assert_not_called()

    def test_aliases_are_independent_direct_records(self) -> None:
        names = {alias.name for alias in SYNC.ALIASES}
        self.assertEqual(
            names,
            {"api.allyrouter.com.", "api.uptimerouter.com.",
             "api.trusted.allyrouter.com.", "api.trusted.uptimerouter.com.",
             "api.confidential.allyrouter.com.", "api.confidential.uptimerouter.com."},
        )

    def test_confidential_aliases_use_only_policy_qualified_source(self) -> None:
        for alias in SYNC.ALIASES:
            if ".trusted." in alias.name:
                self.assertEqual(alias.source, "api.trusted.trustedrouter.com.")
            if ".confidential." in alias.name:
                self.assertEqual(alias.source, "api.confidential.trustedrouter.com.")
        with mock.patch.object(SYNC, "run_json", return_value=[]):
            self.assertEqual(SYNC.source_ips(SYNC.CONFIDENTIAL_SOURCE_RECORD), [])
            with self.assertRaises(ValueError):
                SYNC.source_ips()

    def test_confidential_removal_uses_exact_record_not_last_good(self) -> None:
        alias = SYNC.ALIASES[0]
        current = {"Name": alias.name, "Type": "A", "TTL": 300,
                   "ResourceRecords": [{"Value": "34.11.89.24"}]}
        with (
            mock.patch.object(SYNC, "current_alias_record", return_value=current),
            mock.patch.object(SYNC, "run_json", return_value={"ChangeInfo": {"Id": "change"}}) as run,
        ):
            SYNC.apply_alias(alias, [])
        import json
        command = run.call_args.args[0]
        batch = json.loads(command[command.index("--change-batch") + 1])
        self.assertEqual(batch["Changes"], [{"Action": "DELETE", "ResourceRecordSet": current}])
        with self.assertRaises(ValueError):
            SYNC.apply_alias(SYNC.AliasRecord("zone", "api.allyrouter.com."), [])

    def test_normalizes_and_sorts_public_ipv4(self) -> None:
        self.assertEqual(
            SYNC.normalized_ipv4(
                ["34.11.89.24", "34.141.142.209", "34.11.89.24"]
            ),
            ["34.11.89.24", "34.141.142.209"],
        )

    def test_rejects_too_small_or_private_source_set(self) -> None:
        with self.assertRaisesRegex(ValueError, "only 1 healthy"):
            SYNC.normalized_ipv4(["34.11.89.24"])
        with self.assertRaisesRegex(ValueError, "public IPv4"):
            SYNC.normalized_ipv4(["10.0.0.1", "34.11.89.24"])

    def test_change_batch_is_an_a_record_upsert(self) -> None:
        alias = SYNC.AliasRecord("ZONE", "api.example.com.")
        batch = SYNC.change_batch(alias, ["34.11.59.111", "34.11.89.24"])
        change = batch["Changes"][0]
        self.assertEqual(change["Action"], "UPSERT")
        record = change["ResourceRecordSet"]
        self.assertEqual(record["Name"], "api.example.com.")
        self.assertEqual(record["Type"], "A")
        self.assertEqual(record["TTL"], 60)
        self.assertEqual(
            record["ResourceRecords"],
            [{"Value": "34.11.59.111"}, {"Value": "34.11.89.24"}],
        )

    def test_command_failure_reports_stderr(self) -> None:
        failure = subprocess.CalledProcessError(
            254,
            ["aws", "route53", "list-resource-record-sets"],
            stderr="The security token included in the request is expired",
        )
        with mock.patch.object(SYNC.subprocess, "run", side_effect=failure):
            with self.assertRaisesRegex(
                RuntimeError,
                "aws route53 list-resource-record-sets failed with exit 254: "
                "The security token included in the request is expired",
            ) as raised:
                SYNC.run_json(["aws", "route53", "list-resource-record-sets"])
        # Not chained to the failed command: its command line, a change batch
        # that can carry the balancer's address included, is never printed,
        # whatever main() redacts after it.
        failure.cmd = ["aws", "route53", "change-resource-record-sets", "--change-batch", f'"{LB}"']
        with mock.patch.object(SYNC.subprocess, "run", side_effect=failure), \
                self.assertRaises(RuntimeError) as raised:
            SYNC.run_json(failure.cmd)
        printed = "".join(traceback.format_exception(type(raised.exception), raised.exception,
                                                     raised.exception.__traceback__))
        self.assertNotIn("--change-batch", printed)
        self.assertNotIn(LB, printed)

    def test_invalid_command_json_has_operation_context(self) -> None:
        result = subprocess.CompletedProcess(
            ["gcloud", "dns", "record-sets"],
            0,
            stdout="not-json",
            stderr="",
        )
        with mock.patch.object(SYNC.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(
                RuntimeError,
                "gcloud dns record-sets returned invalid JSON",
            ):
                SYNC.run_json(["gcloud", "dns", "record-sets"])


class Fleet:
    """What gcloud and the aws CLI answer, and what Route 53 holds.

    `once` maps words of a command to one answer given in place of the real
    one, the first time only: an exception is raised, anything else returned.
    `always` does the same every time, raising a new exception of the same
    kind and message each time.
    """

    def __init__(self, state: object, *, address: object = LB, sources: dict[str, object] | None = None,
                 backups: dict[str, list[str]] | None = None, once: dict[str, object] | None = None,
                 always: dict[str, object] | None = None) -> None:
        self.state, self.address = state, address
        self.sources: dict[str, object] = {SYNC.SOURCE_RECORD: [VM_A, VM_B],
                                           SYNC.CONFIDENTIAL_SOURCE_RECORD: [VM_A, VM_B],
                                           SYNC.TRUSTED_SOURCE_RECORD: [VM_A, VM_B]}
        self.sources.update(sources or {})
        self.backups = {alias.name: [VM_A, VM_B, LB] for alias in SYNC.ALIASES}
        self.backups.update(backups or {})
        self.once = dict(once or {})
        self.always = dict(always or {})
        self.commands: list[list[str]] = []
        self.changes: dict[str, list[str] | None] = {}
        # Each command run with a time limit (run_json's timeout), and the limit.
        self.timed: list[tuple[str, float]] = []

    def __call__(self, command: list[str], timeout: float | None = None) -> object:
        self.commands.append(list(command))
        words = " ".join(command)
        if timeout is not None:
            self.timed.append((words, timeout))
        for needle in list(self.once):
            if needle in words:
                answer = self.once.pop(needle)
                if isinstance(answer, BaseException):
                    raise answer
                return answer
        for needle, answer in self.always.items():
            if needle in words:
                if isinstance(answer, BaseException):
                    raise type(answer)(*answer.args)
                return answer
        if command[:3] == ["gcloud", "dns", "record-sets"] and "TXT" in command:
            return [{"name": DRAIN_RECORD, "type": "TXT", "rrdatas": [self.state]}] if self.state else []
        if "addresses describe" in words:
            if isinstance(self.address, BaseException):
                raise self.address
            return {"name": "tr-gateway-lb", "address": self.address}
        if command[:3] == ["gcloud", "dns", "record-sets"]:
            name = command[command.index("--name") + 1]
            value = self.sources.get(name)
            if isinstance(value, BaseException):
                raise value
            return [] if value is None else [{"name": name, "type": "A", "ttl": 60, "rrdatas": list(value)}]
        if command[:3] == ["aws", "route53", "list-resource-record-sets"]:
            name = command[command.index("--start-record-name") + 1]
            kind = command[command.index("--start-record-type") + 1]
            if kind == "A" and self.backups.get(name):
                return {"ResourceRecordSets": [{"Name": name, "Type": "A", "TTL": 60, "ResourceRecords": [
                    {"Value": value} for value in self.backups[name]]}]}
            if kind == "CNAME":
                tier, owner = name.split(".")[2], name.split(".")[-3]
                return {"ResourceRecordSets": [{"Name": name, "Type": "CNAME", "TTL": 60, "ResourceRecords": [
                    {"Value": f"_acme-challenge.api-{tier}-{owner}.trustedrouter.com."}]}]}
            return {"ResourceRecordSets": []}
        if command[:3] == ["aws", "route53", "change-resource-record-sets"]:
            for change in json.loads(command[command.index("--change-batch") + 1])["Changes"]:
                record = change["ResourceRecordSet"]
                if change["Action"] == "UPSERT":
                    self.backups[record["Name"]] = [item["Value"] for item in record["ResourceRecords"]]
                    self.changes[record["Name"]] = self.backups[record["Name"]]
                else:
                    self.backups.pop(record["Name"], None)
                    self.changes[record["Name"]] = None
            return {"ChangeInfo": {"Id": f"/change/{len(self.changes)}"}}
        raise AssertionError(f"unexpected command: {command}")

    def reads(self, needle: str) -> int:
        return sum(needle in " ".join(command) for command in self.commands)


def copy(fleet: Fleet, *arguments: str, module=SYNC, stderr: io.StringIO | None = None,
         sleep: object = None, fresh: bool = True) -> tuple[object, str, str]:
    """main() against `fleet`: what it returned or raised, and what it printed
    (on `stderr`, if given, as its standard error). `sleep` is what a wait
    between two attempts raises, if anything. With `fresh` false, what an
    earlier run left is not cleared first."""
    if fresh:
        module._VIEW.clear()
    with mock.patch.object(module, "run_json", side_effect=fleet), \
            mock.patch.object(module.time, "sleep", side_effect=sleep), \
            mock.patch.object(sys, "argv", ["sync-route53-api-aliases.py", *arguments]), \
            contextlib.redirect_stdout(io.StringIO()) as out, \
            contextlib.redirect_stderr(io.StringIO() if stderr is None else stderr) as err:
        try:
            outcome: object = module.main()
        except BaseException as exc:  # noqa: BLE001 - the outcome under test, KeyboardInterrupt included
            outcome = exc
    module._VIEW.clear()
    return outcome, out.getvalue(), err.getvalue()


ORDINARY_READ = "--name api.trustedrouter.com. --type A"
ADDRESS_READ = "addresses describe"


def without_the_address_read(commands: list[list[str]]) -> list[list[str]]:
    """`commands` less the one read of the balancer's address a copy makes
    with `off`, only to redact it (BalancerView.redact_only). Fails unless
    there is exactly one."""
    reads = [command for command in commands if ADDRESS_READ in " ".join(command)]
    assert len(reads) == 1, reads
    return [command for command in commands if command is not reads[0]]
FIRST_CHANGE = "change-resource-record-sets"
BACKUP_READ = "--start-record-name api.allyrouter.com. --start-record-type A"


class Unprintable(Exception):
    """An error whose own __str__ fails, as one from a library can."""

    def __str__(self) -> str:
        raise ValueError("this error cannot be put into words")


class AnyFailedCopyFollowsTheWithdrawalTests(unittest.TestCase):
    """A pass took the balancer's address out of every canonical record; every
    backup name still holds it. Whatever stops the copy part way, with the
    setting on, must not leave a backup name publishing it."""

    # Each fails once, then answers: the withdrawal that follows can complete.
    FAILURES: dict[str, tuple[str, object]] = {
        "a canonical record cannot be read": (
            ORDINARY_READ, RuntimeError("gcloud dns record-sets failed with exit 1: backend unavailable")),
        "gcloud cannot be started": (ORDINARY_READ, FileNotFoundError(2, "No such file or directory", "gcloud")),
        "a backup name cannot be read": (
            BACKUP_READ, RuntimeError("aws route53 list-resource-record-sets failed with exit 255: throttled")),
        "a backup name holds what no copy writes": (BACKUP_READ, {"ResourceRecordSets": [
            {"Name": "api.allyrouter.com.", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "10.0.0.9"}]}]}),
        "Route 53 refuses a change": (
            FIRST_CHANGE, RuntimeError("aws route53 change-resource-record-sets failed with exit 254: throttled")),
        "Route 53 answers a change without an ID": (FIRST_CHANGE, {"ChangeInfo": {}}),
        "the run is cancelled": (FIRST_CHANGE, KeyboardInterrupt()),
    }

    def test_every_failure_withdraws_the_balancer_from_every_backup_name_and_off_is_unchanged(self) -> None:
        for name, (needle, answer) in self.FAILURES.items():
            with self.subTest(failure=name, setting="mixed"):
                fleet = Fleet(MIXED, once={needle: answer})
                outcome, out, err = copy(fleet, "--apply")
                # It still fails, with what stopped it.
                self.assertIsInstance(outcome, BaseException)
                if isinstance(answer, BaseException):
                    self.assertIs(outcome, answer)
                self.assertEqual(fleet.backups, {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES})
                self.assertNotIn(LB, out + err)
            with self.subTest(failure=name, setting="off"):
                # The names the copy never reached are left and nothing more
                # is read but the balancer's address, to redact it: the same
                # commands, output and outcome as the script from before
                # step 4.
                backups = {alias.name: [VM_A] for alias in SYNC.ALIASES}
                before = Fleet(OFF, backups=backups, once={needle: answer})
                after = Fleet(OFF, backups=backups, once={needle: answer})
                was, now = copy(before, "--apply", module=BEFORE), copy(after, "--apply")
                self.assertEqual(repr(now[0]), repr(was[0]))
                self.assertEqual(now[1:], was[1:])
                self.assertEqual(without_the_address_read(after.commands), before.commands)
                self.assertEqual(after.changes, before.changes)
                # It did stop part way.
                self.assertLess(len(after.changes), len(SYNC.ALIASES))
        # Under `off`, names that still hold the address from `mixed` keep it
        # after a failure: nothing is withdrawn.
        fleet = Fleet(OFF, once={FIRST_CHANGE: RuntimeError("throttled")})
        self.assertIsInstance(copy(fleet, "--apply")[0], RuntimeError)
        self.assertEqual(fleet.changes, {})
        self.assertTrue(all(LB in fleet.backups[alias.name] for alias in SYNC.ALIASES))

    def test_a_failure_that_lasts_still_withdraws_from_the_other_sources_names(self) -> None:
        # The ordinary record cannot be read at all: its names cannot be
        # judged, and that is said; the trusted names after it still are.
        failure = RuntimeError("gcloud dns record-sets failed with exit 1: backend unavailable")
        fleet = Fleet(MIXED, sources={SYNC.SOURCE_RECORD: failure})
        outcome, out, err = copy(fleet, "--apply")
        self.assertIs(outcome, failure)
        for alias in SYNC.ALIASES:
            expected = [VM_A, VM_B, LB] if alias.source == SYNC.SOURCE_RECORD else [VM_A, VM_B]
            self.assertEqual(fleet.backups[alias.name], expected, alias.name)
        self.assertIn(f"copied from {SYNC.SOURCE_RECORD} were not checked", err)
        self.assertNotIn(LB, out + err)

    def test_a_failure_whose_address_cannot_be_read_says_so(self) -> None:
        fleet = Fleet(MIXED, address=RuntimeError("gcloud compute addresses failed"),
                      once={FIRST_CHANGE: RuntimeError("throttled")})
        outcome, _, err = copy(fleet, "--apply")
        self.assertIsInstance(outcome, RuntimeError)
        self.assertIn(SYNC.ADDRESS_UNREAD, err)
        self.assertEqual(fleet.changes, {})


ALLY_WRITE = '"Name":"api.allyrouter.com."'


class OneBackupNameDoesNotStopItsSiblingsTests(unittest.TestCase):
    """The withdrawal takes each backup name on its own. Every source has lost
    the balancer's address and every backup name still holds it; one name,
    api.allyrouter.com., keeps failing. It keeps what it holds and the run
    fails, but api.uptimerouter.com. (another zone, the same source) and the
    names of every other source still lose the address."""

    # Each fails every time it is asked, the withdrawal's own attempt
    # included. The CLI's text is printed with the failure and can name any
    # address: the first names the balancer's.
    PERSISTENT: dict[str, dict[str, object]] = {
        "its zone refuses access": dict(always={BACKUP_READ: RuntimeError(
            "aws route53 list-resource-record-sets failed with exit 254: An error occurred (AccessDenied) "
            f"reading a record that holds {LB}")}),
        "it holds what no copy writes": dict(backups={"api.allyrouter.com.": [VM_A, LB, "10.0.0.9"]}),
        "its writes are refused": dict(always={ALLY_WRITE: RuntimeError(
            "aws route53 change-resource-record-sets failed with exit 254: An error occurred (AccessDenied)")}),
        "the aws CLI cannot be started": dict(always={BACKUP_READ: FileNotFoundError(
            2, "No such file or directory", "aws")}),
        "the aws CLI does not finish": dict(always={BACKUP_READ: subprocess.TimeoutExpired(
            ["aws", "route53", "list-resource-record-sets"], 60)}),
        # Errors of kinds no one listed: a KeyError and a TypeError.
        "its answer cannot be understood": dict(always={BACKUP_READ: {"ResourceRecordSets": {"oops": 1}}}),
        "its answer is not a list": dict(always={BACKUP_READ: {"ResourceRecordSets": 5}}),
    }

    def test_a_name_that_keeps_failing_leaves_its_siblings_withdrawn_and_fails_the_run(self) -> None:
        for name, failure in self.PERSISTENT.items():
            for arguments in (("--apply", "--withdrawal-only"), ("--apply",)):
                with self.subTest(failure=name, arguments=arguments):
                    fleet = Fleet(MIXED, **failure)
                    held = list(fleet.backups["api.allyrouter.com."])
                    outcome, out, err = copy(fleet, *arguments)
                    if "--withdrawal-only" in arguments:
                        self.assertEqual(outcome, 1, err)
                    else:
                        # What stopped the copy, raised again.
                        self.assertIsInstance(outcome, Exception)
                        self.assertNotIn(LB, str(outcome))
                    expected = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES}
                    expected["api.allyrouter.com."] = held
                    self.assertEqual(fleet.backups, expected)
                    # The name is reported, redacted, and its source is not
                    # reported as unchecked: its other name was checked.
                    self.assertIn("api.allyrouter.com. could not be read or changed: ", err)
                    self.assertIn("it may still hold the balancer's address", err)
                    self.assertNotIn(f"copied from {SYNC.SOURCE_RECORD} were not checked", err)
                    self.assertNotIn(LB, out + err)

    def test_a_dry_run_reports_the_same_and_changes_nothing(self) -> None:
        fleet = Fleet(MIXED, **self.PERSISTENT["its zone refuses access"])
        outcome, out, err = copy(fleet, "--withdrawal-only")
        self.assertEqual(outcome, 1, err)
        self.assertEqual(fleet.changes, {})
        self.assertIn("api.uptimerouter.com. ", out)
        self.assertIn("api.allyrouter.com. could not be read or changed: ", err)
        self.assertNotIn(LB, out + err)

    def test_a_name_whose_failure_cannot_be_put_into_words_is_reported_by_its_kind(self) -> None:
        for arguments in (("--apply", "--withdrawal-only"), ("--apply",)):
            with self.subTest(arguments=arguments):
                fleet = Fleet(MIXED, always={BACKUP_READ: Unprintable()})
                held = list(fleet.backups["api.allyrouter.com."])
                outcome, out, err = copy(fleet, *arguments)
                if "--withdrawal-only" in arguments:
                    self.assertEqual(outcome, 1, err)
                else:
                    self.assertIs(type(outcome), Unprintable)
                expected = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES}
                expected["api.allyrouter.com."] = held
                self.assertEqual(fleet.backups, expected)
                self.assertIn("api.allyrouter.com. could not be read or changed: Unprintable; ", err)
                self.assertNotIn(f"copied from {SYNC.SOURCE_RECORD} were not checked", err)
                self.assertNotIn(LB, out + err)

    def test_a_source_that_fails_in_any_way_leaves_the_other_sources_withdrawn(self) -> None:
        # Reading the ordinary source fails with an error of a kind no one
        # listed, or one that cannot be put into words; the trusted names,
        # read after it, are still withdrawn.
        for failure, said in ((KeyError("rrdatas"), "'rrdatas'"), (Unprintable(), "Unprintable")):
            for arguments in (("--apply", "--withdrawal-only"), ("--apply",)):
                with self.subTest(failure=type(failure).__name__, arguments=arguments):
                    fleet = Fleet(MIXED, always={ORDINARY_READ: failure})
                    outcome, out, err = copy(fleet, *arguments)
                    if "--withdrawal-only" in arguments:
                        self.assertEqual(outcome, 1, err)
                    else:
                        self.assertIs(type(outcome), type(failure))
                    for alias in SYNC.ALIASES:
                        expected = [VM_A, VM_B, LB] if alias.source == SYNC.SOURCE_RECORD else [VM_A, VM_B]
                        self.assertEqual(fleet.backups[alias.name], expected, alias.name)
                    self.assertIn(f"copied from {SYNC.SOURCE_RECORD} were not checked for the "
                                  f"balancer's address: {said}", err)
                    self.assertNotIn(LB, out + err)

    def test_a_cancellation_while_a_failure_is_reported_is_raised_redacted(self) -> None:
        # One backup name's read fails naming the address, and the run is
        # cancelled while that failure is reported: the cancellation is
        # raised while the failure is handled, so it would print it.
        failure = RuntimeError("aws route53 list-resource-record-sets failed with exit 254: An error occurred "
                               f"(AccessDenied) reading a record that holds {LB}")
        for then in (KeyboardInterrupt(), SystemExit(2)):
            for arguments in (("--apply", "--withdrawal-only"), ("--apply",)):
                with self.subTest(then=type(then).__name__, arguments=arguments):
                    stderr = CancelledWhileReporting(type(then)(*then.args))
                    outcome, out, err = copy(Fleet(MIXED, always={BACKUP_READ: failure}), *arguments,
                                             stderr=stderr)
                    self.assertTrue(stderr.cancelled)
                    self.assertIs(type(outcome), type(then))
                    printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
                    self.assertNotIn(LB, printed + out + err)
                    if isinstance(then, SystemExit):
                        self.assertEqual(outcome.code, 2)  # its status is kept


class CancelledWhileReporting(io.StringIO):
    """Standard error on which the first report that says `said` (by default,
    of a backup name that could not be read or changed) is cancelled with
    `then`."""

    def __init__(self, then: BaseException, said: str = "could not be read or changed") -> None:
        super().__init__()
        self.then, self.said, self.cancelled = then, said, False

    def write(self, text: str) -> int:
        if not self.cancelled and self.said in text:
            self.cancelled = True
            raise self.then
        return super().write(text)


def mixed_copy_whose_write_fails(cli_error: str, address: object = LB):
    """A copy under `mixed` that adds the balancer's address to one backup
    name, and a stand-in for subprocess.run whose aws CLI refuses that write,
    printing `cli_error`. Returns the world, the refused commands, the
    stand-in."""
    backups = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES if alias.source != SYNC.SOURCE_RECORD}
    backups["api.allyrouter.com."] = [VM_A]
    fleet = Fleet(MIXED, address=address, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]}, backups=backups)
    refused: list[list[str]] = []

    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        if "change-resource-record-sets" in command and not refused:
            refused.append(command)
            raise subprocess.CalledProcessError(254, command, stderr=cli_error)
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps(fleet(command)), stderr="")

    return fleet, refused, run


class CancelledAfterTheRefusedWrite(Fleet):
    """A Fleet whose first write is refused (`once`), and whose next command,
    the withdrawal's first read, is cancelled with `then`."""

    def __init__(self, *args: object, then: BaseException, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        self.then, self.cancelled = then, False

    def __call__(self, command: list[str], timeout: float | None = None) -> object:
        if FIRST_CHANGE not in self.once and not self.cancelled:
            self.cancelled = True
            self.commands.append(list(command))
            raise self.then
        return super().__call__(command, timeout)


# Run in a fresh interpreter, which prints a failure that main() raises as a
# workflow log shows it: the traceback on stderr, and an exit status.
CHILD = """
import sys
sys.path.insert(0, sys.argv[1])
import test_sync_route53_api_aliases as here
address = here.LB if sys.argv[3] == "readable" else RuntimeError("gcloud compute addresses failed with exit 1")
_, _, run = here.mixed_copy_whose_write_fails(sys.argv[2], address)
here.SYNC.subprocess.run = run
here.SYNC.time.sleep = lambda seconds: None
sys.argv = ["sync-route53-api-aliases.py", "--apply"]
raise SystemExit(here.SYNC.main())
"""


class RaisedAgainRedactedTests(unittest.TestCase):
    """Under `mixed` the copy raises a failure again once the withdrawal has
    run, and Python prints it with its traceback, in a log that may be
    public. A failed command's message carries what the CLI printed
    (run_json), and that can name the balancer's address."""

    CLI_ERROR = ("An error occurred (InvalidChangeBatch) when calling the ChangeResourceRecordSets operation: "
                 f"value {LB} for api.allyrouter.com. was rejected")

    def test_the_log_shows_the_failure_redacted_and_the_run_fails(self) -> None:
        # With the address unreadable, any address could be the balancer's:
        # every one is redacted.
        for address, redacted in (("readable", "<balancer>"), ("unreadable", "<address>")):
            with self.subTest(address=address):
                completed = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
                    [sys.executable, "-c", CHILD, str(Path(__file__).resolve().parent), self.CLI_ERROR, address],
                    capture_output=True, text=True, timeout=120, check=False,
                    env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
                printed = completed.stdout + completed.stderr
                self.assertNotIn(LB, printed)
                self.assertEqual(completed.returncode, 1, printed)
                # Still said, with the address redacted, and once: not
                # chained to the original.
                self.assertIn("change-resource-record-sets failed with exit 254: "
                              "An error occurred (InvalidChangeBatch)", completed.stderr)
                self.assertIn(f"value {redacted} for api.allyrouter.com. was rejected", completed.stderr)
                self.assertEqual(completed.stderr.count("InvalidChangeBatch"), 1, printed)
                self.assertEqual(SYNC.ADDRESS_UNREAD in completed.stderr, address == "unreadable")

    @staticmethod
    def main_with(run) -> tuple[BaseException, str, str]:
        """main() with `run` for subprocess.run: what it raised, and printed."""
        SYNC._VIEW.clear()
        with mock.patch.object(SYNC.subprocess, "run", side_effect=run), \
                mock.patch.object(SYNC.time, "sleep"), \
                mock.patch.object(sys, "argv", ["sync-route53-api-aliases.py", "--apply"]), \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                SYNC.main()
            except BaseException as exc:  # noqa: BLE001 - the outcome under test
                raised = exc
            else:
                raise AssertionError("main() did not fail")
        SYNC._VIEW.clear()
        return raised, out.getvalue(), err.getvalue()

    def test_the_failure_is_raised_again_redacted_and_unchained(self) -> None:
        _, refused, run = mixed_copy_whose_write_fails(self.CLI_ERROR)
        exc, out, err = self.main_with(run)
        # What the CLI was given named the address, as its answer does.
        self.assertIn(LB, refused[0][refused[0].index("--change-batch") + 1])
        self.assertIs(type(exc), RuntimeError)
        printed = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        self.assertNotIn(LB, printed + out + err)
        self.assertIn("value <balancer> for api.allyrouter.com. was rejected", str(exc))
        self.assertIsNone(exc.__cause__)
        self.assertTrue(exc.__suppress_context__)

    def test_the_redacted_failure_keeps_the_frames_it_came_through(self) -> None:
        exc, _, _ = self.main_with(mixed_copy_whose_write_fails(self.CLI_ERROR)[2])
        frames = [frame.name for frame in traceback.extract_tb(exc.__traceback__)]
        self.assertIn("apply_alias", frames)
        self.assertIn("run_json", frames)

    def test_a_kind_that_cannot_be_made_from_a_message_is_raised_as_a_runtime_error(self) -> None:
        batch = json.dumps({"Changes": [{"ResourceRecordSet": {"ResourceRecords": [{"Value": LB}]}}]})
        for failure in (subprocess.CalledProcessError(254, ["aws", "route53", "change-resource-record-sets",
                                                            "--change-batch", batch]),
                        UnicodeDecodeError("utf-8", b"\xff", 0, 1, f"invalid start byte in the answer for {LB}")):
            with self.subTest(kind=type(failure).__name__):
                fleet = Fleet(MIXED, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]}, once={BACKUP_READ: failure})
                outcome, out, err = copy(fleet, "--apply")
                self.assertIs(type(outcome), RuntimeError)
                self.assertIn("<balancer>", str(outcome))
                printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
                self.assertNotIn(LB, printed + out + err)

    def test_a_replacement_that_still_names_it_is_a_runtime_error(self) -> None:
        class Computed(Exception):
            def __str__(self) -> str:
                return f"computed from {LB}"

        for address in (LB, None):
            with self.subTest(address=address):
                redacted = SYNC.without_address(Computed("x"), address)
                self.assertIs(type(redacted), RuntimeError)
                printed = "".join(traceback.format_exception(type(redacted), redacted, redacted.__traceback__))
                self.assertNotIn(LB, printed)

    def test_a_cancellation_during_the_withdrawal_is_raised_redacted(self) -> None:
        # The copy's write is refused; the withdrawal that follows is
        # cancelled at its first read. The cancellation is raised while the
        # refusal is handled, so a refusal that names the address would be
        # printed with it. Either way the cancellation ends the run, not
        # the refusal.
        refusals = {
            "names the address": f"aws route53 change-resource-record-sets failed with exit 254: {self.CLI_ERROR}",
            "names no address": "aws route53 change-resource-record-sets failed with exit 254: throttled",
        }
        backups = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES if alias.source != SYNC.SOURCE_RECORD}
        backups["api.allyrouter.com."] = [VM_A]
        for refusal, message in refusals.items():
            for then in (KeyboardInterrupt(), SystemExit(2)):
                with self.subTest(refusal=refusal, then=type(then).__name__):
                    fleet = CancelledAfterTheRefusedWrite(
                        MIXED, then=type(then)(*then.args), sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]},
                        backups=dict(backups), once={FIRST_CHANGE: RuntimeError(message)})
                    outcome, out, err = copy(fleet, "--apply")
                    self.assertIs(type(outcome), type(then))
                    self.assertTrue(fleet.cancelled)
                    printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
                    self.assertNotIn(LB, printed + out + err)
                    if isinstance(then, SystemExit):
                        self.assertEqual(outcome.code, 2)  # its status is kept

    def test_a_cancelled_withdrawal_only_that_names_no_address_is_raised_as_it_is(self) -> None:
        # --withdrawal-only cancelled at a backup name's read or at its write,
        # with nothing in what Python prints for the cancellation naming the
        # address: it is raised as it is, not turned into a failed run. A
        # KeyboardInterrupt stays one, and SystemExit(2) still exits 2.
        for at in (BACKUP_READ, FIRST_CHANGE):
            for then in (KeyboardInterrupt(), SystemExit(2)):
                with self.subTest(at=at, then=type(then).__name__):
                    fleet = Fleet(MIXED, once={at: type(then)(*then.args)})
                    outcome, out, err = copy(fleet, "--apply", "--withdrawal-only")
                    self.assertIs(type(outcome), type(then))
                    self.assertNotIn(at, fleet.once)  # cancelled where it was meant to be
                    printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
                    self.assertNotIn(LB, printed + out + err)
                    if isinstance(then, SystemExit):
                        self.assertEqual(outcome.code, 2)  # its status is kept

    def test_a_failure_that_cannot_be_put_into_words_is_still_redacted(self) -> None:
        # The copy's own failure has a __str__ that fails, and the exception
        # chained to it names the address.
        for address in (LB, RuntimeError("gcloud compute addresses failed with exit 1")):
            with self.subTest(address="readable" if address == LB else "unreadable"):
                failure = Unprintable()
                failure.__context__ = RuntimeError(
                    f"aws route53 list-resource-record-sets failed with exit 254: value {LB}")
                fleet = Fleet(MIXED, address=address, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]},
                              once={BACKUP_READ: failure})
                outcome, out, err = copy(fleet, "--apply")
                self.assertIs(type(outcome), Unprintable)
                printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
                self.assertNotIn(LB, printed + out + err)

    def test_with_the_address_unreadable_every_address_in_the_failure_is_redacted(self) -> None:
        refused = RuntimeError("aws route53 change-resource-record-sets failed with exit 254: "
                               f"values {LB} and {VM_B} were rejected, and 1{LB}")
        fleet = Fleet(MIXED, address=RuntimeError("gcloud compute addresses failed with exit 1"),
                      sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]}, backups={"api.allyrouter.com.": [VM_A]},
                      always={ALLY_WRITE: refused})
        outcome, out, err = copy(fleet, "--apply")
        self.assertIs(type(outcome), RuntimeError)
        self.assertIn("values <address> and <address> were rejected, and 1<address>", str(outcome))
        printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
        for address in (LB, VM_A, VM_B):
            self.assertNotIn(address, printed + out + err)
        self.assertIn(SYNC.ADDRESS_UNREAD, err)

    def test_with_the_address_unreadable_an_address_next_to_digits_or_dots_is_redacted_whole(self) -> None:
        # Glued to other digits, or overlapping another dotted address, it
        # is still found, and every character of it is redacted.
        for written, redacted in ((f"1{LB}", "1<address>"), (f"{LB}1", "<address>1"), (f"5.{LB}", "<address>")):
            with self.subTest(written=written):
                self.assertEqual(SYNC._redact(f"value {written} was rejected", None),
                                 f"value {redacted} was rejected")

    def test_with_the_setting_off_a_failure_that_does_not_name_it_is_raised_as_it_is(self) -> None:
        refused = RuntimeError(f"aws route53 change-resource-record-sets failed with exit 254: value {VM_B}")
        fleet = Fleet(OFF, once={FIRST_CHANGE: refused})
        self.assertIs(copy(fleet, "--apply")[0], refused)
        self.assertEqual(fleet.reads(ADDRESS_READ), 1)

    def test_with_the_setting_off_the_failure_is_raised_again_redacted(self) -> None:
        # The way back (`off`) leaves the address in every backup name a copy
        # under `mixed` wrote, and the first copy after it writes them, in a
        # public log: a refusal's message, or one chained to it, can quote
        # it. Nothing is withdrawn with `off`, as before; the failure is
        # redacted. With the address unreadable, every address is.
        cli_error = f"aws route53 change-resource-record-sets failed with exit 254: {self.CLI_ERROR}"
        chained = RuntimeError("aws route53 list-resource-record-sets failed with exit 255: throttled")
        chained.__context__ = RuntimeError(f"unexpected value {LB}")
        for readable in (True, False):
            for failure, needle in ((RuntimeError(cli_error), FIRST_CHANGE), (chained, BACKUP_READ)):
                with self.subTest(readable=readable, failure=str(failure)[:40]):
                    fleet = Fleet(OFF, address=LB if readable else RuntimeError("gcloud compute addresses failed"),
                                  once={needle: failure})
                    outcome, out, err = copy(fleet, "--apply")
                    self.assertIsInstance(outcome, RuntimeError)
                    printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
                    self.assertNotIn(LB, printed + out + err)
                    self.assertEqual(fleet.reads(ADDRESS_READ), 1)
                    # Nothing follows the address out with `off`.
                    self.assertIn(LB, fleet.backups["api.allyrouter.com."])
                    if needle == FIRST_CHANGE:
                        self.assertIn(f"value {'<balancer>' if readable else '<address>'} for api.allyrouter.com.",
                                      str(outcome))
                    else:
                        self.assertIn("throttled", printed)
                    if not readable:
                        self.assertIn(SYNC.ADDRESS_UNREAD, err)
                        for address in (VM_A, VM_B):
                            self.assertNotIn(address, printed + out + err)

    def test_a_chained_exception_that_names_the_address_is_not_printed(self) -> None:
        # Python prints the exceptions chained to a failure too.
        failure = RuntimeError("aws route53 list-resource-record-sets failed with exit 255: throttled")
        failure.__cause__ = ValueError(f"unexpected value {LB}")
        fleet = Fleet(MIXED, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]}, once={BACKUP_READ: failure})
        outcome, out, err = copy(fleet, "--apply")
        self.assertIsInstance(outcome, RuntimeError)
        self.assertEqual(str(outcome), str(failure))
        printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
        self.assertNotIn(LB, printed + out + err)
        self.assertIn("throttled", printed)

    def test_a_failure_that_does_not_name_it_is_raised_as_it_is(self) -> None:
        failure = RuntimeError("aws route53 list-resource-record-sets failed with exit 255: throttled")
        fleet = Fleet(MIXED, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]}, once={BACKUP_READ: failure})
        self.assertIs(copy(fleet, "--apply")[0], failure)


class BeforeTheAddressIsKnownTests(unittest.TestCase):
    """Until the balancer's address is read, any address could be it: what is
    printed or raised before then, or while it is read, has every IPv4
    address redacted, on both entry points."""

    QUOTED = ("gcloud compute addresses failed with exit 1: ERROR: (gcloud.compute.addresses.describe) "
              f"{LB} did not answer")

    def test_a_cancellation_while_the_address_is_read_prints_no_address(self) -> None:
        # GitHub cancels a step with SIGINT: here during the wait after a
        # first attempt that failed quoting the address, so the cancellation
        # is raised while that failure is handled.
        for arguments in (("--apply",), ("--apply", "--withdrawal-only")):
            for then in (KeyboardInterrupt(), SystemExit(2)):
                with self.subTest(arguments=arguments, then=type(then).__name__):
                    fleet = Fleet(MIXED, once={ADDRESS_READ: RuntimeError(self.QUOTED)})
                    outcome, out, err = copy(fleet, *arguments, sleep=type(then)(*then.args))
                    self.assertIs(type(outcome), type(then))
                    self.assertEqual(fleet.reads(ADDRESS_READ), 1)  # stopped before a second attempt
                    printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
                    self.assertNotIn(LB, printed + out + err)
                    self.assertEqual(fleet.changes, {})  # nothing was copied or withdrawn
                    if isinstance(then, SystemExit):
                        self.assertEqual(outcome.code, 2)  # its status is kept

    def test_the_certificate_delegations_before_the_read_print_no_address(self) -> None:
        # They run before the first source read, which reads the balancer.
        refused = RuntimeError(f"aws route53 list-resource-record-sets failed with exit 254: {LB} was refused")
        fleet = Fleet(MIXED, once={"CNAME": refused})
        outcome, out, err = copy(fleet, "--apply")
        self.assertEqual(outcome, 1, err)
        self.assertIn("confidential certificate delegation failed: aws route53 list-resource-record-sets "
                      "failed with exit 254: <address> was refused", err)
        self.assertNotIn(LB, out + err)
        # A cancellation there, raised while such a failure is handled.
        cancelled = KeyboardInterrupt()
        cancelled.__context__ = refused
        fleet = Fleet(MIXED, once={"CNAME": cancelled})
        outcome, out, err = copy(fleet, "--apply")
        self.assertIs(type(outcome), KeyboardInterrupt)
        printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
        self.assertNotIn(LB, printed + out + err)
        self.assertEqual(fleet.reads(ADDRESS_READ), 0)

    def test_a_cancellation_while_a_failure_is_reported_prints_no_address(self) -> None:
        # Raised in a handler's own body, so with the failure it handles
        # chained to it, and no sibling handler sees it: only main() does.
        # Each failure quotes the address, and nothing is known of it.
        sites = {
            # --withdrawal-only could not read the address, and says so.
            "an unread address": (lambda: Fleet(MIXED, always={ADDRESS_READ: RuntimeError(self.QUOTED)}),
                                  ("--apply", "--withdrawal-only"), SYNC.ADDRESS_UNREAD),
            # A certificate delegation failed, before the view is read.
            "a delegation": (lambda: Fleet(MIXED, once={"CNAME": RuntimeError(
                f"aws route53 list-resource-record-sets failed with exit 254: {LB} was refused")}),
                ("--apply",), "confidential certificate delegation failed"),
            # The copy failed with the address unreadable, and says so.
            "an unreadable view": (lambda: Fleet(
                MIXED, address=RuntimeError("gcloud compute addresses failed with exit 1"),
                sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]}, backups={"api.allyrouter.com.": [VM_A]},
                always={ALLY_WRITE: RuntimeError(f"aws route53 change-resource-record-sets failed with exit 254: {LB}")}),
                ("--apply",), SYNC.ADDRESS_UNREAD),
        }
        for site, (world_of, arguments, said) in sites.items():
            for then in (KeyboardInterrupt(), SystemExit(2)):
                with self.subTest(site=site, then=type(then).__name__):
                    world = world_of()
                    stderr = CancelledWhileReporting(type(then)(*then.args), said)
                    outcome, out, err = copy(world, *arguments, stderr=stderr)
                    self.assertTrue(stderr.cancelled)
                    self.assertIs(type(outcome), type(then))
                    printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
                    self.assertNotIn(LB, printed + out + err)
                    if isinstance(then, SystemExit):
                        self.assertEqual(outcome.code, 2)  # its status is kept

    def test_after_the_read_only_the_balancers_address_is_redacted(self) -> None:
        # Once --withdrawal-only has read it, what main() raises is redacted
        # with it, not with every address: a cancellation whose chain names
        # an instance alone is raised as it is.
        then = KeyboardInterrupt()
        stderr = CancelledWhileReporting(then)
        fleet = Fleet(MIXED, always={BACKUP_READ: RuntimeError(
            f"aws route53 list-resource-record-sets failed with exit 255: {VM_B} throttled")})
        outcome, out, err = copy(fleet, "--apply", "--withdrawal-only", stderr=stderr)
        self.assertIs(outcome, then)
        self.assertIn(VM_B, "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__)))

    def test_a_second_run_in_the_process_starts_knowing_nothing(self) -> None:
        # An earlier run's view, one that redacts nothing, and the address an
        # earlier --withdrawal-only read, another one, do not stand in for
        # this run's: main() starts unknown.
        SYNC._VIEW.clear()
        SYNC._VIEW.append(SYNC.BalancerView(None, True))
        self.addCleanup(SYNC._VIEW.clear)
        SYNC._WITHDRAWAL_ADDRESS.clear()
        SYNC._WITHDRAWAL_ADDRESS.append(VM_A)
        self.addCleanup(SYNC._WITHDRAWAL_ADDRESS.clear)
        fleet = Fleet(MIXED, once={ADDRESS_READ: RuntimeError(self.QUOTED)})
        outcome, out, err = copy(fleet, "--apply", sleep=KeyboardInterrupt(), fresh=False)
        self.assertEqual(fleet.reads(ADDRESS_READ), 1)  # this run's own read
        self.assertIs(type(outcome), KeyboardInterrupt)
        printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
        self.assertNotIn(LB, printed + out + err)

    def test_a_refused_argument_is_printed_redacted(self) -> None:
        # argparse quotes the argument it refuses, and prints it itself.
        for arguments in ((LB,), (f"--mode={LB}",), (f"--apply={LB}",), ("--withdrawal-only", LB)):
            with self.subTest(arguments=len(arguments)):
                fleet = Fleet(MIXED)
                outcome, out, err = copy(fleet, *arguments)
                self.assertIs(type(outcome), SystemExit)
                self.assertEqual(outcome.code, 2)
                self.assertIn("usage:", err)
                self.assertIn("error:", err)
                self.assertIn("<address>", err)
                self.assertNotIn(LB, out + err)
                self.assertEqual(fleet.commands, [])  # refused before anything is read


def interrupted_in_a_handler(address: str) -> KeyboardInterrupt:
    """A cancellation raised inside one of the check's own handlers, as
    traceback's are while a __str__ that failed is handled: chained to what
    it handled, here an error that quotes the address."""
    interrupt = KeyboardInterrupt()
    interrupt.__context__ = RuntimeError(f"str() failed for {address}")
    return interrupt


# What the check of a stopped run can fail with.
FAILURES_OF_THE_CHECK = {
    "an interrupt": lambda address: KeyboardInterrupt(),
    "an interrupt in a handler": interrupted_in_a_handler,
    "an error": lambda address: RuntimeError("the check failed"),
}


@contextlib.contextmanager
def check_fails(at: str, failure: BaseException, module=SYNC):
    """The check of what stops a run fails with `failure`: its formatting of
    the stopped failure ("the failure"), of the replacement made for it ("its
    replacement"), or its redaction of a traceback ("the redaction"). Yields
    a list that holds True once it has failed."""
    failed: list[bool] = []
    printed, redact = module._printed, module._redact
    calls = {"count": 0}

    def formats(exc: BaseException) -> str:
        calls["count"] += 1
        if (at, calls["count"]) in (("the failure", 1), ("its replacement", 2)):
            failed.append(True)
            raise failure
        return printed(exc)

    def redacts(text: str, address: str | None) -> str:
        if at == "the redaction" and "Traceback (most recent call last)" in text:
            failed.append(True)
            raise failure
        return redact(text, address)

    with mock.patch.object(module, "_printed", side_effect=formats), \
            mock.patch.object(module, "_redact", side_effect=redacts):
        yield failed


class AFailedCheckPrintsNoAddressTests(unittest.TestCase):
    """main() checks what stops a run for the address by formatting its
    traceback (_printed) and redacting that (_redact). The check runs with
    nothing being handled, and a cancellation or an error that it raises is
    not what main() raises: one of the stopped failure's broad kind, that
    carries nothing, is (value_free)."""

    QUOTED = BeforeTheAddressIsKnownTests.QUOTED
    REFUSED = f"aws route53 change-resource-record-sets failed with exit 254: {LB} was refused"

    def stopped_runs(self) -> dict[str, object]:
        """How each run is stopped, by a failure that names the address:
        the fleet, the arguments, standard error, and what stops it."""
        return {
            # The copy, with the address read: a write is refused, quoting it.
            "a refused copy": lambda then: (
                Fleet(MIXED, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]}, backups={"api.allyrouter.com.": [VM_A]},
                      always={ALLY_WRITE: RuntimeError(self.REFUSED)}),
                ("--apply",), None),
            # The copy, with the address unreadable, cancelled while it says so.
            "a copy cancelled while it reports": lambda then: (
                Fleet(MIXED, address=RuntimeError("gcloud compute addresses failed with exit 1"),
                      sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]}, backups={"api.allyrouter.com.": [VM_A]},
                      always={ALLY_WRITE: RuntimeError(self.REFUSED)}),
                ("--apply",), CancelledWhileReporting(then, SYNC.ADDRESS_UNREAD)),
            # --withdrawal-only, cancelled while it says it could not read it.
            "--withdrawal-only cancelled while it reports": lambda then: (
                Fleet(MIXED, always={ADDRESS_READ: RuntimeError(self.QUOTED)}),
                ("--apply", "--withdrawal-only"), CancelledWhileReporting(then, SYNC.ADDRESS_UNREAD)),
        }

    def test_a_cancellation_or_an_error_in_the_check_prints_no_address(self) -> None:
        for run, world_of in self.stopped_runs().items():
            stops = (RuntimeError,) if run == "a refused copy" else (KeyboardInterrupt, SystemExit)
            for stop in stops:
                for at in ("the failure", "its replacement", "the redaction"):
                    for kind, failure_of in FAILURES_OF_THE_CHECK.items():
                        with self.subTest(run=run, stop=stop.__name__, at=at, failure=kind):
                            failure = failure_of(LB)
                            then = SystemExit(2) if stop is SystemExit else stop()
                            fleet, arguments, stderr = world_of(then)
                            with check_fails(at, failure) as failed:
                                outcome, out, err = copy(fleet, *arguments, stderr=stderr)
                            self.assertTrue(failed)
                            printed = "".join(traceback.format_exception(type(outcome), outcome,
                                                                         outcome.__traceback__))
                            self.assertNotIn(LB, printed + out + err)
                            self.assertNotIn("the check failed", printed)
                            expected = KeyboardInterrupt if isinstance(failure, KeyboardInterrupt) else stop
                            self.assertIs(type(outcome), expected)
                            if expected is SystemExit:
                                self.assertEqual(outcome.code, 2)  # its status is kept
                            if expected is RuntimeError:
                                self.assertEqual(str(outcome), SYNC.UNCHECKED_FAILURE)

    def test_an_exit_whose_message_could_not_be_checked_fails_the_run_saying_so(self) -> None:
        for code, kept in ((None, None), (3, 3), (f"[FAIL] {LB} refused", SYNC.UNCHECKED_FAILURE)):
            with self.subTest(code=type(code).__name__):
                exit_ = SystemExit(code)
                replaced = SYNC.value_free(exit_, RuntimeError("the check failed"))
                self.assertIs(type(replaced), SystemExit)
                self.assertEqual(replaced.code, kept)
                self.assertIsNot(replaced, exit_)
        self.assertIs(type(SYNC.value_free(ValueError(LB), KeyboardInterrupt())), KeyboardInterrupt)
        self.assertIs(type(SYNC.value_free(KeyboardInterrupt(LB), RuntimeError(LB))), KeyboardInterrupt)
        self.assertEqual(str(SYNC.value_free(KeyboardInterrupt(LB), RuntimeError(LB))), "")
        self.assertEqual(str(SYNC.value_free(ValueError(LB), RuntimeError(LB))), SYNC.UNCHECKED_FAILURE)


class OffNeverPrintsTheBalancerTests(unittest.TestCase):
    """With the setting off the copy reads the balancer's address only to
    redact it. The way back (`off`) leaves it in every backup name a copy
    under `mixed` wrote, and the first copy after it takes it out, in a
    workflow log that is public. A name that loses an address and keeps
    others is printed as counts, as before; every other line is redacted."""

    def test_the_way_back_prints_counts_and_reads_only_the_address(self) -> None:
        for arguments in (("--apply",), ()):
            with self.subTest(arguments=arguments):
                fleet = Fleet(OFF)
                outcome, out, err = copy(fleet, *arguments)
                self.assertEqual(outcome, 0, err)
                self.assertNotIn(LB, out + err)
                for alias in SYNC.ALIASES:
                    self.assertIn(f"{alias.name} <3 address(es)> -> <2 address(es)>\n", out)
                self.assertEqual(fleet.reads(ADDRESS_READ), 1)
                expected = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES} if arguments else {}
                self.assertEqual(fleet.changes, expected)
        with self.subTest(setting="mixed"):
            # The same names under `mixed`: the address is known, and only it
            # is replaced, as before.
            fleet = Fleet(MIXED)
            outcome, out, err = copy(fleet, "--apply")
            self.assertEqual(outcome, 0, err)
            self.assertIn(f"api.allyrouter.com. ['{VM_A}', '{VM_B}', '<balancer>'] -> ['{VM_A}', '{VM_B}']\n", out)
            self.assertNotIn(LB, out + err)
            self.assertNotIn("address(es)", out)

    def test_a_name_that_loses_an_address_to_a_record_that_still_holds_it_is_counted(self) -> None:
        # An `off` pass below the floor leaves the last-good record, which can
        # still hold the balancer's address. Only a name that loses an address
        # is counted: one that only gains addresses from that record is
        # printed as before step 4, the address redacted (printed_view).
        fleet = Fleet(OFF, sources={SYNC.SOURCE_RECORD: [VM_A, LB]})
        outcome, out, err = copy(fleet, "--apply")
        self.assertEqual(outcome, 0, err)
        self.assertNotIn(LB, out + err)
        self.assertIn("api.allyrouter.com. <3 address(es)> -> <2 address(es)>\n", out)
        self.assertEqual(fleet.changes["api.allyrouter.com."], [VM_A, LB])

    def test_the_counts_decide_nothing_copied_and_withdraw_nothing(self) -> None:
        # With `off` the balancer alone is still one address too few, and a
        # refusal withdraws nothing from the names after it.
        fleet = Fleet(OFF, sources={SYNC.SOURCE_RECORD: [LB]})
        outcome, out, err = copy(fleet, "--apply")
        self.assertIsInstance(outcome, ValueError)
        self.assertIn("only 1 healthy API addresses", str(outcome))
        self.assertEqual(fleet.reads(ADDRESS_READ), 1)
        self.assertEqual(set(fleet.changes), {"api.confidential.allyrouter.com.", "api.confidential.uptimerouter.com."})
        self.assertEqual(fleet.backups["api.trusted.allyrouter.com."], [VM_A, VM_B, LB])
        self.assertNotIn(LB, out + err)


    def test_a_name_that_only_gains_or_is_emptied_prints_no_address(self) -> None:
        # The two `off` lines printed as before step 4 that can still hold
        # the address: a name that only gains addresses from a last-good
        # record that holds it, and a name its policy source empties. The
        # address is redacted; unreadable, every address is a count.
        sources = {SYNC.SOURCE_RECORD: [VM_A, VM_B, LB], SYNC.CONFIDENTIAL_SOURCE_RECORD: None}
        backups = {"api.allyrouter.com.": [VM_A], "api.confidential.allyrouter.com.": [VM_A, LB]}
        for readable in (True, False):
            with self.subTest(readable=readable):
                fleet = Fleet(OFF, address=LB if readable else RuntimeError("gcloud compute addresses failed"),
                              sources=sources, backups=backups)
                outcome, out, err = copy(fleet, "--apply")
                self.assertEqual(outcome, 0, err)
                self.assertNotIn(LB, out + err)
                if readable:
                    self.assertIn(f"api.allyrouter.com. ['{VM_A}'] -> ['{VM_A}', '{VM_B}', '<balancer>']\n", out)
                    self.assertIn(f"api.confidential.allyrouter.com. ['{VM_A}', '<balancer>'] -> []\n", out)
                else:
                    self.assertIn("api.allyrouter.com. <1 address(es)> -> <3 address(es)>\n", out)
                    self.assertIn("api.confidential.allyrouter.com. <2 address(es)> -> <0 address(es)>\n", out)
                # Copied all the same: with `off` the redaction decides nothing.
                self.assertEqual(fleet.changes["api.allyrouter.com."], [VM_A, VM_B, LB])
                self.assertEqual(fleet.changes["api.confidential.allyrouter.com."], None)


class FailedCommandTracebackTests(unittest.TestCase):
    """A failure the copy re-raises ends the run with Python's traceback, which
    is printed too, chained exceptions included."""

    def test_a_failed_write_never_prints_its_change_batch(self) -> None:
        # Under `mixed` the canonical record holds the balancer's address, so
        # every change batch for a name that lacks it carries it. main()
        # redacts the failure it raises again, in every setting
        # (RaisedAgainRedactedTests; with `off`, a last-good record can still
        # hold the address), and the command line, and its change batch,
        # stay out of the traceback all the same: run_json does not chain
        # its error to the failed command (Route53AliasSyncTests.
        # test_command_failure_reports_stderr).
        for state, address in ((MIXED, LB), (MIXED, RuntimeError("gcloud compute addresses failed with exit 1")),
                               (OFF, LB)):
            with self.subTest(state=state, address=address):
                backups = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES
                           if alias.source != SYNC.SOURCE_RECORD}
                backups["api.allyrouter.com."] = [VM_A]
                fleet = Fleet(state, address=address, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]},
                              backups=backups)
                failed: list[list[str]] = []

                def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
                    if "change-resource-record-sets" in command and not failed:
                        failed.append(command)
                        raise subprocess.CalledProcessError(
                            254, command, stderr="An error occurred (Throttling): Rate exceeded")
                    return subprocess.CompletedProcess(command, 0, stdout=json.dumps(fleet(command)), stderr="")

                SYNC._VIEW.clear()
                with mock.patch.object(SYNC.subprocess, "run", side_effect=run), \
                        mock.patch.object(SYNC.time, "sleep"), \
                        mock.patch.object(sys, "argv", ["sync-route53-api-aliases.py", "--apply"]), \
                        contextlib.redirect_stdout(io.StringIO()) as out, \
                        contextlib.redirect_stderr(io.StringIO()) as err, \
                        self.assertRaises(RuntimeError) as raised:
                    SYNC.main()
                SYNC._VIEW.clear()
                self.assertIn(LB, failed[0][failed[0].index("--change-batch") + 1])  # what is not to be printed
                printed = "".join(traceback.format_exception(type(raised.exception), raised.exception,
                                                             raised.exception.__traceback__))
                self.assertIn("change-resource-record-sets failed with exit 254: An error occurred (Throttling)",
                              printed)
                self.assertNotIn("--change-batch", printed)
                self.assertNotIn(LB, printed + err.getvalue())
                if state == MIXED:
                    self.assertNotIn(LB, out.getvalue())


if __name__ == "__main__":
    unittest.main()
