#!/usr/bin/env python3

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import traceback
import unittest
from pathlib import Path
from typing import Callable, NamedTuple
from unittest import mock

from malformed_answers import (NOT_AN_OBJECT, NOTHING, SENTINEL, cloud_dns_absent, cloud_dns_listings,
                               drain_payloads, leaks, route53_absent, route53_listings, value_shapes)

MODULE_PATH = Path(__file__).with_name("sync-route53-api-aliases.py")
SPEC = importlib.util.spec_from_file_location("sync_route53_api_aliases", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
SYNC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SYNC)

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
            mock.patch.object(SYNC, "source_copy", return_value=([VM_A, VM_B], SYNC.Drains(frozenset()))),
            mock.patch.object(SYNC, "check_drains") as checked,
            mock.patch.object(SYNC, "current_alias_record", return_value=None),
            mock.patch.object(SYNC, "apply_alias") as publish,
        ):
            self.assertEqual(SYNC.main(), 1)
        self.assertEqual(publish.call_count, len(SYNC.ALIASES))
        self.assertEqual(checked.call_count, len(SYNC.ALIASES))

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
        with mock.patch.object(SYNC, "run_json", return_value=[]), \
                handover_of({(SYNC.SOURCE_ZONE, SYNC.CONFIDENTIAL_SOURCE_RECORD): []}):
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


def route53_change(backups: dict[str, list[str]], changes: dict[str, list[str] | None], batch: dict,
                   ttls: dict[str, int] | None = None) -> None:
    """A change batch as Route 53 applies it to `backups` (a name's A
    record's values, none or [] for no record; at its TTL in `ttls`, 60 if
    not there): whole or not at all. DELETE must name the record set exactly
    as it is, and CREATE one that is not there, or the batch is refused as
    the aws CLI reports it (InvalidChangeBatch); UPSERT writes either way.
    `changes` records what each name the batch touched was left as (None:
    no record)."""
    ttls = {} if ttls is None else ttls
    after = {name: list(values) for name, values in backups.items() if values}
    after_ttls = dict(ttls)
    for change in batch["Changes"]:
        record, action = change["ResourceRecordSet"], change["Action"]
        name = record["Name"]
        held = after.get(name)
        refused = ("aws route53 change-resource-record-sets failed with exit 254: An error occurred "
                   "(InvalidChangeBatch) when calling the ChangeResourceRecordSets operation: "
                   f"[Tried to {action.lower()} resource record set [name='{name}', type='A'] but ")
        if action == "DELETE":
            if held is None or record != {"Name": name, "Type": "A", "TTL": after_ttls.get(name, 60),
                                          "ResourceRecords": [{"Value": value} for value in held]}:
                raise RuntimeError(refused + "the values provided do not match the current values]")
            del after[name]
            after_ttls.pop(name, None)
        elif action in ("CREATE", "UPSERT"):
            if action == "CREATE" and held is not None:
                raise RuntimeError(refused + "it already exists]")
            after[name] = [item["Value"] for item in record["ResourceRecords"]]
            after_ttls[name] = record["TTL"]
        else:
            raise AssertionError(f"unexpected change: {action}")
    for change in batch["Changes"]:
        name = change["ResourceRecordSet"]["Name"]
        changes[name] = after.get(name)
    backups.clear()
    backups.update(after)
    ttls.clear()
    ttls.update(after_ttls)


class Times(NamedTuple):
    """An answer of Fleet's `once`, given the first `count` times."""

    count: int
    answer: object


def every_attempt(answer: object) -> Times:
    """`answer` to every attempt of one read (READ_ATTEMPTS), and not after."""
    return Times(SYNC.READ_ATTEMPTS, answer)


class Fleet:
    """What gcloud and the aws CLI answer, and what Route 53 holds.

    `once` maps words of a command to one answer given in place of the real
    one, the first time only (a Times: the first `count` times): an
    exception is raised, anything else returned. `always` does the same
    every time, raising a new exception of the same kind and message each
    time.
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

    def __call__(self, command: list[str], timeout: float | None = None) -> object:
        self.commands.append(list(command))
        words = " ".join(command)
        for needle in list(self.once):
            if needle in words:
                answer = self.once.pop(needle)
                if isinstance(answer, Times):
                    if answer.count > 1:
                        self.once[needle] = Times(answer.count - 1, answer.answer)
                    answer = answer.answer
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
            route53_change(self.backups, self.changes, json.loads(command[command.index("--change-batch") + 1]))
            return {"ChangeInfo": {"Id": f"/change/{len(self.changes)}"}}
        raise AssertionError(f"unexpected command: {command}")

    def reads(self, needle: str) -> int:
        return sum(needle in " ".join(command) for command in self.commands)


def published(fleet: Fleet) -> dict[tuple[str, str], list[str]]:
    """What a pass that left `fleet`'s sources as they are published: each
    record that holds a list, and a policy record that is absent as empty
    (the pass deleted it)."""
    found: dict[tuple[str, str], list[str]] = {}
    for record, value in fleet.sources.items():
        if isinstance(value, list):
            found[(SYNC.SOURCE_ZONE, record)] = list(value)
        elif value is None and record in SYNC.POLICY_SOURCES:
            found[(SYNC.SOURCE_ZONE, record)] = []
    return found


@contextlib.contextmanager
def handover_of(records: dict[tuple[str, str], list[str]] | None, membership: list[str] | None = None,
                module=SYNC):
    """QUILL_MEMBERSHIP_FILE, in a directory of its own, holding what a
    reconcile pass hands over: what it published in `records`, under no
    drains, and `membership` as the attested membership, with a setting
    that is on (`mixed`): the address is then read with the retries, and an
    ordinary source is refused without it (test_sync_route53_balancer.py
    covers a pass with `off`). None for `records`: a pass that handed
    nothing over."""
    with tempfile.TemporaryDirectory() as directory, \
            mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": f"{directory}/handover.json"}):
        if records is not None:
            module.balancer.write_membership(membership, (), mode="mixed", published=records)
        yield


def copy(fleet: Fleet, *arguments: str, module=SYNC, stderr: io.StringIO | None = None,
         membership: list[str] | None = None, handed_over: bool = True,
         sleep: object = None, fresh: bool = True) -> tuple[object, str, str]:
    """main() against `fleet`, right after a reconcile pass that published
    what its sources hold, under no drains, and handed over `membership` as
    the attested membership (handed_over=False: a pass that handed nothing
    over). What it returned or raised, and what it printed (on `stderr`, if
    given, as its standard error). `sleep` is what a wait between two
    attempts raises, if anything. With `fresh` false, what an earlier run
    left is not cleared first."""
    if fresh:
        module._VIEW.clear()
    with handover_of(published(fleet) if handed_over else None, membership, module):
        return _copy(fleet, *arguments, module=module, stderr=stderr, sleep=sleep)


def _copy(fleet: Fleet, *arguments: str, module, stderr: io.StringIO | None,
          sleep: object) -> tuple[object, str, str]:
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
FIRST_CHANGE = "change-resource-record-sets"
BACKUP_READ = "--start-record-name api.allyrouter.com. --start-record-type A"


class Unprintable(Exception):
    """An error whose own __str__ fails, as one from a library can."""

    def __str__(self) -> str:
        raise ValueError("this error cannot be put into words")


class AnyFailedCopyFollowsTheWithdrawalTests(unittest.TestCase):
    """A pass took the balancer's address out of every canonical record; every
    backup name still holds it. Whatever stops the copy part way, in any
    setting, must not leave a backup name publishing it."""

    # Each fails once, then answers: the withdrawal that follows can complete.
    FAILURES: dict[str, tuple[str, object]] = {
        # A read that fails is tried again: these fail every attempt.
        "a canonical record cannot be read": (ORDINARY_READ, every_attempt(
            RuntimeError("gcloud dns record-sets failed with exit 1: backend unavailable"))),
        "gcloud cannot be started": (ORDINARY_READ, FileNotFoundError(2, "No such file or directory", "gcloud")),
        "a backup name cannot be read": (BACKUP_READ, every_attempt(
            RuntimeError("aws route53 list-resource-record-sets failed with exit 255: throttled"))),
        "a backup name holds what no copy writes": (BACKUP_READ, {"ResourceRecordSets": [
            {"Name": "api.allyrouter.com.", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "10.0.0.9"}]}]}),
        "Route 53 refuses a change": (
            FIRST_CHANGE, RuntimeError("aws route53 change-resource-record-sets failed with exit 254: throttled")),
        "Route 53 answers a change without an ID": (FIRST_CHANGE, {"ChangeInfo": {}}),
        "the run is cancelled": (FIRST_CHANGE, KeyboardInterrupt()),
    }

    def test_every_failure_withdraws_the_balancer_from_every_backup_name_in_every_setting(self) -> None:
        # `off` too: the way back leaves the address in every backup name a
        # copy under `mixed` wrote, and the address is read in every setting.
        for name, (needle, answer) in self.FAILURES.items():
            for setting in (MIXED, OFF):
                with self.subTest(failure=name, setting=setting):
                    fleet = Fleet(setting, once={needle: answer})
                    outcome, out, err = copy(fleet, "--apply")
                    # It still fails, with what stopped it.
                    self.assertIsInstance(outcome, BaseException)
                    raised = answer.answer if isinstance(answer, Times) else answer
                    if isinstance(raised, BaseException):
                        self.assertIs(outcome, raised)
                    self.assertEqual(fleet.backups, {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES})
                    self.assertNotIn(LB, out + err)
                    self.assertEqual(fleet.reads("addresses describe"), 1)

    def test_a_failure_that_lasts_still_withdraws_from_every_name(self) -> None:
        # The ordinary record cannot be read at all. The withdrawal does not
        # read it: a backup name never holds the balancer's address, whatever
        # its source holds, so its names lose it too.
        failure = RuntimeError("gcloud dns record-sets failed with exit 1: backend unavailable")
        fleet = Fleet(MIXED, sources={SYNC.SOURCE_RECORD: failure})
        outcome, out, err = copy(fleet, "--apply")
        self.assertIs(outcome, failure)
        self.assertEqual(fleet.backups, {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES})
        # The copy's own read, every attempt of it, and no other.
        self.assertEqual(fleet.reads(ORDINARY_READ), SYNC.READ_ATTEMPTS)
        self.assertNotIn(LB, out + err)

    def test_a_failure_whose_address_cannot_be_read_says_so(self) -> None:
        # The first write (a confidential name) is refused. The policy
        # names, which hold only what their probe qualified, are still
        # copied, each on its own; the ordinary names are not (any address
        # could be the balancer's), nor is the address withdrawn from them.
        fleet = Fleet(MIXED, address=RuntimeError("gcloud compute addresses failed"),
                      once={FIRST_CHANGE: RuntimeError("throttled")})
        outcome, _, err = copy(fleet, "--apply")
        self.assertIsInstance(outcome, RuntimeError)
        self.assertIn(SYNC.ADDRESS_UNREAD, err)
        self.assertEqual(set(fleet.changes), {alias.name for alias in SYNC.ALIASES
                                              if alias.source in SYNC.POLICY_SOURCES} - {"api.confidential.allyrouter.com."})
        self.assertTrue(all(LB in fleet.backups[alias.name] for alias in SYNC.ALIASES
                            if alias.source == SYNC.SOURCE_RECORD))


ALLY_WRITE = '"Name":"api.allyrouter.com."'
CONFIDENTIAL_ALLY_WRITE = '"Name":"api.confidential.allyrouter.com."'
CONFIDENTIAL_WRITE = '"Name":"api.confidential.allyrouter.com."'
CONFIDENTIAL_BACKUP_READ = "--start-record-name api.confidential.allyrouter.com. --start-record-type A"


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
        # Answers the strict reader refuses (StrictReaderTests has them all).
        "its answer cannot be understood": dict(always={BACKUP_READ: {"ResourceRecordSets": {"oops": 1}}}),
        "its answer is not a list": dict(always={BACKUP_READ: {"ResourceRecordSets": 5}}),
        # Errors of kinds no one listed.
        "its read fails with a KeyError": dict(always={BACKUP_READ: KeyError("ResourceRecordSets")}),
        "its read fails with a TypeError": dict(always={BACKUP_READ: TypeError("not subscriptable")}),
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

    def test_a_source_that_fails_in_any_way_does_not_stop_the_withdrawal(self) -> None:
        # Reading the ordinary source fails with an error of a kind no one
        # listed, or one that cannot be put into words. The withdrawal reads
        # no source, so every name still loses the address; the copy still
        # fails with what stopped it.
        for failure in (KeyError("rrdatas"), Unprintable()):
            for arguments in (("--apply", "--withdrawal-only"), ("--apply",)):
                with self.subTest(failure=type(failure).__name__, arguments=arguments):
                    fleet = Fleet(MIXED, always={ORDINARY_READ: failure})
                    outcome, out, err = copy(fleet, *arguments)
                    if "--withdrawal-only" in arguments:
                        self.assertEqual(outcome, 0, err)
                        self.assertEqual(fleet.reads(ORDINARY_READ), 0)
                    else:
                        self.assertIs(type(outcome), type(failure))
                    self.assertEqual(fleet.backups, {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES})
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
    """A copy under `mixed` whose first write (to the first confidential
    name, which comes before any ordinary source is read, so before an
    unreadable address refuses one) the aws CLI refuses, printing
    `cli_error`, which names the balancer's address. No change batch carries
    the address any more (a backup name never holds it), but the CLI's
    message can still name it. Returns the world, the refused commands, the
    stand-in for subprocess.run."""
    backups = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES}
    backups["api.confidential.allyrouter.com."] = [VM_A]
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
fleet, _, run = here.mixed_copy_whose_write_fails(sys.argv[2], address)
here.SYNC.balancer.write_membership(None, (), mode="mixed", published=here.published(fleet))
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
            with self.subTest(address=address), tempfile.TemporaryDirectory() as directory:
                completed = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
                    [sys.executable, "-c", CHILD, str(Path(__file__).resolve().parent), self.CLI_ERROR, address],
                    capture_output=True, text=True, timeout=120, check=False,
                    env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1",
                         "QUILL_MEMBERSHIP_FILE": f"{directory}/handover.json"})
                printed = completed.stdout + completed.stderr
                self.assertNotIn(LB, printed)
                self.assertEqual(completed.returncode, 1, printed)
                # Still said, with the address redacted: once where the name
                # failed (each name on its own), and once as the failure the
                # run ends with, not chained to the original.
                self.assertIn("change-resource-record-sets failed with exit 254: "
                              "An error occurred (InvalidChangeBatch)", completed.stderr)
                self.assertIn(f"value {redacted} for api.allyrouter.com. was rejected", completed.stderr)
                self.assertEqual(completed.stderr.count("InvalidChangeBatch"), 2, printed)
                self.assertIn("api.confidential.allyrouter.com. was not updated: aws route53 "
                              "change-resource-record-sets failed with exit 254", completed.stderr)
                self.assertNotIn("During handling of the above exception", completed.stderr)
                self.assertNotIn("direct cause", completed.stderr)
                self.assertEqual(SYNC.ADDRESS_UNREAD in completed.stderr, address == "unreadable")

    @staticmethod
    def main_with(made: tuple[Fleet, list[list[str]], object]) -> tuple[BaseException, str, str]:
        """main() against what mixed_copy_whose_write_fails made, after a pass
        that published what its sources hold: what it raised, and printed."""
        fleet, _, run = made
        SYNC._VIEW.clear()
        with handover_of(published(fleet)), \
                mock.patch.object(SYNC.subprocess, "run", side_effect=run), \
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
        made = mixed_copy_whose_write_fails(self.CLI_ERROR)
        refused = made[1]
        exc, out, err = self.main_with(made)
        # What the CLI was given does not name the address (no copy carries
        # it); its answer does.
        self.assertNotIn(LB, refused[0][refused[0].index("--change-batch") + 1])
        self.assertIs(type(exc), RuntimeError)
        printed = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        self.assertNotIn(LB, printed + out + err)
        self.assertIn("value <balancer> for api.allyrouter.com. was rejected", str(exc))
        self.assertIsNone(exc.__cause__)
        self.assertTrue(exc.__suppress_context__)

    def test_the_redacted_failure_keeps_the_frames_it_came_through(self) -> None:
        exc, _, _ = self.main_with(mixed_copy_whose_write_fails(self.CLI_ERROR))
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
        # One write is refused, and the next command is cancelled: with the
        # refused name an ordinary one, that is the next name's read in the
        # copy; with it the last name copied, the first read of the
        # withdrawal that follows. Either way the cancellation ends the run,
        # not the refusal, and a refusal that names the address is never
        # printed with it.
        refusals = {
            "names the address": f"aws route53 change-resource-record-sets failed with exit 254: {self.CLI_ERROR}",
            "names no address": "aws route53 change-resource-record-sets failed with exit 254: throttled",
        }
        for refused in ("api.allyrouter.com.", "api.trusted.uptimerouter.com."):
            backups = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES}
            backups[refused] = [VM_A]
            for refusal, message in refusals.items():
                for then in (KeyboardInterrupt(), SystemExit(2)):
                    with self.subTest(refused=refused, refusal=refusal, then=type(then).__name__):
                        fleet = CancelledAfterTheRefusedWrite(
                            MIXED, then=type(then)(*then.args), sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]},
                            backups=dict(backups), once={FIRST_CHANGE: RuntimeError(message)})
                        outcome, out, err = copy(fleet, "--apply")
                        self.assertIs(type(outcome), type(then))
                        self.assertTrue(fleet.cancelled)
                        cancelled_at = " ".join(fleet.commands[-1])
                        self.assertIn("list-resource-record-sets", cancelled_at)
                        self.assertEqual(f"--start-record-name {SYNC.ALIASES[0].name}" in cancelled_at,
                                         refused == SYNC.ALIASES[-1].name, cancelled_at)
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
                # The first name's read, which comes before an unreadable
                # address refuses the ordinary source.
                fleet = Fleet(MIXED, address=address, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]},
                              once={CONFIDENTIAL_BACKUP_READ: failure})
                outcome, out, err = copy(fleet, "--apply")
                self.assertIs(type(outcome), Unprintable)
                printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
                self.assertNotIn(LB, printed + out + err)

    def test_with_the_address_unreadable_every_address_in_the_failure_is_redacted(self) -> None:
        refused = RuntimeError("aws route53 change-resource-record-sets failed with exit 254: "
                               f"values {LB} and {VM_B} were rejected, and 1{LB}")
        # A write to a confidential name, which comes before an unreadable
        # address refuses the ordinary source.
        fleet = Fleet(MIXED, address=RuntimeError("gcloud compute addresses failed with exit 1"),
                      sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]},
                      backups={"api.confidential.allyrouter.com.": [VM_A]},
                      always={CONFIDENTIAL_WRITE: refused})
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

    def test_with_the_setting_off_the_failure_is_redacted_too(self) -> None:
        # The address is read in every setting, so `off` redacts as `mixed`
        # does; a failure that does not name it is raised as it is.
        names_it = RuntimeError(f"aws route53 change-resource-record-sets failed with exit 254: value {LB}")
        outcome, out, err = copy(Fleet(OFF, once={FIRST_CHANGE: names_it}), "--apply")
        self.assertIs(type(outcome), RuntimeError)
        self.assertIn("value <balancer>", str(outcome))
        printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
        self.assertNotIn(LB, printed + out + err)
        names_another = RuntimeError(f"aws route53 change-resource-record-sets failed with exit 254: value {VM_B}")
        fleet = Fleet(OFF, once={FIRST_CHANGE: names_another})
        self.assertIs(copy(fleet, "--apply")[0], names_another)
        self.assertEqual(fleet.reads("addresses describe"), 1)

    def test_a_chained_exception_that_names_the_address_is_not_printed(self) -> None:
        # Python prints the exceptions chained to a failure too.
        failure = RuntimeError("aws route53 list-resource-record-sets failed with exit 255: throttled")
        failure.__cause__ = ValueError(f"unexpected value {LB}")
        fleet = Fleet(MIXED, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]},
                      once={BACKUP_READ: every_attempt(failure)})
        outcome, out, err = copy(fleet, "--apply")
        self.assertIsInstance(outcome, RuntimeError)
        self.assertEqual(str(outcome), str(failure))
        printed = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
        self.assertNotIn(LB, printed + out + err)
        self.assertIn("throttled", printed)

    def test_a_failure_that_does_not_name_it_is_raised_as_it_is(self) -> None:
        failure = RuntimeError("aws route53 list-resource-record-sets failed with exit 255: throttled")
        fleet = Fleet(MIXED, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]},
                      once={BACKUP_READ: every_attempt(failure)})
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
        # Refused at every attempt: a read is tried again.
        fleet = Fleet(MIXED, once={"CNAME": every_attempt(refused)})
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
            "a delegation": (lambda: Fleet(MIXED, once={"CNAME": every_attempt(RuntimeError(
                f"aws route53 list-resource-record-sets failed with exit 254: {LB} was refused"))}),
                ("--apply",), "confidential certificate delegation failed"),
            # With the address unreadable, a name the copy could not update
            # (a policy name: the ordinary source is refused).
            "an unreadable view": (lambda: Fleet(
                MIXED, address=RuntimeError("gcloud compute addresses failed with exit 1"),
                sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]}, backups={"api.confidential.allyrouter.com.": [VM_A]},
                always={CONFIDENTIAL_ALLY_WRITE: RuntimeError(
                    f"aws route53 change-resource-record-sets failed with exit 254: {LB}")}),
                ("--apply",), "was not updated"),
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
            # The copy, with the address unreadable, cancelled while it
            # reports a name it could not update (a policy name: the
            # ordinary source is refused).
            "a copy cancelled while it reports": lambda then: (
                Fleet(MIXED, address=RuntimeError("gcloud compute addresses failed with exit 1"),
                      sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]},
                      backups={"api.confidential.allyrouter.com.": [VM_A]},
                      always={CONFIDENTIAL_ALLY_WRITE: RuntimeError(self.REFUSED)}),
                ("--apply",), CancelledWhileReporting(then, "was not updated")),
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


class OffLeavesTheBalancerOutTests(unittest.TestCase):
    """With the setting off the copy still reads the balancer's address. The
    way back (`off`) leaves it in every backup name a copy under `mixed`
    wrote, and in the canonical record when a pass stops below the floor;
    the first copy after it takes it out, in a workflow log that is public."""

    def test_the_way_back_takes_the_address_out_and_redacts_it(self) -> None:
        for arguments in (("--apply",), ()):
            with self.subTest(arguments=arguments):
                fleet = Fleet(OFF)
                outcome, out, err = copy(fleet, *arguments)
                self.assertEqual(outcome, 0, err)
                self.assertNotIn(LB, out + err)
                for alias in SYNC.ALIASES:
                    self.assertIn(f"{alias.name} ['{VM_A}', '{VM_B}', '<balancer>'] -> ['{VM_A}', '{VM_B}']\n", out)
                self.assertEqual(fleet.reads("addresses describe"), 1)
                self.assertNotIn("address(es)", out)
                expected = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES} if arguments else {}
                self.assertEqual(fleet.changes, expected)

    def test_a_record_that_still_holds_the_address_is_copied_without_it(self) -> None:
        # An `off` pass below the floor leaves the last-good record, which can
        # still hold the balancer's address beside the instances (mixed ->
        # off). The copy leaves it out.
        fleet = Fleet(OFF, sources={SYNC.SOURCE_RECORD: [VM_A, VM_B, LB]},
                      backups={"api.allyrouter.com.": [VM_A], "api.uptimerouter.com.": [VM_A, LB]})
        outcome, out, err = copy(fleet, "--apply")
        self.assertEqual(outcome, 0, err)
        self.assertNotIn(LB, out + err)
        self.assertEqual(fleet.changes["api.allyrouter.com."], [VM_A, VM_B])
        self.assertEqual(fleet.changes["api.uptimerouter.com."], [VM_A, VM_B])
        self.assertTrue(all(LB not in backups for backups in fleet.backups.values()), fleet.backups)

    def test_the_balancer_alone_under_off_is_refused_and_withdrawn(self) -> None:
        # With no membership handed over (`off` hands none over), the copy
        # turns the balancer alone down under `off` just as under `only`, and
        # the address leaves every name, as with the setting on. With nothing
        # handed over at all, no source is copied, and the same follows.
        for handed_over, reason in ((True, "the reconcile pass in this job handed over no attested membership"),
                                    (False, "no reconcile pass in this job handed anything over")):
            with self.subTest(handed_over=handed_over):
                fleet = Fleet(OFF, sources={SYNC.SOURCE_RECORD: [LB]})
                outcome, out, err = copy(fleet, "--apply", handed_over=handed_over)
                # Only what was published was missing, and the withdrawal
                # reached every name: the run says so in its status (the
                # secondary rolls go on).
                self.assertEqual(outcome, SYNC.NOTHING_HANDED_OVER_STATUS)
                self.assertIn(f"{SYNC.SOURCE_RECORD} is not copied: {reason}", err)
                self.assertEqual(fleet.reads("addresses describe"), 1)
                self.assertEqual(fleet.backups, {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES})
                self.assertNotIn(LB, out + err)

    def test_only_a_missing_membership_alone_has_its_own_status(self) -> None:
        # Anything else that failed as well (a backup name the withdrawal
        # could not change, the certificate delegations) fails the run as
        # every failure does.
        for name, always in (("a backup name cannot be changed", {"change-resource-record-sets": RuntimeError("throttled")}),
                             ("the delegations failed", {"_acme-challenge": RuntimeError("throttled")})):
            with self.subTest(name):
                # The other sources' names already match: the canonical
                # source is the one not copied, and the withdrawal follows it.
                backups = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES
                           if alias.source != SYNC.SOURCE_RECORD}
                fleet = Fleet(OFF, sources={SYNC.SOURCE_RECORD: [LB]}, backups=backups, always=always)
                outcome, out, err = copy(fleet, "--apply")
                self.assertEqual(outcome, 1)
                self.assertIn(f"{SYNC.SOURCE_RECORD} is not copied: the reconcile pass in this job handed over "
                              "no attested membership", err)
                self.assertNotIn(LB, out + err)


    def test_a_name_that_only_gains_or_is_emptied_prints_no_address(self) -> None:
        # Under `off`: a name copied from a last-good record that still holds
        # the address, and a name its policy source empties. The address is
        # left out and redacted; unreadable, every address is a count, and
        # the ordinary source is refused, since any of its addresses could be
        # the balancer's, while the emptied policy name is still copied.
        sources = {SYNC.SOURCE_RECORD: [VM_A, VM_B, LB], SYNC.CONFIDENTIAL_SOURCE_RECORD: None}
        backups = {"api.allyrouter.com.": [VM_A], "api.confidential.allyrouter.com.": [VM_A, LB]}
        for readable in (True, False):
            with self.subTest(readable=readable):
                fleet = Fleet(OFF, address=LB if readable else RuntimeError("gcloud compute addresses failed"),
                              sources=sources, backups=backups)
                outcome, out, err = copy(fleet, "--apply")
                self.assertNotIn(LB, out + err)
                self.assertIsNone(fleet.changes["api.confidential.allyrouter.com."])
                if readable:
                    self.assertEqual(outcome, 0, err)
                    self.assertIn(f"api.allyrouter.com. ['{VM_A}'] -> ['{VM_A}', '{VM_B}']\n", out)
                    self.assertIn(f"api.confidential.allyrouter.com. ['{VM_A}', '<balancer>'] -> []\n", out)
                    self.assertEqual(fleet.changes["api.allyrouter.com."], [VM_A, VM_B])
                else:
                    self.assertIsInstance(outcome, ValueError)
                    self.assertIn(SYNC.ADDRESS_UNREAD_FOR_COPY, str(outcome))
                    self.assertIn("api.confidential.allyrouter.com. <2 address(es)> -> <0 address(es)>\n", out)
                    self.assertNotIn("api.allyrouter.com.", fleet.changes)
                    for address in (VM_A, VM_B):
                        self.assertNotIn(address, out + err)


class FailedCommandTracebackTests(unittest.TestCase):
    """A failure the copy re-raises ends the run with Python's traceback, which
    is printed too, chained exceptions included."""

    def test_a_failed_write_never_prints_its_change_batch(self) -> None:
        # No change batch carries the balancer's address any more, in any
        # setting (a backup name never holds it), but the command line, and
        # its change batch, stay out of the traceback all the same.
        for state, address in ((OFF, LB), (MIXED, LB)):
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
                with handover_of(published(fleet)), \
                        mock.patch.object(SYNC.subprocess, "run", side_effect=run), \
                        mock.patch.object(SYNC.time, "sleep"), \
                        mock.patch.object(sys, "argv", ["sync-route53-api-aliases.py", "--apply"]), \
                        contextlib.redirect_stdout(io.StringIO()) as out, \
                        contextlib.redirect_stderr(io.StringIO()) as err, \
                        self.assertRaises(RuntimeError) as raised:
                    SYNC.main()
                SYNC._VIEW.clear()
                batch = failed[0][failed[0].index("--change-batch") + 1]
                self.assertNotIn(LB, batch)
                printed = "".join(traceback.format_exception(type(raised.exception), raised.exception,
                                                             raised.exception.__traceback__))
                self.assertIn("change-resource-record-sets failed with exit 254: An error occurred (Throttling)",
                              printed)
                self.assertNotIn("--change-batch", printed)
                self.assertNotIn(LB, printed + err.getvalue() + out.getvalue())


def through_the_cli(fleet: Fleet, raw: dict[str, str]) -> Callable[..., subprocess.CompletedProcess]:
    """subprocess.run for every command of the copy: what `fleet` answers,
    printed as JSON, except that a command holding a key of `raw` prints
    its value as it is."""
    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        words = " ".join(command)
        for needle, text in raw.items():
            if needle in words:
                fleet.commands.append(list(command))
                return subprocess.CompletedProcess(command, 0, stdout=text, stderr="")
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps(fleet(command)), stderr="")
    return run


class StrictReaderTests(unittest.TestCase):
    """Every reader of the copy, fed every answer that says nothing
    (malformed_answers) through its real command runner (run_json over
    subprocess.run): each raises, and each guard on top of it fails closed:
    no withdrawal reported done, no deletion of a policy name skipped and
    no copy made from what was not read. Nothing raised or printed says
    what the answer held. Only a well-formed empty listing is an absent
    record, and a well-formed answer still reads."""

    ALLY = "api.allyrouter.com."
    CONFIDENTIAL = "api.confidential.allyrouter.com."

    def setUp(self) -> None:
        patch = mock.patch.object(SYNC.time, "sleep")
        patch.start()
        self.addCleanup(patch.stop)
        SYNC._VIEW.clear()
        self.addCleanup(SYNC._VIEW.clear)

    def read(self, answer_for: Callable[[list[str]], str], call: Callable[[], object]) -> tuple[object, str]:
        """call(), with every command printing `answer_for(command)`: what
        it returned or raised, and what it printed."""
        printed = io.StringIO()
        with mock.patch.object(SYNC.subprocess, "run", side_effect=lambda command, **_: subprocess.CompletedProcess(
                command, 0, stdout=answer_for(command), stderr="")), \
                contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            try:
                outcome: object = call()
            except Exception as exc:  # noqa: BLE001 - the outcome under test
                outcome = exc
        return outcome, printed.getvalue()

    def assert_unreadable(self, outcome: object, printed: str,
                          kinds: tuple[type, ...] = (RuntimeError, ValueError)) -> None:
        self.assertIsInstance(outcome, kinds)
        assert isinstance(outcome, BaseException)
        shown = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
        self.assertFalse(leaks(shown + printed), shown + printed)

    def run_copy(self, fleet: Fleet, raw: dict[str, str], *arguments: str) -> tuple[object, str]:
        """main() through the CLI (through_the_cli), right after a pass that
        published what `fleet`'s sources hold: what it returned or raised,
        and what it printed."""
        SYNC._VIEW.clear()
        printed = io.StringIO()
        with handover_of(published(fleet)), \
                mock.patch.object(SYNC.subprocess, "run", side_effect=through_the_cli(fleet, raw)), \
                mock.patch.object(sys, "argv", ["sync-route53-api-aliases.py", *arguments]), \
                contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            try:
                outcome: object = SYNC.main()
            except BaseException as exc:  # noqa: BLE001 - the outcome under test
                outcome = exc
        SYNC._VIEW.clear()
        return outcome, printed.getvalue()

    def test_an_empty_answer_is_a_command_that_failed_and_a_read_tries_it_again(self) -> None:
        for label, answer in NOTHING:
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer,
                                                  lambda: SYNC.run_json(["aws", "route53", "list-resource-record-sets"])),
                                       kinds=(RuntimeError,))
        answers = iter(["", " \n", "[]"])
        calls: list[list[str]] = []
        self.assertEqual(self.read(lambda command: calls.append(command) or next(answers),
                                   lambda: SYNC._read_json_with_retries(["gcloud", "dns", "record-sets"]))[0], [])
        self.assertEqual(len(calls), SYNC.READ_ATTEMPTS)
        # A read whose every attempt says nothing is refused after the last.
        for label, answer in NOTHING:
            with self.subTest(retried=label):
                calls = []
                self.assert_unreadable(*self.read(lambda command: calls.append(command) or answer,
                                                  lambda: SYNC._read_json_with_retries(["gcloud", "dns", "record-sets"])),
                                       kinds=(RuntimeError,))
                self.assertEqual(len(calls), SYNC.READ_ATTEMPTS)

    def test_a_drain_record_that_says_nothing_is_not_no_drains(self) -> None:
        for label, answer in (*cloud_dns_listings(DRAIN_RECORD, "TXT", OFF), *drain_payloads(DRAIN_RECORD)):
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, SYNC.current_drains))
                outcome, printed = self.read(lambda command: answer,
                                             lambda: SYNC.check_drains(SYNC.Drains(frozenset())))
                self.assert_unreadable(outcome, printed, kinds=(SYNC.DrainsMoved,))
        for label, answer in cloud_dns_absent(DRAIN_RECORD, "TXT", '"v3;balancer=only;us-east4=operator"'):
            with self.subTest(absent=label):
                self.assertEqual(self.read(lambda command: answer, SYNC.current_drains)[0], frozenset())
        drained = json.dumps([{"name": DRAIN_RECORD, "type": "TXT", "rrdatas": ['"v3;balancer=mixed;us-east4=operator"']}])
        self.assertEqual(self.read(lambda command: drained, SYNC.current_drains)[0], frozenset({"us-east4"}))

    def test_an_address_resource_that_says_nothing_checks_nothing_and_says_so(self) -> None:
        shapes = (*NOT_AN_OBJECT, ("no address", json.dumps({"name": "tr-gateway-lb"})),
                  ("an address that is not text", json.dumps({"address": [SENTINEL]})),
                  ("an address that is a number", json.dumps({"address": 5})),
                  ("an address that is not one", json.dumps({"address": SENTINEL + ".1"})))
        for label, answer in shapes:
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, SYNC._balancer_address))
                fleet = Fleet(MIXED)
                code, printed = self.run_copy(fleet, {"addresses describe": answer}, "--apply", "--withdrawal-only")
                self.assertEqual(code, 1)
                self.assertIn(SYNC.ADDRESS_UNREAD, printed)
                self.assertFalse(leaks(printed), printed)
                self.assertEqual(fleet.changes, {})
        # The value rule: an address that is blank is no address.
        for label, answer in value_shapes({"name": "tr-gateway-lb", "address": SENTINEL}, unread=frozenset({"name"})):
            with self.subTest(value_rule=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(answer), SYNC._balancer_address))
        self.assertEqual(self.read(lambda command: json.dumps({"address": LB}), SYNC._balancer_address)[0], LB)

    def test_a_source_that_says_nothing_is_not_copied(self) -> None:
        address = json.dumps({"name": "tr-gateway-lb", "address": LB})
        for source in (SYNC.SOURCE_RECORD, SYNC.CONFIDENTIAL_SOURCE_RECORD):
            for label, answer in cloud_dns_listings(source, "A", VM_A):
                def answer_for(command: list[str], answer: str = answer) -> str:
                    return address if "addresses" in command else answer

                with self.subTest(source=source, answer=label):
                    self.assert_unreadable(*self.read(answer_for, lambda: SYNC.source_copy(source)))
                SYNC._VIEW.clear()
        # The guard: a copy whose source says nothing fails, and the
        # withdrawal still takes the balancer's address out of every name.
        for label, answer in cloud_dns_listings(SYNC.SOURCE_RECORD, "A", VM_A):
            with self.subTest(copy=label):
                fleet = Fleet(MIXED)
                outcome, printed = self.run_copy(fleet, {"--name api.trustedrouter.com. --type A": answer}, "--apply")
                self.assertIsInstance(outcome, (RuntimeError, ValueError))
                self.assertEqual(fleet.backups, {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES})
                self.assertFalse(leaks(printed + str(outcome)), printed)

    def test_a_backup_name_that_says_nothing_is_never_absent(self) -> None:
        alias = SYNC.AliasRecord("Z0", self.ALLY)
        for label, answer in route53_listings(self.ALLY, "A", VM_A):
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, lambda: SYNC.current_alias_record(alias)))
        for label, answer in route53_absent(self.ALLY, "A", VM_A):
            with self.subTest(absent=label):
                self.assertIsNone(self.read(lambda command: answer, lambda: SYNC.current_alias_record(alias))[0])
        row = {"Name": self.ALLY, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": VM_A}, {"Value": VM_B}]}
        self.assertEqual(self.read(lambda command: json.dumps({"ResourceRecordSets": [row]}),
                                   lambda: SYNC.current_alias_record(alias))[0], row)
        # alias_ips reads a record set by the same rule.
        for resources in (None, "", 5, SENTINEL, [], [1], [{}], [{"Value": 5}], [{"Value": ""}], [{"Value": [SENTINEL]}]):
            with self.subTest(resources=resources), self.assertRaises(ValueError) as raised:
                SYNC.alias_ips(dict(row, ResourceRecords=resources))
            self.assertFalse(leaks(str(raised.exception)))
        with self.assertRaises(ValueError):
            SYNC.alias_ips({"Name": self.ALLY, "Type": "A", "AliasTarget": {"DNSName": SENTINEL}})
        # The value rule, on alias_ips itself: a record set one value away
        # from a good one (a blank value, no values listed, one listed
        # twice) is refused, never fewer addresses.
        for label, shaped in value_shapes(row, keys={"ResourceRecords": ("Value",)},
                                          unread=frozenset({"Name", "Type"})):
            with self.subTest(alias_ips=label), self.assertRaises(ValueError) as raised:
                SYNC.alias_ips(shaped)
            self.assertFalse(leaks(str(raised.exception)))
        self.assertEqual(SYNC.alias_ips(None), [])
        self.assertEqual(SYNC.alias_ips(row), [VM_A, VM_B])

    def test_a_withdrawal_from_a_name_that_says_nothing_is_never_reported_done(self) -> None:
        for arguments in (("--apply", "--withdrawal-only"), ("--apply",)):
            for label, answer in route53_listings(self.ALLY, "A", VM_A):
                with self.subTest(arguments=arguments, answer=label):
                    fleet = Fleet(MIXED)
                    outcome, printed = self.run_copy(fleet, {BACKUP_READ: answer}, *arguments)
                    if "--withdrawal-only" in arguments:
                        self.assertEqual(outcome, 1, printed)
                    else:
                        self.assertIsInstance(outcome, (RuntimeError, ValueError))
                    expected = {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES}
                    expected[self.ALLY] = [VM_A, VM_B, LB]
                    self.assertEqual(fleet.backups, expected)
                    self.assertNotIn(self.ALLY, fleet.changes)
                    self.assertIn(self.ALLY, printed)
                    self.assertFalse(leaks(printed) or LB in printed, printed)
        # Positive control: every name read, every name withdrawn.
        fleet = Fleet(MIXED)
        self.assertEqual(self.run_copy(fleet, {}, "--apply", "--withdrawal-only")[0], 0)
        self.assertEqual(fleet.backups, {alias.name: [VM_A, VM_B] for alias in SYNC.ALIASES})

    def test_a_policy_name_that_says_nothing_is_not_skipped_as_already_deleted(self) -> None:
        # The pass published nothing in the confidential record: its names
        # are deleted. One whose answer says nothing is neither deleted nor
        # taken for one already absent: the copy fails and says so.
        for label, answer in route53_listings(self.CONFIDENTIAL, "A", VM_A):
            with self.subTest(answer=label):
                fleet = Fleet(MIXED, sources={SYNC.CONFIDENTIAL_SOURCE_RECORD: None})
                outcome, printed = self.run_copy(fleet, {CONFIDENTIAL_BACKUP_READ: answer}, "--apply")
                self.assertIsInstance(outcome, (RuntimeError, ValueError))
                self.assertIn(f"{self.CONFIDENTIAL} was not updated", printed)
                self.assertNotIn(self.CONFIDENTIAL, fleet.changes)
                self.assertNotIn("api.confidential.uptimerouter.com.", fleet.backups)
                self.assertFalse(leaks(printed), printed)
        # Positive control: read, and deleted.
        fleet = Fleet(MIXED, sources={SYNC.CONFIDENTIAL_SOURCE_RECORD: None})
        self.assertEqual(self.run_copy(fleet, {}, "--apply")[0], 0)
        self.assertNotIn(self.CONFIDENTIAL, fleet.backups)

    def test_a_certificate_delegation_that_says_nothing_is_not_overwritten(self) -> None:
        name = "_acme-challenge." + self.CONFIDENTIAL
        for label, answer in route53_listings(name, "CNAME", "_acme-challenge.api-confidential-allyrouter.trustedrouter.com."):
            with self.subTest(answer=label):
                writes: list[list[str]] = []

                def answer_for(command: list[str], answer: str = answer) -> str:
                    if "change-resource-record-sets" in command:
                        writes.append(command)
                        return json.dumps({"ChangeInfo": {"Id": "/change/1"}})
                    return answer if name in command else json.dumps({"ResourceRecordSets": []})

                self.assert_unreadable(*self.read(answer_for, lambda: SYNC.provision_confidential_challenge_delegations(
                    apply=True)))
                self.assertEqual(writes, [])
        # Positive control: names that hold no delegation yet are read as
        # such, and each is given its own.
        writes = []

        def absent(command: list[str]) -> str:
            if "change-resource-record-sets" in command:
                writes.append(command)
                return json.dumps({"ChangeInfo": {"Id": "/change/1"}})
            return json.dumps({"ResourceRecordSets": []})

        self.assertIsNone(self.read(absent, lambda: SYNC.provision_confidential_challenge_delegations(apply=True))[0])
        self.assertEqual(len(writes), len([alias for alias in SYNC.ALIASES if alias.source in SYNC.POLICY_SOURCES]))

    def test_a_change_answer_that_says_nothing_names_no_change(self) -> None:
        alias = SYNC.AliasRecord("Z0", self.ALLY)
        for label, answer in (*NOT_AN_OBJECT, ("no change", "{}"), ("a change that is not an object",
                                                                    json.dumps({"ChangeInfo": SENTINEL})),
                              ("an ID that is not text", json.dumps({"ChangeInfo": {"Id": 5}}))):
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, lambda: SYNC.apply_alias(alias, [VM_A, VM_B])),
                                       kinds=(RuntimeError,))
        self.assertEqual(self.read(lambda command: json.dumps({"ChangeInfo": {"Id": "/change/1"}}),
                                   lambda: SYNC.apply_alias(alias, [VM_A, VM_B]))[0], "/change/1")
        # The value rule: an ID that is blank names no change.
        for label, answer in value_shapes({"ChangeInfo": {"Id": "/change/1", "Status": "PENDING"}},
                                          unread=frozenset({"ChangeInfo.Status"})):
            with self.subTest(value_rule=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(answer),
                                                  lambda: SYNC.apply_alias(alias, [VM_A, VM_B])),
                                       kinds=(RuntimeError,))

    def test_the_round_7_reviewers_repros(self) -> None:
        """Each as the reviewers ran it: a Route 53 record set of an empty
        type was read as absent, and a withdrawal from it reported done; a
        failed delegation printed what the command said, before the
        balancer's address was read."""
        alias = SYNC.ALIASES[2]
        listing = json.dumps({"ResourceRecordSets": [{"Name": alias.name, "Type": "",
                                                      "ResourceRecords": [{"Value": LB}]}]})
        with mock.patch.object(SYNC.time, "sleep"):
            self.assert_unreadable(*self.read(lambda command: listing, lambda: SYNC.current_alias_record(alias)))
            outcome, printed = self.read(lambda command: listing,
                                         lambda: SYNC._withdraw_from(alias, LB, apply=True, union=SYNC._no_union))
        self.assertIsNot(outcome, True)
        self.assertNotIn(LB, printed)

        def fail(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
            raise subprocess.CalledProcessError(1, command, stderr="unexpected answer: " + LB)

        err = io.StringIO()
        SYNC._VIEW.clear()
        real = SYNC.run_json
        with mock.patch.object(SYNC.subprocess, "run", side_effect=fail), \
                mock.patch.object(SYNC, "source_copy", return_value=([VM_A, VM_B], SYNC.Drains(frozenset()))), \
                mock.patch.object(SYNC, "current_alias_record", return_value=None), \
                mock.patch.object(SYNC, "apply_alias", return_value="change"), \
                mock.patch.object(SYNC, "check_drains"), \
                mock.patch.object(SYNC, "parse_args", return_value=argparse.Namespace(apply=True, withdrawal_only=False)), \
                mock.patch.object(SYNC, "provision_confidential_challenge_delegations",
                                  side_effect=lambda **_: real(["aws", "route53", "list-resource-record-sets"])), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = SYNC.main()
        SYNC._VIEW.clear()
        self.assertEqual(code, 1)
        self.assertIn("confidential certificate delegation failed", err.getvalue())
        self.assertNotIn(LB, err.getvalue())


if __name__ == "__main__":
    unittest.main()
