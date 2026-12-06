#!/usr/bin/env python3
"""The Route 53 copy and the gateway load balancer's address.

The copy follows the canonical record. Two things must hold when the
reconciler's balancer setting publishes the balancer there: one address is
accepted only if it is the balancer's, and the balancer's address is never
printed. With the setting off the copy behaves, and prints, as it always did,
but that it reads the balancer's address, only to redact it.
tools/test_sync_route53_api_aliases.py is unchanged and covers the rest.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

MODULE_PATH = Path(__file__).with_name("sync-route53-api-aliases.py")
SPEC = importlib.util.spec_from_file_location("sync_route53_api_aliases_balancer", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
SYNC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SYNC)

# Nobody's hosts: the shared address space of RFC 6598 (100.64.0.0/10), which
# is reserved and never routed on the Internet. The documentation ranges of
# RFC 5737 cannot be used here: the copy refuses whatever `ipaddress` calls
# private, which includes them, and this is the one reserved range it does
# not (the library's documentation says so for is_private). BALANCER stands
# in for the balancer's address and is not it.
VM_ONE, VM_TWO, BALANCER = "100.64.0.11", "100.64.0.12", "100.64.0.200"
STATE_RECORD = "_rollout-drain.api.trustedrouter.com."


class Cloud:
    """What gcloud answers: the drain record, the balancer's address, a source record."""

    def __init__(self, state: object = None, address: object = BALANCER, source: list[str] | None = None) -> None:
        self.state, self.address, self.source = state, address, source or [VM_ONE, VM_TWO]
        self.commands: list[list[str]] = []
        # Each command run with a time limit (run_json's timeout), and the limit.
        self.timed: list[tuple[str, float]] = []

    def __call__(self, command: list[str], timeout: float | None = None) -> object:
        self.commands.append(command)
        words = " ".join(command)
        if timeout is not None:
            self.timed.append((words, timeout))
        if "record-sets list" in words and "TXT" in command:
            if isinstance(self.state, Exception):
                raise self.state
            return [{"name": STATE_RECORD, "type": "TXT", "rrdatas": [self.state]}] if self.state else []
        if "addresses describe" in words:
            if isinstance(self.address, Exception):
                raise self.address
            return {"name": "tr-gateway-lb", "address": self.address}
        if "record-sets list" in words:
            name = command[command.index("--name") + 1]
            return [{"name": name, "type": "A", "ttl": 60, "rrdatas": self.source}]
        raise AssertionError(f"unexpected command: {command}")

    def reads(self, needle: str) -> int:
        return sum(needle in " ".join(command) for command in self.commands)


class BalancerInTheSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        SYNC._VIEW.clear()
        self.addCleanup(SYNC._VIEW.clear)
        patch = mock.patch.object(SYNC.time, "sleep")
        patch.start()
        self.addCleanup(patch.stop)

    def source(self, cloud: Cloud, record: str = SYNC.SOURCE_RECORD):
        with mock.patch.object(SYNC, "run_json", side_effect=cloud):
            return SYNC.source_ips(record)

    def test_with_the_setting_off_the_address_is_read_only_to_be_redacted(self) -> None:
        # Once, in one attempt, and never trusted (one address is still too
        # few): a source or a backup name can hold it after the way back.
        for state in (None, '"v2"', '"v2;us-east4=operator"', '"v1;us-east4"'):
            SYNC._VIEW.clear()
            cloud = Cloud(state)
            self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO])
            self.assertEqual(cloud.reads("addresses describe"), 1)
            self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, True, BALANCER))
            self.assertEqual(SYNC.shown([VM_ONE, VM_TWO]), str([VM_ONE, VM_TWO]))
            self.assertEqual(SYNC.shown([VM_ONE, BALANCER]), str([VM_ONE, "<balancer>"]))
        # Unreadable, it costs one attempt, and no address is printed.
        SYNC._VIEW.clear()
        cloud = Cloud('"v2"', address=RuntimeError("gcloud compute addresses failed with exit 1"))
        self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO])
        self.assertEqual(cloud.reads("addresses describe"), 1)
        self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False))
        self.assertEqual(SYNC.shown([VM_ONE, VM_TWO]), "<2 address(es)>")

    def test_with_the_setting_off_one_address_is_still_too_few(self) -> None:
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(Cloud(None, source=[VM_ONE]))
        SYNC._VIEW.clear()
        # Even if it happens to be the balancer's: off never publishes it.
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(Cloud('"v2"', source=[BALANCER]))

    def test_the_balancer_alone_is_enough_when_the_setting_publishes_it(self) -> None:
        for state in ('"v3;balancer=only"', '"v3;balancer=mixed;us-east4=operator"'):
            SYNC._VIEW.clear()
            cloud = Cloud(state, source=[BALANCER])
            self.assertEqual(self.source(cloud), [BALANCER])
            self.assertEqual(cloud.reads("addresses describe"), 1)
            self.assertEqual(cloud.commands[1], [
                "gcloud", "compute", "addresses", "describe", "tr-gateway-lb", "--global",
                "--project", "quill-cloud-proxy", "--format=json"])

    def test_any_other_single_address_is_one_instance_and_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(Cloud('"v3;balancer=only"', source=[VM_ONE]))

    def test_mixed_copies_the_instances_and_the_balancer(self) -> None:
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_TWO, BALANCER, VM_ONE])
        self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO, BALANCER])

    def test_the_setting_and_the_address_are_read_once_per_run(self) -> None:
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_ONE, VM_TWO, BALANCER])
        with mock.patch.object(SYNC, "run_json", side_effect=cloud):
            for record in (SYNC.SOURCE_RECORD, SYNC.CONFIDENTIAL_SOURCE_RECORD, SYNC.TRUSTED_SOURCE_RECORD):
                SYNC.source_ips(record)
        self.assertEqual(cloud.reads("TXT"), 1)
        self.assertEqual(cloud.reads("addresses describe"), 1)

    def test_the_balancers_address_is_never_printed(self) -> None:
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_ONE, VM_TWO, BALANCER])
        with mock.patch.object(SYNC, "parse_args", return_value=mock.Mock(apply=True)), \
                mock.patch.object(SYNC, "provision_confidential_challenge_delegations"), \
                mock.patch.object(SYNC, "run_json", side_effect=cloud), \
                mock.patch.object(SYNC, "current_alias_ips", return_value=[VM_ONE, BALANCER]), \
                mock.patch.object(SYNC, "apply_alias", return_value="change-1") as publish, \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(SYNC.main(), 0)
        printed = out.getvalue() + err.getvalue()
        self.assertNotIn(BALANCER, printed)
        self.assertIn(f"api.allyrouter.com. ['{VM_ONE}', '<balancer>'] -> ['{VM_ONE}', '{VM_TWO}', '<balancer>']",
                      printed)
        # It is copied, of course.
        self.assertEqual(publish.call_args.args[1], [VM_ONE, VM_TWO, BALANCER])

    def test_a_setting_that_cannot_be_read_never_reads_as_off(self) -> None:
        cloud = Cloud(RuntimeError("gcloud dns record-sets failed with exit 1"), source=[BALANCER])
        self.assertEqual(self.source(cloud), [BALANCER])
        self.assertEqual(cloud.reads("TXT"), 3)  # tried three times before giving up on it
        for state in ('"v3;balancer=sideways"', '"v9"'):
            SYNC._VIEW.clear()
            self.assertEqual(self.source(Cloud(state, source=[BALANCER])), [BALANCER])

    def test_when_the_address_cannot_be_read_no_address_is_printed_or_trusted_alone(self) -> None:
        for address in (RuntimeError("gcloud compute addresses failed with exit 1"), None, "2001:db8::1"):
            SYNC._VIEW.clear()
            cloud = Cloud('"v3;balancer=mixed"', address=address, source=[VM_ONE, VM_TWO, BALANCER])
            with self.subTest(address=address):
                # Three addresses are still copied: the reconciler gated them.
                self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO, BALANCER])
                self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False))
                self.assertEqual(SYNC.shown([VM_ONE, VM_TWO, BALANCER]), "<3 address(es)>")
                SYNC._VIEW.clear()
                with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
                    self.source(Cloud('"v3;balancer=only"', address=address, source=[BALANCER]))

    def test_with_the_setting_off_the_address_read_has_a_time_limit(self) -> None:
        # Only what is printed needs it: a stalled read must not hold up the
        # way back's copy. Past the limit it is a read that failed, and no
        # address is printed; the source is copied all the same.
        cloud = Cloud('"v2"')
        self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO])
        describe = " ".join(cloud.commands[1])
        self.assertIn("addresses describe", describe)
        self.assertEqual([words for words, _ in cloud.timed], [describe])
        self.assertLessEqual(cloud.timed[0][1], 10.0)
        self.assertEqual(cloud.timed[0][1], SYNC.REDACTION_READ_SECONDS)
        SYNC._VIEW.clear()
        stalled = Cloud('"v2"', address=subprocess.TimeoutExpired(cloud.commands[1], SYNC.REDACTION_READ_SECONDS))
        self.assertEqual(self.source(stalled), [VM_ONE, VM_TWO])
        self.assertEqual(stalled.reads("addresses describe"), 1)
        self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False))
        self.assertEqual(SYNC.shown([VM_ONE, VM_TWO]), "<2 address(es)>")
        # And run_json hands the limit to the command it runs.
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            SYNC.run_json([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.5)
        self.assertLess(time.monotonic() - started, 20)

    def test_a_run_that_never_read_the_balancer_prints_no_address(self) -> None:
        # Nothing is known of its address until the view is read: any address
        # could be it.
        self.assertEqual(SYNC.shown([VM_ONE]), "<1 address(es)>")


# The whole run: gcloud and Route 53 together ---------------------------------

VM_THREE = "100.64.0.13"
ORDINARY = ("api.allyrouter.com.", "api.uptimerouter.com.")
CONFIDENTIAL = ("api.confidential.allyrouter.com.", "api.confidential.uptimerouter.com.")
TRUSTED = ("api.trusted.allyrouter.com.", "api.trusted.uptimerouter.com.")
BEFORE_SOURCE = Path(__file__).parent / "testdata/before-step4/sync-route53-api-aliases.py"
# git rev-parse c9c9ca4ae10a370422569465cd9db8eac3574b3d:tools/sync-route53-api-aliases.py
BEFORE_BLOB = "da3a669bef3e114ecd22b25632f8b5b7cdbf5dcd"


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class World:
    """What gcloud and the aws CLI answer, and every change Route 53 is sent."""

    def __init__(self, state: object = None, address: object = BALANCER, *,
                 sources: dict[str, object] | None = None, backups: dict[str, list[str]] | None = None) -> None:
        self.state, self.address = state, address
        self.sources: dict[str, object] = {SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO],
                                           SYNC.CONFIDENTIAL_SOURCE_RECORD: [VM_ONE, VM_TWO],
                                           SYNC.TRUSTED_SOURCE_RECORD: [VM_ONE, VM_TWO]}
        self.sources.update(sources or {})
        self.backups = {alias.name: [VM_ONE, VM_TWO] for alias in SYNC.ALIASES}
        self.backups.update(backups or {})
        self.commands: list[list[str]] = []
        self.changes: dict[str, list[str] | None] = {}

    def __call__(self, command: list[str], timeout: float | None = None) -> object:
        self.commands.append(list(command))
        words = " ".join(command)
        if command[:3] == ["gcloud", "dns", "record-sets"] and "TXT" in command:
            if isinstance(self.state, Exception):
                raise self.state
            return [{"name": STATE_RECORD, "type": "TXT", "rrdatas": [self.state]}] if self.state else []
        if "addresses describe" in words:
            if isinstance(self.address, Exception):
                raise self.address
            return {"name": "tr-gateway-lb", "address": self.address}
        if command[:3] == ["gcloud", "dns", "record-sets"]:
            name = command[command.index("--name") + 1]
            value = self.sources.get(name)
            if isinstance(value, Exception):
                raise value
            return [] if value is None else [{"name": name, "type": "A", "ttl": 60, "rrdatas": list(value)}]
        if command[:3] == ["aws", "route53", "list-resource-record-sets"]:
            name = command[command.index("--start-record-name") + 1]
            kind = command[command.index("--start-record-type") + 1]
            if kind == "A" and self.backups.get(name):
                return {"ResourceRecordSets": [{"Name": name, "Type": "A", "TTL": 60, "ResourceRecords": [
                    {"Value": value} for value in self.backups[name]]}]}
            if kind == "CNAME" and name.startswith("_acme-challenge."):
                owner, tier = name.split(".")[-3], name.split(".")[2]
                target = f"_acme-challenge.api-{tier}-{owner}.trustedrouter.com."
                return {"ResourceRecordSets": [{"Name": name, "Type": "CNAME", "TTL": 60,
                                                "ResourceRecords": [{"Value": target}]}]}
            return {"ResourceRecordSets": []}
        if command[:3] == ["aws", "route53", "change-resource-record-sets"]:
            batch = json.loads(command[command.index("--change-batch") + 1])
            for change in batch["Changes"]:
                record = change["ResourceRecordSet"]
                if change["Action"] == "UPSERT":
                    self.changes[record["Name"]] = [item["Value"] for item in record["ResourceRecords"]]
                    self.backups[record["Name"]] = self.changes[record["Name"]]
                else:
                    self.changes[record["Name"]] = None
                    self.backups.pop(record["Name"], None)
            return {"ChangeInfo": {"Id": f"/change/{len(self.changes)}"}}
        raise AssertionError(f"unexpected command: {command}")

    def reads(self, needle: str) -> int:
        return sum(needle in " ".join(command) for command in self.commands)


def run(module, world: World, *arguments: str) -> dict:
    """main() of `module` against `world`: what it changed, printed and returned."""
    module._VIEW.clear()
    with mock.patch.object(module, "run_json", side_effect=world), \
            mock.patch.object(module.time, "sleep"), \
            mock.patch.object(sys, "argv", ["sync-route53-api-aliases.py", *arguments]), \
            contextlib.redirect_stdout(io.StringIO()) as out, \
            contextlib.redirect_stderr(io.StringIO()) as err:
        try:
            outcome: object = module.main()
        except Exception as exc:  # noqa: BLE001 - compared as the outcome
            outcome = f"{type(exc).__name__}: {exc}"
    module._VIEW.clear()
    return {"outcome": outcome, "commands": world.commands, "changes": world.changes,
            "stdout": out.getvalue(), "stderr": err.getvalue()}


class WithdrawalTests(unittest.TestCase):
    """Below the floor the reconciler takes the balancer's address out of the
    canonical record and fails, and nothing is copied after a pass that
    failed. The backup names must still lose the address with their source
    (quill-router docs/design/gateway-load-balancer.md, step 4, "Before mixed")."""

    @staticmethod
    def withdrawn_world(state: object = '"v3;balancer=mixed"', **kwargs) -> World:
        """The floor's aftermath: every source without the balancer's address,
        every backup still holding it beside the instances that were there."""
        backups = {alias.name: [VM_ONE, VM_TWO, BALANCER] for alias in SYNC.ALIASES}
        backups.update(kwargs.pop("backups", {}))
        return World(state, sources=kwargs.pop("sources", {SYNC.SOURCE_RECORD: [VM_ONE]}), backups=backups, **kwargs)

    def test_after_a_failed_pass_the_address_leaves_every_backup_name_and_nothing_else_changes(self) -> None:
        world = self.withdrawn_world()
        result = run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(result["outcome"], 0, result["stderr"])
        # Every other address the names had stays; the source's own set
        # (a single address here) is not copied.
        self.assertEqual(world.changes, {alias.name: [VM_ONE, VM_TWO] for alias in SYNC.ALIASES})
        self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])
        self.assertIn(f"api.allyrouter.com. ['{VM_ONE}', '{VM_TWO}', '<balancer>'] -> ['{VM_ONE}', '{VM_TWO}']: "
                      "its source no longer holds the balancer's address", result["stdout"])
        # Nothing but reads and those six changes.
        self.assertEqual(world.reads("change-resource-record-sets"), 6)
        self.assertEqual(world.reads("_acme-challenge"), 0)

    def test_it_never_adds_an_address_or_copies_the_source(self) -> None:
        world = self.withdrawn_world(sources={SYNC.SOURCE_RECORD: [VM_THREE]},
                                     backups={"api.allyrouter.com.": [VM_ONE, BALANCER],
                                              "api.uptimerouter.com.": [VM_ONE, VM_TWO]})
        run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(world.changes["api.allyrouter.com."], [VM_ONE])
        self.assertNotIn("api.uptimerouter.com.", world.changes)

    def test_a_name_whose_source_holds_the_address_keeps_it(self) -> None:
        world = self.withdrawn_world(sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, BALANCER],
                                              SYNC.CONFIDENTIAL_SOURCE_RECORD: [VM_ONE, BALANCER]})
        result = run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(result["outcome"], 0)
        self.assertEqual(set(world.changes), set(TRUSTED))

    def test_a_name_that_is_the_balancer_alone_is_left(self) -> None:
        world = self.withdrawn_world(backups={name: [BALANCER] for name in ORDINARY})
        result = run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(result["outcome"], 0)
        self.assertFalse(set(ORDINARY) & set(world.changes))
        self.assertIn("api.allyrouter.com. is the balancer's address alone; left in place", result["stdout"])

    def test_an_absent_policy_source_holds_nothing(self) -> None:
        world = self.withdrawn_world(sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, BALANCER],
                                              SYNC.CONFIDENTIAL_SOURCE_RECORD: None})
        run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(set(world.changes), set(CONFIDENTIAL) | set(TRUSTED))

    def test_a_dry_run_changes_nothing(self) -> None:
        world = self.withdrawn_world()
        result = run(SYNC, world, "--withdrawal-only")
        self.assertEqual(result["outcome"], 0)
        self.assertEqual(world.changes, {})
        self.assertIn("its source no longer holds the balancer's address", result["stdout"])

    def test_it_acts_in_every_setting_and_never_reads_the_setting(self) -> None:
        # The way back (`off`) does not take the address out of a backup name
        # by itself; a pass that fails under `off` must not leave it there.
        for state in (None, '"v2"', '"v3;balancer=only"', RuntimeError("unreadable")):
            with self.subTest(state=state):
                world = self.withdrawn_world(state)
                self.assertEqual(run(SYNC, world, "--apply", "--withdrawal-only")["outcome"], 0)
                self.assertEqual(world.reads("TXT"), 0)
                self.assertEqual(len(world.changes), 6)

    def test_an_address_that_cannot_be_read_changes_nothing_and_fails(self) -> None:
        for address in (RuntimeError("gcloud compute addresses failed"), None, "2001:db8::1"):
            with self.subTest(address=address):
                world = self.withdrawn_world(address=address)
                result = run(SYNC, world, "--apply", "--withdrawal-only")
                self.assertEqual(result["outcome"], 1)
                self.assertEqual(world.changes, {})
                self.assertEqual(world.reads("route53"), 0)
                self.assertIn("the backup names were not checked", result["stderr"])

    def test_a_source_that_cannot_be_read_leaves_its_names_and_fails(self) -> None:
        for broken in (RuntimeError(f"gcloud dns record-sets failed: {BALANCER}"), None):
            with self.subTest(broken=broken):
                world = self.withdrawn_world(sources={SYNC.SOURCE_RECORD: broken})
                result = run(SYNC, world, "--apply", "--withdrawal-only")
                self.assertEqual(result["outcome"], 1)
                self.assertEqual(set(world.changes), set(CONFIDENTIAL) | set(TRUSTED))
                self.assertIn(f"copied from {SYNC.SOURCE_RECORD} were not checked", result["stderr"])
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])

    def test_a_copy_that_refuses_its_source_still_follows_the_withdrawal(self) -> None:
        # The ordinary copy, run by hand or after a failed pass (a secondary
        # roll, the stockout workflow's last step), below the floor. Names are
        # copied in ALIASES order and the refusal stops the loop, so every
        # source is followed first: every backup name loses the address,
        # the trusted names after the refused source included.
        world = self.withdrawn_world()
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "ValueError: only 1 healthy API addresses; refusing to replace "
                                            "last-good DNS")
        self.assertEqual(world.changes, {alias.name: [VM_ONE, VM_TWO] for alias in SYNC.ALIASES})
        for name in TRUSTED:
            self.assertNotIn(BALANCER, world.backups[name])
        self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])
        # The same world through --withdrawal-only ends the same way.
        alone = self.withdrawn_world()
        run(SYNC, alone, "--apply", "--withdrawal-only")
        self.assertEqual(alone.backups, world.backups)
        # With `off` the same refusal reads the address only to redact it,
        # and stops where it always stopped: the names copied before it are
        # copied, the rest are left.
        world = self.withdrawn_world('"v2"')
        result = run(SYNC, world, "--apply")
        self.assertTrue(str(result["outcome"]).startswith("ValueError: only 1 healthy API addresses"))
        self.assertEqual(world.reads("addresses describe"), 1)
        self.assertEqual(set(world.changes), set(CONFIDENTIAL))
        self.assertNotIn(BALANCER, result["stdout"] + result["stderr"] + str(result["outcome"]))

    def test_a_refusal_at_any_source_follows_every_source(self) -> None:
        # The first source refused (an address no copy accepts), and the last.
        for refused in (SYNC.CONFIDENTIAL_SOURCE_RECORD, SYNC.TRUSTED_SOURCE_RECORD):
            with self.subTest(refused=refused):
                world = self.withdrawn_world(sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO], refused: ["10.0.0.5"]})
                result = run(SYNC, world, "--apply")
                self.assertEqual(result["outcome"], "ValueError: API address must be public IPv4: 10.0.0.5")
                self.assertTrue(all(BALANCER not in world.backups[alias.name] for alias in SYNC.ALIASES),
                                world.backups)
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])

    def test_a_refusal_that_cannot_read_the_address_fails_and_says_so(self) -> None:
        for address in (RuntimeError("gcloud compute addresses failed"), "2001:db8::1"):
            with self.subTest(address=address):
                world = self.withdrawn_world(address=address)
                result = run(SYNC, world, "--apply")
                self.assertTrue(str(result["outcome"]).startswith("ValueError: only 1 healthy API addresses"))
                self.assertIn(SYNC.ADDRESS_UNREAD, result["stderr"])
                # Only what the copy itself reached before the refusal.
                self.assertEqual(set(world.changes), set(CONFIDENTIAL))


class TodaysCopyTests(unittest.TestCase):
    """The ordinary copy against the script as it was before this change, kept
    under tools/testdata/before-step4/. Same scenarios, same fake world: the
    same commands, output and outcome, except where the copy refused its
    source while a backup name still held the balancer's address, and one
    read with `off`: the balancer's address, only so that nothing printed
    names it."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.before = load(BEFORE_SOURCE, "sync_route53_api_aliases_before_step4")

    def test_the_kept_script_is_the_one_before_this_change(self) -> None:
        content = BEFORE_SOURCE.read_bytes()
        self.assertEqual(hashlib.sha1(b"blob %d\0" % len(content) + content).hexdigest(), BEFORE_BLOB)
        self.assertNotIn("withdrawal", content.decode())

    SCENARIOS = {
        "off, a copy": dict(state=None, backups={"api.allyrouter.com.": [VM_ONE]}),
        "off, the names already match": dict(state='"v2;us-east4=operator"'),
        "off, a source too small": dict(state='"v2"', sources={SYNC.SOURCE_RECORD: [VM_ONE]},
                                        backups={name: [VM_ONE, VM_TWO, BALANCER] for name in ORDINARY}),
        "off, a source missing": dict(state=None, sources={SYNC.SOURCE_RECORD: None}),
        "off, a confidential source emptied": dict(state=None, sources={SYNC.CONFIDENTIAL_SOURCE_RECORD: None}),
        "mixed, a copy": dict(state='"v3;balancer=mixed"', sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, BALANCER]}),
        "only, the balancer alone": dict(state='"v3;balancer=only"', sources={SYNC.SOURCE_RECORD: [BALANCER]}),
        "mixed, withdrawn by a pass that succeeded": dict(
            state='"v3;balancer=mixed"', backups={name: [VM_ONE, BALANCER] for name in ORDINARY}),
        "mixed, a source too small that no name followed": dict(
            state='"v3;balancer=mixed"', sources={SYNC.SOURCE_RECORD: [VM_ONE]}),
        "mixed, an address that cannot be read": dict(
            state='"v3;balancer=mixed"', address=RuntimeError("unreadable"),
            sources={SYNC.SOURCE_RECORD: [VM_ONE]}, backups={name: [VM_ONE, VM_TWO, BALANCER] for name in ORDINARY}),
        "a setting that cannot be read": dict(state=RuntimeError("unreadable"),
                                              sources={SYNC.SOURCE_RECORD: [BALANCER]}),
    }

    # A refusal under a published setting now looks at the backup names before
    # it stands: those reads, and nothing else, may be added.
    READS = ("record-sets list", "list-resource-record-sets")

    def test_every_scenario_is_todays(self) -> None:
        for name, world in self.SCENARIOS.items():
            for arguments in (("--apply",), ()):
                with self.subTest(scenario=name, arguments=arguments):
                    before = run(self.before, World(**world), *arguments)
                    after = run(SYNC, World(**world), *arguments)
                    added = list(after.pop("commands"))
                    expected = before.pop("commands")
                    if name.startswith("off"):
                        reads = [command for command in added if "addresses describe" in " ".join(command)]
                        self.assertEqual(len(reads), 1, "with `off` the address is read once, to redact it")
                        added.remove(reads[0])
                    if name == "mixed, an address that cannot be read":
                        # A refusal that could not check the backup names says so.
                        self.assertEqual(after["stderr"], before["stderr"] + SYNC.ADDRESS_UNREAD + "\n")
                        after["stderr"] = before["stderr"]
                    for command in expected:
                        self.assertIn(command, added)
                        added.remove(command)
                    self.assertEqual(after, before)
                    self.assertTrue(all(any(read in " ".join(command) for read in self.READS)
                                        for command in added), added)
                    if name != "mixed, a source too small that no name followed":
                        self.assertEqual(added, [], "only a refusal under a published setting may read more")
                    # In order, too: the commands of before are a subsequence.
                    rerun = run(SYNC, World(**world), *arguments)["commands"]
                    positions = [rerun.index(command) for command in expected]
                    self.assertEqual(positions, sorted(positions))

    def test_the_scenarios_make_real_changes_and_real_refusals(self) -> None:
        # A comparison of two runs that did nothing would pass too.
        copied = run(SYNC, World(**self.SCENARIOS["off, a copy"]), "--apply")
        self.assertEqual(copied["changes"], {"api.allyrouter.com.": [VM_ONE, VM_TWO]})
        refused = run(SYNC, World(**self.SCENARIOS["off, a source too small"]), "--apply")
        self.assertTrue(str(refused["outcome"]).startswith("ValueError"))
        withdrawn = run(SYNC, World(**self.SCENARIOS["mixed, withdrawn by a pass that succeeded"]), "--apply")
        self.assertEqual(withdrawn["changes"], {name: [VM_ONE, VM_TWO] for name in ORDINARY})

    def test_the_one_difference_is_the_withdrawal_after_a_refusal(self) -> None:
        world = dict(state='"v3;balancer=mixed"', sources={SYNC.SOURCE_RECORD: [VM_ONE]},
                     backups={name: [VM_ONE, VM_TWO, BALANCER] for name in ORDINARY})
        before = run(self.before, World(**world), "--apply")
        after = run(SYNC, World(**world), "--apply")
        self.assertEqual(after["outcome"], before["outcome"])
        self.assertEqual(before["changes"], {})
        self.assertEqual(after["changes"], {name: [VM_ONE, VM_TWO] for name in ORDINARY})


# The callers that run the copy after a reconcile pass ---------------------------

ROOT = Path(__file__).resolve().parents[1]
STUB = '#!/bin/bash\necho "$(basename "$0") $*" >> "${COMMAND_LOG}"\n'
UV_STUB = STUB + 'case "$*" in *" --apply"*) exit "${RECONCILE_STATUS:-0}" ;; esac\nexit 0\n'
PYTHON_STUB = STUB + ('case "$*" in *--withdrawal-only*) exit "${WITHDRAWAL_STATUS:-0}" ;;\n'
                      '  *"sync-route53-api-aliases.py --apply") exit "${COPY_STATUS:-0}" ;; esac\nexit 0\n')
BASH_STUB = STUB + 'case "$*" in *cleanup-enclave-rollout-drains.sh*) exit "${CLEANUP_STATUS:-0}" ;; esac\nexit 0\n'
# The step as it was before this change. A pass that succeeds must still run
# exactly these commands.
TODAYS_RECONCILE_STEP = ("uv run --script tools/reconcile-enclave-dns.py --apply\n"
                         "python3 tools/sync-route53-api-aliases.py --apply\n")


def step_script(workflow: str, step: str) -> str:
    """The `run: |` block of one step, as the runner gets it."""
    lines = (ROOT / ".github/workflows" / workflow).read_text().splitlines()
    start = lines.index(f"      - name: {step}")
    begin = next(i for i in range(start + 1, len(lines)) if lines[i] == "        run: |") + 1
    body: list[str] = []
    for line in lines[begin:]:
        if line.strip() and not line.startswith("          "):
            break
        body.append(line[10:])
    return "\n".join(body).rstrip() + "\n"


def run_step(script: str, **env: str) -> tuple[int, list[str], str]:
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        for name, body in (("uv", UV_STUB), ("python3", PYTHON_STUB), ("bash", BASH_STUB)):
            (folder / name).write_text(body)
            (folder / name).chmod(0o755)
        (folder / "step.sh").write_text(script)
        log = folder / "commands.log"
        # As GitHub runs a bash step.
        # From the repository root, as the runner is: steps source the
        # shared library by a relative path.
        done = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", str(folder / "step.sh")],
                              cwd=ROOT, env={"PATH": f"{folder}:/usr/bin:/bin", "COMMAND_LOG": str(log),
                                             "REGION": "us-east4", "GITHUB_RUN_ID": "7", **env},
                              capture_output=True, text=True, timeout=60)
        commands = log.read_text().splitlines() if log.exists() else []
    return done.returncode, commands, done.stdout + done.stderr


RECONCILE = "uv run --script tools/reconcile-enclave-dns.py --apply"
COPY = "python3 tools/sync-route53-api-aliases.py --apply"
WITHDRAW = "python3 tools/sync-route53-api-aliases.py --apply --withdrawal-only"
MEMBERSHIP_WARNING = "::warning::the gateway membership records were not all reconciled"


class CallerTests(unittest.TestCase):
    def test_the_five_minute_workflow_copies_after_success_and_follows_a_withdrawal_after_failure(self) -> None:
        script = step_script("reconcile-enclave-dns.yml", "Reconcile canonical and regional DNS")
        self.assertEqual(run_step(script)[:2], (0, [RECONCILE, COPY]))
        self.assertEqual(run_step(script)[:2], run_step(TODAYS_RECONCILE_STEP)[:2])
        for status in ("1", "3"):  # a failed pass, and the B7 emergency
            code, commands, _ = run_step(script, RECONCILE_STATUS=status)
            self.assertEqual((code, commands), (int(status), [RECONCILE, WITHDRAW]))
            # Today's step stopped at the failure.
            self.assertEqual(run_step(TODAYS_RECONCILE_STEP, RECONCILE_STATUS=status)[:2], (int(status), [RECONCILE]))
        code, commands, output = run_step(script, RECONCILE_STATUS="1", WITHDRAWAL_STATUS="1")
        self.assertEqual((code, commands), (1, [RECONCILE, WITHDRAW]))
        self.assertIn("::warning::the backup domains could not be checked for the balancer's address", output)
        # A pass whose one failure is the membership records gets the full
        # copy and is a warning, so the checks after this step still run.
        code, commands, output = run_step(script, RECONCILE_STATUS="4")
        self.assertEqual((code, commands), (0, [RECONCILE, COPY]))
        self.assertIn(MEMBERSHIP_WARNING, output)
        self.assertEqual(run_step(script, RECONCILE_STATUS="4", COPY_STATUS="2")[:2], (2, [RECONCILE, COPY, WITHDRAW]))

    def test_a_copy_that_fails_after_a_pass_that_succeeded_is_followed_by_the_withdrawal(self) -> None:
        # Today's step stopped at the failed copy. The copy withdraws the
        # balancer's address on its own only under a published setting with
        # the address read; the withdrawal follows it in every setting, and
        # the step still fails with the copy's status.
        self.assertEqual(run_step(TODAYS_RECONCILE_STEP, COPY_STATUS="2")[:2], (2, [RECONCILE, COPY]))
        off = "uv run --script tools/reconcile-enclave-dns.py --set-balancer-mode off"
        drain = ("uv run --script tools/reconcile-enclave-dns.py --set-drain-region us-east4 "
                 "--drain-origin rollout --github-run-id 7")
        for workflow, step, before in (
                ("reconcile-enclave-dns.yml", "Reconcile canonical and regional DNS", []),
                ("set-gateway-balancer-mode.yml", "Set off again after a failure or a cancellation", [off]),
                ("relieve-mig-stockout.yml", "Drain the region from canonical API DNS", [drain])):
            script = step_script(workflow, step)
            for status in ("1", "2"):
                with self.subTest(workflow=workflow, status=status):
                    code, commands, _ = run_step(script, COPY_STATUS=status)
                    # Nothing after it runs: the stockout drain does not wait.
                    self.assertEqual((code, commands), (int(status), [*before, RECONCILE, COPY, WITHDRAW]))
            with self.subTest(workflow=workflow, withdrawal="fails"):
                code, commands, output = run_step(script, COPY_STATUS="2", WITHDRAWAL_STATUS="1")
                self.assertEqual((code, commands), (2, [*before, RECONCILE, COPY, WITHDRAW]))
                self.assertIn("::warning::the backup domains could not be checked for the balancer's address",
                              output)

    def test_the_stockout_drain_follows_and_its_final_pass_always_copies(self) -> None:
        script = step_script("relieve-mig-stockout.yml", "Drain the region from canonical API DNS")
        drain = "uv run --script tools/reconcile-enclave-dns.py --set-drain-region us-east4 --drain-origin rollout --github-run-id 7"
        waited = "bash tools/wait-canonical-drained.sh us-east4"
        self.assertEqual(run_step(script)[:2], (0, [drain, RECONCILE, COPY, waited]))
        self.assertEqual(run_step(script, RECONCILE_STATUS="1")[:2], (1, [drain, RECONCILE, WITHDRAW]))
        # The finalizer copies after a cleanup that failed as well: the copy
        # itself follows a withdrawal (WithdrawalTests), so it is left so.
        final = step_script("relieve-mig-stockout.yml", "Clear the drain if the region is healthy, and reconcile DNS")
        cleanup = "bash tools/cleanup-enclave-rollout-drains.sh"
        self.assertEqual(run_step(final)[:2], (0, [cleanup, COPY]))
        self.assertEqual(run_step(final, CLEANUP_STATUS="1")[:2], (1, [cleanup, COPY]))

    def test_every_reconcile_before_a_copy_goes_through_the_shared_function(self) -> None:
        # No step or script may run the copy straight after a pass again:
        # every one goes through the shared library, which says what follows
        # a pass that failed.
        pair = re.compile(r"reconcile-enclave-dns\.py --apply\s*\n\s*python3 tools/sync-route53-api-aliases\.py --apply")
        for path in [*(ROOT / ".github/workflows").glob("*.yml"), *(ROOT / "tools").glob("*.sh")]:
            with self.subTest(path=path.name):
                self.assertIsNone(pair.search(path.read_text()))
        callers = {".github/workflows/reconcile-enclave-dns.yml": 1, ".github/workflows/set-gateway-balancer-mode.yml": 3,
                   ".github/workflows/deploy-enclave-gcp.yml": 3, ".github/workflows/relieve-mig-stockout.yml": 1}
        for name, count in callers.items():
            text = (ROOT / name).read_text()
            calls = text.count("reconcile_and_copy_backup_dns\n") + text.count("reconcile_and_copy_backup_dns --")
            self.assertEqual(calls, count, name)
        # The secondary rolls go on after a failed pass with the copy, as they
        # always have (tools/test_balancer_off_is_today.py, FailedPassTests).
        secondary = (ROOT / "tools/roll-secondary-region.sh").read_text()
        self.assertEqual(secondary.count("reconcile_and_copy_backup_dns_going_on\n"), 1)
        self.assertNotIn("reconcile_and_copy_backup_dns\n", secondary)
        self.assertIn("with_wave_dns_lock follow_backup_dns_withdrawal || true",
                      (ROOT / "tools/recover-gcp-region.sh").read_text())

    def test_an_operators_change_goes_on_after_a_membership_only_failure(self) -> None:
        # Status 4: every name customers resolve was reconciled. The mode
        # change, its way back and the stockout drain copy and go on, with a
        # warning, as after a pass that succeeded; a copy that fails still
        # fails them.
        off = "uv run --script tools/reconcile-enclave-dns.py --set-balancer-mode off"
        drain = ("uv run --script tools/reconcile-enclave-dns.py --set-drain-region us-east4 "
                 "--drain-origin rollout --github-run-id 7")
        for workflow, step, before, after, mode in (
                ("set-gateway-balancer-mode.yml", "Reconcile DNS under the new setting", [], [], "mixed"),
                ("set-gateway-balancer-mode.yml", "Reconcile DNS under the new setting", [], [], "off"),
                ("set-gateway-balancer-mode.yml", "Set off again after a failure or a cancellation", [off], [], "only"),
                ("relieve-mig-stockout.yml", "Drain the region from canonical API DNS", [drain],
                 ["bash tools/wait-canonical-drained.sh us-east4"], ""),
                ("reconcile-enclave-dns.yml", "Reconcile canonical and regional DNS", [], [], "")):
            script = step_script(workflow, step)
            with self.subTest(workflow=workflow, step=step, mode=mode):
                code, commands, output = run_step(script, RECONCILE_STATUS="4", MODE=mode)
                self.assertEqual((code, commands), (0, [*before, RECONCILE, COPY, *after]))
                self.assertIn(MEMBERSHIP_WARNING, output)
                self.assertEqual(run_step(script, RECONCILE_STATUS="4", COPY_STATUS="2", MODE=mode)[:2],
                                 (2, [*before, RECONCILE, COPY, WITHDRAW]))
                self.assertEqual(run_step(script, RECONCILE_STATUS="5", MODE=mode)[:2],
                                 (5, [*before, RECONCILE, WITHDRAW]))

    def test_entering_only_refuses_a_membership_only_failure(self) -> None:
        # Under `only` the membership records are the one place the attested
        # gateways are published together: the pass is strict, so that any
        # membership record it could not reconcile fails it whatever the
        # record's marker's age (tools/test_reconcile_enclave_dns.py,
        # StrictMembershipEndToEndTests, runs it against the real reconciler),
        # the step fails after the full copy, and the workflow's next step
        # sets `off` again.
        strict = f"{RECONCILE} --strict-membership"
        script = step_script("set-gateway-balancer-mode.yml", "Reconcile DNS under the new setting")
        code, commands, output = run_step(script, RECONCILE_STATUS="4", MODE="only")
        self.assertEqual((code, commands), (4, [strict, COPY]))
        self.assertNotIn(MEMBERSHIP_WARNING, output)
        self.assertEqual(run_step(script, MODE="only")[:2], (0, [strict, COPY]))
        self.assertEqual(run_step(script, RECONCILE_STATUS="1", MODE="only")[:2], (1, [strict, WITHDRAW]))
        self.assertEqual(run_step(script, RECONCILE_STATUS="4", COPY_STATUS="2", MODE="only")[:2],
                         (2, [strict, COPY, WITHDRAW]))

    def test_only_entering_only_fails_on_a_membership_only_failure(self) -> None:
        # Every other pass in a workflow or a script goes through the shared
        # library's pass, which makes it a warning, or ignores its status.
        flag = "--fail-on-membership"
        lib = ROOT / "tools/enclave-rollout-drain-lib.sh"
        for path in [*(ROOT / ".github/workflows").glob("*.yml"), *(ROOT / "tools").glob("*.sh")]:
            text = path.read_text()
            with self.subTest(path=path.name):
                if path.name == "set-gateway-balancer-mode.yml":
                    self.assertEqual(text.count(flag), 1)
                    self.assertIn(f'if [ "${{MODE}}" = "only" ]; then\n'
                                  f"            reconcile_and_copy_backup_dns {flag}\n", text)
                elif path != lib:
                    self.assertNotIn(flag, text)
                # The strict pass is the library's, for that flag alone.
                code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
                self.assertEqual(sum(line.count("--strict-membership") for line in code), 1 if path == lib else 0)
                for line in text.splitlines():
                    if "reconcile-enclave-dns.py --apply" not in line:
                        continue
                    if path == lib and line.strip() == (
                            'uv run --script tools/reconcile-enclave-dns.py --apply ${strict:+"${strict}"} || status=$?'):
                        continue
                    self.assertTrue(line.rstrip().endswith("|| true"), line)

    def test_the_mode_workflows_way_back_does_the_same(self) -> None:
        script = step_script("set-gateway-balancer-mode.yml", "Set off again after a failure or a cancellation")
        off = "uv run --script tools/reconcile-enclave-dns.py --set-balancer-mode off"
        self.assertEqual(run_step(script)[:2], (0, [off, RECONCILE, COPY]))
        self.assertEqual(run_step(script, RECONCILE_STATUS="1")[:2], (1, [off, RECONCILE, WITHDRAW]))


if __name__ == "__main__":
    unittest.main()
