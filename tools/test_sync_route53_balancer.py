#!/usr/bin/env python3
"""The Route 53 copy and the gateway load balancer's address.

The copy follows the canonical record, with one rule for the balancer: a
backup name never holds its address, in any setting. A source that holds it
beside instance addresses is copied without it; a source that is the
balancer's address alone (`only`) is replaced by the union of the per-region
records of the serving regions not drained, or refused if that union is too
small; and the address is never printed. With the setting off the copy
behaves, and prints, as it always did. tools/test_sync_route53_api_aliases.py
covers the rest.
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
# The per-region records, by region (tools/gcp-enclave-migs.txt).
REGIONAL = {"us-central1": ["100.64.1.1", "100.64.1.2"], "us-east4": ["100.64.2.1"],
            "us-west1": ["100.64.3.1"], "europe-west4": ["100.64.4.1", "100.64.4.2"]}


def regional_name(region: str) -> str:
    return f"api-{region}.quillrouter.com."


def regional_sources(regional: dict[str, list[str]] | None = None) -> dict[str, list[str]]:
    return {regional_name(region): addresses for region, addresses in (regional or REGIONAL).items()}


class Cloud:
    """What gcloud answers: the drain record, the balancer's address, a source record."""

    def __init__(self, state: object = None, address: object = BALANCER, source: list[str] | None = None,
                 regional: dict[str, list[str]] | None = None) -> None:
        self.state, self.address, self.source = state, address, source or [VM_ONE, VM_TWO]
        self.regional = regional_sources(regional)
        self.commands: list[list[str]] = []

    def __call__(self, command: list[str]) -> object:
        self.commands.append(command)
        words = " ".join(command)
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
            if name.startswith("api-"):
                assert command[command.index("--zone") + 1] == "quillrouter-com", command
                return [{"name": name, "type": "A", "ttl": 60, "rrdatas": self.regional[name]}]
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

    def test_with_the_setting_off_the_balancer_is_never_read(self) -> None:
        for state in (None, '"v2"', '"v2;us-east4=operator"', '"v1;us-east4"'):
            SYNC._VIEW.clear()
            cloud = Cloud(state)
            self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO])
            self.assertEqual(cloud.reads("addresses describe"), 0)
            self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, True))
            self.assertEqual(SYNC.shown([VM_ONE, VM_TWO]), str([VM_ONE, VM_TWO]))

    def test_with_the_setting_off_one_address_is_still_too_few(self) -> None:
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(Cloud(None, source=[VM_ONE]))
        SYNC._VIEW.clear()
        # Even if it happens to be the balancer's: off never publishes it.
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(Cloud('"v2"', source=[BALANCER]))

    def test_the_balancer_alone_is_replaced_by_the_per_region_records_not_drained(self) -> None:
        # The backup names stay on attested instance addresses under `only`:
        # the per-region records keep them in every setting.
        everything = sorted({ip for addresses in REGIONAL.values() for ip in addresses},
                            key=lambda ip: tuple(int(part) for part in ip.split(".")))
        for state, drained in (('"v3;balancer=only"', set()),
                               ('"v3;balancer=only;us-east4=operator;europe-west4=rollout:7"',
                                {"us-east4", "europe-west4"})):
            with self.subTest(state=state):
                SYNC._VIEW.clear()
                cloud = Cloud(state, source=[BALANCER])
                expected = [ip for ip in everything
                            if not any(ip in REGIONAL[region] for region in drained)]
                self.assertEqual(self.source(cloud), expected)
                self.assertNotIn(BALANCER, expected)
                self.assertEqual(cloud.reads("addresses describe"), 1)
                self.assertEqual(cloud.commands[1], [
                    "gcloud", "compute", "addresses", "describe", "tr-gateway-lb", "--global",
                    "--project", "quill-cloud-proxy", "--format=json"])
                read = {command[command.index("--name") + 1] for command in cloud.commands
                        if "quillrouter-com" in command}
                self.assertEqual(read, {regional_name(region) for region in REGIONAL if region not in drained})

    def test_a_per_region_union_too_small_is_refused(self) -> None:
        # One address would put every caller of a backup domain on one instance.
        for regional, state in (({"us-central1": ["100.64.1.1"], "us-east4": [], "us-west1": [],
                                  "europe-west4": []}, '"v3;balancer=only"'),
                                (REGIONAL, '"v3;balancer=only;us-central1=operator;europe-west4=operator;'
                                           'us-west1=operator"'),
                                # The balancer's address in a per-region record is not one of the two.
                                ({**REGIONAL, "us-east4": ["100.64.2.1", BALANCER]},
                                 '"v3;balancer=only;us-central1=operator;europe-west4=operator;'
                                 'us-west1=operator"')):
            with self.subTest(state=state):
                SYNC._VIEW.clear()
                with self.assertRaises(SYNC.UnionTooSmall):
                    self.source(Cloud(state, source=[BALANCER], regional=regional))
        # An excluded region (as the reconciler excludes it) does not stand in either.
        SYNC._VIEW.clear()
        with mock.patch.dict("os.environ", {"QUILL_EXCLUDE_CANONICAL_REGIONS": "us-central1,europe-west4"}), \
                self.assertRaises(SYNC.UnionTooSmall):
            self.source(Cloud('"v3;balancer=only;us-west1=operator"', source=[BALANCER]))

    def test_any_other_single_address_is_one_instance_and_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(Cloud('"v3;balancer=only"', source=[VM_ONE]))

    def test_mixed_copies_the_instances_without_the_balancer(self) -> None:
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_TWO, BALANCER, VM_ONE])
        self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO])
        # What is left must still be MIN_HEALTHY.
        SYNC._VIEW.clear()
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(Cloud('"v3;balancer=mixed"', source=[VM_ONE, BALANCER]))
        # A policy source never passes it on either.
        SYNC._VIEW.clear()
        self.assertEqual(self.source(Cloud('"v3;balancer=mixed"', source=[VM_ONE, BALANCER]),
                                     SYNC.CONFIDENTIAL_SOURCE_RECORD), [VM_ONE])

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
        self.assertIn(f"api.allyrouter.com. ['{VM_ONE}', '<balancer>'] -> ['{VM_ONE}', '{VM_TWO}']",
                      printed)
        # It is not copied: a backup name never holds it.
        self.assertEqual(publish.call_args.args[1], [VM_ONE, VM_TWO])

    def test_a_setting_that_cannot_be_read_never_reads_as_off(self) -> None:
        # The address is read and left out, as with the setting on. With no
        # drain record, no region is known to stand in for it.
        cloud = Cloud(RuntimeError("gcloud dns record-sets failed with exit 1"), source=[BALANCER])
        with self.assertRaisesRegex(SYNC.UnionTooSmall, "drain record could not be read"):
            self.source(cloud)
        self.assertEqual(cloud.reads("TXT"), 3)  # tried three times before giving up on it
        self.assertEqual(cloud.reads("addresses describe"), 1)
        for state in ('"v3;balancer=sideways"', '"v9"'):
            SYNC._VIEW.clear()
            with self.assertRaises(SYNC.UnionTooSmall):
                self.source(Cloud(state, source=[BALANCER]))
            SYNC._VIEW.clear()
            self.assertEqual(self.source(Cloud(state, source=[VM_ONE, BALANCER, VM_TWO])), [VM_ONE, VM_TWO])

    def test_when_the_address_cannot_be_read_no_address_is_printed_or_trusted_alone(self) -> None:
        for address in (RuntimeError("gcloud compute addresses failed with exit 1"), None, "2001:db8::1"):
            SYNC._VIEW.clear()
            cloud = Cloud('"v3;balancer=mixed"', address=address, source=[VM_ONE, VM_TWO, BALANCER])
            with self.subTest(address=address):
                # Any of them could be the balancer's, which a backup name
                # never holds: the ordinary source is refused.
                with self.assertRaisesRegex(ValueError, "is not copied: the balancer's address could not be read"):
                    self.source(cloud)
                self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False, frozenset()))
                self.assertEqual(SYNC.shown([VM_ONE, VM_TWO, BALANCER]), "<3 address(es)>")
                SYNC._VIEW.clear()
                with self.assertRaisesRegex(ValueError, "is not copied"):
                    self.source(Cloud('"v3;balancer=only"', address=address, source=[BALANCER]))
                # A policy source holds instances its probe qualified, and is copied.
                SYNC._VIEW.clear()
                self.assertEqual(self.source(Cloud('"v3;balancer=mixed"', address=address,
                                                   source=[VM_ONE, VM_TWO]), SYNC.CONFIDENTIAL_SOURCE_RECORD),
                                 [VM_ONE, VM_TWO])

    def test_a_run_that_never_read_a_source_prints_as_before(self) -> None:
        self.assertEqual(SYNC.shown([VM_ONE]), str([VM_ONE]))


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

    def __call__(self, command: list[str]) -> object:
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
    """A backup name never holds the balancer's address. One copied before
    that rule, or one a refused or failed copy did not reach, loses it even
    when nothing else is copied: after a pass that failed, after a copy that
    failed, and whatever its source holds now. One that is the balancer's
    address alone gets the per-region records of the serving regions not
    drained, or is left and fails."""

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
                      "a backup name never holds the balancer's address", result["stdout"])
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

    def test_a_name_loses_the_address_whatever_its_source_holds(self) -> None:
        # Before, a name kept the address while its source held it. Now no
        # backup name holds it in any setting, so the source is not even read.
        for sources in ({SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, BALANCER],
                         SYNC.CONFIDENTIAL_SOURCE_RECORD: [VM_ONE, BALANCER]},
                        {SYNC.SOURCE_RECORD: None, SYNC.CONFIDENTIAL_SOURCE_RECORD: None},
                        {SYNC.SOURCE_RECORD: RuntimeError(f"gcloud dns record-sets failed: {BALANCER}")}):
            with self.subTest(sources=sources):
                world = self.withdrawn_world(sources=sources)
                result = run(SYNC, world, "--apply", "--withdrawal-only")
                self.assertEqual(result["outcome"], 0, result["stderr"])
                self.assertEqual(world.changes, {alias.name: [VM_ONE, VM_TWO] for alias in SYNC.ALIASES})
                self.assertEqual(world.reads("trustedrouter-com --name api."), 0)

    def test_a_name_that_is_the_balancer_alone_gets_the_per_region_records(self) -> None:
        union = sorted({ip for addresses in REGIONAL.values() for ip in addresses},
                       key=lambda ip: tuple(int(part) for part in ip.split(".")))
        world = self.withdrawn_world('"v3;balancer=only"', backups={name: [BALANCER] for name in ORDINARY},
                                     sources=regional_sources())
        result = run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(result["outcome"], 0, result["stderr"])
        for name in ORDINARY:
            self.assertEqual(world.changes[name], union)
        self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])
        # The per-region records were read once for both names.
        self.assertEqual(world.reads(f"--name {regional_name('us-central1')}"), 1)

    def test_a_name_that_is_the_balancer_alone_is_left_when_nothing_can_stand_in(self) -> None:
        for regional, state in (({"us-central1": ["100.64.1.1"]}, '"v3;balancer=only"'),
                                (REGIONAL, '"v3;balancer=only;us-central1=operator;us-east4=operator;'
                                           'us-west1=operator;europe-west4=operator"'),
                                (REGIONAL, RuntimeError("the drain record could not be read"))):
            with self.subTest(state=state):
                world = self.withdrawn_world(state, backups={name: [BALANCER] for name in ORDINARY},
                                             sources=regional_sources(regional))
                result = run(SYNC, world, "--apply", "--withdrawal-only")
                self.assertEqual(result["outcome"], 1)
                self.assertFalse(set(ORDINARY) & set(world.changes))
                self.assertIn("api.allyrouter.com. is the balancer's address alone; left in place",
                              result["stderr"])
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])
                # Every other name still lost it.
                self.assertEqual(set(world.changes), set(CONFIDENTIAL) | set(TRUSTED))

    def test_a_policy_name_that_is_the_balancer_alone_never_gets_the_union(self) -> None:
        world = self.withdrawn_world('"v3;balancer=only"', backups={name: [BALANCER] for name in CONFIDENTIAL},
                                     sources=regional_sources())
        result = run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(result["outcome"], 1)
        self.assertFalse(set(CONFIDENTIAL) & set(world.changes))
        self.assertIn("a policy name is never given addresses its own probe did not qualify", result["stderr"])
        self.assertEqual(world.reads("quillrouter-com"), 0)

    def test_a_refused_copy_gives_a_name_that_is_the_balancer_alone_the_per_region_records(self) -> None:
        # The confidential source comes first and is refused, so the copy
        # never reaches the ordinary names; the withdrawal after it gives
        # them the per-region records as --withdrawal-only does.
        union = sorted({ip for addresses in REGIONAL.values() for ip in addresses},
                       key=lambda ip: tuple(int(part) for part in ip.split(".")))
        world = self.withdrawn_world('"v3;balancer=only"', backups={name: [BALANCER] for name in ORDINARY},
                                     sources={**regional_sources(), SYNC.CONFIDENTIAL_SOURCE_RECORD: ["10.0.0.5"]})
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "ValueError: API address must be public IPv4: 10.0.0.5")
        for name in ORDINARY:
            self.assertEqual(world.changes[name], union)
        self.assertTrue(all(BALANCER not in world.backups[alias.name] for alias in SYNC.ALIASES), world.backups)
        self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])

    def test_a_source_whose_names_cannot_be_followed_does_not_stop_the_others(self) -> None:
        # follow_withdrawal takes each name on its own and reads no source,
        # so nothing ordinary raises out of it; should anything ever, the
        # other sources are still followed and the address is not printed.
        class Unprintable(Exception):
            def __str__(self) -> str:
                raise RuntimeError("cannot be put into words")

        sources = list(dict.fromkeys(alias.source for alias in SYNC.ALIASES))
        for failure in (RuntimeError(f"could not follow {BALANCER}"), KeyError("rrdatas"), Unprintable()):
            followed: list[str] = []

            def follow(source: str, address: str, **_: object) -> bool:
                followed.append(source)
                if source == sources[0]:
                    raise failure
                return True

            with self.subTest(failure=type(failure).__name__), \
                    mock.patch.object(SYNC, "follow_withdrawal", side_effect=follow), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertFalse(SYNC.follow_withdrawal_everywhere(BALANCER, apply=True))
                self.assertEqual(followed, sources)
                self.assertIn(f"the backup names copied from {sources[0]} were not checked", err.getvalue())
                self.assertNotIn(BALANCER, err.getvalue())

    def test_a_dry_run_changes_nothing(self) -> None:
        world = self.withdrawn_world()
        result = run(SYNC, world, "--withdrawal-only")
        self.assertEqual(result["outcome"], 0)
        self.assertEqual(world.changes, {})
        self.assertIn("a backup name never holds the balancer's address", result["stdout"])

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
        # With `off` the same refusal reads no balancer and stops where it
        # always stopped: the names copied before it are copied, the rest
        # are left.
        world = self.withdrawn_world('"v2"')
        result = run(SYNC, world, "--apply")
        self.assertTrue(str(result["outcome"]).startswith("ValueError: only 1 healthy API addresses"))
        self.assertEqual(world.reads("addresses describe"), 0)
        self.assertEqual(set(world.changes), set(CONFIDENTIAL))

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
                self.assertEqual(result["outcome"], f"ValueError: {SYNC.SOURCE_RECORD} is not copied: "
                                                    f"{SYNC.ADDRESS_UNREAD_FOR_COPY}")
                self.assertIn(SYNC.ADDRESS_UNREAD, result["stderr"])
                # Only what the copy itself reached before the refusal.
                self.assertEqual(set(world.changes), set(CONFIDENTIAL))


class TodaysCopyTests(unittest.TestCase):
    """The ordinary copy against the script as it was before this change, kept
    under tools/testdata/before-step4/. Same scenarios, same fake world: the
    same commands, output and outcome, except where the copy refused its
    source while a backup name still held the balancer's address."""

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
        "mixed, withdrawn by a pass that succeeded": dict(
            state='"v3;balancer=mixed"', backups={name: [VM_ONE, BALANCER] for name in ORDINARY}),
        "mixed, a source too small that no name followed": dict(
            state='"v3;balancer=mixed"', sources={SYNC.SOURCE_RECORD: [VM_ONE]}),
    }
    # Where the copy differs by design, now that a backup name never holds
    # the balancer's address: what the copy did before, and what it does now
    # (OnSettingsTests below).
    CHANGED = {
        "mixed, a copy": dict(state='"v3;balancer=mixed"', sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, BALANCER]}),
        "only, the balancer alone": dict(state='"v3;balancer=only"',
                                         sources={SYNC.SOURCE_RECORD: [BALANCER], **regional_sources()}),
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

    def test_the_changed_scenarios_differ_only_as_designed(self) -> None:
        union = sorted({ip for addresses in REGIONAL.values() for ip in addresses},
                       key=lambda ip: tuple(int(part) for part in ip.split(".")))
        expected = {
            # Before: every name got the balancer beside the instances. Now
            # the names already hold the instances, and nothing is written.
            "mixed, a copy": ([VM_ONE, VM_TWO, BALANCER], 0, None, 0),
            # Before: every ordinary name got the balancer alone.
            "only, the balancer alone": ([BALANCER], 0, union, 0),
        }
        for name, (old, old_outcome, new, new_outcome) in expected.items():
            with self.subTest(scenario=name):
                before = run(self.before, World(**self.CHANGED[name]), "--apply")
                after = run(SYNC, World(**self.CHANGED[name]), "--apply")
                self.assertEqual((before["outcome"], after["outcome"]), (old_outcome, new_outcome), after["stderr"])
                self.assertEqual([before["changes"].get(alias) for alias in ORDINARY], [old, old])
                self.assertEqual([after["changes"].get(alias) for alias in ORDINARY], [new, new])
                self.assertNotIn(BALANCER, after["stdout"] + after["stderr"])
        # An address that cannot be read: before, a source of one address was
        # refused as too small; now any ordinary source is refused, since any
        # of its addresses could be the balancer's, and the names it would
        # have copied are left (the address could not be read to withdraw).
        for name in ("mixed, an address that cannot be read", "a setting that cannot be read"):
            with self.subTest(scenario=name):
                after = run(SYNC, World(**self.CHANGED[name]), "--apply")
                self.assertTrue(str(after["outcome"]).startswith(("ValueError", "UnionTooSmall")), after)
                self.assertFalse(set(ORDINARY) & set(after["changes"]))
                self.assertNotIn(BALANCER, after["stdout"] + after["stderr"])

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
        callers = {".github/workflows/reconcile-enclave-dns.yml": 1, ".github/workflows/set-gateway-balancer-mode.yml": 2,
                   ".github/workflows/deploy-enclave-gcp.yml": 3, ".github/workflows/relieve-mig-stockout.yml": 1}
        for name, count in callers.items():
            self.assertEqual((ROOT / name).read_text().count("reconcile_and_copy_backup_dns\n"), count, name)
        # The secondary rolls go on after a failed pass with the copy, as they
        # always have (tools/test_balancer_off_is_today.py, FailedPassTests).
        secondary = (ROOT / "tools/roll-secondary-region.sh").read_text()
        self.assertEqual(secondary.count("reconcile_and_copy_backup_dns_going_on\n"), 1)
        self.assertNotIn("reconcile_and_copy_backup_dns\n", secondary)
        self.assertIn("with_wave_dns_lock follow_backup_dns_withdrawal || true",
                      (ROOT / "tools/recover-gcp-region.sh").read_text())

    def test_the_mode_workflows_way_back_does_the_same(self) -> None:
        script = step_script("set-gateway-balancer-mode.yml", "Set off again after a failure or a cancellation")
        off = "uv run --script tools/reconcile-enclave-dns.py --set-balancer-mode off"
        self.assertEqual(run_step(script)[:2], (0, [off, RECONCILE, COPY]))
        self.assertEqual(run_step(script, RECONCILE_STATUS="1")[:2], (1, [off, RECONCILE, WITHDRAW]))


if __name__ == "__main__":
    unittest.main()
