#!/usr/bin/env python3
"""The Route 53 copy and the gateway load balancer's address.

The copy follows the canonical record, with one rule for the balancer: a
backup name never holds its address, in any setting. The address is read in
every setting, since after the way back to `off` a canonical record can still
hold it. A source that holds it beside instance addresses is copied without
it; a source that is the balancer's address alone (`only`) is replaced by the
attested membership that the reconcile pass before the copy handed over, or
refused when there is none that is current; and the address is never
printed. tools/test_sync_route53_api_aliases.py covers the rest.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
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
VM_THREE = "100.64.0.13"
STATE_RECORD = "_rollout-drain.api.trustedrouter.com."


class NoHandover(unittest.TestCase):
    """No reconcile pass has handed over a membership, whatever the
    environment of the test run holds (a workflow's RUNNER_TEMP):
    QUILL_MEMBERSHIP_FILE names a file that does not exist yet, in a
    directory of the test's own. hand_over() writes it as a pass would."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.membership = Path(directory.name) / "membership.json"
        patch = mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": str(self.membership)})
        patch.start()
        self.addCleanup(patch.stop)

    def hand_over(self, addresses: list[str] | None, drained: tuple[str, ...] = (), *, age: float = 0.0) -> None:
        """What a reconcile pass hands over (gcp_gateway_balancer.write_membership),
        `age` seconds ago; None: nothing."""
        self.membership.unlink(missing_ok=True)
        if addresses is not None:
            SYNC.balancer.write_membership(addresses, drained, now=time.time() - age)


class Cloud:
    """What gcloud answers: the drain record, the balancer's address, a source
    record. `later_state`, if given, is what every read of the drain record
    after the first answers."""

    def __init__(self, state: object = None, address: object = BALANCER, source: list[str] | None = None,
                 later_state: object = None) -> None:
        self.state, self.address, self.source = state, address, source or [VM_ONE, VM_TWO]
        self.later_state = later_state
        self.commands: list[list[str]] = []

    def __call__(self, command: list[str]) -> object:
        self.commands.append(command)
        words = " ".join(command)
        if "record-sets list" in words and "TXT" in command:
            state = self.state
            if self.later_state is not None and self.reads("TXT") > 1:
                state = self.later_state
            if isinstance(state, Exception):
                raise state
            return [{"name": STATE_RECORD, "type": "TXT", "rrdatas": [state]}] if state else []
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


class BalancerInTheSourceTests(NoHandover):
    def setUp(self) -> None:
        super().setUp()
        SYNC._VIEW.clear()
        self.addCleanup(SYNC._VIEW.clear)
        patch = mock.patch.object(SYNC.time, "sleep")
        patch.start()
        self.addCleanup(patch.stop)

    def copied(self, cloud: Cloud, record: str = SYNC.SOURCE_RECORD):
        with mock.patch.object(SYNC, "run_json", side_effect=cloud):
            return SYNC.source_copy(record)

    def source(self, cloud: Cloud, record: str = SYNC.SOURCE_RECORD):
        with mock.patch.object(SYNC, "run_json", side_effect=cloud):
            return SYNC.source_ips(record)

    def test_in_every_setting_the_address_is_read_once_and_left_out(self) -> None:
        # The way back (`off`) below the floor leaves a canonical record as
        # `mixed` wrote it, the balancer's address beside the instances: a
        # copy that did not look for the address would pass it on.
        for state, drained in ((None, ()), ('"v2"', ()), ('"v2;us-east4=operator"', ("us-east4",)),
                               ('"v1;us-east4"', ("us-east4",)), ('"v3;balancer=mixed"', ()),
                               ('"v3;balancer=only"', ())):
            with self.subTest(state=state):
                SYNC._VIEW.clear()
                cloud = Cloud(state, source=[VM_TWO, BALANCER, VM_ONE])
                self.assertEqual(self.copied(cloud),
                                 ([VM_ONE, VM_TWO], SYNC.Drains(frozenset(drained), SYNC.SOURCE_RECORD)))
                self.assertEqual(cloud.reads("addresses describe"), 1)
                self.assertEqual(cloud.commands[0], [
                    "gcloud", "compute", "addresses", "describe", "tr-gateway-lb", "--global",
                    "--project", "quill-cloud-proxy", "--format=json"])
                # The setting decides nothing here. The drain record is read
                # once, right before the source, and its drains go with the
                # copy, to be checked again before each write.
                self.assertEqual(cloud.reads("TXT"), 1)
                self.assertIn("TXT", cloud.commands[1])
                self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(BALANCER, True))
                self.assertEqual(SYNC.shown([VM_ONE, BALANCER]), f"['{VM_ONE}', '<balancer>']")

    def test_every_source_carries_the_drains_read_right_before_it(self) -> None:
        state = '"v3;balancer=mixed;us-east4=operator"'
        for record in (SYNC.SOURCE_RECORD, SYNC.CONFIDENTIAL_SOURCE_RECORD, SYNC.TRUSTED_SOURCE_RECORD):
            with self.subTest(record=record):
                SYNC._VIEW.clear()
                cloud = Cloud(state, source=[VM_ONE, VM_TWO])
                self.assertEqual(self.copied(cloud, record),
                                 ([VM_ONE, VM_TWO], SYNC.Drains(frozenset({"us-east4"}), record)))
                self.assertEqual([("TXT" in command, record in command) for command in cloud.commands[1:]],
                                 [(True, False), (False, True)])
        # A drain record that cannot be read or understood: no source is
        # copied, a policy source neither, since nothing could be checked
        # again before a write.
        for broken in (RuntimeError("gcloud dns record-sets failed"), '"v9"'):
            for record in (SYNC.SOURCE_RECORD, SYNC.CONFIDENTIAL_SOURCE_RECORD):
                with self.subTest(broken=str(broken), record=record):
                    SYNC._VIEW.clear()
                    cloud = Cloud(broken, source=[VM_ONE, VM_TWO])
                    with self.assertRaisesRegex(ValueError, re.escape(
                            f"{record} is not copied: the drain record could not be read")):
                        self.copied(cloud, record)
                    self.assertEqual(cloud.reads(f"--name {record}"), 0)

    def test_a_drain_record_listing_that_says_nothing_is_not_no_drains(self) -> None:
        # gcloud lists an absent record as []; an empty answer reads as {}.
        for name, answer in (("an empty answer", {}), ("an object", {"name": STATE_RECORD}),
                             ("values that are not a list", [{"name": STATE_RECORD, "type": "TXT", "rrdatas": None}])):
            with self.subTest(name), mock.patch.object(SYNC, "run_json", return_value=answer), \
                    self.assertRaises(ValueError):
                SYNC.current_drains()
        drained = '"v2;us-east4=operator"'
        for answer, expected in (([], frozenset()),
                                 ([{"name": STATE_RECORD, "type": "A", "rrdatas": [drained]}], frozenset()),
                                 ([{"name": STATE_RECORD, "type": "TXT", "rrdatas": [drained]}],
                                  frozenset({"us-east4"}))):
            with self.subTest(answer=answer), mock.patch.object(SYNC, "run_json", return_value=answer):
                self.assertEqual(SYNC.current_drains(), expected)

    def test_one_address_is_still_too_few(self) -> None:
        for source in ([VM_ONE], [VM_ONE, BALANCER]):
            for state in ('"v2"', '"v3;balancer=mixed"'):
                with self.subTest(source=source, state=state):
                    SYNC._VIEW.clear()
                    with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
                        self.source(Cloud(state, source=source))

    def test_the_balancer_alone_is_replaced_by_the_attested_membership_handed_over(self) -> None:
        # Under `only` the canonical record is always the balancer's address
        # alone; under `off` and `mixed` it is what the way back leaves below
        # the floor. Either way the backup names get what attested in the
        # pass before the copy, under the drains that are still the drains.
        for state, drained in (('"v3;balancer=only"', ()),
                               ('"v3;balancer=only;us-east4=operator;europe-west4=rollout:7"',
                                ("us-east4", "europe-west4")),
                               ('"v2"', ()), ('"v3;balancer=mixed"', ())):
            with self.subTest(state=state):
                SYNC._VIEW.clear()
                self.hand_over([VM_THREE, VM_ONE, VM_TWO], drained)
                cloud = Cloud(state, source=[BALANCER])
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(self.copied(cloud),
                                     ([VM_ONE, VM_TWO, VM_THREE], SYNC.Drains(frozenset(drained))))
                self.assertIn("is the balancer's address alone; copying the attested membership", out.getvalue())
                # The drains are read before the source, and again to check
                # the membership is current.
                self.assertEqual(cloud.reads("TXT"), 2)
                self.assertEqual(cloud.reads("addresses describe"), 1)

    def test_without_a_current_membership_the_balancer_alone_is_refused(self) -> None:
        # Nothing older than the pass before the copy stands in: an older list
        # of addresses can hold instances that no longer attest, that their
        # group is deleting, or that are in a region drained since.
        cases = (
            ("no pass handed one over", None, (), 0.0, '"v3;balancer=only"', "no reconcile pass in this job"),
            ("handed over too long ago", [VM_ONE, VM_TWO], (), 601.0, '"v3;balancer=only"', "601 s old"),
            ("written in the future", [VM_ONE, VM_TWO], (), -120.0, '"v3;balancer=only"', "-120 s old"),
            ("computed under other drains", [VM_ONE, VM_TWO], ("us-east4",), 0.0, '"v3;balancer=only"',
             "the drains changed after the reconcile pass computed the attested membership"),
            ("a drain set since", [VM_ONE, VM_TWO], (), 0.0, '"v3;balancer=only;us-east4=operator"',
             "the drains changed after the reconcile pass computed the attested membership"),
            ("one instance", [VM_ONE], (), 0.0, '"v3;balancer=only"', "only 1 healthy API addresses"),
            ("an instance and the balancer", [VM_ONE, BALANCER], (), 0.0, '"v3;balancer=only"',
             "only 1 healthy API addresses"),
            # Read before the source, and no longer when the membership is checked.
            ("drains that cannot be read", [VM_ONE, VM_TWO], (), 0.0,
             ('"v3;balancer=only"', RuntimeError("gcloud dns failed")),
             "the drain record could not be read, so whether the attested membership is still current"),
            ("drains that cannot be understood", [VM_ONE, VM_TWO], (), 0.0, ('"v3;balancer=only"', '"v9"'),
             "the drain record could not be read, so whether the attested membership is still current"),
        )
        for name, addresses, drained, age, state, reason in cases:
            with self.subTest(name):
                SYNC._VIEW.clear()
                self.hand_over(addresses, drained, age=age)
                first, later = state if isinstance(state, tuple) else (state, None)
                with contextlib.redirect_stdout(io.StringIO()), \
                        self.assertRaisesRegex(SYNC.NoMembership, re.escape(reason)) as refused:
                    self.copied(Cloud(first, source=[BALANCER], later_state=later))
                self.assertIsInstance(refused.exception, ValueError)
                self.assertNotIn(BALANCER, str(refused.exception))

    def test_any_other_single_address_is_one_instance_and_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(Cloud('"v3;balancer=only"', source=[VM_ONE]))

    def test_mixed_copies_the_instances_without_the_balancer(self) -> None:
        self.hand_over([VM_THREE, VM_ONE])
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_TWO, BALANCER, VM_ONE])
        # The source's own instances, not the membership.
        self.assertEqual(self.copied(cloud), ([VM_ONE, VM_TWO], SYNC.Drains(frozenset(), SYNC.SOURCE_RECORD)))
        # A policy source never passes it on either.
        SYNC._VIEW.clear()
        self.assertEqual(self.source(Cloud('"v3;balancer=mixed"', source=[VM_ONE, BALANCER]),
                                     SYNC.CONFIDENTIAL_SOURCE_RECORD), [VM_ONE])

    def test_the_address_is_read_once_per_run(self) -> None:
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_ONE, VM_TWO, BALANCER])
        with mock.patch.object(SYNC, "run_json", side_effect=cloud):
            for record in (SYNC.SOURCE_RECORD, SYNC.CONFIDENTIAL_SOURCE_RECORD, SYNC.TRUSTED_SOURCE_RECORD):
                SYNC.source_ips(record)
        # The drains, by contrast, are read for each source.
        self.assertEqual(cloud.reads("TXT"), 3)
        self.assertEqual(cloud.reads("addresses describe"), 1)

    def test_the_balancers_address_is_never_printed(self) -> None:
        for state in ('"v3;balancer=mixed"', '"v2"'):
            SYNC._VIEW.clear()
            cloud = Cloud(state, source=[VM_ONE, VM_TWO, BALANCER])
            with self.subTest(state=state), \
                    mock.patch.object(SYNC, "parse_args", return_value=mock.Mock(apply=True)), \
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

    def test_when_the_address_cannot_be_read_no_address_is_printed_or_trusted_alone(self) -> None:
        for address in (RuntimeError("gcloud compute addresses failed with exit 1"), None, "2001:db8::1"):
            for state in ('"v2"', '"v3;balancer=mixed"'):
                SYNC._VIEW.clear()
                cloud = Cloud(state, address=address, source=[VM_ONE, VM_TWO, BALANCER])
                with self.subTest(address=address, state=state):
                    # Any of them could be the balancer's, which a backup name
                    # never holds: the ordinary source is refused, in every
                    # setting.
                    with self.assertRaisesRegex(ValueError, "is not copied: the balancer's address could not be read"):
                        self.source(cloud)
                    self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False))
                    self.assertEqual(SYNC.shown([VM_ONE, VM_TWO, BALANCER]), "<3 address(es)>")
                    SYNC._VIEW.clear()
                    self.hand_over([VM_ONE, VM_TWO])
                    with self.assertRaisesRegex(ValueError, "is not copied"):
                        self.source(Cloud('"v3;balancer=only"', address=address, source=[BALANCER]))
                    # A policy source holds instances its probe qualified, and is copied.
                    SYNC._VIEW.clear()
                    self.assertEqual(self.source(Cloud(state, address=address, source=[VM_ONE, VM_TWO]),
                                                 SYNC.CONFIDENTIAL_SOURCE_RECORD), [VM_ONE, VM_TWO])

    def test_a_run_that_never_read_a_source_prints_as_before(self) -> None:
        self.assertEqual(SYNC.shown([VM_ONE]), str([VM_ONE]))


# The whole run: gcloud and Route 53 together ---------------------------------

ORDINARY = ("api.allyrouter.com.", "api.uptimerouter.com.")
CONFIDENTIAL = ("api.confidential.allyrouter.com.", "api.confidential.uptimerouter.com.")
TRUSTED = ("api.trusted.allyrouter.com.", "api.trusted.uptimerouter.com.")
BEFORE_SOURCE = Path(__file__).parent / "testdata/before-step4/sync-route53-api-aliases.py"
# git rev-parse c9c9ca4ae10a370422569465cd9db8eac3574b3d:tools/sync-route53-api-aliases.py
BEFORE_BLOB = "da3a669bef3e114ecd22b25632f8b5b7cdbf5dcd"
STATE_READ = ["gcloud", "dns", "record-sets", "list", "--project", "quill-cloud-proxy", "--zone",
              "trustedrouter-com", "--name", STATE_RECORD, "--type", "TXT", "--format=json"]
ADDRESS_READ = ["gcloud", "compute", "addresses", "describe", "tr-gateway-lb", "--global",
                "--project", "quill-cloud-proxy", "--format=json"]


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class World:
    """What gcloud and the aws CLI answer, and every change Route 53 is sent.
    `later_state`, if given, is what every read of the drain record after the
    first answers: a drain set or cleared while the copy runs."""

    def __init__(self, state: object = None, address: object = BALANCER, *,
                 sources: dict[str, object] | None = None, backups: dict[str, list[str]] | None = None,
                 later_state: object = None) -> None:
        self.state, self.address, self.later_state = state, address, later_state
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
            state = self.state
            if self.later_state is not None and self.reads("TXT") > 1:
                state = self.later_state
            if isinstance(state, Exception):
                raise state
            return [{"name": STATE_RECORD, "type": "TXT", "rrdatas": [state]}] if state else []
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


class WithdrawalTests(NoHandover):
    """A backup name never holds the balancer's address. One copied before
    that rule, or one a refused or failed copy did not reach, loses it even
    when nothing else is copied: after a pass that failed, after a copy that
    failed, and whatever its source holds now. One that is the balancer's
    address alone gets the attested membership handed over, or is left and
    fails."""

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

    def test_a_name_that_is_the_balancer_alone_gets_the_attested_membership(self) -> None:
        self.hand_over([VM_THREE, VM_ONE, VM_TWO])
        world = self.withdrawn_world('"v3;balancer=only"', backups={name: [BALANCER] for name in ORDINARY})
        result = run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(result["outcome"], 0, result["stderr"])
        for name in ORDINARY:
            self.assertEqual(world.changes[name], [VM_ONE, VM_TWO, VM_THREE])
        self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])
        # The drains are read once to take the membership, and again before
        # each of the two writes made from it.
        self.assertEqual(world.reads("TXT"), 3)

    def test_a_name_that_is_the_balancer_alone_is_left_when_nothing_can_stand_in(self) -> None:
        for name, addresses, state in (
                ("nothing handed over", None, '"v3;balancer=only"'),
                ("one instance handed over", [VM_ONE], '"v3;balancer=only"'),
                ("a drain set since", [VM_ONE, VM_TWO], '"v3;balancer=only;us-east4=operator"'),
                ("drains that cannot be read", [VM_ONE, VM_TWO], RuntimeError("the drain record could not be read"))):
            with self.subTest(name):
                self.hand_over(addresses)
                world = self.withdrawn_world(state, backups={name: [BALANCER] for name in ORDINARY})
                result = run(SYNC, world, "--apply", "--withdrawal-only")
                self.assertEqual(result["outcome"], 1)
                self.assertFalse(set(ORDINARY) & set(world.changes))
                self.assertIn("api.allyrouter.com. is the balancer's address alone; left in place",
                              result["stderr"])
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])
                # Every other name still lost it.
                self.assertEqual(set(world.changes), set(CONFIDENTIAL) | set(TRUSTED))

    def test_a_drain_set_after_the_membership_was_taken_stops_every_write_from_it(self) -> None:
        # The drains match when the membership is taken; a deploy drains
        # us-east4 before the first write. Nothing is written from the
        # membership, by the withdrawal or by the full copy, and the run
        # fails. (The full copy stops at its first write of any source:
        # DrainsBeforeEveryWriteTests.)
        for arguments in (("--apply", "--withdrawal-only"), ("--apply",)):
            with self.subTest(arguments=arguments):
                self.hand_over([VM_ONE, VM_TWO, VM_THREE])
                world = self.withdrawn_world('"v3;balancer=only"', later_state='"v3;balancer=only;us-east4=rollout:7"',
                                             sources={SYNC.SOURCE_RECORD: [BALANCER]},
                                             backups={name: [BALANCER] for name in ORDINARY})
                result = run(SYNC, world, *arguments)
                self.assertFalse(set(ORDINARY) & set(world.changes), world.changes)
                if "--withdrawal-only" in arguments:
                    self.assertIn("the drains changed after the reconcile pass computed the attested membership",
                                  result["stderr"])
                    self.assertEqual(result["outcome"], 1)
                else:
                    self.assertTrue(str(result["outcome"]).startswith("DrainsMoved: the drains changed after"),
                                    result["outcome"])
                    self.assertIn("the drains changed after the reconcile pass computed the attested membership",
                                  result["stderr"])
                # The names of the other sources still lost the address.
                self.assertTrue(all(BALANCER not in world.backups[name] for name in CONFIDENTIAL + TRUSTED))
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])

    def test_a_policy_name_that_is_the_balancer_alone_never_gets_the_membership(self) -> None:
        self.hand_over([VM_ONE, VM_TWO, VM_THREE])
        world = self.withdrawn_world('"v3;balancer=only"', backups={name: [BALANCER] for name in CONFIDENTIAL})
        result = run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(result["outcome"], 1)
        self.assertFalse(set(CONFIDENTIAL) & set(world.changes))
        self.assertIn("a policy name is never given addresses its own probe did not qualify", result["stderr"])
        self.assertEqual(world.reads("TXT"), 0)

    def test_a_refused_copy_gives_a_name_that_is_the_balancer_alone_the_attested_membership(self) -> None:
        # The confidential source comes first and is refused, so the copy
        # never reaches the ordinary names; the withdrawal after it gives
        # them the attested membership as --withdrawal-only does.
        self.hand_over([VM_ONE, VM_TWO, VM_THREE])
        world = self.withdrawn_world('"v3;balancer=only"', backups={name: [BALANCER] for name in ORDINARY},
                                     sources={SYNC.SOURCE_RECORD: [BALANCER],
                                              SYNC.CONFIDENTIAL_SOURCE_RECORD: ["10.0.0.5"]})
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "ValueError: API address must be public IPv4: 10.0.0.5")
        for name in ORDINARY:
            self.assertEqual(world.changes[name], [VM_ONE, VM_TWO, VM_THREE])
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
        # the trusted names after the refused source included. In every
        # setting: with `off` too the address is read, once.
        for state in ('"v3;balancer=mixed"', '"v2"'):
            with self.subTest(state=state):
                world = self.withdrawn_world(state)
                result = run(SYNC, world, "--apply")
                self.assertEqual(result["outcome"], "ValueError: only 1 healthy API addresses; refusing to "
                                                    "replace last-good DNS")
                self.assertEqual(world.changes, {alias.name: [VM_ONE, VM_TWO] for alias in SYNC.ALIASES})
                for name in TRUSTED:
                    self.assertNotIn(BALANCER, world.backups[name])
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])
                self.assertEqual(world.reads("addresses describe"), 1)
                # The same world through --withdrawal-only ends the same way.
                alone = self.withdrawn_world(state)
                run(SYNC, alone, "--apply", "--withdrawal-only")
                self.assertEqual(alone.backups, world.backups)

    def test_after_mixed_to_off_below_the_floor_the_record_mixed_left_is_copied_without_the_balancer(self) -> None:
        # `--set-balancer-mode off` while fewer than MIN_HEALTHY instances
        # attest: the pass stops at the floor and leaves the canonical record
        # as `mixed` wrote it, the balancer's address beside the instances.
        # The copy under `off` still leaves the address out, and takes it out
        # of a backup name that holds it.
        for held in ([VM_ONE, VM_TWO, BALANCER], [VM_ONE], [VM_ONE, VM_TWO]):
            with self.subTest(held=held):
                world = World('"v2"', sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, BALANCER]},
                              backups={name: list(held) for name in ORDINARY})
                result = run(SYNC, world, "--apply")
                self.assertEqual(result["outcome"], 0, result["stderr"])
                self.assertEqual({name: world.backups[name] for name in ORDINARY},
                                 {name: [VM_ONE, VM_TWO] for name in ORDINARY})
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])
                self.assertFalse([command for command in world.commands
                                  if "change-resource-record-sets" in command and BALANCER in " ".join(command)])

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


class DrainedFromRead(World):
    """A World whose drain record answers `drained` from its `nth` read on."""

    def __init__(self, nth: int, drained: str, state: object, **kwargs) -> None:
        super().__init__(state, **kwargs)
        self.nth, self.drained = nth, drained

    def __call__(self, command: list[str]) -> object:
        if "TXT" in command and self.reads("TXT") + 1 >= self.nth:
            self.state = self.drained
        return super().__call__(command)


class DrainsBeforeEveryWriteTests(NoHandover):
    """Every copy carries the drains read right before its source was (or,
    from the attested membership, those it was computed under), and they
    are read again before each write made from it, policy names included:
    a drain set while the copy runs stops it there."""

    DRAINED = '"v3;balancer=mixed;us-east4=rollout:7"'

    def world(self, **kwargs) -> World:
        # Every backup name differs from its source, so every name is written.
        return World('"v3;balancer=mixed"', backups={alias.name: [VM_ONE] for alias in SYNC.ALIASES}, **kwargs)

    def test_each_write_is_preceded_by_a_read_of_the_drains(self) -> None:
        world = self.world()
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], 0, result["stderr"])
        self.assertEqual(set(world.changes), {alias.name for alias in SYNC.ALIASES})
        gcloud = [index for index, command in enumerate(world.commands) if command[0] == "gcloud"]
        for index, command in enumerate(world.commands):
            if "change-resource-record-sets" in command:
                last = max(position for position in gcloud if position < index)
                self.assertIn("TXT", world.commands[last], command)
        # One before each of the three sources, one before each of the six writes.
        self.assertEqual(world.reads("TXT"), 3 + 6)

    def test_a_drain_set_during_the_copy_stops_the_next_write_of_any_name(self) -> None:
        # The second read of the drain record, right before the first write
        # (a confidential name), answers with a drain set since the source
        # was read: that write and every later one is not made, and the run
        # fails. Before, a copy in `mixed` wrote both ordinary names without
        # reading the drains once.
        world = self.world(later_state=self.DRAINED)
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "DrainsMoved: the drains changed after "
                                            f"{SYNC.CONFIDENTIAL_SOURCE_RECORD} was read")
        self.assertEqual(world.changes, {})
        # Later in the copy: the confidential names already match, and the
        # drain is set after the ordinary source was read (the third read of
        # the drain record: confidential source, ordinary source, first
        # ordinary write). Neither ordinary name is written.
        world = DrainedFromRead(3, self.DRAINED, '"v3;balancer=mixed"',
                                backups={alias.name: [VM_ONE, VM_TWO] if alias.source == SYNC.CONFIDENTIAL_SOURCE_RECORD
                                         else [VM_THREE] for alias in SYNC.ALIASES})
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], f"DrainsMoved: the drains changed after {SYNC.SOURCE_RECORD} was read")
        self.assertEqual(world.changes, {})
        self.assertEqual(world.reads("TXT"), 3)

    def test_a_drain_record_that_cannot_be_read_before_a_write_stops_it(self) -> None:
        world = self.world(later_state=RuntimeError("gcloud dns record-sets failed"))
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "DrainsMoved: the drain record could not be read, so whether "
                                            f"the copy of {SYNC.CONFIDENTIAL_SOURCE_RECORD} is still current "
                                            "is not known")
        self.assertEqual(world.changes, {})

    def test_a_dry_run_reads_the_drains_only_with_each_source(self) -> None:
        world = self.world()
        result = run(SYNC, world)
        self.assertEqual(result["outcome"], 0, result["stderr"])
        self.assertEqual(world.changes, {})
        self.assertEqual(world.reads("TXT"), 3)


class TodaysCopyTests(NoHandover):
    """The ordinary copy against the script as it was before the balancer's
    step 4, kept under tools/testdata/before-step4/. Same scenarios, same fake
    world: the same output, outcome and changes, and the same commands but
    these. The drain record is no longer read once to decide whether to read
    the balancer's address: it is read right before each source and again
    right before each write (check_drains). The address is read in every
    setting, `off` included. A refusal also looks at the backup names before
    it stands. Where the copy differs by design, CHANGED says how."""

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
        "off, a source too small": dict(state='"v2"', sources={SYNC.SOURCE_RECORD: [VM_ONE]}),
        "off, a source missing": dict(state=None, sources={SYNC.SOURCE_RECORD: None}),
        "off, a confidential source emptied": dict(state=None, sources={SYNC.CONFIDENTIAL_SOURCE_RECORD: None}),
        "mixed, withdrawn by a pass that succeeded": dict(
            state='"v3;balancer=mixed"', backups={name: [VM_ONE, BALANCER] for name in ORDINARY}),
        "mixed, a source too small that no name followed": dict(
            state='"v3;balancer=mixed"', sources={SYNC.SOURCE_RECORD: [VM_ONE]}),
    }
    REFUSED = {"off, a source too small", "off, a source missing", "mixed, a source too small that no name followed"}
    # Where the copy differs by design, now that a backup name never holds
    # the balancer's address in any setting.
    CHANGED = {
        "mixed, a copy": dict(state='"v3;balancer=mixed"', sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, BALANCER]}),
        "off, the record mixed left": dict(state='"v2"', sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, BALANCER]}),
        "only, the balancer alone": dict(state='"v3;balancer=only"', sources={SYNC.SOURCE_RECORD: [BALANCER]}),
        "only, the balancer alone and nothing handed over": dict(
            state='"v3;balancer=only"', sources={SYNC.SOURCE_RECORD: [BALANCER]}),
        "mixed, an address that cannot be read": dict(
            state='"v3;balancer=mixed"', address=RuntimeError("unreadable"),
            sources={SYNC.SOURCE_RECORD: [VM_ONE]}, backups={name: [VM_ONE, VM_TWO, BALANCER] for name in ORDINARY}),
        "off, an address that cannot be read": dict(state='"v2"', address=RuntimeError("unreadable")),
    }

    # A refusal now looks at the backup names before it stands: those reads,
    # and nothing else, may be added.
    READS = ("list-resource-record-sets",)

    def test_every_scenario_is_todays(self) -> None:
        for name, world in self.SCENARIOS.items():
            for arguments in (("--apply",), ()):
                with self.subTest(scenario=name, arguments=arguments):
                    before = run(self.before, World(**world), *arguments)
                    after = run(SYNC, World(**world), *arguments)
                    added = list(after.pop("commands"))
                    expected = before.pop("commands")
                    # The drain record, read before once to decide whether to
                    # read the address, is read now right before each source
                    # and right before each write, and nowhere else.
                    self.assertEqual(expected.count(STATE_READ), 1)
                    expected = [command for command in expected if command != STATE_READ]
                    sources = [i for i, command in enumerate(added) if command[:3] == ["gcloud", "dns", "record-sets"]
                               and "A" in command and STATE_READ != command]
                    writes = [i for i, command in enumerate(added) if "change-resource-record-sets" in command]
                    for index in sources:
                        self.assertEqual(added[index - 1], STATE_READ)
                    for index in writes:
                        last = max(i for i, command in enumerate(added[:index]) if command[0] == "gcloud")
                        self.assertEqual(added[last], STATE_READ)
                    self.assertEqual(added.count(STATE_READ), len(sources) + len(writes))
                    added = [command for command in added if command != STATE_READ]
                    for command in expected:
                        self.assertIn(command, added)
                        added.remove(command)
                    # The address, read before only with a setting that
                    # publishes it, is read in every setting now, once.
                    self.assertEqual(added.count(ADDRESS_READ), 0 if ADDRESS_READ in expected else 1)
                    added = [command for command in added if command != ADDRESS_READ]
                    self.assertEqual(after, before)
                    self.assertTrue(all(any(read in " ".join(command) for read in self.READS)
                                        for command in added), added)
                    if name not in self.REFUSED:
                        self.assertEqual(added, [], "only a refusal may read more")
                    # In order, too: the commands of before are a subsequence.
                    rerun = run(SYNC, World(**world), *arguments)["commands"]
                    positions = [rerun.index(command) for command in expected]
                    self.assertEqual(positions, sorted(positions))

    def test_the_scenarios_make_real_changes_and_real_refusals(self) -> None:
        # A comparison of two runs that did nothing would pass too.
        copied = run(SYNC, World(**self.SCENARIOS["off, a copy"]), "--apply")
        self.assertEqual(copied["changes"], {"api.allyrouter.com.": [VM_ONE, VM_TWO]})
        for name in self.REFUSED:
            refused = run(SYNC, World(**self.SCENARIOS[name]), "--apply")
            self.assertTrue(str(refused["outcome"]).startswith("ValueError"), name)
        withdrawn = run(SYNC, World(**self.SCENARIOS["mixed, withdrawn by a pass that succeeded"]), "--apply")
        self.assertEqual(withdrawn["changes"], {name: [VM_ONE, VM_TWO] for name in ORDINARY})

    def test_the_changed_scenarios_differ_only_as_designed(self) -> None:
        expected = {
            # Before: every name got the balancer beside the instances. Now
            # the names already hold the instances, and nothing is written.
            "mixed, a copy": ([VM_ONE, VM_TWO, BALANCER], 0, None, 0),
            # The same under `off` (the way back below the floor): before, the
            # balancer was not looked for and was copied.
            "off, the record mixed left": ([VM_ONE, VM_TWO, BALANCER], 0, None, 0),
            # Before: every ordinary name got the balancer alone. Now they get
            # the attested membership the pass before handed over.
            "only, the balancer alone": ([BALANCER], 0, [VM_ONE, VM_TWO, VM_THREE], 0),
        }
        for name, (old, old_outcome, new, new_outcome) in expected.items():
            with self.subTest(scenario=name):
                self.hand_over([VM_THREE, VM_ONE, VM_TWO])
                before = run(self.before, World(**self.CHANGED[name]), "--apply")
                after = run(SYNC, World(**self.CHANGED[name]), "--apply")
                self.assertEqual((before["outcome"], after["outcome"]), (old_outcome, new_outcome), after["stderr"])
                self.assertEqual([before["changes"].get(alias) for alias in ORDINARY], [old, old])
                self.assertEqual([after["changes"].get(alias) for alias in ORDINARY], [new, new])
                self.assertNotIn(BALANCER, after["stdout"] + after["stderr"])
        # Refused now: with no membership handed over, the balancer alone has
        # nothing current to stand in for it; with the address unreadable, in
        # any setting, any address could be the balancer's. The names the
        # copy would have reached are left (the address could not be read to
        # withdraw, or no name holds it).
        self.hand_over(None)
        for name in ("only, the balancer alone and nothing handed over", "mixed, an address that cannot be read",
                     "off, an address that cannot be read"):
            with self.subTest(scenario=name):
                after = run(SYNC, World(**self.CHANGED[name]), "--apply")
                if name.startswith("only"):
                    # Refused only because nothing could stand in: its own status.
                    self.assertEqual(after["outcome"], SYNC.NO_MEMBERSHIP_STATUS, after)
                    self.assertIn("nothing more is copied, and every backup name keeps what it holds",
                                  after["stderr"])
                else:
                    self.assertTrue(str(after["outcome"]).startswith("ValueError"), after)
                self.assertFalse(set(ORDINARY) & set(after["changes"]))
                self.assertNotIn(BALANCER, after["stdout"] + after["stderr"])

    def test_the_one_difference_is_the_withdrawal_after_a_refusal(self) -> None:
        for state in ('"v3;balancer=mixed"', '"v2"'):
            with self.subTest(state=state):
                world = dict(state=state, sources={SYNC.SOURCE_RECORD: [VM_ONE]},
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
        recover = (ROOT / "tools/recover-gcp-region.sh").read_text()
        self.assertIn("with_wave_dns_lock reconcile_gcp_dns_and_follow_withdrawal_unlocked || true", recover)
        self.assertIn("  reconcile_gcp_dns_unlocked >/dev/null 2>&1 || true\n  follow_backup_dns_withdrawal\n",
                      recover)

    def test_a_secondary_roll_goes_on_when_only_the_membership_was_missing(self) -> None:
        # Under `only` a pass that failed hands over no membership, and the
        # copy after it stops with its own status (4); before the backup
        # names stopped taking the balancer's address that copy succeeded.
        script = "source tools/enclave-rollout-drain-lib.sh\nreconcile_and_copy_backup_dns_going_on\n"
        for reconcile in ("0", "1"):
            with self.subTest(reconcile=reconcile):
                code, commands, output = run_step(script, RECONCILE_STATUS=reconcile, COPY_STATUS="4")
                self.assertEqual((code, commands), (0, [RECONCILE, COPY]))
                self.assertIn("::warning::no attested membership could take the balancer's place in the "
                              "backup domains", output)
        # Every other failed copy still fails the roll, as it always has.
        for status in ("1", "2", "3"):
            with self.subTest(copy=status):
                self.assertEqual(run_step(script, RECONCILE_STATUS="1", COPY_STATUS=status)[:2],
                                 (int(status), [RECONCILE, COPY]))
        self.assertEqual(run_step(script, RECONCILE_STATUS="1")[:2], (0, [RECONCILE, COPY]))

    def test_the_stockout_finalizer_copies_only_what_its_own_pass_handed_over(self) -> None:
        # The drain step's pass wrote the job's default file minutes before;
        # a cleanup that fails before its own pass must not leave the copy
        # that file (gcp_gateway_balancer.membership_file).
        lines = (ROOT / ".github/workflows/relieve-mig-stockout.yml").read_text().splitlines()
        start = lines.index("      - name: Clear the drain if the region is healthy, and reconcile DNS")
        end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("      - name: "))
        step = [line.strip() for line in lines[start:end]]
        self.assertIn("QUILL_MEMBERSHIP_FILE: ${{ runner.temp }}/final-pass-membership.json", step)
        self.assertNotEqual("final-pass-membership.json", "quill-canonical-membership.json")
        with mock.patch.dict(os.environ, {"RUNNER_TEMP": "/runner", "QUILL_MEMBERSHIP_FILE": ""}):
            self.assertEqual(SYNC.balancer.membership_file().name, "quill-canonical-membership.json")
        drain = lines.index("      - name: Drain the region from canonical API DNS")
        drain_end = next(i for i in range(drain + 1, len(lines)) if lines[i].startswith("      - name: "))
        self.assertFalse([line for line in lines[drain:drain_end] if "QUILL_MEMBERSHIP_FILE" in line])

    def test_the_mode_workflows_way_back_does_the_same(self) -> None:
        script = step_script("set-gateway-balancer-mode.yml", "Set off again after a failure or a cancellation")
        off = "uv run --script tools/reconcile-enclave-dns.py --set-balancer-mode off"
        self.assertEqual(run_step(script)[:2], (0, [off, RECONCILE, COPY]))
        self.assertEqual(run_step(script, RECONCILE_STATUS="1")[:2], (1, [off, RECONCILE, WITHDRAW]))


if __name__ == "__main__":
    unittest.main()
