#!/usr/bin/env python3
"""The Route 53 copy and the gateway load balancer's address.

The copy follows the canonical record, with one rule for the balancer: a
backup name never holds its address, in any setting. The address is read in
every setting, since after the way back to `off` a canonical record can still
hold it. A source that holds it beside instance addresses is copied without
it; a source that is the balancer's address alone (`only`) is replaced by the
attested membership that the reconcile pass before the copy handed over, or
refused when there is none that is current; and the address is never
printed. What is copied from a source is only what that pass published in
it, under the drains it published under, checked again before each write.
tools/test_sync_route53_api_aliases.py covers the rest.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Callable
from unittest import mock

from test_sync_route53_api_aliases import route53_change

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
    """No reconcile pass has handed anything over, whatever the environment
    of the test run holds: QUILL_MEMBERSHIP_FILE names a file that does not
    exist yet, in a directory of the test's own. hand_over() writes it as a
    pass would."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.membership = Path(directory.name) / "membership.json"
        patch = mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": str(self.membership)})
        patch.start()
        self.addCleanup(patch.stop)

    def hand_over(self, addresses: list[str] | None = None, drained: tuple[str, ...] = (), *,
                  published: dict[str, list[str]] | None = None, age: float = 0.0,
                  mode: str = "mixed") -> None:
        """What a reconcile pass hands over (gcp_gateway_balancer.write_membership),
        `age` seconds ago: the attested membership (None: none), the drains it
        published under, what it published in each record of the source zone,
        by record, and the setting it ran under."""
        self.membership.unlink(missing_ok=True)
        SYNC.balancer.write_membership(
            addresses, drained, now=time.time() - age, mode=mode,
            published={(SYNC.SOURCE_ZONE, record): ips for record, ips in (published or {}).items()})

    def nothing_handed_over(self) -> None:
        self.membership.unlink(missing_ok=True)

    def pass_published(self, sources: dict[str, object], addresses: list[str] | None = None,
                       drained: tuple[str, ...] = (), mode: str = "mixed") -> None:
        """A pass that published what `sources` hold, under `drained`, with
        the setting `mode`: each record that holds a list, and a policy record
        that is absent as empty (the pass deleted it). An absent ordinary
        record, or one that cannot be read, it did not publish."""
        published: dict[str, list[str]] = {}
        for record, value in sources.items():
            if isinstance(value, list):
                published[record] = list(value)
            elif value is None and record in SYNC.POLICY_SOURCES:
                published[record] = []
        self.hand_over(addresses, drained, published=published, mode=mode)

    def world_published(self, world: "World", addresses: list[str] | None = None) -> None:
        """A pass that published what `world`'s sources hold, under the drains
        and the setting its drain record holds."""
        self.pass_published(world.sources, addresses, drains_of(world.state), mode_of(world.state))

    def published_as(self, cloud: "Cloud", addresses: list[str] | None = None,
                     drained: tuple[str, ...] = ()) -> None:
        """A pass that published what `cloud` answers for every source record,
        with the setting its drain record holds."""
        self.pass_published({record: list(cloud.source) for record in
                             (SYNC.SOURCE_RECORD, SYNC.CONFIDENTIAL_SOURCE_RECORD, SYNC.TRUSTED_SOURCE_RECORD)},
                            addresses, drained, mode_of(cloud.state))


def drains_of(state: object) -> tuple[str, ...]:
    """The regions a drain record value drains; none for one that is absent or a failure."""
    if not isinstance(state, str):
        return ()
    _, entries = SYNC.balancer.split_state_payload(state.strip('"'))
    return tuple(entry.partition("=")[0] for entry in entries if entry)


def mode_of(state: object) -> str:
    """The setting a drain record value holds: `off` for none (no record),
    and `mixed`, a setting that is on, for a value that is a failure."""
    if state is None:
        return "off"
    if not isinstance(state, str):
        return "mixed"
    return SYNC.balancer.split_state_payload(state.strip('"'))[0]


class Cloud:
    """What gcloud answers: the drain record, the balancer's address, a source
    record. `later_state`, if given, is what every read of the drain record
    after the first answers."""

    def __init__(self, state: object = None, address: object = BALANCER, source: list[str] | None = None,
                 later_state: object = None) -> None:
        self.state, self.address, self.source = state, address, source or [VM_ONE, VM_TWO]
        self.later_state = later_state
        self.commands: list[list[str]] = []
        # Each command run with a time limit of its own (run_json's
        # timeout), and the limit.
        self.timed: list[tuple[str, float]] = []

    def __call__(self, command: list[str], timeout: float | None = None) -> object:
        self.commands.append(command)
        words = " ".join(command)
        if timeout is not None:
            self.timed.append((words, timeout))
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
                self.published_as(cloud, drained=drained)
                self.assertEqual(self.copied(cloud),
                                 ([VM_ONE, VM_TWO], SYNC.Drains(frozenset(drained), SYNC.SOURCE_RECORD)))
                self.assertEqual(cloud.reads("addresses describe"), 1)
                self.assertEqual(cloud.commands[0], [
                    "gcloud", "compute", "addresses", "describe", "tr-gateway-lb", "--global",
                    "--project", "quill-cloud-proxy", "--format=json"])
                # The drain record is not read: the copy carries the drains
                # the pass published under, to be checked again before each
                # write, and the setting that pass ran under (its handover)
                # decides only how the address is read: after `off` once,
                # within REDACTION_READ_SECONDS; after a setting that is on,
                # with the retries, each within run_json's own limit.
                self.assertEqual(cloud.reads("TXT"), 0)
                off = mode_of(state) == "off"
                self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(BALANCER, True, off))
                self.assertEqual(cloud.timed, [(" ".join(cloud.commands[0]), SYNC.REDACTION_READ_SECONDS)] if off else [])
                self.assertEqual(SYNC.shown([VM_ONE, BALANCER]), f"['{VM_ONE}', '<balancer>']")

    def test_every_source_carries_the_drains_it_was_published_under(self) -> None:
        # Not the drains read now: a drain set after the pass and before the
        # copy must stop the copy (check_drains), not be taken for the drains
        # the record was published under. Policy sources too.
        for record in (SYNC.SOURCE_RECORD, SYNC.CONFIDENTIAL_SOURCE_RECORD, SYNC.TRUSTED_SOURCE_RECORD):
            with self.subTest(record=record):
                SYNC._VIEW.clear()
                cloud = Cloud('"v3;balancer=mixed;us-east4=operator;europe-west4=rollout:7"', source=[VM_ONE, VM_TWO])
                self.published_as(cloud, drained=("us-east4",))
                copied = self.copied(cloud, record)
                self.assertEqual(copied, ([VM_ONE, VM_TWO], SYNC.Drains(frozenset({"us-east4"}), record)))
                self.assertEqual(cloud.reads("TXT"), 0)
                with mock.patch.object(SYNC, "run_json", side_effect=cloud), \
                        self.assertRaisesRegex(SYNC.DrainsMoved, re.escape(
                            f"the drains changed after the reconcile pass published {record}")):
                    SYNC.check_drains(copied[1])
                with mock.patch.object(SYNC, "run_json", side_effect=Cloud('"v2;us-east4=operator"')):
                    SYNC.check_drains(copied[1])
        # A drain record that cannot be read or understood before a write:
        # nothing is written from any source, a policy source neither.
        for broken in (RuntimeError("gcloud dns record-sets failed"), '"v9"'):
            for record in (SYNC.SOURCE_RECORD, SYNC.CONFIDENTIAL_SOURCE_RECORD):
                with self.subTest(broken=str(broken), record=record), \
                        mock.patch.object(SYNC, "run_json", side_effect=Cloud(broken)), \
                        self.assertRaisesRegex(SYNC.DrainsMoved, re.escape(
                            f"the drain record could not be read, so whether the copy of {record} is "
                            "still current is not known")):
                    SYNC.check_drains(SYNC.Drains(frozenset(), record))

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
                    cloud = Cloud(state, source=source)
                    self.published_as(cloud)
                    with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
                        self.source(cloud)

    def test_the_balancer_alone_is_replaced_by_the_attested_membership_handed_over(self) -> None:
        # Under `only` the canonical record is always the balancer's address
        # alone; under `off` and `mixed` it is what the way back leaves below
        # the floor. Either way the backup names get what attested in the
        # pass before the copy, with the drains it was computed under.
        for state, drained in (('"v3;balancer=only"', ()),
                               ('"v3;balancer=only;us-east4=operator;europe-west4=rollout:7"',
                                ("us-east4", "europe-west4")),
                               ('"v2"', ()), ('"v3;balancer=mixed"', ())):
            with self.subTest(state=state):
                SYNC._VIEW.clear()
                cloud = Cloud(state, source=[BALANCER])
                self.published_as(cloud, [VM_THREE, VM_ONE, VM_TWO], drained)
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(self.copied(cloud),
                                     ([VM_ONE, VM_TWO, VM_THREE], SYNC.Drains(frozenset(drained))))
                self.assertIn("is the balancer's address alone; copying the attested membership", out.getvalue())
                # Checked again before each write (check_drains), not here.
                self.assertEqual(cloud.reads("TXT"), 0)
                self.assertEqual(cloud.reads("addresses describe"), 1)

    def test_without_a_current_membership_the_balancer_alone_is_refused(self) -> None:
        # Nothing older than the pass before the copy stands in: an older list
        # of addresses can hold instances that no longer attest, that their
        # group is deleting, or that are in a region drained since. With
        # nothing current, the source is not copied as nothing to copy
        # (NoMembership: its names keep what they hold).
        canonical = {SYNC.SOURCE_RECORD: [BALANCER]}
        absent = (
            ("no pass handed one over", None, "no reconcile pass in this job"),
            ("handed over too long ago", dict(addresses=[VM_ONE, VM_TWO], published=canonical, age=601.0),
             "601 s old"),
            ("handed over with no membership", dict(published=canonical),
             "the reconcile pass in this job handed over no attested membership"),
            ("the record not published", dict(addresses=[VM_ONE, VM_TWO]),
             f"the reconcile pass in this job did not publish {SYNC.SOURCE_RECORD}"),
        )
        for name, handed, reason in absent:
            with self.subTest(name):
                SYNC._VIEW.clear()
                if handed is None:
                    self.nothing_handed_over()
                else:
                    self.hand_over(**handed)
                with contextlib.redirect_stdout(io.StringIO()), \
                        self.assertRaisesRegex(SYNC.NoMembership, re.escape(reason)) as refused:
                    self.copied(Cloud('"v3;balancer=only"', source=[BALANCER]))
                self.assertNotIn(BALANCER, str(refused.exception))
        # What was handed over and cannot be used is a failure, never nothing
        # to copy: a pass never hands over fewer than MIN_HEALTHY, an address
        # no copy writes, or a file written after now.
        broken = (
            ("written in the future", dict(addresses=[VM_ONE, VM_TWO], published=canonical, age=-120.0),
             "-120 s old: written after now"),
            ("one instance", dict(addresses=[VM_ONE], published=canonical), "only 1 healthy API addresses"),
            ("an instance and the balancer", dict(addresses=[VM_ONE, BALANCER], published=canonical),
             "only 1 healthy API addresses"),
            ("an address no copy writes", dict(addresses=[VM_ONE, "10.0.0.5"], published=canonical),
             "API address must be public IPv4"),
        )
        for name, handed, reason in broken:
            with self.subTest(name):
                SYNC._VIEW.clear()
                self.hand_over(**handed)
                with contextlib.redirect_stdout(io.StringIO()), \
                        self.assertRaisesRegex(ValueError, re.escape(reason)) as refused:
                    self.copied(Cloud('"v3;balancer=only"', source=[BALANCER]))
                self.assertNotIsInstance(refused.exception, SYNC.NoMembership)
                self.assertNotIn(BALANCER, str(refused.exception))

    def test_the_membership_carries_the_drains_it_was_computed_under(self) -> None:
        # Checked again before each write made from it (check_drains): other
        # drains, or a drain record that cannot be read, stop the write.
        cloud = Cloud('"v3;balancer=only"', source=[BALANCER])
        self.published_as(cloud, [VM_ONE, VM_TWO], ("us-east4",))
        with contextlib.redirect_stdout(io.StringIO()):
            _, drains = self.copied(cloud)
        self.assertEqual(drains, SYNC.Drains(frozenset({"us-east4"})))
        for name, state, reason in (
                ("a drain cleared since", '"v3;balancer=only"',
                 "the drains changed after the reconcile pass computed the attested membership"),
                ("a drain set since", '"v3;balancer=only;us-east4=operator;europe-west4=rollout:7"',
                 "the drains changed after the reconcile pass computed the attested membership"),
                ("drains that cannot be read", RuntimeError("gcloud dns failed"),
                 "the drain record could not be read, so whether the attested membership is still current"),
                ("drains that cannot be understood", '"v9"',
                 "the drain record could not be read, so whether the attested membership is still current")):
            with self.subTest(name), mock.patch.object(SYNC, "run_json", side_effect=Cloud(state)), \
                    self.assertRaisesRegex(SYNC.DrainsMoved, re.escape(reason)):
                SYNC.check_drains(drains)
        with mock.patch.object(SYNC, "run_json", side_effect=Cloud('"v3;balancer=only;us-east4=operator"')):
            SYNC.check_drains(drains)

    def test_only_what_the_pass_published_is_copied(self) -> None:
        # An address another writer put in the record after the pass (the
        # scheduled reconciler, a hand edit) was published under drains not
        # known here, and is not copied; nor is one the pass published that
        # the record no longer holds.
        self.hand_over(published={record: [VM_ONE, VM_TWO] for record in
                                  (SYNC.SOURCE_RECORD, SYNC.CONFIDENTIAL_SOURCE_RECORD)})
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_ONE, VM_TWO, VM_THREE])
        self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO])
        self.assertEqual(self.source(cloud, SYNC.CONFIDENTIAL_SOURCE_RECORD), [VM_ONE, VM_TWO])
        # Too few left: the ordinary source is refused; a policy source
        # copies what is left.
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_ONE, VM_THREE])
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(cloud)
        self.assertEqual(self.source(cloud, SYNC.CONFIDENTIAL_SOURCE_RECORD), [VM_ONE])
        # A record the pass did not publish is not copied, as nothing to copy.
        with self.assertRaisesRegex(SYNC.NoMembership,
                                    re.escape(f"did not publish {SYNC.TRUSTED_SOURCE_RECORD}")):
            self.source(cloud, SYNC.TRUSTED_SOURCE_RECORD)
        # A policy record the pass emptied gives its names nothing, whatever
        # it holds now.
        self.hand_over(published={SYNC.CONFIDENTIAL_SOURCE_RECORD: []})
        self.assertEqual(self.source(Cloud(None, source=[VM_ONE, VM_TWO]), SYNC.CONFIDENTIAL_SOURCE_RECORD), [])

    def test_any_other_single_address_is_one_instance_and_refused(self) -> None:
        cloud = Cloud('"v3;balancer=only"', source=[VM_ONE])
        self.published_as(cloud, [VM_ONE, VM_TWO])
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(cloud)

    def test_mixed_copies_the_instances_without_the_balancer(self) -> None:
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_TWO, BALANCER, VM_ONE])
        self.published_as(cloud, [VM_THREE, VM_ONE])
        # The source's own instances, not the membership.
        self.assertEqual(self.copied(cloud), ([VM_ONE, VM_TWO], SYNC.Drains(frozenset(), SYNC.SOURCE_RECORD)))
        # A policy source never passes it on either.
        SYNC._VIEW.clear()
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_ONE, BALANCER])
        self.published_as(cloud)
        self.assertEqual(self.source(cloud, SYNC.CONFIDENTIAL_SOURCE_RECORD), [VM_ONE])

    def test_the_address_is_read_once_per_run(self) -> None:
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_ONE, VM_TWO, BALANCER])
        self.published_as(cloud)
        with mock.patch.object(SYNC, "run_json", side_effect=cloud):
            for record in (SYNC.SOURCE_RECORD, SYNC.CONFIDENTIAL_SOURCE_RECORD, SYNC.TRUSTED_SOURCE_RECORD):
                SYNC.source_ips(record)
        # The drain record is read before each write instead
        # (DrainsBeforeEveryWriteTests).
        self.assertEqual(cloud.reads("TXT"), 0)
        self.assertEqual(cloud.reads("addresses describe"), 1)

    def test_the_balancers_address_is_never_printed(self) -> None:
        for state in ('"v3;balancer=mixed"', '"v2"'):
            SYNC._VIEW.clear()
            cloud = Cloud(state, source=[VM_ONE, VM_TWO, BALANCER])
            self.published_as(cloud)
            with self.subTest(state=state), \
                    mock.patch.object(SYNC, "parse_args", return_value=mock.Mock(apply=True)), \
                    mock.patch.object(SYNC, "provision_confidential_challenge_delegations"), \
                    mock.patch.object(SYNC, "run_json", side_effect=cloud), \
                    mock.patch.object(SYNC, "current_alias_record", side_effect=lambda alias: {
                        "Name": alias.name, "Type": "A", "TTL": 60,
                        "ResourceRecords": [{"Value": VM_ONE}, {"Value": BALANCER}]}), \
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
        # After a pass with the setting on: test_after_an_off_pass_the_copy_goes_on_without_the_address
        # covers a pass with `off`.
        for address in (RuntimeError("gcloud compute addresses failed with exit 1"), None, "2001:db8::1"):
            for state in ('"v3;balancer=mixed"', '"v3;balancer=only"'):
                SYNC._VIEW.clear()
                cloud = Cloud(state, address=address, source=[VM_ONE, VM_TWO, BALANCER])
                self.published_as(cloud)
                with self.subTest(address=address, state=state):
                    # Any of them could be the balancer's, which a backup name
                    # never holds: the ordinary source is refused. The read
                    # was the one with the retries.
                    with self.assertRaisesRegex(ValueError, "is not copied: the balancer's address could not be read"):
                        self.source(cloud)
                    self.assertEqual(cloud.reads("addresses describe"),
                                     SYNC.READ_ATTEMPTS if isinstance(address, Exception) else 1)
                    self.assertEqual(cloud.timed, [])
                    self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False))
                    self.assertEqual(SYNC.shown([VM_ONE, VM_TWO, BALANCER]), "<3 address(es)>")
                    SYNC._VIEW.clear()
                    alone = Cloud('"v3;balancer=only"', address=address, source=[BALANCER])
                    self.published_as(alone, [VM_ONE, VM_TWO])
                    with self.assertRaisesRegex(ValueError, "is not copied"):
                        self.source(alone)
                    # A policy source holds instances its probe qualified, and is copied.
                    SYNC._VIEW.clear()
                    policy = Cloud(state, address=address, source=[VM_ONE, VM_TWO])
                    self.published_as(policy)
                    self.assertEqual(self.source(policy, SYNC.CONFIDENTIAL_SOURCE_RECORD), [VM_ONE, VM_TWO])

    def test_after_an_off_pass_the_copy_goes_on_without_the_address(self) -> None:
        # A pass with the setting `off` publishes attested instances only, never
        # the balancer's address (reconcile-enclave-dns.py: no publisher, and
        # below the floor no canonical record is handed over), and the copy
        # takes nothing it did not publish: what it copies holds no address of
        # the balancer's whether that address could be read or not. So the
        # read is one attempt, and when it fails the copy still goes on, with
        # every address list printed as a count.
        for address in (RuntimeError("gcloud compute addresses describe did not finish within 10 s"),
                        RuntimeError("gcloud compute addresses failed with exit 1"), None, "2001:db8::1"):
            with self.subTest(address=address):
                SYNC._VIEW.clear()
                cloud = Cloud('"v2"', address=address, source=[VM_TWO, VM_ONE])
                self.published_as(cloud)
                self.assertEqual(self.copied(cloud),
                                 ([VM_ONE, VM_TWO], SYNC.Drains(frozenset(), SYNC.SOURCE_RECORD)))
                self.assertEqual(cloud.reads("addresses describe"), 1)
                self.assertEqual(cloud.timed, [(" ".join(cloud.commands[0]), SYNC.REDACTION_READ_SECONDS)])
                self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False, True))
                self.assertEqual(SYNC.shown([VM_ONE, VM_TWO]), "<2 address(es)>")
                # Only what that pass published: an address put in the record
                # after it (the balancer's, say) is still left out, and the
                # floor still holds.
                SYNC._VIEW.clear()
                later = Cloud('"v2"', address=address, source=[VM_ONE, VM_TWO])
                self.published_as(later)
                later.source = [VM_ONE, VM_TWO, BALANCER]
                self.assertEqual(self.source(later), [VM_ONE, VM_TWO])
                SYNC._VIEW.clear()
                small = Cloud('"v2"', address=address, source=[VM_ONE])
                self.published_as(small)
                small.source = [VM_ONE, BALANCER]
                with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
                    self.source(small)
        # With the setting on, or with no handover that says `off` (none, or
        # one that cannot be used), the same failed read refuses the
        # ordinary source, after the retries.
        failed = RuntimeError("gcloud compute addresses failed with exit 1")
        for name, handed, refusal in (
                ("mixed", lambda cloud: self.published_as(cloud), SYNC.ADDRESS_UNREAD_FOR_COPY),
                ("only", lambda cloud: self.published_as(cloud), SYNC.ADDRESS_UNREAD_FOR_COPY),
                ("no handover", lambda cloud: self.nothing_handed_over(), "handed anything over"),
                ("a handover that cannot be used",
                 lambda cloud: self.membership.write_text("{", encoding="utf-8"), "cannot be used")):
            with self.subTest(name):
                SYNC._VIEW.clear()
                state = {"mixed": '"v3;balancer=mixed"', "only": '"v3;balancer=only"'}.get(name, '"v2"')
                cloud = Cloud(state, address=failed, source=[VM_ONE, VM_TWO])
                handed(cloud)
                with self.assertRaises(ValueError) as refused:
                    self.source(cloud)
                self.assertIn(refusal, str(refused.exception))
                self.assertEqual(cloud.reads("addresses describe"), SYNC.READ_ATTEMPTS)
                self.assertEqual(cloud.timed, [])
                self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False))

    def test_with_the_setting_off_the_address_read_has_a_time_limit(self) -> None:
        # One attempt, within REDACTION_READ_SECONDS (10 s, as the
        # reconciler's own read at the start of a run).
        cloud = Cloud('"v2"')
        self.published_as(cloud)
        self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO])
        describe = " ".join(cloud.commands[0])
        self.assertIn("addresses describe", describe)
        self.assertEqual(cloud.timed, [(describe, SYNC.REDACTION_READ_SECONDS)])
        self.assertLessEqual(SYNC.REDACTION_READ_SECONDS, 10.0)
        SYNC._VIEW.clear()
        stalled = Cloud('"v2"', address=RuntimeError("gcloud compute addresses did not finish within 10 s"))
        self.published_as(stalled)
        self.assertEqual(self.source(stalled), [VM_ONE, VM_TWO])
        self.assertEqual(stalled.reads("addresses describe"), 1)
        self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False, True))
        self.assertEqual(SYNC.shown([VM_ONE, VM_TWO]), "<2 address(es)>")
        # The limit is real: a command that runs past it is stopped, and is
        # a command that failed.
        started = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, "did not finish within 0.5 s"):
            SYNC.run_json([sys.executable, "-c", "import time; time.sleep(20)"], timeout=0.5)
        self.assertLess(time.monotonic() - started, 10)

    def test_after_an_off_pass_a_read_that_hangs_is_stopped_and_the_copy_goes_on(self) -> None:
        # Through the real command runner (run_json): the address read is a
        # process that never answers. It is stopped at REDACTION_READ_SECONDS
        # (here made short), tried no second time, and the copy goes on.
        cloud = Cloud('"v2"', source=[VM_ONE, VM_TWO])
        self.published_as(cloud)
        real = subprocess.run
        limits: list[tuple[str, object]] = []

        def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            limits.append((" ".join(command[:4]), kwargs.get("timeout")))
            if "describe" in command:
                return real([sys.executable, "-c", "import time; time.sleep(20)"], **kwargs)  # type: ignore[arg-type]
            return subprocess.CompletedProcess(command, 0, json.dumps(cloud(command)), "")

        started = time.monotonic()
        with mock.patch.object(SYNC, "REDACTION_READ_SECONDS", 0.5), \
                mock.patch.object(SYNC.subprocess, "run", side_effect=run):
            self.assertEqual(SYNC.source_ips(), [VM_ONE, VM_TWO])
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(limits[0], ("gcloud compute addresses describe", 0.5))
        self.assertEqual([what for what, _ in limits].count("gcloud compute addresses describe"), 1)
        # Every other command had the time limit every command has.
        self.assertEqual({limit for _, limit in limits[1:]}, {SYNC.COMMAND_TIMEOUT_SECONDS})
        self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False, True))

    def test_after_an_off_pass_a_run_whose_read_hangs_copies_every_source_and_succeeds(self) -> None:
        # The whole run, through the real command runner: the address read
        # never answers, is stopped at REDACTION_READ_SECONDS (here made
        # short), and every source is copied; the run succeeds and prints no
        # address. Before, it waited on the read for as long as it hung, and
        # once the read failed refused the ordinary source and failed.
        world = World('"v2"', sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_THREE]},
                      backups={**{name: [VM_ONE] for name in ORDINARY}, **{name: [VM_TWO] for name in CONFIDENTIAL}})
        self.world_published(world)
        real = subprocess.run

        def run_command(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if "describe" in command:
                world.commands.append(list(command))
                return real([sys.executable, "-c", "import time; time.sleep(20)"], **kwargs)  # type: ignore[arg-type]
            return subprocess.CompletedProcess(command, 0, json.dumps(world(command)), "")

        started = time.monotonic()
        with mock.patch.object(SYNC, "REDACTION_READ_SECONDS", 0.5), \
                mock.patch.object(SYNC.subprocess, "run", side_effect=run_command), \
                mock.patch.object(sys, "argv", ["sync-route53-api-aliases.py", "--apply"]), \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(SYNC.main(), 0, err.getvalue())
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(world.reads("addresses describe"), 1)
        self.assertEqual(world.changes, {**{name: [VM_ONE, VM_THREE] for name in ORDINARY},
                                         **{name: [VM_ONE, VM_TWO] for name in CONFIDENTIAL}})
        printed = out.getvalue() + err.getvalue()
        self.assertIn("api.allyrouter.com. <1 address(es)> -> <2 address(es)>", printed)
        for address in (VM_ONE, VM_TWO, VM_THREE, BALANCER):
            self.assertNotIn(address, printed)

    def test_no_command_runs_without_a_time_limit(self) -> None:
        # Every gcloud and aws command goes through run_json, which stops one
        # still running after COMMAND_TIMEOUT_SECONDS when no other limit is
        # given: a command that hangs fails, and a read tries it again.
        self.assertLessEqual(SYNC.COMMAND_TIMEOUT_SECONDS, 60.0)
        source = MODULE_PATH.read_text(encoding="utf-8")
        self.assertEqual(source.count("subprocess.run("), 1)
        with mock.patch.object(SYNC.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 0, "{}", "")) as run:
            SYNC.run_json(["aws", "route53", "change-resource-record-sets"])
        self.assertEqual(run.call_args.kwargs["timeout"], SYNC.COMMAND_TIMEOUT_SECONDS)
        started = time.monotonic()
        with mock.patch.object(SYNC, "COMMAND_TIMEOUT_SECONDS", 0.5), \
                self.assertRaisesRegex(RuntimeError, "did not finish within 0.5 s") as stopped:
            SYNC.run_json([sys.executable, "-c", "import time; time.sleep(20)", BALANCER])
        self.assertLess(time.monotonic() - started, 10)
        # Not chained, and it names no more of the command than its first
        # words: a change batch can carry the balancer's address.
        self.assertIsNone(stopped.exception.__cause__)
        self.assertTrue(stopped.exception.__suppress_context__)
        self.assertNotIn(BALANCER, str(stopped.exception))

    def test_a_run_that_never_read_the_balancer_prints_no_address(self) -> None:
        # Nothing is known of its address until the view is read: any address
        # could be it.
        self.assertEqual(SYNC.shown([VM_ONE]), "<1 address(es)>")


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
        # Called with a backup name and how many times it has been read,
        # right after each read of it: another writer, in between.
        self.after_read: Callable[[str, int], None] | None = None
        # A backup name's time to live, where it is not 60.
        self.ttls: dict[str, int] = {}
        # Each command run with a time limit of its own (run_json's
        # timeout), and the limit.
        self.timed: list[tuple[str, float]] = []

    def __call__(self, command: list[str], timeout: float | None = None) -> object:
        self.commands.append(list(command))
        if timeout is not None:
            self.timed.append((" ".join(command), timeout))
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
            if kind == "A":
                answer = {"ResourceRecordSets": [{"Name": name, "Type": "A", "TTL": self.ttls.get(name, 60),
                                                  "ResourceRecords": [{"Value": value} for value in self.backups[name]]}]
                          if self.backups.get(name) else []}
                # Another writer (a copy in another job), right after this read.
                if self.after_read is not None:
                    self.after_read(name, sum(read == command for read in self.commands))
                if answer["ResourceRecordSets"]:
                    return answer
            if kind == "CNAME" and name.startswith("_acme-challenge."):
                owner, tier = name.split(".")[-3], name.split(".")[2]
                target = f"_acme-challenge.api-{tier}-{owner}.trustedrouter.com."
                return {"ResourceRecordSets": [{"Name": name, "Type": "CNAME", "TTL": 60,
                                                "ResourceRecords": [{"Value": target}]}]}
            return {"ResourceRecordSets": []}
        if command[:3] == ["aws", "route53", "change-resource-record-sets"]:
            route53_change(self.backups, self.changes, json.loads(command[command.index("--change-batch") + 1]),
                           self.ttls)
            return {"ChangeInfo": {"Id": f"/change/{len(self.changes)}"}}
        raise AssertionError(f"unexpected command: {command}")

    def reads(self, needle: str) -> int:
        return sum(needle in " ".join(command) for command in self.commands)


def written(world: World) -> list[tuple[str, str, list[str]]]:
    """(action, name, values) of every record set a change sent to Route 53
    creates or upserts, in order."""
    found = []
    for command in world.commands:
        if "change-resource-record-sets" in command:
            for change in json.loads(command[command.index("--change-batch") + 1])["Changes"]:
                if change["Action"] in ("CREATE", "UPSERT"):
                    record = change["ResourceRecordSet"]
                    found.append((change["Action"], record["Name"],
                                  [item["Value"] for item in record["ResourceRecords"]]))
    return found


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
        # The membership is what the pass handed over; the drains are read
        # before each of the two writes made from it, and for nothing else.
        self.assertEqual(world.reads("TXT"), 2)

    def test_a_name_that_is_the_balancer_alone_is_left_when_nothing_can_stand_in(self) -> None:
        alone = "api.allyrouter.com. is the balancer's address alone; left in place: "
        for name, handed, state, reason in (
                ("nothing handed over", None, '"v3;balancer=only"', alone + "no reconcile pass in this job"),
                ("no membership handed over", {}, '"v3;balancer=only"',
                 alone + "the reconcile pass in this job handed over no attested membership"),
                ("a drain set since", dict(addresses=[VM_ONE, VM_TWO]), '"v3;balancer=only;us-east4=operator"',
                 alone + "the drains changed after the reconcile pass computed the attested membership"),
                ("drains that cannot be read", dict(addresses=[VM_ONE, VM_TWO]),
                 RuntimeError("the drain record could not be read"), alone + "the drain record could not be read"),
                # A failure, not nothing to stand in: a pass never hands over fewer.
                ("one instance handed over", dict(addresses=[VM_ONE]), '"v3;balancer=only"',
                 "api.allyrouter.com. could not be read or changed: the attested membership does not stand in: "
                 "only 1 healthy API addresses")):
            with self.subTest(name):
                if handed is None:
                    self.nothing_handed_over()
                else:
                    self.hand_over(**handed)
                world = self.withdrawn_world(state, backups={name: [BALANCER] for name in ORDINARY})
                result = run(SYNC, world, "--apply", "--withdrawal-only")
                self.assertEqual(result["outcome"], 1)
                self.assertFalse(set(ORDINARY) & set(world.changes))
                self.assertIn(reason, result["stderr"])
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])
                # Every other name still lost it.
                self.assertEqual(set(world.changes), set(CONFIDENTIAL) | set(TRUSTED))

    def test_a_drain_set_after_the_membership_was_taken_stops_every_write_from_it(self) -> None:
        # The pass hands the membership over under no drains; a deploy drains
        # us-east4 before the copy writes. Nothing is written from the
        # membership, by the withdrawal or by the full copy, and the run
        # fails. (Every write of the full copy is checked so:
        # DrainsBeforeEveryWriteTests.)
        for arguments in (("--apply", "--withdrawal-only"), ("--apply",)):
            with self.subTest(arguments=arguments):
                world = self.withdrawn_world('"v3;balancer=only;us-east4=rollout:7"',
                                             sources={SYNC.SOURCE_RECORD: [BALANCER]},
                                             backups={name: [BALANCER] for name in ORDINARY})
                self.pass_published(world.sources, [VM_ONE, VM_TWO, VM_THREE], ())
                result = run(SYNC, world, *arguments)
                self.assertFalse(set(ORDINARY) & set(world.changes), world.changes)
                self.assertIn("the drains changed after the reconcile pass computed the attested membership",
                              result["stderr"])
                if "--withdrawal-only" in arguments:
                    self.assertEqual(result["outcome"], 1)
                else:
                    self.assertEqual(result["outcome"], "DrainsMoved: the drains changed after the reconcile "
                                                        f"pass published {SYNC.CONFIDENTIAL_SOURCE_RECORD}")
                # The names of the other sources still lost the address: the
                # withdrawal takes one address out and copies nothing.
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

    def test_a_refused_source_does_not_keep_the_balancer_alone_from_the_attested_membership(self) -> None:
        # The confidential source comes first and is refused; the ordinary
        # names are still copied, from the attested membership, and the
        # withdrawal after it takes the address out of every other name.
        world = self.withdrawn_world('"v3;balancer=only"', backups={name: [BALANCER] for name in ORDINARY},
                                     sources={SYNC.SOURCE_RECORD: [BALANCER],
                                              SYNC.CONFIDENTIAL_SOURCE_RECORD: ["10.0.0.5"]})
        self.world_published(world, [VM_ONE, VM_TWO, VM_THREE])
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "ValueError: API address must be public IPv4: 10.0.0.5")
        for name in ORDINARY:
            self.assertEqual(world.changes[name], [VM_ONE, VM_TWO, VM_THREE])
        self.assertTrue(all(BALANCER not in world.backups[alias.name] for alias in SYNC.ALIASES), world.backups)
        self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])

    def test_a_refused_ordinary_source_still_gives_a_name_that_is_the_balancer_alone_the_membership(self) -> None:
        # The ordinary source is refused (too few beside the balancer's
        # address); the withdrawal after it gives the ordinary names that are
        # the balancer's address alone the attested membership.
        world = self.withdrawn_world('"v3;balancer=mixed"', backups={name: [BALANCER] for name in ORDINARY},
                                     sources={SYNC.SOURCE_RECORD: [VM_ONE, BALANCER]})
        self.world_published(world, [VM_ONE, VM_TWO, VM_THREE])
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "ValueError: only 1 healthy API addresses; refusing to replace "
                                            "last-good DNS")
        for name in ORDINARY:
            self.assertEqual(world.changes[name], [VM_ONE, VM_TWO, VM_THREE])
        self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])

    def test_a_refused_source_does_not_keep_the_sources_after_it_from_being_copied(self) -> None:
        # The confidential source comes first and is refused; the ordinary
        # and Trusted sources after it are still copied, and the run fails
        # with the refusal.
        world = World('"v2"', sources={SYNC.CONFIDENTIAL_SOURCE_RECORD: ["10.0.0.5"],
                                        SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, VM_THREE],
                                        SYNC.TRUSTED_SOURCE_RECORD: [VM_ONE, VM_TWO, VM_THREE]})
        self.world_published(world)
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "ValueError: API address must be public IPv4: 10.0.0.5")
        self.assertEqual(world.changes, {alias.name: [VM_ONE, VM_TWO, VM_THREE] for alias in SYNC.ALIASES
                                         if alias.source != SYNC.CONFIDENTIAL_SOURCE_RECORD})

    def test_a_source_with_nothing_published_does_not_keep_the_others_from_being_copied(self) -> None:
        # Under `only` with no membership handed over (too few confirmed as
        # staying in their group): the policy names, before and after it,
        # are still copied. Status 5 only when every other copy, the
        # withdrawal and the certificate delegations succeeded.
        def fresh() -> World:
            backups = {name: [VM_ONE] for name in CONFIDENTIAL + TRUSTED}
            backups.update({name: [VM_ONE, VM_TWO] for name in ORDINARY})
            return World('"v3;balancer=only"', sources={SYNC.SOURCE_RECORD: [BALANCER],
                                                        SYNC.TRUSTED_SOURCE_RECORD: [VM_ONE, VM_TWO, VM_THREE]},
                         backups=backups)

        copied = fresh()
        self.world_published(copied)
        result = run(SYNC, copied, "--apply")
        self.assertEqual(result["outcome"], SYNC.NOTHING_HANDED_OVER_STATUS, result["stderr"])
        expected = {name: [VM_ONE, VM_TWO] for name in CONFIDENTIAL}
        expected.update({name: [VM_ONE, VM_TWO, VM_THREE] for name in TRUSTED})
        self.assertEqual(copied.changes, expected)
        self.assertIn(f"{SYNC.SOURCE_RECORD} is not copied: the reconcile pass in this job handed over no "
                      "attested membership", result["stderr"])
        self.assertIn("nothing more is copied: every backup name copied from a source above keeps what it "
                      "holds, less the balancer's address", result["stderr"])
        # Nothing handed over at all: nothing is copied, and that is all.
        nothing = fresh()
        self.nothing_handed_over()
        result = run(SYNC, nothing, "--apply")
        self.assertEqual((result["outcome"], nothing.changes), (SYNC.NOTHING_HANDED_OVER_STATUS, {}))
        # Not 4 when anything else failed as well: a later source refused,
        refused = fresh()
        refused.sources[SYNC.TRUSTED_SOURCE_RECORD] = ["10.0.0.5"]
        self.world_published(refused)
        result = run(SYNC, refused, "--apply")
        self.assertEqual(result["outcome"], "ValueError: API address must be public IPv4: 10.0.0.5")
        self.assertEqual(set(refused.changes), set(CONFIDENTIAL))
        # a name that could not be written,
        self.world_published(fresh())
        with mock.patch.object(SYNC, "apply_alias", side_effect=RuntimeError("Route 53 refused the change")):
            result = run(SYNC, fresh(), "--apply")
        self.assertEqual(result["outcome"], "RuntimeError: Route 53 refused the change")
        # the certificate delegations,
        delegations = fresh()
        self.world_published(delegations)
        with mock.patch.object(SYNC, "provision_confidential_challenge_delegations",
                               side_effect=RuntimeError("no such zone")):
            result = run(SYNC, delegations, "--apply")
        self.assertEqual(result["outcome"], 1)
        self.assertEqual(delegations.changes, expected)
        # or the withdrawal after it.
        withdrawal = fresh()
        withdrawal.backups["api.uptimerouter.com."] = [BALANCER]
        self.world_published(withdrawal)
        result = run(SYNC, withdrawal, "--apply")
        self.assertEqual(result["outcome"], 1)
        self.assertIn("api.uptimerouter.com. is the balancer's address alone; left in place", result["stderr"])
        # And a handover that is there and cannot be used is a failure of
        # every source, never nothing to copy.
        self.membership.write_text("{", encoding="utf-8")
        self.membership.chmod(0o600)
        broken = fresh()
        result = run(SYNC, broken, "--apply")
        self.assertEqual(result["outcome"], "ValueError: what the reconcile pass handed over cannot be used: "
                                            "the attested membership is not JSON")
        self.assertEqual(broken.changes, {})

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

    def test_its_change_holds_only_on_what_it_read(self) -> None:
        # One change per name: the record set as read deleted, and the same
        # name less the address created, which Route 53 applies whole or not
        # at all.
        world = self.withdrawn_world()
        result = run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(result["outcome"], 0, result["stderr"])
        batches = [json.loads(command[command.index("--change-batch") + 1])["Changes"]
                   for command in world.commands if "change-resource-record-sets" in command]
        self.assertEqual(len(batches), 6)
        for changes in batches:
            name = changes[0]["ResourceRecordSet"]["Name"]
            self.assertEqual(changes, [
                {"Action": "DELETE", "ResourceRecordSet": {"Name": name, "Type": "A", "TTL": 60, "ResourceRecords": [
                    {"Value": value} for value in (VM_ONE, VM_TWO, BALANCER)]}},
                {"Action": "CREATE", "ResourceRecordSet": {"Name": name, "Type": "A", "TTL": SYNC.TTL,
                                                           "ResourceRecords": [{"Value": VM_ONE}, {"Value": VM_TWO}]}}])

    def test_a_copy_in_between_is_never_undone(self) -> None:
        # The withdrawal reads a name; a rollout's copy in another job then
        # writes it (VM_ONE's region drained, VM_THREE its replacement),
        # with or without the address; then the withdrawal writes. Route 53
        # refuses its change, and it reads the name again: the drained
        # address is not put back, the replacement not dropped. Before, it
        # wrote what it had read, less the address, over the copy.
        for copied in ([VM_TWO, VM_THREE], [VM_TWO, VM_THREE, BALANCER]):
            with self.subTest(copied=copied):
                world = self.withdrawn_world()

                def copy_in_between(name: str, reads: int, world: World = world, copied: list = copied) -> None:
                    if name == "api.allyrouter.com." and reads == 1:
                        world.backups[name] = list(copied)

                world.after_read = copy_in_between
                result = run(SYNC, world, "--apply", "--withdrawal-only")
                self.assertEqual(result["outcome"], 0, result["stderr"])
                self.assertEqual(world.backups["api.allyrouter.com."], [VM_TWO, VM_THREE])
                self.assertIn("Route 53 refused the change to api.allyrouter.com.: it no longer holds what the "
                              "change was decided from; reading it again", result["stderr"])
                self.assertEqual(world.reads("--start-record-name api.allyrouter.com."), 2)
                # Every other name lost the address at its first attempt.
                self.assertTrue(all(world.backups[alias.name] == [VM_ONE, VM_TWO]
                                    for alias in SYNC.ALIASES if alias.name != "api.allyrouter.com."))
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])

    def test_a_copy_in_between_is_never_undone_in_a_full_copys_withdrawal_either(self) -> None:
        # The same name, in the withdrawal that follows a full copy whose
        # ordinary source was refused (a source too small).
        world = self.withdrawn_world(sources={SYNC.SOURCE_RECORD: [VM_ONE]})
        self.world_published(world)

        def copy_in_between(name: str, reads: int) -> None:
            # The refused source's names are first read by the withdrawal.
            if name == "api.allyrouter.com." and reads == 1:
                world.backups[name] = [VM_TWO, VM_THREE]

        world.after_read = copy_in_between
        result = run(SYNC, world, "--apply")
        self.assertIn("only 1 healthy API addresses", str(result["outcome"]))
        self.assertEqual(world.backups["api.allyrouter.com."], [VM_TWO, VM_THREE])
        self.assertEqual(world.backups["api.uptimerouter.com."], [VM_ONE, VM_TWO])
        self.assertEqual(world.reads("--start-record-name api.allyrouter.com."), 2)

    def test_a_name_that_keeps_changing_is_left_and_fails_the_run(self) -> None:
        world = self.withdrawn_world()

        def always_in_between(name: str, reads: int) -> None:
            if name == "api.allyrouter.com.":
                world.backups[name] = [(VM_ONE, VM_TWO)[reads % 2], VM_THREE, BALANCER]

        world.after_read = always_in_between
        result = run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(result["outcome"], 1)
        self.assertEqual(world.reads("--start-record-name api.allyrouter.com."), SYNC.WITHDRAWAL_ATTEMPTS)
        self.assertNotIn("api.allyrouter.com.", world.changes)
        self.assertIn(f"api.allyrouter.com. changed each time it was read ({SYNC.WITHDRAWAL_ATTEMPTS} times); "
                      "left as it is: it may still hold the balancer's address", result["stderr"])
        self.assertEqual(len(world.changes), 5)
        self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])

    def test_a_name_that_is_the_balancer_alone_reads_the_drains_again_before_each_attempt(self) -> None:
        # The first attempt is refused (the name changed in between, still
        # the address alone); the drains are read again before the second.
        self.hand_over([VM_THREE, VM_ONE, VM_TWO])
        world = self.withdrawn_world('"v3;balancer=only"', backups={"api.allyrouter.com.": [BALANCER]})

        def in_between(name: str, reads: int) -> None:
            if name == "api.allyrouter.com." and reads == 1:
                # The same address, written again at another time to live.
                world.ttls[name] = 300

        world.after_read = in_between
        result = run(SYNC, world, "--apply", "--withdrawal-only")
        self.assertEqual(result["outcome"], 0, result["stderr"])
        self.assertEqual(world.backups["api.allyrouter.com."], [VM_ONE, VM_TWO, VM_THREE])
        self.assertEqual(world.reads("TXT"), 2)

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

    def test_its_read_of_the_address_has_a_time_limit(self) -> None:
        # The read of the address that hangs: each attempt is stopped at the
        # limit every command has (here made short), the read is tried
        # READ_ATTEMPTS times in all, and the run then fails and says so.
        real = subprocess.run
        reads: list[object] = []

        def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            self.assertIn("describe", command)
            reads.append(kwargs.get("timeout"))
            return real([sys.executable, "-c", "import time; time.sleep(20)"], **kwargs)  # type: ignore[arg-type]

        self.assertLessEqual(SYNC.COMMAND_TIMEOUT_SECONDS, 60.0)
        started = time.monotonic()
        with mock.patch.object(SYNC, "COMMAND_TIMEOUT_SECONDS", 0.5), \
                mock.patch.object(SYNC.subprocess, "run", side_effect=run), \
                mock.patch.object(SYNC.time, "sleep"), \
                mock.patch.object(sys, "argv", ["sync-route53-api-aliases.py", "--apply", "--withdrawal-only"]), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(SYNC.main(), 1)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(reads, [0.5] * SYNC.READ_ATTEMPTS)
        self.assertIn(SYNC.ADDRESS_UNREAD, err.getvalue())

    def test_a_copy_that_refuses_its_source_still_follows_the_withdrawal(self) -> None:
        # The ordinary copy, run after a pass that published a source too
        # small. Each source is copied on its own, so the trusted names after
        # the refused source are copied too, and the withdrawal follows every
        # source: every backup name loses the address. In every setting:
        # with `off` too the address is read, once.
        for state in ('"v3;balancer=mixed"', '"v2"'):
            with self.subTest(state=state):
                world = self.withdrawn_world(state)
                self.world_published(world)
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

    def test_after_mixed_to_off_below_the_floor_the_record_mixed_left_is_not_copied(self) -> None:
        # `--set-balancer-mode off` while fewer than MIN_HEALTHY instances
        # attest: the pass stops at the floor and publishes nothing in the
        # canonical record, which may still hold the balancer's address
        # beside the instances, as `mixed` wrote it. Nothing is copied from
        # it, every other source is, and the address leaves every backup name
        # that holds it: NOTHING_HANDED_OVER_STATUS.
        for held in ([VM_ONE, VM_TWO, BALANCER], [VM_ONE], [VM_ONE, VM_TWO]):
            with self.subTest(held=held):
                world = World('"v2"', sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, BALANCER]},
                              backups={name: list(held) for name in ORDINARY})
                self.pass_published({record: value for record, value in world.sources.items()
                                     if record != SYNC.SOURCE_RECORD})
                result = run(SYNC, world, "--apply")
                self.assertEqual(result["outcome"], SYNC.NOTHING_HANDED_OVER_STATUS, result["stderr"])
                self.assertIn(f"{SYNC.SOURCE_RECORD} is not copied: the reconcile pass in this job did not "
                              "publish", result["stderr"])
                self.assertEqual({name: world.backups[name] for name in ORDINARY},
                                 {name: [value for value in held if value != BALANCER] for name in ORDINARY})
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])
                # No change writes it: a withdrawal's change names it only in
                # the record set it deletes, on the condition that the name
                # still holds exactly that.
                self.assertFalse([record for record in written(world) if BALANCER in record[2]])
        # A record the pass did publish with the address beside the
        # instances is copied without it, in every setting.
        world = World('"v2"', sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO, BALANCER]},
                      backups={name: [VM_ONE] for name in ORDINARY})
        self.world_published(world)
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], 0, result["stderr"])
        self.assertEqual({name: world.backups[name] for name in ORDINARY}, {name: [VM_ONE, VM_TWO] for name in ORDINARY})

    def test_a_refusal_at_any_source_follows_every_source(self) -> None:
        # The first source refused (an address no copy accepts), and the last.
        for refused in (SYNC.CONFIDENTIAL_SOURCE_RECORD, SYNC.TRUSTED_SOURCE_RECORD):
            with self.subTest(refused=refused):
                world = self.withdrawn_world(sources={SYNC.SOURCE_RECORD: [VM_ONE, VM_TWO], refused: ["10.0.0.5"]})
                self.world_published(world)
                result = run(SYNC, world, "--apply")
                self.assertEqual(result["outcome"], "ValueError: API address must be public IPv4: 10.0.0.5")
                self.assertTrue(all(BALANCER not in world.backups[alias.name] for alias in SYNC.ALIASES),
                                world.backups)
                self.assertNotIn(BALANCER, result["stdout"] + result["stderr"])

    def test_a_refusal_that_cannot_read_the_address_fails_and_says_so(self) -> None:
        for address in (RuntimeError("gcloud compute addresses failed"), "2001:db8::1"):
            with self.subTest(address=address):
                world = self.withdrawn_world(address=address)
                self.world_published(world)
                result = run(SYNC, world, "--apply")
                self.assertEqual(result["outcome"], f"ValueError: {SYNC.SOURCE_RECORD} is not copied: "
                                                    f"{SYNC.ADDRESS_UNREAD_FOR_COPY}")
                self.assertIn(SYNC.ADDRESS_UNREAD, result["stderr"])
                # Only what the copy itself wrote: the policy names, which
                # never take an address their probe did not qualify.
                self.assertEqual(set(world.changes), set(CONFIDENTIAL) | set(TRUSTED))


class DrainedFromRead(World):
    """A World whose drain record answers `drained` from its `nth` read on."""

    def __init__(self, nth: int, drained: str, state: object, **kwargs) -> None:
        super().__init__(state, **kwargs)
        self.nth, self.drained = nth, drained

    def __call__(self, command: list[str], timeout: float | None = None) -> object:
        if "TXT" in command and self.reads("TXT") + 1 >= self.nth:
            self.state = self.drained
        return super().__call__(command, timeout)


class DrainsBeforeEveryWriteTests(NoHandover):
    """Every copy carries the drains the pass before it published its source
    under (or, from the attested membership, those it was computed under),
    and they are read again before each write made from it, policy names
    included: a drain set after the pass, before the copy or while it runs,
    stops every write after it."""

    DRAINED = '"v3;balancer=mixed;us-east4=rollout:7"'

    def world(self, state: object = '"v3;balancer=mixed"', drained: tuple[str, ...] = (), **kwargs) -> World:
        # Every backup name differs from its source, so every name is written.
        world = World(state, backups={alias.name: [VM_ONE] for alias in SYNC.ALIASES}, **kwargs)
        self.pass_published(world.sources, drained=drained)
        return world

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
        # One before each of the six writes, and none with the sources.
        self.assertEqual(world.reads("TXT"), 6)

    def test_a_drain_set_after_the_pass_stops_every_write(self) -> None:
        # Set after the pass and before the copy: the copy carries the drains
        # the pass published under, not ones read now, so not one name is
        # written, a policy name neither. Before, the copy read the drains
        # right before each source, took the new drain for the drains its
        # source was published under, and wrote what the pass had published
        # before the drain.
        world = self.world(self.DRAINED)
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "DrainsMoved: the drains changed after the reconcile pass "
                                            f"published {SYNC.CONFIDENTIAL_SOURCE_RECORD}")
        self.assertEqual(world.changes, {})
        for record in (SYNC.SOURCE_RECORD, SYNC.TRUSTED_SOURCE_RECORD):
            self.assertIn(f"the drains changed after the reconcile pass published {record}", result["stderr"])
        # The same drain, set before the pass published: what it published
        # is copied.
        world = self.world(self.DRAINED, ("us-east4",))
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], 0, result["stderr"])
        self.assertEqual(len(world.changes), 6)

    def test_a_drain_set_during_the_copy_stops_the_next_write_of_any_name(self) -> None:
        # From the third read of the drain record on, right before the first
        # ordinary write: the two confidential names are written, no name
        # after them.
        world = DrainedFromRead(3, self.DRAINED, '"v3;balancer=mixed"',
                                backups={alias.name: [VM_ONE] for alias in SYNC.ALIASES})
        self.pass_published(world.sources)
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "DrainsMoved: the drains changed after the reconcile pass "
                                            f"published {SYNC.SOURCE_RECORD}")
        self.assertEqual(set(world.changes), set(CONFIDENTIAL))
        self.assertEqual(world.reads("TXT"), 6)

    def test_a_drain_record_that_cannot_be_read_before_a_write_stops_it(self) -> None:
        world = self.world(RuntimeError("gcloud dns record-sets failed"))
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], "DrainsMoved: the drain record could not be read, so whether "
                                            f"the copy of {SYNC.CONFIDENTIAL_SOURCE_RECORD} is still current "
                                            "is not known")
        self.assertEqual(world.changes, {})

    def test_a_dry_run_reads_no_drains(self) -> None:
        world = self.world()
        result = run(SYNC, world)
        self.assertEqual(result["outcome"], 0, result["stderr"])
        self.assertEqual(world.changes, {})
        self.assertEqual(world.reads("TXT"), 0)


class PolicyCopyTests(NoHandover):
    """A policy record's copy is empty, and its backup names deleted, only
    after a pass that published nothing in it; and a deletion deletes only
    the record set it was decided from."""

    CHANGED = (f"{SYNC.CONFIDENTIAL_SOURCE_RECORD} holds none of what the reconcile pass in this job published "
               "in it: it changed after that pass, and the backup names copied from it keep what they hold")

    def test_a_record_that_changed_after_the_pass_is_not_copied_and_its_names_keep_what_they_hold(self) -> None:
        # The pass published VM_ONE and VM_TWO in each policy record. Before
        # the copy reads them another writer (the scheduled reconciler, a
        # hand edit) puts other instances there, or deletes them. Before,
        # the copy took none of that, deleted the four backup policy names,
        # and exited 0.
        for now in ([VM_THREE], None):
            with self.subTest(now=now):
                world = World(None)
                self.world_published(world)
                for record in SYNC.POLICY_SOURCES:
                    world.sources[record] = now
                result = run(SYNC, world, "--apply")
                self.assertEqual(result["outcome"], f"ValueError: {self.CHANGED}")
                self.assertEqual(world.changes, {})
                self.assertTrue(all(world.backups[name] == [VM_ONE, VM_TWO] for name in CONFIDENTIAL + TRUSTED))
                self.assertIn(f"{SYNC.TRUSTED_SOURCE_RECORD} is not copied: {SYNC.TRUSTED_SOURCE_RECORD} holds none "
                              "of what the reconcile pass", result["stderr"])
                # The ordinary source between them is still copied.
                self.assertIn("api.allyrouter.com. already matches", result["stdout"])

    def test_after_a_pass_that_published_nothing_in_it_its_names_are_deleted(self) -> None:
        # What the copy always did: nothing qualified for the policy, so its
        # names go, whatever another writer put in the record since.
        for now in ([VM_THREE], None):
            with self.subTest(now=now):
                world = World(None)
                self.pass_published({**world.sources, SYNC.CONFIDENTIAL_SOURCE_RECORD: None})
                world.sources[SYNC.CONFIDENTIAL_SOURCE_RECORD] = now
                result = run(SYNC, world, "--apply")
                self.assertEqual(result["outcome"], 0, result["stderr"])
                self.assertEqual(world.changes, {name: None for name in CONFIDENTIAL})

    def test_a_record_that_still_holds_some_of_what_was_published_is_copied_with_that(self) -> None:
        world = World(None)
        self.world_published(world)
        world.sources[SYNC.CONFIDENTIAL_SOURCE_RECORD] = [VM_ONE, VM_THREE]
        result = run(SYNC, world, "--apply")
        self.assertEqual(result["outcome"], 0, result["stderr"])
        self.assertEqual(world.changes, {name: [VM_ONE] for name in CONFIDENTIAL})

    def test_a_deletion_deletes_only_the_record_set_it_was_decided_from(self) -> None:
        # The pass published nothing in the confidential record. Another
        # writer changes a backup name after the copy read it (it is read
        # again right before it is deleted), or after that read too (Route
        # 53 refuses the deletion then): the name is not deleted, its
        # sibling is, and the run fails.
        name, sibling = CONFIDENTIAL
        for nth, said in ((1, f"ChangedSinceRead: {name} changed after it was read; it is not deleted"),
                          (2, f"ChangedSinceRead: Route 53 refused the change to {name}: it no longer holds "
                              "what the change was decided from")):
            with self.subTest(nth=nth):
                world = World(None)
                self.pass_published({**world.sources, SYNC.CONFIDENTIAL_SOURCE_RECORD: None})
                world.sources[SYNC.CONFIDENTIAL_SOURCE_RECORD] = None

                def in_between(read: str, reads: int, world: World = world, nth: int = nth) -> None:
                    if read == name and reads == nth:
                        world.backups[read] = [VM_THREE]

                world.after_read = in_between
                result = run(SYNC, world, "--apply")
                self.assertEqual(result["outcome"], said)
                self.assertEqual(world.backups[name], [VM_THREE])
                self.assertEqual(world.changes, {sibling: None})


    def test_a_deletion_reads_the_values_of_a_record_set_as_a_set(self) -> None:
        # Two readings that list the same values in another order hold the
        # same (review, round 8): the name is deleted, as Route 53 would.
        # A value another writer changed is still caught (the test above),
        # and so is one it added or took away, and the same values at
        # another TTL: only the order of the values is not compared.
        name, sibling = CONFIDENTIAL
        changed = f"ChangedSinceRead: {name} changed after it was read; it is not deleted"
        for label, between, ttl, expected in (
                ("the same values, in another order", lambda values: list(reversed(values)), None, 0),
                ("a value added", lambda values: [*values, VM_THREE], None, changed),
                ("a value taken away", lambda values: values[:1], None, changed),
                ("the same values at another TTL", lambda values: list(values), 300, changed)):
            with self.subTest(label):
                world = World(None)
                self.pass_published({**world.sources, SYNC.CONFIDENTIAL_SOURCE_RECORD: None})
                world.sources[SYNC.CONFIDENTIAL_SOURCE_RECORD] = None
                before = list(world.backups[name])

                def in_between(read: str, reads: int, world: World = world, between=between, ttl=ttl) -> None:
                    if read == name and reads == 1:
                        world.backups[read] = between(world.backups[read])
                        if ttl is not None:
                            world.ttls[read] = ttl

                world.after_read = in_between
                result = run(SYNC, world, "--apply")
                self.assertEqual(result["outcome"], expected, result["stderr"])
                if expected == 0:
                    self.assertEqual(world.changes, {name: None, sibling: None})
                else:
                    self.assertEqual(world.backups[name], between(before))
                    self.assertEqual(world.changes, {sibling: None})


class TodaysCopyTests(NoHandover):
    """The ordinary copy against the script as it was before the balancer's
    step 4, kept under tools/testdata/before-step4/. Same scenarios, same fake
    world: the same output, outcome and changes, and the same commands but
    these, after a pass that published what each source holds. The drain
    record is no longer read once to decide whether to read the balancer's
    address: it is read right before each write (check_drains). The address
    is read in every setting, `off` included. A refusal also looks at the
    backup names before it stands, and no longer stops the sources after it.
    Where the copy differs by design, CHANGED says how."""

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
        # After a pass with the setting `off`, an address that cannot be read
        # stops nothing (BalancerInTheSourceTests.
        # test_after_an_off_pass_the_copy_goes_on_without_the_address).
        "off, an address that cannot be read": dict(state='"v2"', address=RuntimeError("unreadable")),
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
        # Copied as today; printed as counts.
        "off, an address that cannot be read, a copy": dict(
            state='"v2"', address=RuntimeError("unreadable"), backups={"api.allyrouter.com.": [VM_ONE]}),
    }

    # A refusal now looks at the backup names before it stands: those reads,
    # and nothing else, may be added.
    READS = ("list-resource-record-sets",)

    def test_every_scenario_is_todays(self) -> None:
        for name, world in self.SCENARIOS.items():
            for arguments in (("--apply",), ()):
                with self.subTest(scenario=name, arguments=arguments):
                    # After a pass that published what each source holds.
                    self.world_published(World(**world))
                    before = run(self.before, World(**world), *arguments)
                    after = run(SYNC, World(**world), *arguments)
                    added = list(after.pop("commands"))
                    expected = before.pop("commands")
                    # The drain record, read before once to decide whether to
                    # read the address, is read now right before each write,
                    # and nowhere else.
                    self.assertEqual(expected.count(STATE_READ), 1)
                    expected = [command for command in expected if command != STATE_READ]
                    writes = [i for i, command in enumerate(added) if "change-resource-record-sets" in command]
                    for index in writes:
                        last = max(i for i, command in enumerate(added[:index]) if command[0] == "gcloud")
                        self.assertEqual(added[last], STATE_READ)
                    self.assertEqual(added.count(STATE_READ), len(writes))
                    added = [command for command in added if command != STATE_READ]
                    for command in expected:
                        self.assertIn(command, added)
                        added.remove(command)
                    # The address, read before only with a setting that
                    # publishes it, is read in every setting now, once.
                    self.assertEqual(added.count(ADDRESS_READ), 0 if ADDRESS_READ in expected else 1)
                    added = [command for command in added if command != ADDRESS_READ]
                    later = self.after_the_refusal(name, before, after)
                    self.assertEqual(after, before)
                    self.assertTrue(all(any(read in " ".join(command) for read in self.READS)
                                        or command in [SYNC._source_command(source) for source in later]
                                        for command in added), added)
                    if name not in self.REFUSED:
                        self.assertEqual(added, [], "only a refusal may read more")
                    # In order, too: the commands of before are a subsequence.
                    self.world_published(World(**world))
                    rerun = run(SYNC, World(**world), *arguments)["commands"]
                    positions = [rerun.index(command) for command in expected]
                    self.assertEqual(positions, sorted(positions))

    def after_the_refusal(self, name: str, before: dict, after: dict) -> list[str]:
        """A refusal no longer stops the sources after it: they are read and
        copied as if it had not happened (here every name of them already
        matches), and the refusal is said. The sources after it, with what
        `after` printed for them and for the refusal taken out of it; after
        that it must be `before`."""
        if name not in self.REFUSED:
            return []
        sources = list(dict.fromkeys(alias.source for alias in SYNC.ALIASES))
        refused = SYNC.SOURCE_RECORD
        later = sources[sources.index(refused) + 1:]
        names = [alias.name for alias in SYNC.ALIASES if alias.source in later]
        printed = after["stdout"].splitlines(keepends=True)
        kept = [line for line in printed if not any(line.startswith(f"{alias} already matches") for alias in names)]
        self.assertEqual(len(printed) - len(kept), len(names), after["stdout"])
        after["stdout"] = "".join(kept)
        said = f"{refused} is not copied: {str(before['outcome']).partition(': ')[2]}\n"
        self.assertTrue(after["stderr"].startswith(said), after["stderr"])
        after["stderr"] = after["stderr"][len(said):]
        return later

    def test_the_scenarios_make_real_changes_and_real_refusals(self) -> None:
        # A comparison of two runs that did nothing would pass too.
        self.world_published(World(**self.SCENARIOS["off, a copy"]))
        copied = run(SYNC, World(**self.SCENARIOS["off, a copy"]), "--apply")
        self.assertEqual(copied["changes"], {"api.allyrouter.com.": [VM_ONE, VM_TWO]})
        for name in self.REFUSED:
            self.world_published(World(**self.SCENARIOS[name]))
            refused = run(SYNC, World(**self.SCENARIOS[name]), "--apply")
            self.assertTrue(str(refused["outcome"]).startswith("ValueError"), name)
        withdrawn_world = World(**self.SCENARIOS["mixed, withdrawn by a pass that succeeded"])
        self.world_published(withdrawn_world)
        withdrawn = run(SYNC, withdrawn_world, "--apply")
        self.assertEqual(withdrawn["changes"], {name: [VM_ONE, VM_TWO] for name in ORDINARY})

    def test_the_changed_scenarios_differ_only_as_designed(self) -> None:
        expected = {
            # Before: every name got the balancer beside the instances. Now
            # the names already hold the instances, and nothing is written.
            "mixed, a copy": ([VM_ONE, VM_TWO, BALANCER], 0, None, 0),
            # The same under `off`: before, the balancer was not looked for
            # and was copied.
            "off, the record mixed left": ([VM_ONE, VM_TWO, BALANCER], 0, None, 0),
            # Before: every ordinary name got the balancer alone. Now they get
            # the attested membership the pass before handed over.
            "only, the balancer alone": ([BALANCER], 0, [VM_ONE, VM_TWO, VM_THREE], 0),
        }
        for name, (old, old_outcome, new, new_outcome) in expected.items():
            with self.subTest(scenario=name):
                self.world_published(World(**self.CHANGED[name]), [VM_THREE, VM_ONE, VM_TWO])
                before = run(self.before, World(**self.CHANGED[name]), "--apply")
                after = run(SYNC, World(**self.CHANGED[name]), "--apply")
                self.assertEqual((before["outcome"], after["outcome"]), (old_outcome, new_outcome), after["stderr"])
                self.assertEqual([before["changes"].get(alias) for alias in ORDINARY], [old, old])
                self.assertEqual([after["changes"].get(alias) for alias in ORDINARY], [new, new])
                self.assertNotIn(BALANCER, after["stdout"] + after["stderr"])
        # Refused now: with no membership handed over, the balancer alone has
        # nothing current to stand in for it; with the address unreadable
        # after a pass with the setting on, any address could be the
        # balancer's. The names the copy would have reached are left (the
        # address could not be read to withdraw, or no name holds it).
        for name in ("only, the balancer alone and nothing handed over", "mixed, an address that cannot be read"):
            with self.subTest(scenario=name):
                self.world_published(World(**self.CHANGED[name]))
                after = run(SYNC, World(**self.CHANGED[name]), "--apply")
                if name.startswith("only"):
                    # Refused only because nothing could stand in: its own status.
                    self.assertEqual(after["outcome"], SYNC.NOTHING_HANDED_OVER_STATUS, after)
                    self.assertIn("nothing more is copied: every backup name copied from a source above keeps "
                                  "what it holds", after["stderr"])
                else:
                    self.assertTrue(str(after["outcome"]).startswith("ValueError"), after)
                self.assertFalse(set(ORDINARY) & set(after["changes"]))
                self.assertNotIn(BALANCER, after["stdout"] + after["stderr"])
        # After a pass with the setting `off`, the address unread: the same
        # change as today, and the same outcome; the addresses are printed as
        # counts, since any of them could be the balancer's.
        name = "off, an address that cannot be read, a copy"
        self.world_published(World(**self.CHANGED[name]))
        before = run(self.before, World(**self.CHANGED[name]), "--apply")
        self.world_published(World(**self.CHANGED[name]))
        after = run(SYNC, World(**self.CHANGED[name]), "--apply")
        self.assertEqual((before["outcome"], after["outcome"]), (0, 0), after["stderr"])
        self.assertEqual(before["changes"], {"api.allyrouter.com.": [VM_ONE, VM_TWO]})
        self.assertEqual(after["changes"], before["changes"])
        self.assertIn(f"api.allyrouter.com. ['{VM_ONE}'] -> ['{VM_ONE}', '{VM_TWO}']", before["stdout"])
        self.assertIn("api.allyrouter.com. <1 address(es)> -> <2 address(es)>", after["stdout"])
        self.assertNotIn(VM_ONE, after["stdout"] + after["stderr"])
        self.assertEqual(after["commands"].count(ADDRESS_READ), 1)

    def test_the_one_difference_is_the_withdrawal_after_a_refusal(self) -> None:
        # (Besides the sources after the refusal, which are copied too, and
        # here already match: test_every_scenario_is_todays.)
        for state in ('"v3;balancer=mixed"', '"v2"'):
            with self.subTest(state=state):
                world = dict(state=state, sources={SYNC.SOURCE_RECORD: [VM_ONE]},
                             backups={name: [VM_ONE, VM_TWO, BALANCER] for name in ORDINARY})
                self.world_published(World(**world))
                before = run(self.before, World(**world), "--apply")
                after = run(SYNC, World(**world), "--apply")
                self.assertEqual(after["outcome"], before["outcome"])
                self.assertEqual(before["changes"], {})
                self.assertEqual(after["changes"], {name: [VM_ONE, VM_TWO] for name in ORDINARY})


# The callers that run the copy after a reconcile pass ---------------------------

ROOT = Path(__file__).resolve().parents[1]
# A mutation run's watch (check_balancer_mutations.run_gate), carried into
# every environment a test makes from nothing, so that what it starts runs
# under the watch too, and writes no bytecode where none is to be written
# (check_fresh_environments). Empty outside a run that asks for neither.
WATCH = {key: os.environ[key] for key in ("PYTHONPATH", "BALANCER_MUTANT_WATCH", "PYTHONDONTWRITEBYTECODE")
         if key in os.environ and ("BALANCER_MUTANT_WATCH" in os.environ or key == "PYTHONDONTWRITEBYTECODE")}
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
                              cwd=ROOT, env={**WATCH, "PATH": f"{folder}:/usr/bin:/bin", "COMMAND_LOG": str(log),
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
        # A copy that found nothing current handed over fails the step with
        # its own status, which is not the pass's membership status.
        for reconcile in ("0", "4"):
            with self.subTest(reconcile=reconcile):
                code, commands, output = run_step(script, RECONCILE_STATUS=reconcile, COPY_STATUS="5")
                self.assertEqual((code, commands), (5, [RECONCILE, COPY, WITHDRAW]))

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
        self.assertEqual(secondary.count('reconcile_and_copy_backup_dns_going_on "${mode}"\n'), 1)
        self.assertNotIn("reconcile_and_copy_backup_dns\n", secondary)
        recover = (ROOT / "tools/recover-gcp-region.sh").read_text()
        self.assertIn("with_wave_dns_lock reconcile_gcp_dns_and_follow_withdrawal_unlocked || true", recover)
        self.assertIn("  reconcile_gcp_dns_unlocked >/dev/null 2>&1 || true\n  follow_backup_dns_withdrawal\n",
                      recover)

    def test_the_copys_own_status_is_never_a_reconcile_passs(self) -> None:
        # The library returns a pass's status and a copy's from the same
        # functions, and gives the reconciler's 4 (a pass whose one failure
        # is its gateway membership records) a meaning of its own: the
        # copy's status for "nothing current handed over" is another
        # number, the same in the copy and in the library, and no status the
        # reconciler exits with.
        lib = (ROOT / "tools/enclave-rollout-drain-lib.sh").read_text()
        reconciler = (ROOT / "tools/reconcile-enclave-dns.py").read_text()

        def assigned(text: str, name: str, separator: str) -> int:
            found = re.findall(rf"^{name}{separator}(\d+)$", text, re.MULTILINE)
            self.assertEqual(len(found), 1, name)
            return int(found[0])

        copy = assigned(lib, "COPY_NOTHING_HANDED_OVER_STATUS", "=")
        self.assertEqual(copy, SYNC.NOTHING_HANDED_OVER_STATUS)
        membership = assigned(reconciler, "MEMBERSHIP_FAILED_STATUS", " = ")
        self.assertEqual(assigned(lib, "RECONCILE_MEMBERSHIP_FAILED_STATUS", "="), membership)
        passes = {0, 1, 2, membership, assigned(reconciler, "BALANCER_EMERGENCY_STATUS", " = ")}
        self.assertNotIn(SYNC.NOTHING_HANDED_OVER_STATUS, passes)

    def test_a_secondary_roll_goes_on_when_only_the_membership_was_missing(self) -> None:
        # A pass that failed hands nothing over, and the copy after it stops
        # with its own status (NOTHING_HANDED_OVER_STATUS); before the copy
        # was bound to what the pass published, that copy succeeded. A pass
        # whose one failure is the gateway membership records (the
        # reconciler's 4) is a failed pass like any other here.
        self.assertEqual(SYNC.NOTHING_HANDED_OVER_STATUS, 5)
        lib = (ROOT / "tools/enclave-rollout-drain-lib.sh").read_text()
        self.assertIn("\nRECONCILE_MEMBERSHIP_FAILED_STATUS=4\n", lib)
        self.assertIn("\nCOPY_NOTHING_HANDED_OVER_STATUS=5\n", lib)
        script = "source tools/enclave-rollout-drain-lib.sh\nreconcile_and_copy_backup_dns_going_on\n"
        for reconcile in ("0", "1", "4"):
            with self.subTest(reconcile=reconcile):
                code, commands, output = run_step(script, RECONCILE_STATUS=reconcile, COPY_STATUS="5")
                self.assertEqual((code, commands), (0, [RECONCILE, COPY]))
                self.assertIn("::warning::the pass published nothing current for some backup names; they keep "
                              "what they hold, and the roll goes on", output)
                self.assertEqual(run_step(script, RECONCILE_STATUS=reconcile)[:2], (0, [RECONCILE, COPY]))
        # Every other failed copy still fails the roll, as it always has: a
        # copy's 4 is not the reconciler's membership status, and is no
        # warning.
        for status in ("1", "2", "3", "4"):
            with self.subTest(copy=status):
                code, commands, output = run_step(script, RECONCILE_STATUS="1", COPY_STATUS=status)
                self.assertEqual((code, commands), (int(status), [RECONCILE, COPY]))
                self.assertNotIn("::warning::the pass published nothing current", output)
                self.assertNotIn("::warning::the gateway membership records", output)
        # Except right after the roll drained its region: there that status
        # may leave the region's instances in the backup names, and fails
        # the roll before the region is touched.
        draining = "source tools/enclave-rollout-drain-lib.sh\nreconcile_and_copy_backup_dns_going_on draining\n"
        for reconcile in ("0", "1", "4"):
            with self.subTest(draining=reconcile):
                code, commands, output = run_step(draining, RECONCILE_STATUS=reconcile, COPY_STATUS="5")
                self.assertEqual((code, commands), (5, [RECONCILE, COPY]))
                self.assertIn("::error::the backup domains were not all copied from the pass that drained "
                              "this region", output)
                self.assertEqual(run_step(draining, RECONCILE_STATUS=reconcile)[:2], (0, [RECONCILE, COPY]))
        self.assertEqual(run_step(draining, COPY_STATUS="4")[:2], (4, [RECONCILE, COPY]))
        secondary = (ROOT / "tools/roll-secondary-region.sh").read_text()
        self.assertEqual(secondary.count("rollout_step reconcile_dns draining\n"), 1)
        self.assertIn('reconcile_and_copy_backup_dns_going_on "${mode}"\n', secondary)

    def test_each_call_hands_over_in_a_file_new_for_it(self) -> None:
        # The pass and the copy after it share a file made for that call, and
        # removed after it. A later call never sees an earlier call's, so a
        # pass that fails is never covered by what an earlier pass handed
        # over: the copy after it (the secondary rolls copy after a failed
        # pass) finds nothing, and copies nothing.
        uv = ('#!/bin/bash\necho "uv ${QUILL_MEMBERSHIP_FILE:-<unset>}" >> "${COMMAND_LOG}"\n'
              '[ "${RECONCILE_STATUS:-0}" = 0 ] || exit "${RECONCILE_STATUS}"\n'
              'echo handed > "${QUILL_MEMBERSHIP_FILE}"\n')
        python = ('#!/bin/bash\nif [ -f "${QUILL_MEMBERSHIP_FILE:-/nonexistent}" ]; then found=handed; '
                  'else found=nothing; fi\n'
                  'echo "python3 ${QUILL_MEMBERSHIP_FILE:-<unset>} ${found} $*" >> "${COMMAND_LOG}"\n'
                  '[ "${found}" = handed ] || [[ "$*" == *--withdrawal-only* ]] || exit 5\n')
        script = ("source tools/enclave-rollout-drain-lib.sh\n"
                  "reconcile_and_copy_backup_dns_going_on\n"
                  "RECONCILE_STATUS=1 reconcile_and_copy_backup_dns_going_on\n"
                  "reconcile_and_copy_backup_dns\n"
                  "RECONCILE_STATUS=1 reconcile_and_copy_backup_dns || true\n")
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for name, body in (("uv", uv), ("python3", python)):
                (folder / name).write_text(body)
                (folder / name).chmod(0o755)
            log = folder / "commands.log"
            done = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                                  cwd=ROOT, env={**WATCH, "PATH": f"{folder}:/usr/bin:/bin", "COMMAND_LOG": str(log),
                                                 "RUNNER_TEMP": directory},
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr)
            lines = [line.split() for line in log.read_text().splitlines()]
            files = [line[1] for line in lines]
            self.assertEqual([line[0] for line in lines], ["uv", "python3"] * 4)
            # Each call one file, the same for its pass and its copy, and a
            # new one for every call, in a folder of its own under RUNNER_TEMP.
            self.assertEqual([files[0], files[2], files[4], files[6]], [files[1], files[3], files[5], files[7]])
            self.assertEqual(len(set(files)), 4, files)
            self.assertTrue(all(Path(name).parent.parent == folder and Path(name).name == "handover.json"
                                for name in files), files)
            self.assertEqual([line[2] for line in lines if line[0] == "python3"],
                             ["handed", "nothing", "handed", "nothing"])
            self.assertIn("--withdrawal-only", lines[7])
            self.assertIn("::warning::the pass published nothing current", done.stderr)
            # Removed after each call.
            self.assertFalse([name for name in files if Path(name).parent.exists()])

    def test_only_a_folder_new_pass_handover_made_is_removed(self) -> None:
        # The cleanup after each call removes the folder new_pass_handover
        # made for it, and nothing else: a QUILL_MEMBERSHIP_FILE of any other
        # shape (a folder shared with anything else, the temporary folder
        # itself, none at all) is left as it is, with a warning.
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            made, shared, longer, other = (folder / name for name in (
                "quill-handover-a1B2c3", "shared", "quill-handover-a1B2c3x", "quill-handover-q7Zz09"))
            for path in (made, shared, longer, other):
                path.mkdir()
                (path / "keep").write_text("x")
            cases = [(str(shared / "handover.json"), shared), (str(longer / "handover.json"), longer),
                     (str(other / "other.json"), other), (f"{directory}/", folder), (f"{directory}/x", folder),
                     ("", folder), (str(made / "handover.json"), None)]
            for named, kept in cases:
                with self.subTest(named=named):
                    done = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c",
                                           "source tools/enclave-rollout-drain-lib.sh\nend_pass_handover\n"],
                                          cwd=ROOT, env={**WATCH, "PATH": "/usr/bin:/bin",
                                                         "QUILL_MEMBERSHIP_FILE": named},
                                          capture_output=True, text=True, timeout=30)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    if kept is None:
                        self.assertFalse(made.exists())
                        self.assertEqual(done.stderr, "")
                    else:
                        self.assertTrue(kept.is_dir())
                        self.assertTrue(all((path / "keep").exists() for path in (shared, longer, other)))
                        self.assertIn("is not a handover new_pass_handover made; left as it is", done.stderr)
            self.assertTrue(folder.is_dir())

    # Every bash at hand: the /bin/bash of macOS (3.2) does not stop at an
    # unset variable in ${VAR%/*} under set -u; the runners' bash does.
    BASHES = tuple(dict.fromkeys(path for path in ("/bin/bash", os.environ.get("TR_TEST_BASH"), shutil.which("bash"))
                                 if path))

    def test_the_cleanup_with_no_file_named_under_set_u_is_a_warning(self) -> None:
        # Every caller runs under set -u: with QUILL_MEMBERSHIP_FILE unset the
        # cleanup warns and removes nothing, instead of stopping the caller.
        for bash in self.BASHES:
            with self.subTest(bash=bash), tempfile.TemporaryDirectory() as directory:
                made = Path(directory) / "quill-handover-a1B2c3"
                made.mkdir()
                (made / "handover.json").write_text("{}")
                done = subprocess.run([bash, "--noprofile", "--norc", "-c",
                                       "set -euo pipefail\nsource tools/enclave-rollout-drain-lib.sh\n"
                                       "end_pass_handover\necho returned\n"],
                                      cwd=ROOT, env={**WATCH, "PATH": "/usr/bin:/bin"},
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual((done.returncode, done.stdout), (0, "returned\n"), done.stderr)
                self.assertIn("::warning::QUILL_MEMBERSHIP_FILE is not a handover new_pass_handover made; "
                              "left as it is", done.stderr)
                self.assertTrue((made / "handover.json").exists())

    def test_a_handover_folder_whose_name_starts_with_a_dash_is_removed(self) -> None:
        # A folder named relative to the current one, starting with a dash,
        # is still a folder to remove, not options for rm; the folder it is
        # in, and the one beside it, stay.
        for bash in self.BASHES:
            with self.subTest(bash=bash), tempfile.TemporaryDirectory() as directory:
                parent = Path(directory) / "-x"
                made, beside = parent / "quill-handover-a1B2c3", parent / "quill-handover-q7Zz09x"
                for path in (made, beside):
                    path.mkdir(parents=True)
                    (path / "handover.json").write_text("{}")
                done = subprocess.run([bash, "--noprofile", "--norc", "-c",
                                       f"set -euo pipefail\nsource {ROOT}/tools/enclave-rollout-drain-lib.sh\n"
                                       "end_pass_handover\n"],
                                      cwd=directory, env={**WATCH, "PATH": "/usr/bin:/bin", "QUILL_MEMBERSHIP_FILE":
                                                          "-x/quill-handover-a1B2c3/handover.json"},
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertFalse(made.exists())
                self.assertTrue((beside / "handover.json").exists())
                self.assertTrue(parent.is_dir())

    def test_the_stockout_finalizer_copies_only_what_its_own_pass_handed_over(self) -> None:
        # The drain step's pass handed over minutes before, in a file of its
        # own; a cleanup that fails before its own pass must not leave the
        # copy that file. No file is the default anywhere
        # (gcp_gateway_balancer.membership_file): a copy without one copies
        # nothing.
        lines = (ROOT / ".github/workflows/relieve-mig-stockout.yml").read_text().splitlines()
        start = lines.index("      - name: Clear the drain if the region is healthy, and reconcile DNS")
        end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("      - name: "))
        step = [line.strip() for line in lines[start:end]]
        self.assertIn("QUILL_MEMBERSHIP_FILE: ${{ runner.temp }}/final-pass-membership.json", step)
        with mock.patch.dict(os.environ, {"RUNNER_TEMP": "/runner", "QUILL_MEMBERSHIP_FILE": ""}):
            self.assertIsNone(SYNC.balancer.membership_file())
        drain = lines.index("      - name: Drain the region from canonical API DNS")
        drain_end = next(i for i in range(drain + 1, len(lines)) if lines[i].startswith("      - name: "))
        self.assertFalse([line for line in lines[drain:drain_end] if "QUILL_MEMBERSHIP_FILE" in line])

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
