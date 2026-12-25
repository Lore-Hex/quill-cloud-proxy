#!/usr/bin/env python3
"""The DNS reconciler's gateway load balancer setting: off, mixed, only.

Three kinds of test:

  * `off` is the reconciler from before the balancer. The source at the
    commit before this change is kept under tools/testdata/before-balancer/
    (its git blob hash is checked), and every scenario is run through both
    with the same harness: log, DNS commands, writes and exit status must be
    identical, and no balancer function may be touched but the one read of
    its address, for redaction, that every run makes first.
  * `mixed` and `only`: what is published, and that every failed
    precondition publishes instance addresses instead.
  * Code from before the balancer, given a record that says the balancer is
    published, writes nothing and its flags fail. Run as the real old script
    against a fake gcloud.

The pass harness is tools/test_reconcile_enclave_dns.py's own (run_reconcile):
it fails on any gcloud read or subprocess the pass was not known to make.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import itertools
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import types
import unittest
from pathlib import Path
from unittest import mock

import test_reconcile_enclave_dns as base

reconciler = base.reconciler
balancer = reconciler.balancer
# The harness's setUpModule replaces the trusted phase with a mock for every
# pass; the tests that run every phase of a pass put this one back.
RECONCILE_TRUSTED = reconciler.reconcile_trusted
assert isinstance(RECONCILE_TRUSTED, types.FunctionType), "loaded after the harness replaced it"
ROOT = Path(__file__).resolve().parents[1]
# A mutation run's watch (check_balancer_mutations.run_gate), carried into
# every environment a test makes from nothing, so that what it starts runs
# under the watch too, and writes no bytecode where none is to be written
# (check_fresh_environments). Empty outside a run that asks for neither.
WATCH = {key: os.environ[key] for key in ("PYTHONPATH", "BALANCER_MUTANT_WATCH", "PYTHONDONTWRITEBYTECODE")
         if key in os.environ and ("BALANCER_MUTANT_WATCH" in os.environ or key == "PYTHONDONTWRITEBYTECODE")}
OLD_SOURCE = ROOT / "tools/testdata/before-balancer/reconcile-enclave-dns.py"
# git rev-parse 2e4f4d10d236c92e495a78475bf3d9d0f2a4a17c:tools/reconcile-enclave-dns.py
OLD_BLOB = "9bab87b042598feb60d5a5ee5da36277c873a8f9"
COMPUTE = "https://www.googleapis.com/compute/v1/projects/quill-cloud-proxy"
# Documentation addresses (RFC 5737). ADDRESS stands in for the balancer's.
ADDRESS = "198.51.100.7"
CENTRAL, EAST, WEST = base.CENTRAL, base.EAST, base.WEST
CANONICAL, MIRROR = "api.trustedrouter.com.", "api.quillrouter.com."
NYTE = "api.nytokenexchange.com."
GROUPS = {
    "us-central1": "quill-enclave-mig-us",
    "us-east4": "quill-enclave-mig-useast4",
    "europe-west4": "quill-enclave-mig-eu",
    "us-west1": "quill-enclave-mig-uswest1",
}
FOUR_REGIONS = frozenset(GROUPS)
DIGEST = "sha256:release"  # what the harness's trust set holds
# The real readers, before any test fakes them (ValueRuleReproTests).
REAL_HEALTH = balancer.health
REAL_GROUP_MEMBERS = balancer.group_members


# balancer.address itself, before setUpModule puts the model's in its place.
REAL_ADDRESS = balancer.address


def setUpModule() -> None:
    base.setUpModule()
    # The reconciler writes an error as a workflow annotation when it runs in
    # one (_error): these tests read it as it is written anywhere else, also
    # when they run in a workflow (AnnotationTests reads the annotation).
    environment = mock.patch.dict(os.environ)
    environment.start()
    os.environ.pop("GITHUB_ACTIONS", None)
    unittest.addModuleCleanup(environment.stop)
    # Every run reads the balancer's address first (read_balancer_address):
    # without a Balancer model installed, it is the model's all the same.
    patch = mock.patch.object(balancer, "address", return_value=ADDRESS)
    patch.start()
    unittest.addModuleCleanup(patch.stop)


def tearDownModule() -> None:
    base.tearDownModule()


class Balancer:
    """A model of the balancer for a pass: every read and probe, no socket."""

    def __init__(self) -> None:
        self.address: object = ADDRESS
        self.capacities: dict[str, float | None] = {
            "us-central1": 1.0, "us-east4": 1.0, "europe-west4": 1.0,
        }
        self.groups = dict(GROUPS)
        self.members: dict[str, list[tuple[str, str]]] = {
            "us-central1": [("central", "HEALTHY")],
            "us-east4": [("east", "HEALTHY")],
            "europe-west4": [],
        }
        self.capable: object = {DIGEST}
        self.marker = True
        self.proxies: Exception | None = None
        self.spoof = False
        self.control = True
        self.health_error: Exception | None = None
        self.service_error: Exception | None = None
        self.capacity_error: Exception | None = None
        # What the groups say of the harness's fleet: each instance of a
        # group's region is listed under NONE, except those in `leaving`
        # (DELETING), those in `actions` (that action) and those in
        # `unlisted` (not listed at all). `leaving` may be an exception:
        # then no group can be read; `unreadable` names regions whose group
        # alone cannot. And whether the health check is the gateway's
        # readiness answer (quill-router's switch).
        self.leaving: object = set()
        self.actions: dict[str, str] = {}
        self.unlisted: set[str] = set()
        self.unreadable: set[str] = set()
        self.readiness: object = True
        # Each read of the groups, as it was made (leaving_asked).
        self._asked: list[tuple[str, str] | dict[str, str]] = []
        # The deadline each group's own read was given.
        self.group_deadlines: list[object] = []
        self.calls: list[tuple] = []
        # How each read of the address was bounded (attempts, deadline).
        self.address_bounds: list[dict] = []

    @property
    def leaving_asked(self) -> list[tuple[str, str] | dict[str, str]]:
        """Each read of the groups: (region, group) for one group's own read
        (group_members), {region: group} for the membership's
        (instances_leaving). The groups' own reads run at once (read_groups)
        and begin in any order: they are given in the regions'."""
        return [read for kind, reads in itertools.groupby(self._asked, key=type)
                for read in (sorted(reads) if kind is tuple else reads)]  # type: ignore[type-var]

    def service(self) -> dict:
        backends = []
        for region, capacity in self.capacities.items():
            entry: dict[str, object] = {
                "group": f"{COMPUTE}/regions/{region}/instanceGroups/{self.groups[region]}"}
            if capacity is not None:
                entry["capacityScaler"] = capacity
            backends.append(entry)
        description = "gateways " + (balancer.CAPACITY_OWNER_MARKER if self.marker else "")
        return {"name": balancer.BACKEND_SERVICE, "description": description, "backends": backends}

    def _value(self, name: str, value: object) -> object:
        self.calls.append((name,))
        if isinstance(value, Exception):
            raise value
        return value

    def _set_capacity(self, region: str, value: float) -> str:
        self.calls.append(("set_capacity", region, value))
        if self.capacity_error is not None:
            raise self.capacity_error
        if region not in self.capacities:
            return "absent"
        if self.capacities[region] == value:
            return "unchanged"
        self.capacities[region] = float(value)
        return "changed"

    def _group_members(self, region: str, group: str, **kwargs: object) -> dict[str, str]:
        self._asked.append((region, group))
        self.group_deadlines.append(kwargs["deadline"])
        self.calls.append(("leaving",))
        leaving = self.leaving({region: group}) if callable(self.leaving) else self.leaving
        if isinstance(leaving, Exception):
            raise leaving
        if region in self.unreadable:
            raise balancer.Unreadable(f"gcloud compute instance-groups managed failed after 3 attempts")
        members: dict[str, str] = {}
        for row in base.FLEET_ROWS:
            name = row["name"]
            if row["zone"].rsplit("/", 1)[-1].rsplit("-", 1)[0] != region or name in self.unlisted:
                continue
            members[name] = "DELETING" if name in leaving else self.actions.get(name, "NONE")  # type: ignore[operator]
        return members

    @contextlib.contextmanager
    def installed(self):
        fakes = {
            # A list is one answer a read, in order.
            "address": lambda **bounds: (self.address_bounds.append(bounds), self._value(
                "address", self.address.pop(0) if isinstance(self.address, list) else self.address))[1],
            "backend_service": lambda: self._value("backend_service", self.service_error or self.service()),
            "health": lambda: self._value("health", self.health_error or dict(self.members)),
            "capable_digests": lambda: self._value("capable_digests", self.capable),
            "require_proxies_write_the_line": lambda: self._value("proxies", self.proxies),
            "spoof_handshake": lambda address, host: self._value("spoof", self.spoof),
            "control_handshake": lambda address, host: self._value("control", self.control),
            "set_capacity": self._set_capacity,
            "group_members": self._group_members,
            # `leaving` may be a function of the groups asked about: a group
            # that cannot be read fails only the reads that include it.
            "instances_leaving": lambda groups, **kwargs: (self._asked.append(dict(groups)), self._value(
                "leaving", self.leaving(groups) if callable(self.leaving) else self.leaving))[1],
            "health_check_requires_readiness": lambda service: self._value("readiness", self.readiness),
        }
        with contextlib.ExitStack() as stack:
            for name, fake in fakes.items():
                stack.enter_context(mock.patch.object(balancer, name, side_effect=fake))
            stack.enter_context(base.balancer_address_unread())
            yield self


def untouched(allow: tuple[str, ...] = ()) -> contextlib.ExitStack:
    """Every balancer function but `allow` fails the test if a pass so much as calls it,
    but its address: a run reads that once, first, in every setting
    (read_balancer_address), and a second read fails the test too."""
    stack = contextlib.ExitStack()
    reads: list[str] = []

    def address(**bounds: object) -> str:
        reads.append(ADDRESS)
        if len(reads) > 1:
            raise AssertionError("off read balancer.address more than once")
        return ADDRESS

    for name in ("address", "backend_service", "backends", "health", "capable_digests",
                 "require_proxies_write_the_line", "spoof_handshake", "control_handshake",
                 "set_capacity", "current_mode", "gcloud_json", "_run", "group_members",
                 "health_check_requires_readiness"):
        if name in allow:
            continue
        stack.enter_context(mock.patch.object(
            balancer, name,
            side_effect=address if name == "address" else AssertionError(f"off touched balancer.{name}")))
    return stack


def is_subsequence(short: list, long: list) -> bool:
    """Whether every item of `short` is in `long`, in the same order."""
    rest = iter(long)
    return all(any(item == other for other in rest) for item in short)


def run_pass(mode: str, fake: Balancer | None = None, *, later_mode: str | None = None, **kwargs):
    """One pass through the real main() under `mode`. `later_mode` is what
    every read of the setting after the first returns: the setting changed
    while the pass was busy."""
    kwargs.setdefault("pending", frozenset())
    reads = {"count": 0}

    def observed() -> str:
        reads["count"] += 1
        return mode if later_mode is None or reads["count"] == 1 else later_mode

    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(reconciler, "observed_balancer_mode", side_effect=observed))
        if fake is not None:
            stack.enter_context(fake.installed())
        result = base.run_reconcile(**kwargs)
    return result


def handed(result) -> dict[tuple[str, str], list[str]]:
    """What a pass published, by (zone, record), as its handover says."""
    return {(entry["zone"], entry["record"]): entry["addresses"] for entry in result.handover["published"]}


def old_reconciler() -> types.ModuleType:
    """The reconciler from before the balancer, loaded beside the current one."""
    module = types.ModuleType("reconcile_enclave_dns_before_balancer")
    # Its inventories are found beside the script, so it is given the script's path.
    module.__file__ = str(base.SCRIPT)
    sys.modules[module.__name__] = module
    exec(compile(OLD_SOURCE.read_text(encoding="utf-8"), str(OLD_SOURCE), "exec"), module.__dict__)
    return module


class AnnotationTests(unittest.TestCase):
    def test_an_error_is_an_annotation_in_a_workflow_and_a_plain_line_anywhere_else(self) -> None:
        for value, prefix in (("true", "::error::"), ("false", "ERROR: "), (None, "ERROR: ")):
            with self.subTest(GITHUB_ACTIONS=value), mock.patch.dict(os.environ), \
                    mock.patch.object(reconciler, "log") as logged:
                os.environ.pop("GITHUB_ACTIONS", None)
                if value is not None:
                    os.environ["GITHUB_ACTIONS"] = value
                reconciler._error("reconcile: something failed")
            logged.assert_called_once_with(prefix + "reconcile: something failed")


class RecordTests(unittest.TestCase):
    DRAINS = {"us-east4": "operator", "us-central1": "rollout:33807667585"}

    def test_off_is_the_payload_from_before_the_balancer_byte_for_byte(self) -> None:
        old = old_reconciler()
        for drains in ({}, self.DRAINS, {"europe-west4": "operator"}):
            self.assertEqual(reconciler.encode_drain_rrdatas(drains), old.encode_drain_rrdatas(drains))
            self.assertEqual(reconciler.encode_drain_rrdatas(drains, "off"), old.encode_drain_rrdatas(drains))
        self.assertEqual(reconciler.encode_drain_rrdatas({}), ['"v2"'])
        self.assertEqual(reconciler._DRAIN_VERSION, "v2")

    def test_mixed_and_only_are_a_new_version_that_keeps_the_drains(self) -> None:
        for mode in ("mixed", "only"):
            encoded = reconciler.encode_drain_rrdatas(self.DRAINS, mode)
            self.assertEqual(encoded, [
                f'"v3;balancer={mode};us-central1=rollout:33807667585;us-east4=operator"'])
            self.assertEqual(reconciler.parse_drain_record(encoded), (mode, self.DRAINS))
            self.assertEqual(reconciler.parse_drain_rrdatas(encoded), self.DRAINS)
            self.assertEqual(reconciler.encode_drain_rrdatas({}, mode), [f'"v3;balancer={mode}"'])
        with self.assertRaises(ValueError):
            reconciler.encode_drain_rrdatas({}, "sideways")

    def test_every_older_payload_and_a_missing_record_mean_off(self) -> None:
        self.assertEqual(reconciler.parse_drain_record([]), ("off", {}))
        self.assertEqual(reconciler.parse_drain_record(['"v2"']), ("off", {}))
        self.assertEqual(reconciler.parse_drain_record(['"v1;us-east4"']), ("off", {"us-east4": "operator"}))
        self.assertEqual(reconciler.parse_drain_record(['"v2;us-east4=operator"']),
                         ("off", {"us-east4": "operator"}))

    def test_an_unknown_setting_is_refused_and_never_read_as_one_of_the_three(self) -> None:
        for payload in ('"v3"', '"v3;balancer=off"', '"v3;balancer=sideways"', '"v3;us-east4=operator"',
                        '"v4;balancer=mixed"', '"v3;balancer=mixed;us-east4=human"',
                        '"v3;balancer=mixed;US_EAST4=operator"'):
            with self.subTest(payload=payload), self.assertRaises(RuntimeError):
                reconciler.parse_drain_record([payload])

    def test_one_read_gives_the_drains_and_the_setting(self) -> None:
        for values, mode in (([], "off"), (['"v2;us-east4=operator"'], "off"),
                             (['"v3;balancer=mixed;us-east4=operator"'], "mixed"),
                             (['"v3;balancer=only"'], "only")):
            with mock.patch.object(reconciler, "current_dns_txt", return_value=values) as read, \
                    mock.patch.object(reconciler, "_OBSERVED_BALANCER_MODE", "stale"):
                drains = reconciler.persistent_drains()
                self.assertEqual(reconciler.observed_balancer_mode(), mode)
            read.assert_called_once_with(reconciler.DNS_ZONE, reconciler.DRAIN_RECORD)
            self.assertEqual(drains, reconciler.parse_drain_rrdatas(values))

    def test_a_changed_setting_refuses_like_a_changed_drain(self) -> None:
        with mock.patch.object(reconciler, "persistent_drains", return_value={}), \
                mock.patch.object(reconciler, "observed_balancer_mode", return_value="off"):
            reconciler.require_drains_unchanged({}, mode="off")
            reconciler.require_drains_unchanged({})
            with self.assertRaisesRegex(reconciler.DrainsChangedError, "balancer setting changed.*mixed -> off"):
                reconciler.require_drains_unchanged({}, mode="mixed")
            with reconciler.pinned_drains({}, mode="mixed"), self.assertRaises(reconciler.DrainsChangedError):
                reconciler._check_pinned_drains()
            with reconciler.pinned_drains({}, mode="off"):
                reconciler._check_pinned_drains()
        self.assertIsNone(reconciler._PINNED_MODE)


class OffIsTheReconcilerFromBeforeTheBalancer(unittest.TestCase):
    """The differential: the old source and the new one, the same scenarios."""

    SCENARIOS: dict[str, dict] = {
        "two healthy regions": {"pending": frozenset()},
        "a pending region": {"pending": base.PENDING},
        "below the floor": {"pending": base.PENDING, "unhealthy": (EAST,)},
        "a rollout drain": {"pending": frozenset(), "drains": {"us-east4": "rollout:33807667585"}, "minimum": 1},
        "an operator drain": {"pending": frozenset(), "drains": {"us-east4": "operator"}, "minimum": 1},
        "a drain below the floor": {"pending": frozenset(), "drains": {"us-east4": "operator"}},
        "an excluded region": {"pending": frozenset(), "env_excluded": frozenset({"us-east4"}), "minimum": 1},
        "a cold regional name held by its drain": {
            "pending": base.PENDING, "cold_cnames": (base.WEST_RECORD,),
            "drains": {"us-west1": "rollout:33807667585"}},
        "a cold regional name promoted": {
            "pending": base.PENDING, "cold_cnames": (base.WEST_RECORD,),
            "drains": {"us-west1": "rollout:33807667585"}, "allow_promotion": frozenset({"us-west1"})},
        "a dry run": {"pending": frozenset(), "apply": False},
        "the confidential names for real": {"pending": frozenset(), "real_confidential": True},
        "under the lease": {"pending": frozenset(), "lease": True},
        "GEO routing": {"pending": frozenset(), "geo": True},
        # Set as the first regional record is read: the regional probes now
        # run beside the writes before them (probe_regional_after), so a
        # drain set during one of them would land at a different write in
        # each run; the read is in the same place in both sources.
        "a drain set during the pass": {
            "pending": frozenset(), "lease": True,
            "drain_during_dns_read": ("api-us-central1.quillrouter.com.", {"us-east4": "rollout:7"}, 1)},
        "a write that needs its retry": {"pending": frozenset(), "fail_command": ("update",)},
        "records that already match": {
            "pending": frozenset(),
            "initial_dns": {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": [CENTRAL, EAST]}
                            for name in (CANONICAL, MIRROR)}},
        "four regions": {"pending": frozenset(), "serving": FOUR_REGIONS},
        # The paths the balancer's new-instance and leaving rules sit beside:
        # with `off`, an instance that does not attest and a region of four
        # that loses one are what they always were, and no group is read.
        "one instance that does not attest": {"pending": frozenset(), "unhealthy": (EAST,), "minimum": 1},
        "four regions, one not attesting": {"pending": frozenset(), "serving": FOUR_REGIONS,
                                            "unhealthy": (WEST,)},
    }
    FIELDS = ("code", "log", "writes", "commands", "changes", "dns", "a_reads", "drain_reads",
              "finished", "confidential")

    @classmethod
    def setUpClass(cls) -> None:
        cls.old = old_reconciler()
        # What test_reconcile_enclave_dns.py's setUpModule gives the current module.
        for patch in (mock.patch.object(cls.old, "CANONICAL_GEO", False),
                      mock.patch.object(cls.old, "provision_trusted_delegations"),
                      mock.patch.object(cls.old, "reconcile_trusted"),
                      mock.patch.object(cls.old, "NYTE_API_ALIASES_ENABLED", False)):
            patch.start()
            cls.addClassCleanup(patch.stop)

    def test_the_kept_source_is_the_commit_before_this_change(self) -> None:
        content = OLD_SOURCE.read_bytes()
        blob = hashlib.sha1(b"blob %d\0" % len(content) + content).hexdigest()
        self.assertEqual(blob, OLD_BLOB)
        self.assertNotIn("balancer", content.decode().lower().replace("load balancer", ""))

    def comparable(self, result) -> dict:
        values = {field: (str(getattr(result, field)) if field == "code" else getattr(result, field))
                  for field in self.FIELDS}
        # A DNS transaction's file lives in a fresh temporary directory each run.
        values["commands"] = [
            ["<transaction file>" if word.endswith("/transaction.yaml") else word for word in command]
            for command in values["commands"]]
        return values

    @staticmethod
    def without_regional_reads_ahead(before: dict, after: dict) -> None:
        """Take out of `after` the regional reads the old pass never reached.

        The regional round now starts reading every region's record before
        its first write, beside its read of who is still running and staying
        (reconcile_regional), where the old one read each right before its
        write. So a pass that a write stops, a drain set meanwhile, has read
        records the old one never got to. Only those are taken out: one read
        of a regional name the old pass never read, in a pass refused for a
        changed drain, which writes nothing more.
        """
        if "reconcile: REFUSED: " not in after["log"]:
            return
        for name, count in list(after["a_reads"].items()):
            if name.startswith("api-us-") and count == 1 and name not in before["a_reads"]:
                del after["a_reads"][name]

    # The one thing `off` adds, and only below the floor: one read of the
    # canonical record and one of its mirror, to see whether either is the
    # balancer's address alone (the way back from `only`,
    # canonical_below_the_floor). With neither, nothing more is read, written
    # or logged.
    BELOW_THE_FLOOR = {"below the floor", "a drain below the floor"}

    def test_every_scenario_is_identical_and_touches_no_balancer(self) -> None:
        # The membership records (reconcile_membership) are the one thing
        # `off` adds, in every setting; they are left out here and compared
        # on their own below. Their read of the groups is real here, and
        # untouched() fails on it: without the membership step, nothing reads
        # a group.
        for name, kwargs in self.SCENARIOS.items():
            with self.subTest(scenario=name):
                with mock.patch.object(base, "reconciler", self.old):
                    before = self.comparable(base.run_reconcile(**kwargs))
                with untouched():
                    after = self.comparable(base.run_reconcile(
                        **kwargs, membership=False, real_membership_leaving=True))
                if name in self.BELOW_THE_FLOOR:
                    added = {record: count - before["a_reads"].get(record, 0)
                             for record, count in after["a_reads"].items()}
                    self.assertEqual({record: n for record, n in added.items() if n}, {CANONICAL: 1, MIRROR: 1})
                    after["a_reads"] = before["a_reads"]
                self.assertEqual(json.dumps(after["commands"]).encode(), json.dumps(before["commands"]).encode())
                self.assertEqual(after["log"].encode(), before["log"].encode())
                self.without_regional_reads_ahead(before, after)
                self.assertEqual(after, before)

    def test_the_membership_records_are_all_that_off_adds(self) -> None:
        # Every scenario again, the membership step real, its read of the
        # groups included: with its two records, their markers, their reads
        # and their log lines taken out, the pass is the one from before the
        # balancer. Each record holds what the canonical name got, and only
        # where the canonical name was written. The one balancer function it
        # may call is instances_leaving, for the members' regions alone, and
        # not at all where nothing is published.
        for name, kwargs in self.SCENARIOS.items():
            with self.subTest(scenario=name):
                self.assert_the_membership_is_all_that_off_adds(
                    kwargs, below_the_floor=name in self.BELOW_THE_FLOOR)

    def test_the_differential_sees_a_canonical_deletion_inside_a_membership_change(self) -> None:
        # The harness classifies a change by every name it adds or deletes,
        # and applies its deletions: a membership change that also deleted
        # the canonical record would otherwise pass for a membership change,
        # and its deletion would never be seen. Inject one, and the
        # differential must fail.
        real = reconciler.replace_dns_record

        def replace_and_delete_the_canonical(zone: str, desired: dict, **kwargs: int) -> None:
            if desired["name"] in base.MEMBERSHIP_NAMES:
                canonical = reconciler.current_dns_record(zone, desired["name"][len("_gateway-vms."):], "A")
                if canonical is not None:
                    reconciler.submit_dns_change(zone, {
                        "additions": [desired], "deletions": [reconciler._dns_record_data(canonical)]})
                    return
            real(zone, desired, **kwargs)

        kwargs = self.SCENARIOS["records that already match"]
        self.assert_the_membership_is_all_that_off_adds(kwargs)
        with mock.patch.object(reconciler, "replace_dns_record", side_effect=replace_and_delete_the_canonical):
            with self.assertRaises(self.failureException):
                self.assert_the_membership_is_all_that_off_adds(kwargs)
            result = base.run_reconcile(**kwargs)
        # Seen as a change of the canonical record, which it deleted: the
        # canonical writer then reads it gone, and writes it again.
        self.assertEqual(result.membership_changes, [])
        self.assertTrue(any(old["name"] == CANONICAL for _, change in result.changes for old in change["deletions"]))
        self.assertEqual(result.writes[CANONICAL], [CENTRAL, EAST])

    def assert_the_membership_is_all_that_off_adds(self, kwargs: dict, *, below_the_floor: bool = False) -> None:
        """test_the_membership_records_are_all_that_off_adds for one scenario
        (one of BELOW_THE_FLOOR if `below_the_floor`)."""
        names = {reconciler.membership_record(CANONICAL), reconciler.membership_record(MIRROR)}
        self.assertEqual(names, base.MEMBERSHIP_NAMES)
        groups = reconciler.gcp_enclave_groups()
        region_of = {CENTRAL: "us-central1", EAST: "us-east4", WEST: "us-west1"}

        def about_membership(line: str) -> bool:
            return any(name in line for name in names)

        with mock.patch.object(base, "reconciler", self.old):
            before = self.comparable(base.run_reconcile(**kwargs))
        asked: list[dict] = []
        with untouched(allow=("instances_leaving",)), mock.patch.object(
                balancer, "instances_leaving",
                side_effect=lambda read, **_: (asked.append(dict(read)), set())[1]):
            result = base.run_reconcile(**kwargs, real_membership_leaving=True)
        after = self.comparable(result)
        lines = after["log"].splitlines(keepends=True)
        # The markers are gcloud commands; the records, atomic changes
        # (base.run_reconcile keeps those apart from `changes`).
        changes = [argv for argv in after["commands"] if argv[4] in names]
        changes += result.membership_changes
        after["commands"] = [argv for argv in after["commands"] if argv[4] not in names]
        after["log"] = "".join(line for line in lines if not about_membership(line))
        for field in ("writes", "dns", "a_reads"):
            after[field] = {key: value for key, value in after[field].items() if key not in names}
        if below_the_floor:
            # The one other thing `off` adds, and only below the floor
            # (BELOW_THE_FLOOR): a read of the canonical record and its mirror.
            added = {record: count - before["a_reads"].get(record, 0)
                     for record, count in after["a_reads"].items()}
            self.assertEqual({record: n for record, n in added.items() if n}, {CANONICAL: 1, MIRROR: 1})
            after["a_reads"] = before["a_reads"]
        # A membership change re-reads the drains first, as every
        # change does: every read the old pass made is still there, in
        # order, with one more for each membership change.
        self.assertTrue(is_subsequence(before["drain_reads"], after["drain_reads"]),
                        (before["drain_reads"], after["drain_reads"]))
        self.assertEqual(len(after["drain_reads"]), len(before["drain_reads"]) + len(changes))
        after["drain_reads"] = before["drain_reads"]
        self.without_regional_reads_ahead(before, after)
        self.assertEqual(after, before)
        membership = {key: value for key, value in result.writes.items() if key in names}
        # What the canonical name holds after the pass: written by it,
        # or already right before it.
        published = before["writes"].get(CANONICAL) or (
            sorted(base.record_ips(result.dns[CANONICAL])) if kwargs.get("initial_dns") else None)
        for read in asked:
            self.assertEqual(read, {region: groups[region] for region in read})
        asked_regions = [sorted(read) for read in asked]
        if published is not None and kwargs.get("apply", True):
            self.assertEqual(membership, {record: published for record in names})
            # Each record verified, then its freshness marker written.
            self.assertEqual(result.txt_writes, {record: [base.marker(base.NOW, tuple(published))]
                                                 for record in names})
            self.assertEqual(asked_regions, [sorted({region_of[ip] for ip in published} & set(groups))])
        elif not kwargs.get("apply", True):
            # A dry run reads and says what it would write, and writes nothing.
            self.assertEqual(changes, [])
            self.assertEqual(result.txt_writes, {})
            self.assertTrue([line for line in lines if about_membership(line)])
            self.assertEqual(asked_regions, [["us-central1", "us-east4"]])
        else:
            self.assertEqual(changes, [], "no canonical write, no membership write")
            self.assertEqual(result.txt_writes, {})
            self.assertEqual([line for line in lines if about_membership(line)], [])
            self.assertEqual([key for key in result.a_reads if key in names], [])
            self.assertEqual(asked, [], "nothing published, no group read")

    def test_the_scenarios_cover_both_outcomes_and_real_writes(self) -> None:
        # A differential that compared nothing would pass too.
        results = {name: base.run_reconcile(**kwargs) for name, kwargs in self.SCENARIOS.items()}
        self.assertEqual(results["two healthy regions"].writes[CANONICAL], [CENTRAL, EAST])
        self.assertIn("refusing to shrink DNS", str(results["below the floor"].code))
        self.assertEqual(results["a drain set during the pass"].code, 1)
        self.assertEqual(results["a dry run"].writes, {})
        self.assertTrue(results["GEO routing"].changes)
        self.assertEqual(results["four regions"].writes[CANONICAL], [CENTRAL, EAST, WEST])

    def test_the_drain_flags_issue_the_commands_they_always_did(self) -> None:
        cases = (
            ({"europe-west4": "operator"}, ("us-central1",), {"enabled": True}),
            ({"us-central1": "operator"}, ("us-central1",), {"enabled": True, "origin": "rollout:33807667585"}),
            ({"us-central1": "rollout:33807667585"}, ("us-central1",), {"enabled": False}),
            ({}, ("us-east4",), {"enabled": True, "origin": "rollout:7"}),
        )
        # The one thing `off` adds: whether a canonical record still holds
        # the balancer's address (balancer_engaged). With none, nothing else.
        for drains, args, kwargs in cases:
            written = []
            for module in (self.old, reconciler):
                with mock.patch.object(module, "persistent_drains", return_value=dict(drains)), \
                        mock.patch.object(module, "set_dns_txt") as set_dns_txt, untouched(), \
                        mock.patch.object(reconciler, "records_holding_the_balancer", return_value=[]) as asked:
                    returned = module.update_persistent_drain(*args, **kwargs)
                written.append((returned, set_dns_txt.call_args_list))
            self.assertEqual(written[0], written[1])
            self.assertEqual(len(written[1][1]), 1)
            asked.assert_called_once_with()

    def test_a_region_is_still_published_under_its_own_name_in_every_setting(self) -> None:
        fake = Balancer()
        off = base.run_reconcile(pending=frozenset())
        regional = {name: ips for name, ips in off.writes.items() if name.startswith("api-")}
        self.assertEqual(set(regional), {"api-us-central1.quillrouter.com.", "api-us-east4.quillrouter.com."})
        for mode in ("mixed", "only"):
            result = run_pass(mode, fake)
            self.assertEqual({n: i for n, i in result.writes.items() if n.startswith("api-")}, regional)


class MembershipTests(unittest.TestCase):
    """The membership records (reconcile_membership) hold the instances the
    canonical name would get with `off`, in every setting: never the
    balancer's address, never an instance its group is removing."""

    MEMBERSHIP = tuple(reconciler.membership_record(record) for record in (CANONICAL, MIRROR))

    def test_the_membership_is_the_attested_instances_in_every_setting(self) -> None:
        off = base.run_reconcile(pending=frozenset())
        withdrawn = Balancer()
        withdrawn.spoof = False
        withdrawn.control = False
        for mode, fake, canonical in (
            ("mixed", Balancer(), sorted([CENTRAL, EAST, ADDRESS])),
            ("only", Balancer(), [ADDRESS]),
            ("only", withdrawn, [CENTRAL, EAST]),
        ):
            with self.subTest(mode=mode, canonical=canonical):
                result = run_pass(mode, fake)
                self.assertEqual(result.code, 0, result.log)
                self.assertEqual(result.writes[CANONICAL], canonical)
                for record in self.MEMBERSHIP:
                    self.assertEqual(result.writes[record], [CENTRAL, EAST])
                    self.assertEqual(result.writes[record], off.writes[record])
                self.assertNotIn(ADDRESS, result.log)

    def test_an_instance_its_group_is_removing_is_no_member(self) -> None:
        fake = four_regions()
        fake.leaving = {"east"}
        result = run_pass("only", fake, serving=FOUR_REGIONS)
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes[CANONICAL], [ADDRESS])
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], sorted([CENTRAL, WEST]))

    def test_after_a_whole_read_of_the_groups_the_membership_reads_none_again(self) -> None:
        # With the setting on, the pass reads each region's group on its own
        # (read_groups). When every one of them was read, the membership
        # takes what they said, and reads no group again; when one could not
        # be, it reads its members' own groups (membership_leaving), and
        # takes what they say.
        fake = four_regions()
        fake.leaving = {"east"}
        result = run_pass("only", fake, serving=FOUR_REGIONS, real_membership_leaving=True)
        self.assertEqual(result.code, 0, result.log)
        pass_reads = [("us-central1", "quill-enclave-mig-us"), ("us-east4", "quill-enclave-mig-useast4"),
                      ("us-west1", "quill-enclave-mig-uswest1")]
        # Who is staying is read again for the regional names, of the groups
        # of the instances left (instances_staying).
        self.assertEqual(fake.leaving_asked, sorted([*pass_reads, pass_reads[0], pass_reads[2]]))
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], sorted([CENTRAL, WEST]))
        fake = four_regions()
        fake.leaving = {"east"}
        fake.unreadable = {"us-west1"}
        result = run_pass("only", fake, serving=FOUR_REGIONS, real_membership_leaving=True)
        # The regional names' read leaves out the group that could not be.
        self.assertEqual(fake.leaving_asked, [
            *pass_reads, {"us-central1": "quill-enclave-mig-us", "us-west1": "quill-enclave-mig-uswest1"},
            pass_reads[0]])
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], sorted([CENTRAL, WEST]))

    def test_after_only_then_off_an_instance_its_group_is_removing_stays_out(self) -> None:
        # The way back from `only` while a group is deleting an instance that
        # still attests: with `off` the canonical name has it again, as it
        # always did, and the membership does not.
        fake = four_regions()
        fake.leaving = {"east"}
        only = run_pass("only", fake, serving=FOUR_REGIONS)
        self.assertEqual(only.code, 0, only.log)
        for record in self.MEMBERSHIP:
            self.assertEqual(only.writes[record], sorted([CENTRAL, WEST]))
        published = {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": ips}
                     for name, ips in only.writes.items()}
        with untouched():
            off = base.run_reconcile(pending=frozenset(), serving=FOUR_REGIONS, initial_dns=published,
                                     initial_txt=only.txt, off_leaving=frozenset({"east"}))
        self.assertEqual(off.code, 0, off.log)
        self.assertEqual(off.writes[CANONICAL], sorted([CENTRAL, EAST, WEST]))
        self.assertEqual([argv for argv in off.commands
                          if argv[4].startswith(reconciler.MEMBERSHIP_PREFIX)], [])
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: membership {record} already correct (2 A)", off.log)
        # Without the groups' read the instance would have come back.
        with untouched():
            unread = base.run_reconcile(pending=frozenset(), serving=FOUR_REGIONS, initial_dns=published,
                                        initial_txt=only.txt, off_leaving=frozenset())
        for record in self.MEMBERSHIP:
            self.assertEqual(unread.writes[record], sorted([CENTRAL, EAST, WEST]))

    def test_the_membership_reads_the_groups_of_its_members_regions_alone(self) -> None:
        groups = dict(GROUPS)
        members = [{"name": "central", "region": "us-central1"},
                   {"name": "east", "region": "us-east4"},
                   {"name": "retired", "region": "southamerica-east1"}]
        asked: list[dict] = []

        def instances_leaving(read: dict, **kwargs: object) -> set[str]:
            asked.append(dict(read))
            return {"east"}

        with mock.patch.object(reconciler, "gcp_enclave_groups", return_value=groups), \
                mock.patch.object(balancer, "instances_leaving", side_effect=instances_leaving):
            self.assertEqual(reconciler.membership_leaving(members), frozenset({"east"}))
        self.assertEqual(asked, [{"us-central1": GROUPS["us-central1"], "us-east4": GROUPS["us-east4"]}])
        for error in (balancer.Unreadable("an instance names no action"), RuntimeError("gcloud failed"),
                      ValueError("bad inventory"), OSError("no gcloud")):
            with self.subTest(error=error):
                with mock.patch.object(reconciler, "gcp_enclave_groups", return_value=groups), \
                        mock.patch.object(balancer, "instances_leaving", side_effect=error), \
                        contextlib.redirect_stderr(io.StringIO()) as log:
                    self.assertIsNone(reconciler.membership_leaving(members))
                self.assertIn("could not read which instances their groups are deleting", log.getvalue())

    def test_a_region_without_canonical_traffic_never_keeps_the_membership_from_being_written(self) -> None:
        # Its group may be the one that cannot be read: a drained region in a
        # regional outage, or a pending one whose group does not exist yet.
        def leaving(read: dict) -> set[str]:
            if "us-east4" in read:
                raise balancer.Unreadable("us-east4: gcloud compute instance-groups managed failed")
            return set()

        cases = {
            "drained": {"drains": {"us-east4": "operator"}},
            "not attesting": {"unhealthy": (EAST,)},
        }
        for name, kwargs in cases.items():
            with self.subTest(case=name, mode="off"):
                asked: list[dict] = []
                with untouched(allow=("instances_leaving",)), mock.patch.object(
                        balancer, "instances_leaving",
                        side_effect=lambda read, **kwargs: (asked.append(dict(read)), leaving(read))[1]):
                    result = base.run_reconcile(pending=frozenset(), serving=FOUR_REGIONS,
                                                real_membership_leaving=True, **kwargs)
                self.assertEqual(result.code, 0, result.log)
                self.assertEqual([sorted(read) for read in asked], [["us-central1", "us-west1"]])
                for record in self.MEMBERSHIP:
                    self.assertEqual(result.writes[record], sorted([CENTRAL, WEST]))
            with self.subTest(case=name, mode="mixed"):
                # The pass's own read covers every region with an instance,
                # each region's group beside the others, and fails on
                # us-east4's; the membership then reads its instances' groups
                # alone.
                fake = four_regions()
                fake.capacities["us-east4"] = 0.0
                fake.leaving = leaving
                result = run_pass("mixed", fake, serving=FOUR_REGIONS, real_membership_leaving=True, **kwargs)
                self.assertNotEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
                self.assertNotIn("membership", "".join(
                    line for line in result.log.splitlines() if "ERROR" in line or "WARNING" in line))
                # (Each region's group on its own, east's failing, then the
                # members' groups together.)
                self.assertEqual(fake.leaving_asked[:4], [
                    ("us-central1", "quill-enclave-mig-us"), ("us-east4", "quill-enclave-mig-useast4"),
                    ("us-west1", "quill-enclave-mig-uswest1"),
                    {"us-central1": "quill-enclave-mig-us", "us-west1": "quill-enclave-mig-uswest1"}])
                # Then, before the regional writes, the groups of the
                # instances that passed their regional probe; not east's,
                # which could not be read (instances_staying).
                self.assertEqual(fake.leaving_asked[4:], [
                    ("us-central1", "quill-enclave-mig-us"), ("us-west1", "quill-enclave-mig-uswest1")])
                for record in self.MEMBERSHIP:
                    self.assertEqual(result.writes[record], sorted([CENTRAL, WEST]))

    def test_below_the_floor_under_only_the_membership_keeps_its_last_good_value(self) -> None:
        last_good = {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": [CENTRAL, EAST]}
                     for name in self.MEMBERSHIP}
        last_good[CANONICAL] = {"name": CANONICAL, "type": "A", "ttl": 60, "rrdatas": [ADDRESS]}
        result = run_pass("only", Balancer(), unhealthy=(EAST,), initial_dns=last_good)
        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertEqual([argv for argv in result.commands
                          if argv[4].startswith(reconciler.MEMBERSHIP_PREFIX)], [])
        self.assertEqual(result.dns, last_good)


class PublishedTests(unittest.TestCase):
    def test_mixed_publishes_the_balancer_beside_the_attested_instances(self) -> None:
        result = run_pass("mixed", Balancer())
        self.assertEqual(result.code, 0)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, ADDRESS]))
        self.assertEqual(result.writes[MIRROR], sorted([CENTRAL, EAST, ADDRESS]))
        self.assertIn("reconcile: balancer setting is mixed; verified with 2 attested instance(s) behind it",
                      result.log)

    def test_only_publishes_the_balancer_alone_and_passes_the_floor(self) -> None:
        result = run_pass("only", Balancer())
        self.assertEqual(result.code, 0)
        self.assertEqual(result.writes[CANONICAL], [ADDRESS])
        self.assertEqual(result.writes[MIRROR], [ADDRESS])

    def test_the_way_back_from_only_republishes_the_attested_instances(self) -> None:
        # After `--set-balancer-mode off`, the next pass above the floor
        # replaces the record `only` left (the balancer's address alone) with
        # the attested instances' addresses, reading nothing of the balancer
        # but its address, which it never prints.
        only = run_pass("only", Balancer())
        self.assertEqual(only.writes[CANONICAL], [ADDRESS])
        left = {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": [ADDRESS]} for name in (CANONICAL, MIRROR)}
        with untouched():
            back = run_pass("off", initial_dns=left)
        self.assertEqual(back.code, 0, back.log)
        self.assertEqual(back.writes[CANONICAL], [CENTRAL, EAST])
        self.assertEqual(back.writes[MIRROR], [CENTRAL, EAST])
        self.assertIn(f"canonical {CANONICAL} ['<balancer>'] -> ['{CENTRAL}', '{EAST}']", back.log)
        self.assertNotIn(ADDRESS, back.log)

    def test_the_address_is_never_printed(self) -> None:
        for mode in ("mixed", "only"):
            result = run_pass(mode, Balancer())
            self.assertNotIn(ADDRESS, result.log)
            self.assertIn("<balancer>", result.log)
            # It is written, of course: the record carries it.
            self.assertIn(ADDRESS, json.dumps(result.commands))

    def test_a_dry_run_evaluates_and_writes_nothing(self) -> None:
        fake = Balancer()
        result = run_pass("only", fake, apply=False)
        self.assertEqual(result.writes, {})
        self.assertIn(("spoof",), fake.calls)
        self.assertIn(f"canonical {CANONICAL} [] -> ['<balancer>']", result.log)

    def test_the_derived_names_are_handed_the_publisher_and_off_is_handed_nothing(self) -> None:
        with mock.patch.object(reconciler, "reconcile_nyte") as nyte:
            run_pass("mixed", Balancer())
        self.assertIsInstance(nyte.call_args.kwargs["publisher"], reconciler.BalancerPublisher)
        # real_confidential: the harness then leaves the function to this test.
        with mock.patch.object(reconciler, "reconcile_nyte") as nyte, \
                mock.patch.object(reconciler, "reconcile_confidential") as confidential:
            base.run_reconcile(pending=frozenset(), real_confidential=True)
        self.assertEqual(nyte.call_args.kwargs, {"apply": True})
        # Beside `apply`, only its own probes, started ahead for exactly the
        # instances it is handed (start_derived_probes); nothing of a balancer.
        kwargs = dict(confidential.call_args.kwargs)
        probed = kwargs.pop("probed")
        self.assertEqual(kwargs, {"apply": True})
        self.assertEqual(probed.ips, tuple(inst["ip"] for inst in confidential.call_args.args[0]))
        self.assertEqual(probed.hosts, reconciler.CONFIDENTIAL_HOSTS)
        with mock.patch.object(reconciler, "reconcile_confidential") as confidential:
            run_pass("only", Balancer(), real_confidential=True)
        self.assertIsInstance(confidential.call_args.kwargs["publisher"], reconciler.BalancerPublisher)

    def test_a_drained_region_at_capacity_0_is_out_and_the_rest_carry_the_balancer(self) -> None:
        fake = Balancer()
        fake.capacities.update({"us-east4": 0.0, "us-west1": 1.0})
        fake.members["us-west1"] = [("west", "HEALTHY")]
        result = run_pass("mixed", fake, serving=FOUR_REGIONS,
                          drains={"us-east4": "rollout:33807667585"})
        self.assertEqual(result.code, 0)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, WEST, ADDRESS]))

    def test_a_region_at_capacity_0_without_a_drain_is_out_of_the_balancer_only(self) -> None:
        fake = Balancer()
        fake.capacities["us-west1"] = 0.0
        fake.members["us-west1"] = [("west", "UNHEALTHY")]
        result = run_pass("mixed", fake, serving=FOUR_REGIONS)
        self.assertEqual(result.code, 0)
        # Still served by address; the balancer stands on the other two.
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, WEST, ADDRESS]))
        self.assertIn("us-west1 is not drained but its backend is at capacity 0", result.log)

    def test_an_accepted_image_from_before_the_floor_needs_each_target_to_prove_otherwise(self) -> None:
        # Two accepted digests, one tagged. The harness's instances attest
        # whatever they are asked, so both prove the tagged one.
        fake = Balancer()
        fake.capable = {"sha256:new"}
        with mock.patch.object(reconciler, "attest_fleet_with_release_fallback",
                               side_effect=lambda fleet, trusted: (
                                   [(inst, True) for inst in fleet], ["sha256:old", "sha256:new"])), \
                mock.patch.object(reconciler, "_attest_instances",
                                  side_effect=lambda fleet, digest: [(inst, True) for inst in fleet]) as again:
            result = run_pass("mixed", fake)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, ADDRESS]))
        again.assert_called_once()
        self.assertEqual(again.call_args.args[1], "sha256:new")
        self.assertEqual({inst["name"] for inst in again.call_args.args[0]}, {"central", "east"})


class WithdrawnTests(unittest.TestCase):
    """Any failed precondition publishes exactly what `off` publishes."""

    def setUp(self) -> None:
        self.off = base.run_reconcile(pending=frozenset())

    def assert_withdrawn(self, fake: Balancer, reason: str, *, code: int = 0, mode: str = "mixed",
                         **kwargs) -> object:
        result = run_pass(mode, fake, **kwargs)
        self.assertEqual(result.code, code, result.log)
        self.assertEqual(result.writes, self.off.writes if not kwargs else result.writes)
        self.assertNotIn(ADDRESS, json.dumps(result.commands))
        self.assertIn(f"reconcile: BALANCER WITHDRAWN (setting {mode}): ", result.log)
        self.assertIn(reason, result.log)
        self.assertIn("Publishing instance addresses.", result.log)
        self.assertNotIn(ADDRESS, result.log)
        return result

    def test_p2_the_address_the_proxies_and_the_marker(self) -> None:
        fake = Balancer()
        fake.address = balancer.Unreadable("address resource tr-gateway-lb has no address")
        self.assert_withdrawn(fake, "has no address")
        # No address, no probe.
        self.assertNotIn(("spoof",), fake.calls)
        fake = Balancer()
        fake.proxies = balancer.Refused("target TCP proxy tr-gateway-tcp-proxy does not write the PROXY line")
        self.assert_withdrawn(fake, "does not write the PROXY line")
        fake = Balancer()
        fake.marker = False
        self.assert_withdrawn(fake, "not marked as one whose backends Terraform leaves alone")

    def test_p2_the_health_check_must_be_the_readiness_answer(self) -> None:
        # Under liveness a new instance is reported HEALTHY, and sent
        # connections, before it can attest, so nothing is published.
        fake = Balancer()
        fake.readiness = False
        result = self.assert_withdrawn(fake, "the balancer's health check is not the gateway's readiness answer "
                                             "(HTTP on 8081, path /ready, response 'ready')")
        self.assertIn(("readiness",), fake.calls)
        fake = Balancer()
        fake.readiness = balancer.Unreadable("health check tr-gateway-liveness could not be read")
        self.assert_withdrawn(fake, "health check tr-gateway-liveness could not be read")

    def test_p3_backends_must_be_inventory_groups_with_a_readable_capacity(self) -> None:
        fake = Balancer()
        fake.groups["us-east4"] = "some-other-group"
        self.assert_withdrawn(fake, "backend some-other-group in us-east4 is not a gateway group")
        fake = Balancer()
        fake.capacities["asia-east1"] = 1.0
        fake.groups["asia-east1"] = "quill-enclave-mig-asia"
        self.assert_withdrawn(fake, "backend quill-enclave-mig-asia in asia-east1 is not a gateway group")
        fake = Balancer()
        fake.capacities["us-east4"] = None
        self.assert_withdrawn(fake, "us-east4's backend has no readable capacity")
        # A capacity that is not a share from 0 to 1 is none (both reviewers,
        # round 8): never a region out of the balancer whose targets go
        # unjudged.
        for value in (float("nan"), float("inf"), float("-inf"), -1.0, 1.5):
            fake = Balancer()
            fake.capacities["us-east4"] = value
            with self.subTest(capacity=value):
                self.assert_withdrawn(fake, "us-east4's backend has no readable capacity")
        # Nor is one that is neither above 0 nor 0, however it was read.
        real = balancer.backends

        def unordered(service: dict) -> list:
            return [backend._replace(capacity=float("nan")) if backend.region == "us-east4" else backend
                    for backend in real(service)]

        with mock.patch.object(balancer, "backends", side_effect=unordered):
            self.assert_withdrawn(Balancer(), "us-east4's backend has no readable capacity")

    def test_p3_a_drained_region_that_is_still_a_target_fails_the_pass(self) -> None:
        for excluded in ({"drains": {"us-east4": "rollout:33807667585"}},
                         {"drains": {"us-east4": "operator"}},
                         {"env_excluded": frozenset({"us-east4"})}):
            with self.subTest(excluded=excluded):
                result = self.assert_withdrawn(
                    Balancer(), "us-east4 must get no canonical traffic", code=1, minimum=1, **excluded)
                self.assertEqual(result.writes[CANONICAL], [CENTRAL])
        fake = Balancer()
        fake.capacities["us-west1"] = 1.0
        fake.members["us-west1"] = [("west", "HEALTHY")]
        result = self.assert_withdrawn(fake, "us-west1 must get no canonical traffic", code=1,
                                       pending=base.PENDING)
        self.assertEqual(result.writes[CANONICAL], [CENTRAL, EAST])

    def test_p4_every_target_must_have_been_attested_by_address(self) -> None:
        fake = Balancer()
        fake.members["us-east4"].append(("stranger", "HEALTHY"))
        self.assert_withdrawn(fake, "balancer target stranger in us-east4 was not reached by address")
        fake = Balancer()
        del fake.members["europe-west4"]
        self.assert_withdrawn(fake, "the balancer reported no health for europe-west4's backend")

    def test_p4_a_target_that_does_not_attest_withdraws_the_balancer(self) -> None:
        # The answer to "a VM fails attestation while the record is the
        # balancer's": the attested instances are published, without it.
        fake = Balancer()
        result = run_pass("only", fake, unhealthy=(EAST,), minimum=1)
        self.assertEqual(result.code, 0)
        self.assertEqual(result.writes[CANONICAL], [CENTRAL])
        self.assertIn("balancer target east in us-east4 does not attest", result.log)
        self.assertIn("BALANCER WITHDRAWN (setting only)", result.log)

    def test_p4_only_images_marked_as_reading_the_line_may_stand_behind_it(self) -> None:
        fake = Balancer()
        fake.capable = set()
        self.assert_withdrawn(fake, "no accepted image is marked as reading the balancer's PROXY line")
        fake = Balancer()
        fake.capable = {"sha256:new"}
        with mock.patch.object(reconciler, "attest_fleet_with_release_fallback",
                               side_effect=lambda fleet, trusted: (
                                   [(inst, True) for inst in fleet], ["sha256:old", "sha256:new"])), \
                mock.patch.object(reconciler, "_attest_instances",
                                  side_effect=lambda fleet, digest: [
                                      (inst, inst["name"] != "east") for inst in fleet]):
            self.assert_withdrawn(fake, "balancer target east in us-east4 runs an image from before")

    def test_p4_fewer_than_the_floor_of_healthy_targets(self) -> None:
        fake = Balancer()
        fake.members["us-east4"] = [("east", "UNHEALTHY")]
        self.assert_withdrawn(fake, "only 1 attested, healthy instance(s) stand behind the balancer")
        fake = Balancer()
        fake.capacities["us-east4"] = 0.0
        self.assert_withdrawn(fake, "only 1 attested, healthy instance(s) stand behind the balancer")

    def test_p5_a_path_that_does_not_complete_a_plain_handshake(self) -> None:
        fake = Balancer()
        fake.control = False
        self.assert_withdrawn(fake, "a plain TLS handshake through the balancer did not complete")

    def test_p5_a_completed_spoof_handshake_is_the_emergency(self) -> None:
        fake = Balancer()
        fake.spoof = True
        result = self.assert_withdrawn(fake, "the gateway path check failed (B7)",
                                       code=reconciler.BALANCER_EMERGENCY_STATUS)
        self.assertIn(
            "reconcile: EMERGENCY gateway path check failed (B7); see docs/runbooks/gateway-balancer.md",
            result.log)
        self.assertEqual(reconciler.BALANCER_EMERGENCY_STATUS, 3)
        # Instance addresses still went out before the pass failed.
        self.assertEqual(result.writes[CANONICAL], [CENTRAL, EAST])
        # And it is raised even when nothing else about the balancer can be read.
        fake = Balancer()
        fake.spoof = True
        fake.service_error = balancer.Unreadable("backend service could not be read")
        self.assert_withdrawn(fake, "the gateway path check failed (B7)",
                              code=reconciler.BALANCER_EMERGENCY_STATUS)

    def test_what_cannot_be_read_is_not_published(self) -> None:
        for attribute, message in (("service_error", "backend service could not be read"),
                                   ("health_error", "the health listing was not a list"),
                                   ("capable", "the capability tags could not be listed")):
            fake = Balancer()
            setattr(fake, attribute, balancer.Unreadable(message))
            with self.subTest(attribute=attribute):
                self.assert_withdrawn(fake, message)

    def test_attestation_through_the_balancer_decides_for_every_name(self) -> None:
        result = self.assert_withdrawn(Balancer(), "attestation through the balancer failed for "
                                       "api.trustedrouter.com", unhealthy=(ADDRESS,))
        self.assertEqual(result.writes[CANONICAL], [CENTRAL, EAST])

    def test_p1_geo_routing_and_the_balancer_are_not_published_together(self) -> None:
        geo_off = base.run_reconcile(pending=frozenset(), geo=True)
        result = self.assert_withdrawn(Balancer(), "GEO routing is on", geo=True)
        self.assertEqual(result.changes, geo_off.changes)

    def test_only_keeps_the_floor_when_the_balancer_is_withdrawn(self) -> None:
        fake = Balancer()
        fake.control = False
        result = run_pass("only", fake, unhealthy=(EAST,))
        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertEqual(result.writes.get(CANONICAL), None)

    # Below the floor a pass stops before the canonical records. What a
    # previous pass published there stays, and with the setting on that can
    # include the balancer's address, with nothing verified behind it.

    @staticmethod
    def published(*addresses: str) -> dict:
        return {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": list(addresses)}
                for name in (CANONICAL, MIRROR)}

    def test_below_the_floor_the_balancers_address_leaves_the_last_good_records(self) -> None:
        result = run_pass("mixed", Balancer(), unhealthy=(EAST,),
                          initial_dns=self.published(CENTRAL, EAST, ADDRESS))
        # Still the floor's refusal, and still a failed pass.
        self.assertIn("refusing to shrink DNS", str(result.code))
        # The instance addresses stay, the failing one included, as the floor
        # has always left them; the balancer's is gone from both names.
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST]))
        self.assertEqual(result.writes[MIRROR], sorted([CENTRAL, EAST]))
        self.assertIn("reconcile: floor: withdrawing the balancer's address from canonical "
                      f"{CANONICAL}", result.log)
        self.assertIn(f"reconcile: floor: APPLIED compatibility mirror {MIRROR}", result.log)
        self.assertIn("BALANCER WITHDRAWN (setting mixed)", result.log)
        self.assertNotIn(ADDRESS, result.log)

    def test_below_the_floor_the_emergency_takes_the_address_out_too(self) -> None:
        # The pass still fails (the floor), with the emergency's own status,
        # and its lease is released as failed (into the failure cooldown).
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                fake = Balancer()
                fake.spoof = True
                result = run_pass(mode, fake, unhealthy=(EAST,), lease=True,
                                  initial_dns=self.published(CENTRAL, EAST, ADDRESS))
                self.assertEqual(result.code, reconciler.BALANCER_EMERGENCY_STATUS)
                self.assertEqual(result.finished, [("execution-one", False)])
                self.assertIn("reconcile: EMERGENCY gateway path check failed (B7)", result.log)
                self.assertIn("[FAIL] only 1 healthy (< MIN_HEALTHY=2); the last-good record is left in "
                              "place, and the B7 emergency stands", result.log)
                self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST]))
                self.assertEqual(result.writes[MIRROR], sorted([CENTRAL, EAST]))

    def test_below_the_floor_only_in_the_emergency_reports_the_balancer_alone(self) -> None:
        # `only` keeps the balancer alone below the floor as a decision, but
        # not in the B7 emergency: then it is kept as `mixed` keeps it, and
        # that is an error.
        fake = Balancer()
        fake.spoof = True
        result = run_pass("only", fake, unhealthy=(EAST,), initial_dns=self.published(ADDRESS))
        self.assertEqual(result.code, reconciler.BALANCER_EMERGENCY_STATUS)
        self.assertEqual(result.writes, {})
        self.assertNotIn("setting only: the canonical records are left as they are", result.log)
        self.assertIn(f"ERROR: reconcile: floor: canonical {CANONICAL} is the balancer's address alone "
                      "(setting only), and fewer than 2 instances attest", result.log)
        self.assertNotIn(ADDRESS, result.log)

    def test_below_the_floor_records_without_the_address_are_left_alone(self) -> None:
        for initial in (self.published(CENTRAL, EAST), {}):
            result = run_pass("mixed", Balancer(), unhealthy=(EAST,), initial_dns=initial)
            self.assertIn("refusing to shrink DNS", str(result.code))
            self.assertNotIn(CANONICAL, result.writes)
            self.assertNotIn(MIRROR, result.writes)
            self.assertNotIn("reconcile: floor:", result.log)

    def test_below_the_floor_only_keeps_the_balancer_alone(self) -> None:
        # `only` below the floor: the decision is to keep the balancer's
        # address (the balancer itself sends only to instances its readiness
        # check passes); the way back is `off`. Not even the per-region
        # records are read.
        result = run_pass("only", Balancer(), unhealthy=(EAST,),
                          initial_dns={**self.published(ADDRESS), **self.regional(CENTRAL, EAST)})
        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertNotIn(CANONICAL, result.writes)
        self.assertNotIn(MIRROR, result.writes)
        self.assertIn("reconcile: floor: setting only: the canonical records are left as they are, "
                      "the balancer's address included", result.log)
        self.assertNotIn(ADDRESS, result.log)

    @staticmethod
    def regional(*addresses: str, regions: tuple[str, ...] = ("us-central1", "us-east4")) -> dict:
        """Per-region records, the addresses dealt out over `regions` in turn."""
        records: dict[str, dict] = {}
        for index, address in enumerate(addresses):
            name = f"api-{regions[index % len(regions)]}.quillrouter.com."
            records.setdefault(name, {"name": name, "type": "A", "ttl": 60, "rrdatas": []})["rrdatas"].append(address)
        return records

    def test_below_the_floor_mixed_keeps_the_balancer_alone_and_says_so(self) -> None:
        # `mixed` after `only` while fewer than MIN_HEALTHY instances attest.
        # The per-region records still name EAST, which fails attestation in
        # this pass, and an address no instance has any more (a deleted one);
        # neither stands in, and neither does anything else. The record
        # `only` left is kept, and that is an error.
        stale = "203.0.113.9"
        result = run_pass("mixed", Balancer(), unhealthy=(EAST,),
                          initial_dns={**self.published(ADDRESS), **self.regional(CENTRAL, EAST, stale)})
        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertNotIn(CANONICAL, result.writes)
        self.assertNotIn(MIRROR, result.writes)
        for label, record in (("canonical", CANONICAL), ("compatibility mirror", MIRROR)):
            self.assertIn(f"ERROR: reconcile: floor: {label} {record} is the balancer's address alone "
                          "(setting mixed), and fewer than 2 instances attest, so nothing current can "
                          "take its place; left in place", result.log)
        # No older list of addresses is even read.
        self.assertFalse([record for record in result.a_reads if record.startswith("api-")], result.a_reads)
        self.assertNotIn(ADDRESS, result.log)
        # The handover holds no membership, and does not say the pass
        # published the canonical record or its mirror: it did not.
        self.assertIsNone(result.handover["addresses"])
        self.assertNotIn(("trustedrouter-com", CANONICAL), handed(result))
        self.assertNotIn(("quillrouter-com", MIRROR), handed(result))

    def test_only_to_off_below_the_floor_publishes_the_one_instance_that_attests(self) -> None:
        # The operator's way away from a balancer that may be what is broken:
        # one attested instance serves callers, so it takes the balancer's
        # place even below the floor. The pass still fails (the floor), and
        # no older list of addresses is read: EAST and the stale address are
        # not published.
        stale = "203.0.113.9"
        fake = Balancer()
        result = run_pass("off", fake, unhealthy=(EAST,),
                          initial_dns={**self.published(ADDRESS), **self.regional(CENTRAL, EAST, stale)})
        # Still a failed pass, and it says the record is the floor fallback,
        # not a last-good record it refused to shrink.
        self.assertEqual(str(result.code),
                         "[FAIL] only 1 healthy (< MIN_HEALTHY=2); the canonical record is the floor "
                         "fallback of the setting off (the instances that attest now, in the balancer's "
                         "place), not a last-good record")
        self.assertEqual(result.writes[CANONICAL], [CENTRAL])
        self.assertEqual(result.writes[MIRROR], [CENTRAL])
        for label, record in (("canonical", CANONICAL), ("compatibility mirror", MIRROR)):
            self.assertIn(f"reconcile: floor: {label} {record} is the balancer's address alone and the "
                          f"setting is off: publishing the 1 instance(s) that attest in this pass "
                          f"['{CENTRAL}'] in its place, below the floor of 2 (the floor fallback, TTL 59)",
                          result.log)
            self.assertIn(f"reconcile: floor: APPLIED {label} {record}", result.log)
        # Written at the time to live that marks the floor fallback.
        written = [command for command in result.commands if command[4] in (CANONICAL, MIRROR)]
        self.assertEqual(len(written), 2)
        for command in written:
            self.assertEqual(command[command.index("--ttl") + 1], str(reconciler.FLOOR_FALLBACK_TTL))
        self.assertEqual(reconciler.FLOOR_FALLBACK_TTL, 59)
        # Whether its group lists it as staying was read, for its region alone, once.
        self.assertEqual(fake.leaving_asked, [("us-central1", "quill-enclave-mig-us")])
        self.assertFalse([record for record in result.a_reads if record.startswith("api-")], result.a_reads)
        self.assertNotIn(ADDRESS, result.log)
        # Nothing of it is handed to the Route 53 copy as published.
        self.assertIsNone(result.handover["addresses"])
        self.assertNotIn(("trustedrouter-com", CANONICAL), handed(result))
        # A dry run says so and writes nothing.
        result = run_pass("off", Balancer(), unhealthy=(EAST,), apply=False, initial_dns=self.published(ADDRESS))
        self.assertIn(f"reconcile: floor: DRY-RUN canonical {CANONICAL}", result.log)
        self.assertNotIn(CANONICAL, result.writes)
        self.assertIn("refusing to shrink DNS", str(result.code))

    def fallback(self, *addresses: str) -> dict:
        """What the floor fallback left in the canonical record and its mirror."""
        return {name: {"name": name, "type": "A", "ttl": reconciler.FLOOR_FALLBACK_TTL, "rrdatas": list(addresses)}
                for name in (CANONICAL, MIRROR)}

    def test_off_below_the_floor_the_fallback_follows_the_instance_that_attests(self) -> None:
        # Pass one put CENTRAL in the balancer's place. In the next pass
        # CENTRAL no longer attests and EAST does: the record is no longer
        # the balancer's address alone, but it is the fallback, and EAST
        # takes CENTRAL's place.
        first = run_pass("off", Balancer(), unhealthy=(EAST,), initial_dns=self.published(ADDRESS))
        self.assertEqual(first.writes[CANONICAL], [CENTRAL])
        second = run_pass("off", Balancer(), unhealthy=(CENTRAL,), initial_dns=self.fallback(CENTRAL))
        self.assertEqual(second.writes[CANONICAL], [EAST])
        self.assertEqual(second.writes[MIRROR], [EAST])
        for label, record in (("canonical", CANONICAL), ("compatibility mirror", MIRROR)):
            self.assertIn(f"reconcile: floor: {label} {record} is the floor fallback and the setting is off: "
                          f"publishing the 1 instance(s) that attest in this pass ['{EAST}'] in its place",
                          second.log)
        written = [command for command in second.commands if command[4] in (CANONICAL, MIRROR)]
        self.assertEqual({command[command.index("--ttl") + 1] for command in written}, {"59"})
        self.assertIn("the canonical record is the floor fallback", str(second.code))
        # The same instance still attesting: nothing is written, and it is
        # still the fallback.
        third = run_pass("off", Balancer(), unhealthy=(CENTRAL,), initial_dns=self.fallback(EAST))
        self.assertNotIn(CANONICAL, third.writes)
        self.assertIn(f"reconcile: floor: canonical {CANONICAL} is the floor fallback and holds the 1 "
                      "instance(s) that attest in this pass; left as it is", third.log)
        self.assertIn("the canonical record is the floor fallback", str(third.code))
        # None attesting: left, as an error, and not said to be callers'
        # way to the balancer.
        fourth = run_pass("off", Balancer(), unhealthy=(CENTRAL, EAST), initial_dns=self.fallback(EAST))
        self.assertNotIn(CANONICAL, fourth.writes)
        self.assertIn(f"ERROR: reconcile: floor: canonical {CANONICAL} is the floor fallback and the setting "
                      "is off, but nothing can take its place (no instance attests outside drained, pending "
                      "and excluded regions); left in place. See", fourth.log)
        self.assertIn("refusing to shrink DNS", str(fourth.code))
        # Its address unreadable, the fallback still follows the survivors:
        # it holds only instances a pass published.
        fake = Balancer()
        fake.address = balancer.Unreadable("the balancer's address could not be read")
        fifth = run_pass("off", fake, unhealthy=(CENTRAL,), initial_dns=self.fallback(CENTRAL))
        self.assertEqual(fifth.writes[CANONICAL], [EAST])
        # A last-good record of the same addresses at the ordinary time to
        # live is the floor's to keep, as it always was.
        sixth = run_pass("off", Balancer(), unhealthy=(CENTRAL,), initial_dns=self.published(CENTRAL))
        self.assertNotIn(CANONICAL, sixth.writes)
        # With the setting on, a fallback below the floor is left as it is.
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                result = run_pass(mode, Balancer(), unhealthy=(CENTRAL,), initial_dns=self.fallback(CENTRAL))
                self.assertNotIn(CANONICAL, result.writes)

    def test_off_below_the_floor_a_failed_start_read_is_not_waited_out_again(self) -> None:
        # Through the real reader (gcloud_json), on a clock of its own: every
        # gcloud command hangs to its time limit. The run's start read (one
        # attempt, within REDACTION_READ_SECONDS) fails, and the floor, which
        # only has a floor fallback to follow, reads the address no second
        # time: the way back is not kept waiting on the retries (before:
        # another 3 attempts of 15 s and their pauses, 58 s in all). The
        # fallback still follows the instance that attests.
        clock = [0.0]
        commands: list[list[str]] = []

        def hangs(command: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            commands.append(command)
            clock[0] += timeout
            raise subprocess.TimeoutExpired(command, timeout)

        def pause(seconds: float) -> None:
            clock[0] += seconds

        rows = self.fallback(CENTRAL)
        with base.balancer_address_unread(), \
                mock.patch.object(balancer, "address", REAL_ADDRESS), \
                mock.patch.object(balancer, "_run", side_effect=hangs), \
                mock.patch.object(balancer, "_sleep", side_effect=pause), \
                mock.patch.object(balancer, "_monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(reconciler, "current_dns_record",
                                  side_effect=lambda zone, record, kind: rows.get(record)), \
                mock.patch.object(reconciler, "set_dns_ips") as write, \
                contextlib.redirect_stderr(io.StringIO()) as log:
            reconciler.read_balancer_address()
            self.assertTrue(reconciler.canonical_below_the_floor(
                "off", None, apply=True, survivors=lambda: ([EAST], None)))
        self.assertLessEqual(clock[0], reconciler.REDACTION_READ_SECONDS)
        self.assertEqual(len(commands), 1)
        self.assertEqual(sorted(call.args[1:] for call in write.call_args_list),
                         sorted([(CANONICAL, [EAST]), (MIRROR, [EAST])]))
        self.assertEqual({call.kwargs["ttl"] for call in write.call_args_list}, {reconciler.FLOOR_FALLBACK_TTL})
        self.assertIn("the last-good records were not checked for the balancer's address, so one that holds it "
                      "keeps it: it could not be read at the start of this run", log.getvalue())
        # A whole pass the same way: the start's one attempt, and no other.
        fake = Balancer()
        fake.address = balancer.Unreadable("gcloud compute addresses describe failed after 1 attempts")
        result = run_pass("off", fake, unhealthy=(CENTRAL,), initial_dns=self.fallback(CENTRAL))
        self.assertEqual(result.writes[CANONICAL], [EAST])
        self.assertEqual(fake.calls.count(("address",)), 1)
        self.assertEqual([sorted(bounds) for bounds in fake.address_bounds], [["attempts", "deadline"]])

    def test_above_the_floor_the_fallback_is_an_ordinary_record_again(self) -> None:
        # The floor is back with the same two instances the fallback holds:
        # it is written again at the ordinary time to live, so that a later
        # pass below the floor keeps it as a last-good record.
        result = base.run_reconcile(pending=frozenset(), initial_dns=self.fallback(CENTRAL, EAST))
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST]))
        self.assertEqual(result.writes[MIRROR], sorted([CENTRAL, EAST]))
        written = [command for command in result.commands if command[4] in (CANONICAL, MIRROR)]
        self.assertEqual({command[command.index("--ttl") + 1] for command in written}, {"60"})
        self.assertIn("(the floor fallback, at TTL 60 again)", result.log)
        # An ordinary record of the same instances is left as it is.
        result = base.run_reconcile(pending=frozenset(), initial_dns=self.published(CENTRAL, EAST))
        self.assertNotIn(CANONICAL, result.writes)

    def test_only_to_off_below_the_floor_with_no_instance_to_publish_keeps_it_and_fails_loudly(self) -> None:
        leaving = Balancer()
        leaving.leaving = {"central"}
        unreadable = Balancer()
        unreadable.leaving = balancer.Unreadable("gcloud compute instance-groups managed failed after 3 attempts")
        # It attested, and its group no longer lists it: it may already be
        # gone (deleted between its attestation and the group's listing).
        gone = Balancer()
        gone.unlisted = {"central"}
        restarting = Balancer()
        restarting.actions = {"central": "RESTARTING"}
        unconfirmed = "no instance that attests is confirmed as staying in its group"
        cases = {
            "none attests": (Balancer(), {"unhealthy": (CENTRAL, EAST)},
                             "no instance attests outside drained, pending and excluded regions"),
            "the one that attests is being removed": (leaving, {"unhealthy": (EAST,)}, unconfirmed),
            "the one that attests is drained": (
                Balancer(), {"unhealthy": (EAST,), "drains": {"us-central1": "operator"}},
                "no instance attests outside drained, pending and excluded regions"),
            "whether it is being removed cannot be read": (unreadable, {"unhealthy": (EAST,)}, unconfirmed),
            "its group no longer lists it": (gone, {"unhealthy": (EAST,)}, unconfirmed),
            "its group is restarting it": (restarting, {"unhealthy": (EAST,)}, unconfirmed),
        }
        # The per-region records still name both instances and an address no
        # instance has any more: none of them stands in.
        stale = "203.0.113.9"
        for name, (fake, kwargs, why) in cases.items():
            with self.subTest(name):
                result = run_pass("off", fake, **kwargs,
                                  initial_dns={**self.published(ADDRESS), **self.regional(CENTRAL, EAST, stale)})
                self.assertIn("refusing to shrink DNS", str(result.code))
                self.assertFalse([record for record in result.a_reads if record.startswith("api-")], result.a_reads)
                self.assertNotIn(CANONICAL, result.writes)
                self.assertNotIn(MIRROR, result.writes)
                for label, record in (("canonical", CANONICAL), ("compatibility mirror", MIRROR)):
                    self.assertIn(f"ERROR: reconcile: floor: {label} {record} is the balancer's address alone "
                                  f"and the setting is off, but nothing can take its place ({why}); left in "
                                  "place, so callers still reach the balancer", result.log)
                self.assertNotIn(ADDRESS, result.log)

    def test_mixed_to_off_below_the_floor_takes_the_balancer_out_of_a_mixed_record(self) -> None:
        # What `mixed` left: the balancer beside instances. `off` takes it out
        # and keeps the last-good instance addresses, as the floor keeps them.
        result = run_pass("off", Balancer(), unhealthy=(EAST,),
                          initial_dns=self.published(CENTRAL, EAST, ADDRESS))
        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST]))
        self.assertEqual(result.writes[MIRROR], sorted([CENTRAL, EAST]))
        self.assertIn(f"reconcile: floor: withdrawing the balancer's address from canonical {CANONICAL}; the "
                      f"last-good instance addresses {sorted([CENTRAL, EAST])} stay", result.log)
        self.assertNotIn(ADDRESS, result.log)
        # A record without it, of one address or several: the address is
        # read and nothing changes.
        for initial in (self.published(CENTRAL, EAST), self.published(CENTRAL)):
            with self.subTest(initial=initial[CANONICAL]["rrdatas"]):
                fake = Balancer()
                result = run_pass("off", fake, unhealthy=(EAST,), initial_dns=initial)
                self.assertIn("refusing to shrink DNS", str(result.code))
                self.assertEqual(result.writes, {})
                self.assertNotIn("floor:", result.log)
                self.assertEqual(fake.calls, [("address",)])

    def test_below_the_floor_a_record_that_cannot_be_understood_is_an_error_and_the_rest_goes_on(self) -> None:
        # Read and understood inside the same guard: one record whose values
        # cannot be understood is reported, and the other is still handled.
        broken = {"name": CANONICAL, "type": "A", "ttl": 60, "rrdatas": "not a list"}
        result = run_pass("off", Balancer(), unhealthy=(EAST,),
                          initial_dns={**self.published(ADDRESS), CANONICAL: broken})
        self.assertIn("[FAIL] only 1 healthy", str(result.code))
        self.assertIn(f"ERROR: reconcile: floor: canonical {CANONICAL} could not be read: the A record "
                      f"{CANONICAL} could not be read: it has no list of values", result.log)
        self.assertNotIn(CANONICAL, result.writes)
        self.assertEqual(result.writes[MIRROR], [CENTRAL])

    def test_below_the_floor_an_answer_that_says_nothing_is_an_error_for_its_record(self) -> None:
        # Through the real reader (gcloud_json, then each record's listing):
        # an empty answer, or one that is not a list of record sets, is a
        # record that cannot be read, reported as an error, and the other
        # record is still handled. Read as absent it was skipped in silence,
        # and an answer that was not a list stopped the floor's handling.
        for stdout in ("", "{}", "null", '{"error": 1}', "[1]"):
            with self.subTest(stdout=stdout):
                answer = subprocess.CompletedProcess([], 0, stdout=stdout, stderr="")
                with Balancer().installed(), \
                        mock.patch.object(reconciler.subprocess, "run", return_value=answer) as run, \
                        mock.patch.object(reconciler.time, "sleep"), \
                        contextlib.redirect_stderr(io.StringIO()) as log:
                    replaced = reconciler.canonical_below_the_floor(
                        "off", None, apply=True, survivors=lambda: ([CENTRAL], None))
                self.assertFalse(replaced)
                records = [("canonical", reconciler.RECORD)]
                records += [("compatibility mirror", record) for _zone, record in reconciler.CANONICAL_MIRRORS]
                self.assertEqual(len(records), 2)
                for label, record in records:
                    self.assertIn(f"ERROR: reconcile: floor: {label} {record} could not be read", log.getvalue())
                self.assertTrue(all(call.args[0][1:4] == ["dns", "record-sets", "list"]
                                    for call in run.call_args_list), run.call_args_list)
        # [] is an absent record: nothing to handle, and nothing to report.
        with Balancer().installed(), \
                mock.patch.object(reconciler.subprocess, "run",
                                  return_value=subprocess.CompletedProcess([], 0, stdout="[]", stderr="")), \
                contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertFalse(reconciler.canonical_below_the_floor(
                "off", None, apply=True, survivors=lambda: ([CENTRAL], None)))
        self.assertNotIn("ERROR", log.getvalue())

    def test_off_below_the_floor_a_drain_set_during_the_withdrawal_stops_it(self) -> None:
        # The withdrawal's write re-reads the drains first, as every write of
        # a pass does: one set meanwhile stops it.
        result = run_pass("off", Balancer(), unhealthy=(EAST,), lease=True, initial_dns=self.published(ADDRESS),
                          drain_during_dns_read=(CANONICAL, {"us-central1": "rollout:9"}, 2))
        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {})
        self.assertIn("A drain was set or cleared after this pass read the drain set", result.log)

    def test_below_the_floor_a_write_that_fails_still_fails_the_pass(self) -> None:
        # Every DNS change command fails.
        result = run_pass("mixed", Balancer(), unhealthy=(EAST,), fail_command=(),
                          initial_dns=self.published(CENTRAL, EAST, ADDRESS))
        self.assertIn("refusing to shrink DNS", str(result.code))
        # An error, as every other failure below the floor is.
        self.assertIn("ERROR: reconcile: floor: could not withdraw the balancer's address from canonical",
                      result.log)
        self.assertIn("ERROR: reconcile: floor: could not withdraw the balancer's address from compatibility "
                      "mirror", result.log)
        self.assertNotIn("reconcile: floor: APPLIED", result.log)
        # An address that cannot be read cannot be found in a record either.
        fake = Balancer()
        fake.address = balancer.Unreadable("the balancer's address could not be read")
        result = run_pass("mixed", fake, unhealthy=(EAST,),
                          initial_dns=self.published(CENTRAL, EAST, ADDRESS))
        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertIn("reconcile: floor: the last-good records were not checked", result.log)
        self.assertNotIn(CANONICAL, result.writes)

    def test_below_the_floor_a_dry_run_and_a_changed_setting_write_nothing(self) -> None:
        result = run_pass("mixed", Balancer(), unhealthy=(EAST,), apply=False,
                          initial_dns=self.published(CENTRAL, EAST, ADDRESS))
        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertIn(f"reconcile: floor: DRY-RUN canonical {CANONICAL}", result.log)
        self.assertNotIn(CANONICAL, result.writes)
        # An operator's `off` while the pass was busy: nothing is written from
        # the old setting, this write included. The next pass is an `off` pass.
        result = run_pass("mixed", Balancer(), later_mode="off", lease=True, unhealthy=(EAST,),
                          initial_dns=self.published(CENTRAL, EAST, ADDRESS))
        self.assertEqual(result.code, 1)
        self.assertNotIn(CANONICAL, result.writes)
        self.assertIn("the balancer setting changed during this pass: mixed -> off", result.log)

    def test_a_setting_that_changes_during_the_pass_stops_every_write(self) -> None:
        for later in ("off", "only"):
            result = run_pass("mixed", Balancer(), later_mode=later, lease=True)
            self.assertEqual(result.code, 1)
            self.assertEqual(result.writes, {})
            self.assertIn(f"the balancer setting changed during this pass: mixed -> {later}", result.log)
            self.assertIn("Nothing more is written from the old setting", result.log)
            self.assertEqual(result.finished, [("execution-one", False)])


class MembershipHandoverTests(unittest.TestCase):
    """What a pass hands the Route 53 copy that runs after it in the same job
    (balancer.write_membership): the drains it published under, what it
    published in each record it reconciled, and with the setting on, once
    the canonical record is published above the floor, the instances that
    attested in this pass and that their own group lists as staying, less
    excluded and drained regions. Below the floor and after a failure too,
    without what it did not publish; nothing after its drains changed under
    it. A file left by an earlier pass is removed first."""

    STALE = json.dumps({"version": balancer.MEMBERSHIP_VERSION, "written_at": 0, "mode": "only", "drained": [],
                        "published": [], "addresses": ["198.51.100.7"]})

    def assert_handed_over(self, result, addresses: list[str] | None, drained: list[str], *, mode: str) -> None:
        self.assertEqual(result.handover["version"], 3)
        # The setting it ran under: after `off`, the copy goes on when the
        # balancer's address cannot be read (sync-route53-api-aliases.py).
        self.assertEqual(result.handover["mode"], mode)
        self.assertEqual((result.handover["addresses"], result.handover["drained"]), (addresses, drained))
        self.assertLess(abs(result.handover["written_at"] - time.time()), 60)

    def test_a_pass_with_the_setting_on_hands_over_what_attested(self) -> None:
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                result = run_pass(mode, Balancer(), handed_over=self.STALE)
                self.assertEqual(result.code, 0, result.log)
                self.assert_handed_over(result, sorted([CENTRAL, EAST]), [], mode=mode)
                # And what it published, the balancer's address in the
                # canonical record and its mirror included: the copy leaves
                # it out itself.
                canonical = {"mixed": sorted([CENTRAL, EAST, ADDRESS]), "only": [ADDRESS]}[mode]
                self.assertEqual(handed(result)[("trustedrouter-com", CANONICAL)], canonical)
                self.assertEqual(handed(result)[("quillrouter-com", MIRROR)], canonical)
                # The per-region names are no source of the copy, and are not vouched for.
                self.assertNotIn(("quillrouter-com", "api-us-central1.quillrouter.com."), handed(result))
                self.assertNotIn(ADDRESS, json.dumps(result.handover["addresses"]))

    def test_every_setting_hands_over_what_it_published_under_its_drains(self) -> None:
        # `off` too: the copy copies from a source only what the pass
        # published in it, under the drains it published under.
        fake = four_regions()
        with untouched():
            result = run_pass("off", fake, serving=FOUR_REGIONS, drains={"us-east4": "rollout:7"},
                              real_confidential=True, handed_over=self.STALE)
        self.assertEqual(result.code, 0, result.log)
        self.assert_handed_over(result, None, ["us-east4"], mode="off")
        self.assertEqual(handed(result)[("trustedrouter-com", CANONICAL)], sorted([CENTRAL, WEST]))
        self.assertEqual(handed(result)[("quillrouter-com", MIRROR)], sorted([CENTRAL, WEST]))
        # The policy names, each as its own probe left it (the Trusted names
        # go through the same function): one with no qualified instance is
        # published as empty (fail closed), and a copy of it deletes its
        # backup names.
        self.assertEqual(handed(result)[("trustedrouter-com", "api.confidential.trustedrouter.com.")],
                         sorted([CENTRAL, WEST]))
        result = base.run_reconcile(pending=frozenset(), real_confidential=True, refuses_policy=(CENTRAL, EAST))
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(handed(result)[("trustedrouter-com", "api.confidential.trustedrouter.com.")], [])
        self.assertEqual(handed(result)[("quillrouter-com", "api.confidential.quillrouter.com.")], [])
        # And one whose record is deleted for it.
        record = "api.confidential.trustedrouter.com."
        result = base.run_reconcile(pending=frozenset(), real_confidential=True, refuses_policy=(CENTRAL, EAST),
                                    initial_dns={record: {"name": record, "type": "A", "ttl": 60,
                                                          "rrdatas": [CENTRAL]}})
        self.assertEqual(result.code, 0, result.log)
        self.assertIn("has no qualified instances; removing A record", result.log)
        self.assertEqual(handed(result)[("trustedrouter-com", record)], [])
        # A dry run publishes nothing, and hands nothing over.
        result = base.run_reconcile(pending=frozenset(), apply=False)
        self.assertIsNone(result.handover)

    def test_below_the_floor_and_after_a_failure_only_what_was_published(self) -> None:
        result = run_pass("only", Balancer(), unhealthy=(EAST,), real_confidential=True, handed_over=self.STALE)
        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assert_handed_over(result, None, [], mode="only")
        self.assertNotIn(("trustedrouter-com", CANONICAL), handed(result))
        self.assertEqual(handed(result)[("trustedrouter-com", "api.confidential.trustedrouter.com.")], [CENTRAL])
        # Under `off` the floor fallback written in the balancer's place is
        # not handed over either: it is fewer than the floor, and no copy
        # takes it.
        alone = {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": [ADDRESS]} for name in (CANONICAL, MIRROR)}
        result = run_pass("off", Balancer(), unhealthy=(EAST,), real_confidential=True, initial_dns=alone)
        self.assertEqual((result.writes[CANONICAL], result.writes[MIRROR]), ([CENTRAL], [CENTRAL]))
        self.assertIn("the canonical record is the floor fallback", str(result.code))
        self.assert_handed_over(result, None, [], mode="off")
        self.assertFalse({record for _zone, record in handed(result)} & {CANONICAL, MIRROR}, handed(result))
        self.assertIn(("trustedrouter-com", "api.confidential.trustedrouter.com."), handed(result))
        # A failure in the canonical write: the policy names it published
        # before are still handed over, the canonical record is not.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "handover.json"
            path.write_text(self.STALE, encoding="utf-8")
            with mock.patch.object(balancer, "membership_file", return_value=path), \
                    mock.patch.object(reconciler, "reconcile_canonical_record",
                                      side_effect=RuntimeError("DNS down")), \
                    self.assertRaisesRegex(RuntimeError, "DNS down"):
                run_pass("only", Balancer(), real_confidential=True)
            result = types.SimpleNamespace(handover=json.loads(path.read_text(encoding="utf-8")))
        self.assert_handed_over(result, None, [], mode="only")
        self.assertNotIn(("trustedrouter-com", CANONICAL), handed(result))
        self.assertIn(("trustedrouter-com", "api.confidential.trustedrouter.com."), handed(result))

    def test_leaving_drained_and_excluded_instances_are_not_handed_over(self) -> None:
        fake = four_regions()
        fake.leaving = {"east"}
        result = run_pass("only", fake, serving=FOUR_REGIONS)
        self.assertEqual(result.code, 0, result.log)
        self.assert_handed_over(result, sorted([CENTRAL, WEST]), [], mode="only")
        fake = four_regions()
        fake.capacities["us-east4"] = 0.0
        result = run_pass("only", fake, serving=FOUR_REGIONS, drains={"us-east4": "rollout:7"})
        self.assertEqual(result.code, 0, result.log)
        self.assert_handed_over(result, sorted([CENTRAL, WEST]), ["us-east4"], mode="only")
        fake = four_regions()
        fake.capacities["us-east4"] = 0.0
        result = run_pass("only", fake, serving=FOUR_REGIONS, env_excluded=frozenset({"us-east4"}))
        self.assertEqual(result.code, 0, result.log)
        self.assert_handed_over(result, sorted([CENTRAL, WEST]), [], mode="only")

    def test_each_instance_handed_over_is_one_its_group_lists_as_staying(self) -> None:
        # Attested, and then gone from its group before the group was read;
        # being restarted; in a group that could not be read; in a region
        # with no group of the inventory. Each is left out, said, and the
        # rest still handed over.
        groups = {region: group for region, group in reconciler.gcp_enclave_groups().items() if region != "us-west1"}
        cases = {
            "gone from its group": (lambda fake: fake.unlisted.add("east"), "east (its group does not list it)"),
            "being restarted": (lambda fake: fake.actions.update(east="RESTARTING"),
                                "east (its group is RESTARTING it)"),
            "being recreated": (lambda fake: fake.actions.update(east="RECREATING"),
                                "east (its group is RECREATING it)"),
            "its group unreadable": (lambda fake: fake.unreadable.add("us-east4"),
                                     "east (its region's group was not read)"),
        }
        for name, (change, why) in cases.items():
            with self.subTest(name):
                fake = four_regions()
                change(fake)
                result = run_pass("only", fake, serving=FOUR_REGIONS, handed_over=self.STALE)
                self.assertEqual(result.code, 0, result.log)
                self.assert_handed_over(result, sorted([CENTRAL, WEST]), [], mode="only")
                self.assertIn("WARNING: reconcile: left out of the attested membership handed to the Route 53 "
                              f"copy, as not confirmed staying in their group: {[why]!r}", result.log)
        with self.subTest("a region with no group"), \
                mock.patch.object(reconciler, "gcp_enclave_groups", return_value=groups):
            fake = four_regions()
            result = run_pass("only", fake, serving=FOUR_REGIONS, handed_over=self.STALE)
            self.assert_handed_over(result, sorted([CENTRAL, EAST]), [], mode="only")
            self.assertIn("west (its region's group was not read)", result.log)
        # A new instance being checked, or one whose configuration changes in
        # place, stays.
        fake = four_regions()
        fake.actions = {"east": "VERIFYING", "west": "REFRESHING"}
        result = run_pass("only", fake, serving=FOUR_REGIONS)
        self.assert_handed_over(result, sorted([CENTRAL, EAST, WEST]), [], mode="only")

    def test_fewer_than_the_floor_confirmed_hands_no_membership_over(self) -> None:
        fake = four_regions()
        fake.leaving = balancer.Unreadable("gcloud compute instance-groups managed failed after 3 attempts")
        result = run_pass("only", fake, serving=FOUR_REGIONS, handed_over=self.STALE)
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes[CANONICAL], [ADDRESS])
        self.assert_handed_over(result, None, [], mode="only")
        self.assertIn("WARNING: reconcile: no attested membership is handed to the Route 53 copy: 0 "
                      "instance(s) confirmed staying (< MIN_HEALTHY=2)", result.log)
        # What it published is still handed over.
        self.assertEqual(handed(result)[("trustedrouter-com", CANONICAL)], [ADDRESS])

    def test_one_confirmed_is_too_few_to_hand_over(self) -> None:
        # Three attest; the groups of two of them cannot be read.
        fake = four_regions()
        fake.unreadable.update({"us-east4", "us-west1"})
        result = run_pass("only", fake, serving=FOUR_REGIONS, handed_over=self.STALE)
        self.assertEqual(result.code, 0, result.log)
        self.assert_handed_over(result, None, [], mode="only")
        self.assertIn("no attested membership is handed to the Route 53 copy: 1 instance(s) confirmed "
                      "staying (< MIN_HEALTHY=2)", result.log)

    def test_a_record_already_correct_is_handed_over_as_published(self) -> None:
        # The second pass finds every record as the first left it, and
        # writes nothing: what it found is what it publishes.
        first = base.run_reconcile(pending=frozenset(), real_confidential=True)
        left = {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": ips} for name, ips in first.writes.items()}
        again = base.run_reconcile(pending=frozenset(), real_confidential=True, initial_dns=left)
        self.assertEqual(again.code, 0, again.log)
        self.assertNotIn(CANONICAL, again.writes)
        self.assertEqual(handed(again), handed(first))
        self.assertEqual(handed(again)[("trustedrouter-com", CANONICAL)], sorted([CENTRAL, EAST]))

    def test_a_pass_that_fails_before_it_publishes_anything_hands_nothing_over(self) -> None:
        # The file an earlier pass left is removed before anything is read:
        # a copy after this pass finds nothing, and copies nothing.
        with mock.patch.object(reconciler, "discover_instances", return_value=[]):
            result = run_pass("only", Balancer(), handed_over=self.STALE)
        self.assertIn("no running enclave instances discovered", str(result.code))
        self.assertIsNone(result.handover)

    def test_nothing_is_handed_over_after_the_drains_or_the_setting_changed(self) -> None:
        cases = {
            "a setting changed during the pass": lambda: run_pass(
                "mixed", Balancer(), later_mode="off", lease=True, handed_over=self.STALE),
            "a drain set before the canonical write": lambda: run_pass(
                "only", Balancer(), lease=True, handed_over=self.STALE,
                drain_during_dns_read=(CANONICAL, {"us-east4": "rollout:9"}, 2)),
            "a drain set under the setting off": lambda: base.run_reconcile(
                pending=frozenset(), lease=True, handed_over=self.STALE,
                drain_during_dns_read=(CANONICAL, {"us-east4": "rollout:9"}, 2)),
        }
        for name, case in cases.items():
            with self.subTest(name):
                result = case()
                self.assertEqual(result.code, 1, result.log)
                self.assertIsNone(result.handover, result.log)

    def test_a_dry_run_leaves_the_file_as_it_is(self) -> None:
        # A dry run changes nothing: it neither writes a membership nor
        # removes one.
        result = run_pass("only", Balancer(), apply=False, handed_over=self.STALE)
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.handover, json.loads(self.STALE))

    def test_a_file_that_cannot_be_removed_is_an_error_and_the_pass_goes_on(self) -> None:
        # A directory where the file should be, as a pass run by hand with a
        # name of its own might leave: it can be neither removed nor
        # replaced, both are errors, and DNS is still reconciled. A copy then
        # refuses it (not a plain file) as a failure, and never reads it as
        # a handover.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "membership.json"
            path.mkdir()
            (path / "inside").write_text("x", encoding="utf-8")
            with mock.patch.object(base, "SCRIPT", base.SCRIPT), \
                    mock.patch.dict(os.environ, {}), \
                    mock.patch.object(balancer, "membership_file", return_value=path):
                result = run_pass("only", Balancer())
            self.assertEqual(result.code, 0, result.log)
            self.assertEqual(result.writes[CANONICAL], [ADDRESS])
            self.assertRegex(result.log, r"ERROR: reconcile: the file an earlier pass handed over could not be "
                                         r"removed \((IsADirectoryError|PermissionError)\)")
            self.assertRegex(result.log, r"ERROR: reconcile: nothing was handed to the Route 53 copy "
                                         r"\((IsADirectoryError|PermissionError|OSError)\)")
            self.assertTrue(path.is_dir())
            with mock.patch.object(balancer, "membership_file", return_value=path), \
                    self.assertRaisesRegex(ValueError, "not a plain file") as refused:
                balancer.read_membership()
            self.assertNotIsInstance(refused.exception, balancer.MembershipAbsent)

    def test_a_membership_that_cannot_be_written_is_an_error_and_the_pass_goes_on(self) -> None:
        with mock.patch.object(balancer, "write_membership", side_effect=PermissionError(13, "denied")):
            result = run_pass("only", Balancer())
        self.assertEqual(result.code, 0, result.log)
        self.assertIn("ERROR: reconcile: nothing was handed to the Route 53 copy (PermissionError); every "
                      "backup name keeps what it has", result.log)
        # The pass still published what it publishes after the canonical record.
        self.assertIn("api-us-central1.quillrouter.com.", result.writes)


class DeadlineTests(unittest.TestCase):
    """Where a pass's deadlines (the scheduled job's, and the membership
    phase's, which every pass has) meet the balancer: below the floor, NYTE's
    check through it, what is handed to the Route 53 copy, the exit statuses
    and what is printed. What a deadline cuts short is not known, and is
    taken for nothing: not for a record or a group that could not be read, a
    check that failed, a removal, or a record published."""

    START = 1000.0
    CONFIDENTIAL = (("trustedrouter-com", "api.confidential.trustedrouter.com."),
                    ("quillrouter-com", "api.confidential.quillrouter.com."))
    FLOOR_CUT = ("[FAIL] only 1 healthy (< MIN_HEALTHY=2); the floor phase reached its deadline "
                 "(the ERROR line above)")

    def setUp(self) -> None:
        self.clock = [self.START]
        # A thread that reads a group keeps its own time (groups_take).
        self.own = threading.local()
        patch = mock.patch.object(balancer, "_monotonic",
                                  side_effect=lambda: getattr(self.own, "now", self.clock[0]))
        patch.start()
        self.addCleanup(patch.stop)

    def reach(self, seconds: float) -> None:
        """The clock, `seconds` into the run, unless it is later already."""
        self.clock[0] = max(self.clock[0], self.START + seconds)

    def late(self, name: str, seconds: float, when=lambda *args: True, *, after: bool = False):
        """reconciler.<name>, each call of which that `when` picks begins (or,
        `after`, ends) at least `seconds` into the run."""
        real = getattr(reconciler, name)

        def call(*args: object, **kwargs: object) -> object:
            if when(*args) and not after:
                self.reach(seconds)
            outcome = real(*args, **kwargs)
            if when(*args) and after:
                self.reach(seconds)
            return outcome

        return mock.patch.object(reconciler, name, side_effect=call)

    @staticmethod
    def published(*addresses: str, ttl: int = 60) -> dict:
        return {name: {"name": name, "type": "A", "ttl": ttl, "rrdatas": list(addresses)}
                for name in (CANONICAL, MIRROR)}

    # What a region's group takes to answer, an attempt at a time. A hung
    # attempt is cut at its timeout (15 s); the backoffs are 1 s and 2 s.
    HUNG = float("inf")
    NEVER = (HUNG, HUNG, HUNG)  # 48 s

    @contextlib.contextmanager
    def groups_take(self, seconds: dict[str, tuple[float, ...]], fake: Balancer | None = None):
        """The groups (a pass's, through `fake`) read by the real reader
        (group_members, gcloud_json): each region's attempts take
        `seconds[region]`, in order, on the clock, and then no time, and the
        group then lists its instance as staying. Yields the region of each
        attempt, in the order made.

        Reads on threads of their own must all be running at once. Each then
        takes its own time from when they began, and read_groups as long as
        the longest. Reads on the thread that asked for them are made one
        after the other, and take as long as all of them.
        """
        left = {region: list(attempts) for region, attempts in seconds.items()}
        names = {"us-central1": "central", "us-east4": "east", "us-west1": "west"}
        together = threading.Barrier(len(seconds))
        ends: list[float] = []
        made: list[str] = []
        real = reconciler.read_groups

        def spend(wait: float) -> None:
            if hasattr(self.own, "now"):
                self.own.now += wait
            else:
                self.clock[0] += wait

        def run(command: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            self.assertEqual(command[1:5], ["compute", "instance-groups", "managed", "list-instances"])
            region = command[command.index("--region") + 1]
            made.append(region)
            takes = left[region].pop(0) if left[region] else 0.0
            spend(min(takes, timeout))
            if takes > timeout:
                raise subprocess.TimeoutExpired(command, timeout)
            return subprocess.CompletedProcess(command, 0, json.dumps(
                [{"instance": f"zones/z/instances/{names.get(region, region)}", "currentAction": "NONE"}]), "")

        def members(region: str, group: str, **kwargs: float | None) -> dict[str, str]:
            if threading.current_thread() is threading.main_thread():
                return REAL_GROUP_MEMBERS(region, group, **kwargs)
            together.wait(timeout=5)
            self.own.now = self.clock[0]
            try:
                return REAL_GROUP_MEMBERS(region, group, **kwargs)
            finally:
                ends.append(self.own.now)
                del self.own.now

        def read_groups(instances: object, **kwargs: bool) -> object:
            nonlocal together
            instances = list(instances)  # type: ignore[call-overload]
            together = threading.Barrier(len({inst["region"] for inst in instances}))
            try:
                return real(instances, **kwargs)
            finally:
                self.clock[0] = max([self.clock[0], *ends])
                ends.clear()

        with mock.patch.object(balancer, "_run", side_effect=run), \
                mock.patch.object(balancer, "_sleep", side_effect=spend), \
                mock.patch.object(reconciler, "read_groups", side_effect=read_groups), \
                mock.patch.object(balancer, "group_members", side_effect=members):
            if fake is not None:
                fake._group_members = members  # type: ignore[method-assign]
            yield made

    # Below the floor. --------------------------------------------------------

    def test_below_the_floor_the_job_has_until_the_canonical_names_deadline_and_no_other_pass_has_one(self) -> None:
        real = reconciler.canonical_below_the_floor
        for job, derived, deadline, groups in (
            # The groups' reads have what is left of the phase, and in any
            # other pass the time they take.
            (True, 30.0, 155.0, 155.0), (True, 130.0, 155.0, 155.0),
            (False, 30.0, None, None), (False, 400.0, None, None),
        ):
            seen: list[tuple[object, str]] = []

            def below(*args: object, **kwargs: object) -> bool:
                seen.append((reconciler._CALL.deadline, reconciler._CALL.phase))
                return real(*args, **kwargs)

            with self.subTest(job=job, derived=derived), self.late("reconcile_nyte", derived), \
                    mock.patch.object(reconciler, "canonical_below_the_floor", side_effect=below):
                self.clock[0] = self.START
                fake = Balancer()
                result = run_pass("off", fake, minimum=3, job=job, initial_dns=self.published(ADDRESS))
                self.assertEqual(seen, [(None if deadline is None else self.START + deadline, "the floor phase")])
                self.assertIsNone(reconciler._CALL.deadline)
                self.assertEqual(fake.group_deadlines, [None if groups is None else self.START + groups] * 2)
                # In time, it does what it does in any pass.
                self.assertEqual((result.writes[CANONICAL], result.writes[MIRROR]), ([CENTRAL, EAST],) * 2)
                self.assertIn("the canonical record is the floor fallback of the setting off", str(result.code))
                self.assertNotIn("deadline", result.log)

    def test_below_the_floor_what_the_deadline_cuts_short_says_nothing(self) -> None:
        # The record is the balancer's address alone and the setting is off:
        # its read, the read of the group of the instance that would take its
        # place, or the write of that instance is cut short. None is a read
        # or a write that failed, and no instance is taken for one that is
        # not confirmed as staying.
        def group(_groups: object) -> balancer.DeadlineReached:
            self.reach(154.5)
            return balancer.DeadlineReached("gcloud compute instance-groups managed reached its deadline")

        of_the_canonical = lambda _zone, record, *_rest: record == CANONICAL  # noqa: E731
        cases = {
            "the record's read": (lambda: self.late("current_dns_record", 155.0, of_the_canonical), None),
            "the group's read": (contextlib.nullcontext, group),
            "the write": (lambda: self.late("set_dns_ips", 155.0, of_the_canonical), None),
        }
        for name, (patched, leaving) in cases.items():
            fake = Balancer()
            fake.leaving = leaving or set()
            # The derived names leave the floor phase 35 s.
            with self.subTest(name), self.late("reconcile_nyte", 120.0), patched():
                self.clock[0] = self.START
                result = run_pass("off", fake, unhealthy=(EAST,), lease=True, job=True, real_confidential=True,
                                  initial_dns=self.published(ADDRESS))
                self.assertEqual(result.code, self.FLOOR_CUT)
                self.assertRegex(result.log, r"(?m)^reconcile: ERROR: the floor phase reached its deadline.*; the "
                                             r"canonical and mirror records it had not finished with are as they "
                                             r"were, unless a write it cut short landed$")
                for taken_for in ("could not be read", "nothing can take its place", "not confirmed as staying",
                                  "could not publish", "APPLIED canonical", "last-good"):
                    self.assertNotIn(taken_for, result.log)
                self.assertFalse({CANONICAL, MIRROR} & set(result.writes), result.writes)
                # The lease is released as failed, in time.
                self.assertEqual(result.finished, [("execution-one", False)])
                self.assertLess(self.clock[0], self.START + 165.0)
                # What was published before is handed over, and nothing else.
                self.assertIsNone(result.handover["addresses"])
                self.assertFalse({record for _zone, record in handed(result)} & {CANONICAL, MIRROR})
                self.assertEqual(handed(result)[self.CONFIDENTIAL[0]], [CENTRAL])
                self.assertNotIn(ADDRESS, result.log)

    def test_below_the_floor_a_group_read_cut_short_takes_no_instance_out_of_the_fallback(self) -> None:
        # Three instances are the floor here, and two attest. The fallback
        # holds both; the second one's group does not answer, and there is
        # still time for a write.
        def east(answer: object):
            def leaving(groups: dict[str, str]) -> object:
                if "us-east4" in groups:
                    self.reach(154.5)
                    return answer
                return set()
            return leaving

        fallback = self.published(CENTRAL, EAST, ttl=reconciler.FLOOR_FALLBACK_TTL)
        for answer, written, said in (
            (balancer.DeadlineReached("gcloud compute instance-groups managed reached its deadline"), None,
             "the floor phase reached its deadline (the ERROR line above)"),
            # Positive control: a group that could not be read does take its
            # instance out, so the test sees a shorter list written.
            (balancer.Unreadable("gcloud compute instance-groups managed failed after 3 attempts"), [CENTRAL],
             "the canonical record is the floor fallback of the setting off"),
        ):
            fake = Balancer()
            fake.leaving = east(answer)
            with self.subTest(answer=answer), self.late("reconcile_nyte", 120.0):
                self.clock[0] = self.START
                result = run_pass("off", fake, minimum=3, job=True, initial_dns=fallback)
                self.assertEqual(result.writes.get(CANONICAL), written)
                self.assertEqual(result.writes.get(MIRROR), written)
                self.assertIn(said, str(result.code))

    def test_below_the_floor_the_groups_take_as_long_as_the_slowest_and_have_the_whole_phase(self) -> None:
        # Four instances are the floor here, and three attest, each in a
        # region of its own. Their groups' reads end when the slowest does,
        # and in the job when the floor phase does: no region whose group
        # would still have answered is left out of the fallback.
        central, east, west = "us-central1", "us-east4", "us-west1"
        slow = {central: (self.HUNG, self.HUNG, 2.0), east: (self.HUNG, 10.0), west: (1.0,)}  # 35, 26 and 1 s
        last = {central: (1.0,), east: (1.0,), west: (self.HUNG, self.HUNG, 2.0)}
        hung = {central: self.NEVER, east: self.NEVER, west: (13.0,)}  # 48, 48 and 13 s
        never = {central: self.NEVER, east: self.NEVER, west: self.NEVER}
        every, replaced = sorted([CENTRAL, EAST, WEST]), "the canonical record is the floor fallback of the setting off"
        kept, cut = "leaving last-good record in place", "the floor phase reached its deadline"
        address, fallback = self.published(ADDRESS), self.published(*every, ttl=reconciler.FLOOR_FALLBACK_TTL)
        for job, derived, groups, before, written, said, at in (
            # The balancer's address alone: every instance takes its place.
            (True, 30.0, slow, address, every, replaced, 65.0),
            (False, 30.0, slow, address, every, replaced, 65.0),
            (False, 400.0, slow, address, every, replaced, 435.0),
            # The fallback, which holds them already, is left as it is.
            (True, 30.0, slow, fallback, None, replaced, 65.0),
            (False, 30.0, slow, fallback, None, replaced, 65.0),
            # Two groups never answer: the third's instance alone. One after
            # the other, they would not have been done in the job's phase.
            (True, 100.0, hung, address, [WEST], replaced, 148.0),
            (False, 100.0, hung, address, [WEST], replaced, 148.0),
            # None answers: no instance takes the address's place.
            (True, 100.0, never, address, None, kept, 148.0),
            (False, 100.0, never, address, None, kept, 148.0),
            # In the job the first read would end just past the phase's
            # deadline (155 s): nothing is written, over either record.
            (True, 120.5, slow, address, None, cut, 155.0),
            (True, 120.5, slow, fallback, None, cut, 155.0),
            # Or its next attempt would begin past it, and is not made; and
            # so for the last read, after the others have answered.
            (True, 122.5, slow, fallback, None, cut, 153.5),
            (True, 122.5, last, fallback, None, cut, 153.5),
        ):
            fake = four_regions()
            with self.subTest(job=job, derived=derived, groups=groups, before=before[CANONICAL]["rrdatas"]), \
                    self.late("reconcile_nyte", derived), self.groups_take(groups, fake):
                self.clock[0] = self.START
                result = run_pass("off", fake, serving=FOUR_REGIONS, minimum=4, job=job, initial_dns=before)
                self.assertEqual(result.writes.get(CANONICAL), written, result.log)
                self.assertEqual(result.writes.get(MIRROR), written)
                self.assertIn(said, str(result.code))
                self.assertEqual(self.clock[0] - self.START, at)

    def test_below_the_floor_one_record_written_and_the_next_cut_short(self) -> None:
        # The canonical record is the fallback and its mirror is as it was:
        # the pass says neither that the one is last-good nor that the other
        # is the fallback.
        with self.late("set_dns_ips", 155.0, lambda _zone, record, _ips: record == MIRROR):
            result = run_pass("off", Balancer(), unhealthy=(EAST,), job=True, initial_dns=self.published(ADDRESS))
        self.assertEqual(result.code, self.FLOOR_CUT)
        self.assertEqual(result.writes[CANONICAL], [CENTRAL])
        self.assertNotIn(MIRROR, result.writes)
        self.assertIn(f"reconcile: floor: APPLIED canonical {CANONICAL}", result.log)

    def test_below_the_floor_the_emergency_keeps_its_status_when_it_is_cut_short(self) -> None:
        for mode in ("mixed", "only"):
            fake = Balancer()
            fake.spoof = True
            with self.subTest(mode=mode), \
                    self.late("current_dns_record", 155.0, lambda _zone, record, _kind: record == CANONICAL):
                self.clock[0] = self.START
                result = run_pass(mode, fake, unhealthy=(EAST,), lease=True, job=True,
                                  initial_dns=self.published(CENTRAL, EAST, ADDRESS))
                self.assertEqual(result.code, reconciler.BALANCER_EMERGENCY_STATUS)
                self.assertEqual(result.finished, [("execution-one", False)])
                self.assertIn(f"\n{self.FLOOR_CUT}, and the B7 emergency stands\n", result.log)
                self.assertNotIn("last-good", result.log)
                self.assertNotIn(CANONICAL, result.writes)

    def test_below_the_floor_after_derived_names_cut_short_the_fallback_is_still_published(self) -> None:
        # 14 s are left of the pass when the floor phase begins.
        with self.late("reconcile_confidential", 141.0):
            result = run_pass("off", Balancer(), unhealthy=(EAST,), job=True, lease=True, real_confidential=True,
                              initial_dns=self.published(ADDRESS))
        self.assertIn("\n[FAIL] the derived names (NYTE, confidential, Trusted) were not all reconciled", result.log)
        self.assertEqual((result.writes.get(CANONICAL), result.writes.get(MIRROR)), ([CENTRAL], [CENTRAL]))
        self.assertIn("the canonical record is the floor fallback of the setting off", str(result.code))
        self.assertFalse(handed(result), "nothing of the derived names was published")

    def test_a_floor_lost_as_the_derived_names_end_is_handled_within_the_job(self) -> None:
        # Two instances are the floor and both attest. The last read of who is
        # staying, 139 s in, finds one of them gone, and from then on every
        # read and change takes 8 s: taking the balancer's address out of the
        # two records takes longer than the job has. The pass ends when the
        # floor phase does, its lease released, as failed, in time.
        real = reconciler._bounded
        for job, takes, ends, said, written in (
            (True, 8.0, 155.0, self.FLOOR_CUT, None),
            # Positive controls: in time, the job takes the address out; and
            # any other pass has the time it takes, which the job has not.
            (True, 1.0, None, "refusing to shrink DNS", [CENTRAL, EAST]),
            (False, 8.0, None, "refusing to shrink DNS", [CENTRAL, EAST]),
        ):
            listed: list[float] = []

            def rows() -> list[dict]:
                # The pass's own listing, and one for each derived step.
                listed.append(self.clock[0])
                if len(listed) < 4:
                    return base.FLEET_ROWS
                self.reach(139.0)
                return [row for row in base.FLEET_ROWS if row["name"] != "east"]

            def bounded(timeout: float) -> float:
                allowed = real(timeout)
                if len(listed) >= 4 and threading.current_thread() is threading.main_thread():
                    self.clock[0] += min(takes, allowed)
                    if allowed < takes:
                        raise reconciler._deadline_reached()
                return allowed

            with self.subTest(job=job, takes=takes), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler, "reconcile_trusted", RECONCILE_TRUSTED), \
                    mock.patch.object(reconciler, "_running_enclave_rows", side_effect=rows), \
                    mock.patch.object(reconciler, "_bounded", side_effect=bounded):
                self.clock[0] = self.START
                result = run_pass("mixed", Balancer(), real_confidential=True, lease=True, job=job,
                                  initial_dns=self.published(CENTRAL, EAST, ADDRESS))
                took = self.clock[0] - self.START
                self.assertEqual(len(listed), 4)
                self.assertIn("reconcile: leaving ['east'] out of the canonical names", result.log)
                self.assertIn(said, str(result.code))
                self.assertEqual(result.finished, [("execution-one", False)])
                if ends is not None:
                    self.assertEqual(took, ends)
                # The release has until 165 s in.
                (self.assertLess if job else self.assertGreater)(took, 165.0)
                self.assertEqual((result.writes.get(CANONICAL), result.writes.get(MIRROR)), (written, written))
                self.assertNotIn(ADDRESS, result.log)

    def test_above_the_floor_groups_that_never_answer_take_no_longer_than_one(self) -> None:
        # Two groups of three never answer, or none does: 48 s, as one takes,
        # in the job and in any other pass (a deploy's). Read one after the
        # other, they would leave the membership records, which a pass is to
        # be done with 120 s in, no time, and the group that answers would be
        # the last of them.
        for job in (False, True):
            for west, handed_over in (((1.0,), [WEST]), (self.NEVER, None)):
                fake = four_regions()
                groups = {"us-central1": self.NEVER, "us-east4": self.NEVER, "us-west1": west}
                with self.subTest(job=job, west=west), self.groups_take(groups, fake), \
                        self.late("discover_instances", 60.0):
                    self.clock[0] = self.START
                    result = run_pass("only", fake, serving=FOUR_REGIONS, minimum=1, job=job)
                    self.assertEqual(result.code, 0, result.log)
                    self.assertEqual((result.writes[CANONICAL], result.writes[MIRROR]), ([ADDRESS], [ADDRESS]))
                    for record in base.MEMBERSHIP_NAMES:
                        self.assertEqual(result.writes[record], sorted([CENTRAL, EAST, WEST]))
                    self.assertEqual(result.handover["addresses"], handed_over, result.log)
                    self.assertEqual(self.clock[0] - self.START, 108.0)

    def test_a_group_that_never_answers_is_read_once_and_every_name_is_written(self) -> None:
        # One region's group never answers: from the pass's first read, or
        # from the first read of who is staying, 60 s in, for the derived
        # names. Read again for each of the four steps that ask, 48 s each
        # time, it would use up the job's phases, and no name after it would
        # be written. Outside the job that read has 10 s, and the pass then
        # probes where it writes. (The membership records' own read of the
        # groups, which their phase bounds, is faked here.)
        instant = (0.0,)
        for mode, job, west, took, attempts in (
            *((mode, job, self.NEVER * 5, 60.0 + 48.0, 3) for mode in ("mixed", "only") for job in (True, False)),
            *((mode, True, instant + self.NEVER * 5, 60.0 + 48.0, 4) for mode in ("mixed", "only")),
            *((mode, False, instant + self.NEVER * 5, 60.0 + 10.0, 2) for mode in ("mixed", "only")),
        ):
            fake = four_regions()
            groups = {"us-central1": instant, "us-east4": instant, "us-west1": west}
            with self.subTest(mode=mode, job=job, west=west), self.groups_take(groups, fake) as made, \
                    self.late("discover_instances", 60.0), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler, "reconcile_trusted", RECONCILE_TRUSTED):
                self.clock[0] = self.START
                result = run_pass(mode, fake, serving=FOUR_REGIONS, real_confidential=True, job=job)
                self.assertEqual(result.code, 0, result.log)
                self.assertNotIn("[FAIL]", result.log)
                for record in POLICY_RECORDS:
                    self.assertEqual(result.writes[record], sorted([CENTRAL, EAST, WEST]), record)
                for region, ip in (("us-central1", CENTRAL), ("us-east4", EAST), ("us-west1", WEST)):
                    self.assertEqual(result.writes[f"api-{region}.quillrouter.com."], [ip])
                self.assertEqual(result.writes[CANONICAL],
                                 sorted([CENTRAL, EAST, WEST, ADDRESS]) if mode == "mixed" else [ADDRESS])
                self.assertEqual(made.count("us-west1"), attempts)
                self.assertEqual(self.clock[0] - self.START, took)

    def test_the_groups_take_as_long_as_the_slowest_of_them(self) -> None:
        self.assertEqual(reconciler.gcp_enclave_groups(), GROUPS)
        fleet = [{"name": region, "region": region, "ip": CENTRAL} for region in sorted(GROUPS)]
        everywhere, two = frozenset(GROUPS), frozenset({"us-central1", "us-west1"})
        for phase, hung, read, took in (
            # None answers; two do not; all do.
            (None, everywhere, frozenset(), 48.0),
            (None, two, everywhere - two, 48.0),
            (None, frozenset(), everywhere, 1.0),
            # Inside a phase, the same, and if it ends first no listing is
            # returned.
            (48.5, everywhere, frozenset(), 48.0),
            (47.5, everywhere, None, 47.5),
            (47.5, {"us-west1"}, None, 47.5),
            (2.5, {"europe-west4"}, None, 2.5),
            (2.5, frozenset(), everywhere, 1.0),
        ):
            for job in (False, True):
                takes = {region: self.NEVER if region in hung else (1.0,) for region in GROUPS}
                with self.subTest(job=job, phase=phase, hung=sorted(hung)), self.groups_take(takes), \
                        mock.patch.dict(os.environ, {"CLOUD_RUN_EXECUTION": "execution-one" if job else ""}), \
                        contextlib.redirect_stderr(io.StringIO()) as log, \
                        reconciler._calls_until(None if phase is None else self.START + phase,
                                                phase="the floor phase"):
                    self.clock[0] = self.START
                    if read is None:
                        with self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the floor phase reached its "
                                                    "deadline: gcloud compute instance-groups managed reached its"):
                            reconciler.read_groups(fleet)
                    else:
                        listing = reconciler.read_groups(fleet)
                        self.assertEqual((listing.read, listing.unread), (read, everywhere - read))
                        self.assertEqual(log.getvalue().count("could not be read"), len(everywhere - read))
                    self.assertEqual(self.clock[0] - self.START, took)

    # The derived names. ------------------------------------------------------

    def test_a_policy_name_the_deadline_cuts_short_is_no_removal_handed_over(self) -> None:
        # No instance passes the confidential probe. A name with no record is
        # handed over as empty, and so is one whose record is deleted: the
        # copy deletes its backup names. A probe, a read or a delete that the
        # derived names' deadline cuts short is neither.
        first, second = self.CONFIDENTIAL

        def probe(_ip: str, host: str) -> None:
            if host == first[1].rstrip("."):
                self.reach(140.0)
                reconciler._bounded(30.0)

        def of(record: str):
            return lambda _zone, name: name == record

        holds = {record: {"name": record, "type": "A", "ttl": 60, "rrdatas": [CENTRAL]}
                 for _zone, record in self.CONFIDENTIAL}
        cases = {
            "nothing is cut": (contextlib.nullcontext, {}, {first: [], second: []}, []),
            "nothing is cut, and there are records": (
                contextlib.nullcontext, {"initial_dns": holds}, {first: [], second: []}, [first[1], second[1]]),
            "a probe": (contextlib.nullcontext, {"during_attestation": probe}, {}, []),
            "the first name's read": (lambda: self.late("current_dns_ips", 140.0, of(first[1])), {}, {}, []),
            "the second name's read": (
                lambda: self.late("current_dns_ips", 140.0, of(second[1])), {}, {first: []}, []),
            "the first name's delete": (lambda: self.late("current_dns_ips", 140.0, of(first[1]), after=True),
                                        {"initial_dns": holds}, {}, []),
            "the second name's delete": (lambda: self.late("current_dns_ips", 140.0, of(second[1]), after=True),
                                         {"initial_dns": holds}, {first: []}, [first[1]]),
        }
        for name, (patched, kwargs, removed, deleted) in cases.items():
            cut = not name.startswith("nothing")
            with self.subTest(name), patched():
                self.clock[0] = self.START
                result = run_pass("only", Balancer(), job=True, real_confidential=True,
                                  refuses_policy=(CENTRAL, EAST), **kwargs)
                self.assertEqual({key: value for key, value in handed(result).items() if key in self.CONFIDENTIAL},
                                 removed)
                self.assertEqual([argv[4] for argv in result.commands if argv[3] == "delete"], deleted)
                self.assertEqual(result.code, 1 if cut else 0, result.log)
                self.assertEqual("[FAIL] the derived names" in result.log, cut)
                # The canonical phase after it is whole, and so is what it hands over.
                self.assertEqual(result.handover["addresses"], sorted([CENTRAL, EAST]))
                self.assertEqual(handed(result)[("trustedrouter-com", CANONICAL)], [ADDRESS])

    def test_nytes_check_through_the_balancer_cut_short_is_not_one_that_failed(self) -> None:
        # Failed, it publishes instance addresses under NYTE's plain name.
        for cut in (False, True):
            def probe(ip: str, host: str) -> None:
                if cut and ip == ADDRESS and host == NYTE.rstrip("."):
                    self.reach(140.0)
                    reconciler._bounded(30.0)

            with self.subTest(cut=cut), mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True):
                self.clock[0] = self.START
                result = run_pass("only", Balancer(), job=True, during_attestation=probe)
                self.assertEqual(result.writes.get(NYTE), None if cut else [ADDRESS], result.log)
                self.assertNotIn("not published under NYTE", result.log)
                self.assertEqual("reconcile: NYTE membership update failed: the derived phase reached its deadline"
                                 in result.log, cut)
                self.assertEqual(result.code, 1 if cut else 0)
                self.assertEqual(result.writes[CANONICAL], [ADDRESS])

    # The membership and canonical phases, and the handover. ------------------

    def test_a_membership_phase_cut_short_changes_nothing_handed_over_in_either_order(self) -> None:
        # One group could not be read, so the membership records' phase reads
        # the members' groups again, and is cut short there. The pass's own
        # reading still says which instances are staying.
        def leaving(groups: dict[str, str]) -> object:
            if len(groups) > 1:
                self.reach(45.0)
                return balancer.DeadlineReached("gcloud compute instance-groups managed reached its deadline")
            return set()

        for job in (True, False):
            fake = four_regions()
            fake.unreadable = {"us-west1"}
            fake.leaving = leaving
            with self.subTest(job=job):
                self.clock[0] = self.START
                result = run_pass("only", fake, serving=FOUR_REGIONS, job=job, real_confidential=True,
                                  real_membership_leaving=True)
                self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
                self.assertIn("reconcile: ERROR: membership _gateway-vms.api.trustedrouter.com. not reconciled: "
                              "the membership phase reached its deadline", result.log)
                self.assertFalse(set(result.writes) & base.MEMBERSHIP_NAMES)
                self.assertEqual((result.writes[CANONICAL], result.writes[MIRROR]), ([ADDRESS], [ADDRESS]))
                self.assertEqual(result.handover["addresses"], sorted([CENTRAL, EAST]))
                self.assertEqual(handed(result)[("trustedrouter-com", CANONICAL)], [ADDRESS])
                # All three in the policy names: a group that could not be
                # read takes none out.
                self.assertEqual(handed(result)[self.CONFIDENTIAL[0]], sorted([CENTRAL, EAST, WEST]))

    def test_a_canonical_phase_cut_short_hands_over_what_it_had_published(self) -> None:
        # The attested membership goes with a canonical record and a mirror
        # that were published; a drain re-check cut short is not a drain that
        # changed, after which nothing at all is handed over.
        both = {("trustedrouter-com", CANONICAL): [ADDRESS], ("quillrouter-com", MIRROR): [ADDRESS]}

        def of(record: str):
            return lambda _zone, name, *_rest, **_kwargs: name == record

        cases = {
            "the canonical record": (self.late("reconcile_canonical_record", 155.0, of(CANONICAL)), None, {}),
            "its mirror": (self.late("reconcile_canonical_record", 155.0, of(MIRROR)), None,
                           {("trustedrouter-com", CANONICAL): [ADDRESS]}),
            "a regional name": (self.late("reconcile_regional", 155.0), sorted([CENTRAL, EAST]), both),
            "a drain re-check": (
                self.late("_check_pinned_drains", 155.0, lambda: reconciler._CALL.phase == "the canonical phase"),
                None, {}),
        }
        for name, (patched, addresses, published) in cases.items():
            with self.subTest(name), patched:
                self.clock[0] = self.START
                result = run_pass("only", Balancer(), job=True, lease=True, real_confidential=True)
                self.assertEqual(result.code, 1, result.log)
                self.assertIn("\n[FAIL] the canonical phase reached its deadline", result.log)
                self.assertNotIn("REFUSED", result.log)
                self.assertEqual(result.finished, [("execution-one", True)])
                self.assertEqual(result.handover["addresses"], addresses)
                self.assertEqual({key: value for key, value in handed(result).items() if key in both}, published)
                self.assertEqual(handed(result)[self.CONFIDENTIAL[0]], sorted([CENTRAL, EAST]))

    def test_what_failed_is_said_before_anything_is_handed_over(self) -> None:
        # The alert reads the [FAIL] lines, so no handover comes first.
        def failed(*_args: object, failed: list[str], **_kwargs: object) -> bool:
            failed.append("_gateway-vms.api.trustedrouter.com.")
            return False

        with mock.patch.object(reconciler, "reconcile_membership", side_effect=failed), \
                mock.patch.object(balancer, "write_membership", side_effect=PermissionError(13, "denied")):
            for job in (True, False):
                with self.subTest(job=job):
                    result = run_pass("only", Balancer(), job=job)
                    self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS)
                    self.assertLess(result.log.index("[FAIL] the gateway membership records were not all reconciled"),
                                    result.log.index("ERROR: reconcile: nothing was handed to the Route 53 copy"))

    # The release of the job's lease. -----------------------------------------

    def test_a_release_cut_short_leaves_the_floor_and_the_emergency_their_exits(self) -> None:
        def token() -> str:
            self.reach(200.0)
            return "synthetic"

        emergency = Balancer()
        emergency.spoof = True
        for mode, fake, code in (("off", Balancer(), "[FAIL] only 1 healthy (< MIN_HEALTHY=2); the canonical record "
                                                     "is the floor fallback of the setting off (the instances that "
                                                     "attest now, in the balancer's place), not a last-good record"),
                                 ("mixed", emergency, reconciler.BALANCER_EMERGENCY_STATUS)):
            with self.subTest(mode=mode), mock.patch.object(reconciler, "_storage_access_token", side_effect=token), \
                    mock.patch.object(reconciler, "_write_reconcile_lock",
                                      side_effect=AssertionError("no write is begun after the deadline")), \
                    base.worker_joined("lease-release"):
                self.clock[0] = self.START
                result = run_pass(mode, fake, unhealthy=(EAST,), lease=True, real_release=True, job=True,
                                  initial_dns=self.published(ADDRESS))
                self.assertEqual(result.code, code)
                self.assertIn("reconcile: failed to close failed lease: the lease's release reached its deadline",
                              result.log)

    def test_above_the_floor_a_release_that_fails_leaves_the_emergency_its_status(self) -> None:
        def cut() -> str:
            self.reach(200.0)
            return "synthetic"

        for mode in ("mixed", "only"):
            for job, token, said in (
                (True, cut, "the lease's release reached its deadline"),
                (True, RuntimeError(f"no token from {ADDRESS}"), "no token from"),
                (False, RuntimeError(f"no token from {ADDRESS}"), "no token from"),
            ):
                fake = Balancer()
                fake.spoof = True
                with self.subTest(mode=mode, job=job, said=said), base.worker_joined("lease-release"), \
                        mock.patch.object(reconciler, "_storage_access_token", side_effect=token), \
                        mock.patch.object(reconciler, "_write_reconcile_lock",
                                          side_effect=AssertionError("no write without its token or its time")):
                    self.clock[0] = self.START
                    result = run_pass(mode, fake, lease=True, real_release=True, job=job)
                    self.assertEqual(result.code, reconciler.BALANCER_EMERGENCY_STATUS, result.log)
                    self.assertRegex(result.log, rf"(?m)^reconcile: failed to release the lease: {re.escape(said)}")
                    self.assertNotIn(ADDRESS, result.log)
                    # What a pass that finds it publishes, it has.
                    self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST]))

    def test_above_the_floor_a_release_cut_short_is_how_any_other_pass_ends(self) -> None:
        # As #1030 has it: a pass that returned 0, 1 or 4 has no status left.
        def cut() -> str:
            self.reach(200.0)
            return "synthetic"

        def membership_fails(*_args: object, failed: list[str], **_kwargs: object) -> bool:
            failed.append("_gateway-vms.api.trustedrouter.com.")
            return False

        for status, patched in (
            (0, contextlib.nullcontext),
            (1, lambda: mock.patch.object(reconciler, "reconcile_nyte", side_effect=RuntimeError("NYTE failed"))),
            (4, lambda: mock.patch.object(reconciler, "reconcile_membership", side_effect=membership_fails)),
        ):
            with self.subTest(status=status), patched():
                self.clock[0] = self.START
                self.assertEqual(run_pass("only", Balancer(), lease=True, job=True).code, status)
                with mock.patch.object(reconciler, "_storage_access_token", side_effect=cut), \
                        base.worker_joined("lease-release"):
                    result = run_pass("only", Balancer(), lease=True, real_release=True, job=True)
                self.assertIsInstance(result.code, reconciler.DeadlineExceeded, result.log)
                self.assertEqual(str(result.code), "the lease's release reached its deadline")
                self.assertNotIn("failed to release the lease", result.log)

    def test_a_cancellation_during_the_release_is_one_after_the_emergency_too(self) -> None:
        fake = Balancer()
        fake.spoof = True
        with mock.patch.object(reconciler, "_storage_access_token", side_effect=KeyboardInterrupt()):
            result = run_pass("only", fake, lease=True, real_release=True, job=False)
        # What main() raised.
        self.assertIs(result.code, KeyboardInterrupt)

    def test_nothing_the_release_says_names_the_address(self) -> None:
        # It runs on a thread of its own in the job, whose error is the run's.
        for job in (True, False):
            with self.subTest(job=job), base.worker_joined("lease-release"), mock.patch.object(
                    reconciler, "_storage_access_token", side_effect=RuntimeError(f"no token from {ADDRESS}")):
                with self.assertRaises(RuntimeError) as raised:
                    run_pass("only", Balancer(), lease=True, real_release=True, job=job)
                printed = "".join(traceback.format_exception(raised.exception))
                self.assertIn("no token from", printed)
                self.assertNotIn(ADDRESS, printed)
                # A pass that failed says it, and keeps its own exit.
                result = run_pass("only", Balancer(), unhealthy=(EAST,), lease=True, real_release=True, job=job)
                self.assertIn("refusing to shrink DNS", str(result.code))
                self.assertIn("reconcile: failed to close failed lease: no token from", result.log)
                self.assertNotIn(ADDRESS, result.log)


class PublisherTests(unittest.TestCase):
    TARGETS = ({"name": "central", "region": "us-central1", "ip": CENTRAL},
               {"name": "east", "region": "us-east4", "ip": EAST})

    def publisher(self, mode: str = "only", *, eligible: bool = True, failing: tuple = ()):
        verdict = reconciler.BalancerVerdict(
            eligible=eligible, reasons=() if eligible else ("no",), emergency=False, inconsistent=False,
            address=ADDRESS, targets=self.TARGETS, capable="sha256:new")
        self.attested: list[tuple] = []

        def attest(ip, digest, **kwargs):
            self.attested.append((ip, digest, kwargs))
            return kwargs["api_host"] not in failing

        patch = mock.patch.object(reconciler, "attest", side_effect=attest)
        patch.start()
        self.addCleanup(patch.stop)
        return reconciler.BalancerPublisher(mode, verdict)

    def test_q2_goes_through_the_address_with_the_exporter_binding_required(self) -> None:
        publisher = self.publisher("mixed")
        with contextlib.redirect_stderr(io.StringIO()):
            published = publisher.addresses("canonical", ["api.example"], [CENTRAL, EAST])
        self.assertEqual(published, sorted([CENTRAL, EAST, ADDRESS]))
        self.assertEqual(self.attested, [(ADDRESS, "sha256:new", {
            "api_host": "api.example", "require_exporter": True})])
        self.assertEqual(publisher.published, ["canonical"])

    def test_instance_probes_are_unchanged_and_the_check_through_the_balancer_keeps_the_binding(self) -> None:
        prefix = ["uv", "run", "--script", str(reconciler.VERIFIER)]
        samples = ["--samples", str(reconciler.ATTESTATION_SAMPLES)]
        host = "api.confidential.trustedrouter.com"
        # By address, exactly the commands from before the balancer.
        self.assertEqual(reconciler.verifier_command(CENTRAL, "sha256:new"), prefix + [
            "--api-host", reconciler.API_HOST, "--connect-ip", CENTRAL, "--expect-digest", "sha256:new",
            *samples, "--no-require-exporter-binding"])
        self.assertEqual(reconciler.verifier_command(CENTRAL, "sha256:new", api_host=host, confidential_host=host),
                         prefix + ["--api-host", host, "--connect-ip", CENTRAL, "--expect-digest", "sha256:new",
                                   *samples, "--no-require-exporter-binding", "--require-confidential-host", host])
        # Through the balancer: one run, with the exporter binding and no
        # policy flag; a policy name asks for nothing through it.
        verdict = reconciler.BalancerVerdict(
            eligible=True, reasons=(), emergency=False, inconsistent=False,
            address=ADDRESS, targets=self.TARGETS, capable="sha256:new")
        runs: list[list[str]] = []
        publisher = reconciler.BalancerPublisher("mixed", verdict)
        with mock.patch.object(reconciler.subprocess, "run",
                               side_effect=lambda argv, **kw: runs.append(argv) or mock.Mock(returncode=0)), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(publisher.addresses("confidential names", [host], [CENTRAL, EAST], policy=True),
                             [CENTRAL, EAST])
            self.assertEqual(runs, [])
            self.assertEqual(publisher.addresses("canonical", ["api.example"], [CENTRAL, EAST]),
                             sorted([CENTRAL, EAST, ADDRESS]))
        self.assertEqual(runs, [prefix + ["--api-host", "api.example", "--connect-ip", ADDRESS,
                                          "--expect-digest", "sha256:new", *samples]])

    def test_attest_runs_exactly_the_command_that_is_built(self) -> None:
        host = "api.trusted.trustedrouter.com"
        for args, kwargs in (((CENTRAL, "d"), {}), ((CENTRAL, "d", "api-us-central1.quillrouter.com"), {}),
                             ((CENTRAL, "d"), {"api_host": host, "confidential_host": host}),
                             ((ADDRESS, "d"), {"api_host": host, "require_exporter": True})):
            with self.subTest(args=args, kwargs=kwargs), \
                    mock.patch.object(reconciler.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
                self.assertTrue(reconciler.attest(*args, **kwargs))
                self.assertEqual(run.call_args.args[0], reconciler.verifier_command(*args, **kwargs))

    def test_q1_every_target_must_be_in_the_names_own_qualified_set(self) -> None:
        publisher = self.publisher()
        with contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertEqual(publisher.addresses("confidential names", ["a"], [CENTRAL]), [CENTRAL])
        self.assertIn("balancer target(s) ['east'] did not qualify", log.getvalue())
        self.assertEqual(self.attested, [])
        self.assertEqual(publisher.published, [])

    def test_q2_one_host_of_a_name_failing_keeps_the_whole_name_on_instances(self) -> None:
        publisher = self.publisher(failing=("b.example",))
        with contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertEqual(
                publisher.addresses("names", ["a.example", "b.example", "c.example"], [CENTRAL, EAST]),
                [CENTRAL, EAST])
        self.assertIn("attestation through the balancer failed for b.example", log.getvalue())
        self.assertEqual([call[2]["api_host"] for call in self.attested], ["a.example", "b.example"])
        # Another name is judged on its own hosts, and a host is asked once.
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(publisher.addresses("other", ["a.example"], [CENTRAL, EAST]), [ADDRESS])
        self.assertEqual(len(self.attested), 2)

    def test_a_policy_name_never_takes_the_balancer_in_any_setting(self) -> None:
        # Everything the balancer could be asked would pass, and it is still
        # not asked: a policy name keeps the instances that passed its probe.
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                publisher = self.publisher(mode)
                with contextlib.redirect_stderr(io.StringIO()) as log:
                    self.assertEqual(publisher.addresses("confidential names", ["a.example", "b.example"],
                                                         [CENTRAL, EAST], policy=True), [CENTRAL, EAST])
                    self.assertEqual(publisher.addresses("trusted names", ["c.example"], [EAST], policy=True),
                                     [EAST])
                self.assertEqual((self.attested, publisher.published, log.getvalue()), ([], [], ""))
                # The same host as a plain name is judged as one.
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertIn(ADDRESS, publisher.addresses("plain", ["a.example"], [CENTRAL, EAST]))
                self.assertEqual(publisher.published, ["plain"])

    def test_the_canonical_check_withdraws_every_name(self) -> None:
        publisher = self.publisher(failing=("api.example",))
        publisher.require_canonical("api.example")
        self.assertFalse(publisher.eligible)
        self.assertEqual(publisher.addresses("confidential names", ["a.example"], [CENTRAL, EAST]),
                         [CENTRAL, EAST])
        self.assertEqual(len(self.attested), 1)

    def test_an_ineligible_balancer_publishes_the_instance_set_untouched(self) -> None:
        publisher = self.publisher(eligible=False)
        publisher.require_canonical("api.example")
        # Every target qualified and the balancer would attest: it is still not published.
        self.assertEqual(publisher.addresses("canonical", ["api.example"], [CENTRAL, EAST]),
                         [CENTRAL, EAST])
        self.assertEqual(self.attested, [])
        self.assertEqual(publisher.published, [])


class DerivedNameTests(PublisherTests):
    """The confidential, trusted and NYTE names with the real functions."""

    def confidential(self, publisher, *, qualified: tuple = (CENTRAL, EAST), trusted: bool = False):
        writes: dict[str, list[str]] = {}
        self.probed: list[tuple] = []
        healthy = [dict(inst) for inst in self.TARGETS]
        with mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"), \
                mock.patch.object(reconciler, "reconcile_dns_record",
                                  side_effect=lambda zone, record, ips, **kw: writes.__setitem__(record, ips)), \
                mock.patch.object(reconciler, "current_dns_ips", return_value=[]), \
                contextlib.redirect_stderr(io.StringIO()) as log:
            # Direct probes of the instances go to self.probed; anything asked
            # through the balancer's address goes to self.attested.
            direct = mock.patch.object(
                reconciler, "attest",
                side_effect=lambda ip, digest, **kw: (
                    self.attested.append((ip, digest, kw)) or True
                ) if ip == ADDRESS else (self.probed.append((ip, digest, kw)) or ip in qualified))
            with direct:
                reconciler.reconcile_confidential(healthy, "sha256:new", apply=True,
                                                  trusted_only=trusted, publisher=publisher)
        return writes, log.getvalue()

    def test_the_confidential_names_keep_their_instances_in_every_setting(self) -> None:
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                writes, log = self.confidential(self.publisher(mode))
                self.assertEqual(writes, {"api.confidential.trustedrouter.com.": [CENTRAL, EAST],
                                          "api.confidential.quillrouter.com.": [CENTRAL, EAST]})
                self.assertEqual(self.attested, [])
                self.assertNotIn("balancer", log)
                # Each instance, each host of the tier, by its own address.
                self.assertEqual(sorted((ip, kw["api_host"], kw["confidential_host"]) for ip, _, kw in self.probed),
                                 sorted((ip, host, host) for ip in (CENTRAL, EAST)
                                        for host in reconciler.CONFIDENTIAL_HOSTS))

    def test_the_names_hold_only_the_instances_that_passed_the_probe(self) -> None:
        writes, _ = self.confidential(self.publisher("mixed"), qualified=(CENTRAL,))
        self.assertEqual(set(map(tuple, writes.values())), {(CENTRAL,)})
        self.assertEqual(self.attested, [])

    def test_no_qualified_instance_still_removes_the_record(self) -> None:
        writes, log = self.confidential(self.publisher("only"), qualified=())
        self.assertEqual(writes, {})
        self.assertIn("no policy-qualified confidential gateway", log)

    def test_the_trusted_tier_asks_for_its_own_hosts_and_keeps_its_instances(self) -> None:
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                writes, _ = self.confidential(self.publisher(mode), trusted=True)
                self.assertEqual(set(map(tuple, writes.values())), {(CENTRAL, EAST)})
                self.assertEqual(len(writes), len(reconciler.TRUSTED_GCP_ZONES))
                self.assertEqual(self.attested, [])
                self.assertEqual({kw["api_host"] for _, _, kw in self.probed}, set(reconciler.TRUSTED_HOSTS))

    def test_each_nyte_name_is_judged_alone(self) -> None:
        # The plain name through the balancer; the confidential one never.
        publisher = self.publisher("only")
        writes: dict[str, list[str]] = {}
        healthy = [dict(inst) for inst in self.TARGETS]
        with mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"), \
                mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "reconcile_dns_record",
                                  side_effect=lambda zone, record, ips, **kw: writes.__setitem__(record, ips)), \
                mock.patch.object(reconciler, "attest",
                                  side_effect=lambda ip, digest, **kw: (
                                      self.attested.append((ip, digest, kw)) or True) if ip == ADDRESS else True), \
                contextlib.redirect_stderr(io.StringIO()):
            reconciler.reconcile_nyte(healthy, "sha256:new", apply=True, publisher=publisher)
        self.assertEqual(writes, {"api.nytokenexchange.com.": [ADDRESS],
                                  "api.confidential.nytokenexchange.com.": [CENTRAL, EAST]})
        self.assertEqual([kw["api_host"] for _, _, kw in self.attested], [reconciler.NYTE_API_HOSTS[0]])


def four_regions() -> Balancer:
    """Every region a backend at capacity 1, one attested instance each, all healthy."""
    fake = Balancer()
    fake.capacities["us-west1"] = 1.0
    fake.members["us-west1"] = [("west", "HEALTHY")]
    return fake


class LeavingTests(unittest.TestCase):
    """Instances a group is deleting or abandoning (step 5, "Scale-in and the
    per-region names"): with the setting on they leave every name and are no
    balancer target; with `off` no group is read."""

    def test_a_leaving_instance_leaves_every_name_the_regional_one_included(self) -> None:
        fake = four_regions()
        fake.leaving = {"east"}
        result = run_pass("mixed", fake, serving=FOUR_REGIONS)
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, WEST, ADDRESS]))
        self.assertEqual(result.writes[MIRROR], sorted([CENTRAL, WEST, ADDRESS]))
        self.assertNotIn("api-us-east4.quillrouter.com.", result.writes)
        self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
        self.assertIn("reconcile: leaving out ['east']: their group is deleting or abandoning them", result.log)
        self.assertIn("east in us-east4 is leaving its group", result.log)
        # The derived names are handed the same set.
        self.assertEqual(sorted(result.confidential), sorted([CENTRAL, WEST]))
        # Only the groups of regions with an instance found by address are
        # read, each on its own; then, right before the regional writes, those
        # of the instances that passed their regional probe.
        self.assertEqual(fake.leaving_asked, [
            ("us-central1", "quill-enclave-mig-us"), ("us-central1", "quill-enclave-mig-us"),
            ("us-east4", "quill-enclave-mig-useast4"),
            ("us-west1", "quill-enclave-mig-uswest1"), ("us-west1", "quill-enclave-mig-uswest1")])

    def test_a_leaving_instance_no_longer_sent_to_need_not_attest(self) -> None:
        # Shutting down, it no longer attests, and the balancer no longer
        # reports it healthy.
        fake = four_regions()
        fake.leaving = {"east"}
        fake.members["us-east4"] = [("east", "UNHEALTHY")]
        result = run_pass("only", fake, serving=FOUR_REGIONS, unhealthy=(EAST,))
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes[CANONICAL], [ADDRESS])
        self.assertNotIn("BALANCER WITHDRAWN", result.log)
        self.assertIn("east in us-east4 is leaving its group (deleting or abandoning; UNHEALTHY)", result.log)

    def test_a_leaving_instance_still_reported_healthy_must_have_attested(self) -> None:
        # The balancer may still send it connections: it is judged.
        fake = four_regions()
        fake.leaving = {"east"}
        result = run_pass("only", fake, serving=FOUR_REGIONS, unhealthy=(EAST,))
        self.assertIn("balancer target east in us-east4 is leaving its group, the balancer still "
                      "reports it HEALTHY, and it did not attest", result.log)
        self.assertIn("BALANCER WITHDRAWN (setting only)", result.log)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, WEST]))
        # Attested, it withdraws nothing; it is still no target.
        fake = four_regions()
        fake.leaving = {"east"}
        with fake.installed(), contextlib.redirect_stderr(io.StringIO()):
            verdict = reconciler.evaluate_balancer(
                [({"name": n, "region": r, "ip": ip, "zone": f"{r}-a"}, True)
                 for n, r, ip in (("central", "us-central1", CENTRAL), ("east", "us-east4", EAST),
                                  ("west", "us-west1", WEST))],
                [DIGEST], set(), frozenset({"east"}))
        self.assertTrue(verdict.eligible, verdict.reasons)
        self.assertEqual([inst["name"] for inst in verdict.targets], ["central", "west"])

    def test_a_leaving_target_does_not_count_toward_the_healthy_floor(self) -> None:
        fake = four_regions()
        fake.capacities["us-west1"] = 0.0  # west serves by address only
        fake.leaving = {"east"}
        result = run_pass("mixed", fake, serving=FOUR_REGIONS)
        self.assertIn("only 1 attested, healthy instance(s) stand behind the balancer", result.log)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, WEST]))

    def test_groups_that_cannot_be_read_leave_nothing_out(self) -> None:
        fake = four_regions()
        fake.leaving = balancer.Unreadable("gcloud compute instance-groups managed failed after 3 attempts")
        # The membership then reads its members' own groups (faked here:
        # MembershipTests runs the real read), which say east is leaving.
        result = run_pass("mixed", fake, serving=FOUR_REGIONS, off_leaving=frozenset({"east"}))
        # Every name a customer resolves is published as before, east
        # included; the membership records leave east out.
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, WEST, ADDRESS]))
        self.assertEqual(result.writes["api-us-east4.quillrouter.com."], [EAST])
        self.assertIn("reconcile: the instances of quill-enclave-mig-useast4 could not be read (gcloud "
                      "compute instance-groups managed failed after 3 attempts); none of us-east4 is left "
                      "out as leaving, or confirmed as staying, this pass", result.log)
        for record in (reconciler.membership_record(CANONICAL), reconciler.membership_record(MIRROR)):
            self.assertEqual(result.writes[record], sorted([CENTRAL, WEST]))
        # Those cannot be read either: the membership records alone wait for
        # groups that can be, and with no marker the pass says so.
        fake = four_regions()
        fake.leaving = balancer.Unreadable("unreadable")
        result = run_pass("mixed", fake, serving=FOUR_REGIONS, off_leaving=None)
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, WEST, ADDRESS]))
        self.assertFalse([name for name in result.writes if name.startswith(reconciler.MEMBERSHIP_PREFIX)])
        # And every listed instance must attest, as it always had to.
        fake = four_regions()
        fake.leaving = balancer.Unreadable("unreadable")
        result = run_pass("mixed", fake, serving=FOUR_REGIONS, unhealthy=(EAST,))
        self.assertIn("balancer target east in us-east4 does not attest", result.log)

    def test_with_the_setting_off_no_group_is_read_and_nothing_is_left_out(self) -> None:
        # No name is read from the groups with `off` but the membership
        # records (membership_leaving, faked by the harness and tested in
        # MembershipTests): every other name keeps an instance that is leaving.
        with untouched():
            result = base.run_reconcile(pending=frozenset(), serving=FOUR_REGIONS,
                                        off_leaving=frozenset({"east"}))
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, WEST]))
        self.assertEqual(result.writes["api-us-east4.quillrouter.com."], [EAST])
        self.assertEqual([line for line in result.log.splitlines() if "leav" in line],
                         ["reconcile: membership leaves out ['east']: their group is deleting or abandoning them"])


# The policy names: every record whose instances must pass a policy probe.
POLICY_RECORDS = (
    "api.confidential.trustedrouter.com.", "api.confidential.quillrouter.com.",
    *(f"{name}." for _zone, name in reconciler.TRUSTED_GCP_ZONES),
    f"{reconciler.NYTE_API_HOSTS[1]}.",
)
POLICY_HOSTS = frozenset({*reconciler.CONFIDENTIAL_HOSTS, *reconciler.TRUSTED_HOSTS, reconciler.NYTE_API_HOSTS[1]})


def host_of(call: tuple[str, str, tuple, dict]) -> str:
    """The server name of one attestation the harness recorded."""
    _ip, _digest, args, kwargs = call
    return str(kwargs.get("api_host") or (args[0] if args else reconciler.API_HOST))


def policy_pass(mode: str, fake: Balancer | None = None, **kwargs):
    """One whole pass with every policy tier real (confidential, trusted and
    NYTE), over the four regions; returns it and every attestation it asked."""
    calls: list[tuple[str, str, tuple, dict]] = []
    with mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
            mock.patch.object(reconciler, "reconcile_trusted", RECONCILE_TRUSTED):
        if mode == "off":
            with untouched():
                result = base.run_reconcile(pending=frozenset(), serving=FOUR_REGIONS, real_confidential=True,
                                            attested=calls, **kwargs)
        else:
            result = run_pass(mode, fake or four_regions(), serving=FOUR_REGIONS, real_confidential=True,
                              attested=calls, **kwargs)
    return result, calls


class GroupReadTests(unittest.TestCase):
    """One read of the groups (read_groups): every group's read at once, what
    they answer, or raise, taken in the regions' order, and none of them
    running once it is over."""

    REGIONS = sorted(GROUPS)
    FLEET = [{"name": region, "region": region, "ip": CENTRAL} for region in REGIONS]

    def read(self, members):
        """read_groups over the four groups, each read by members(region), and what it logs."""
        with mock.patch.object(balancer, "group_members", side_effect=lambda region, _group, **_kw: members(region)), \
                contextlib.redirect_stderr(io.StringIO()) as log:
            return reconciler.read_groups(self.FLEET), log.getvalue().splitlines()

    def test_whichever_answers_first_they_are_taken_in_the_regions_order(self) -> None:
        # The last region's read ends first, the first region's last.
        done = {region: threading.Event() for region in self.REGIONS}

        def members(region: str) -> dict[str, str]:
            for later in self.REGIONS[self.REGIONS.index(region) + 1:][:1]:
                self.assertTrue(done[later].wait(timeout=5), f"{later} is not read beside {region}")
                time.sleep(0.05)
            done[region].set()
            if region in ("europe-west4", "us-east4", "us-west1"):
                raise balancer.Unreadable(f"{region} did not answer")
            return {"central": "NONE"}

        listing, log = self.read(members)
        self.assertEqual(listing, reconciler.GroupListing(
            {("us-central1", "central"): "NONE"}, frozenset({"us-central1"}),
            frozenset({"europe-west4", "us-east4", "us-west1"})))
        self.assertEqual(log, [
            f"reconcile: the instances of {GROUPS[region]} could not be read ({region} did not answer); none of "
            f"{region} is left out as leaving, or confirmed as staying, this pass"
            for region in ("europe-west4", "us-east4", "us-west1")])

    def test_what_one_read_raises_is_raised_once_every_other_read_has_ended(self) -> None:
        for error in (RuntimeError("not what a read raises"), KeyboardInterrupt(), SystemExit(3)):
            for region in (self.REGIONS[0], self.REGIONS[-1]):
                ended: list[str] = []

                def members(read: str) -> dict[str, str]:
                    if read == region:
                        raise error
                    time.sleep(0.1)
                    ended.append(read)
                    return {}

                with self.subTest(error=error, region=region):
                    with self.assertRaises(type(error)) as caught:
                        self.read(members)
                    self.assertIs(caught.exception, error)
                    self.assertEqual(sorted(ended), [read for read in self.REGIONS if read != region])

    def test_a_ctrl_c_is_raised_once_every_read_has_ended(self) -> None:
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        together, ended = threading.Barrier(len(self.REGIONS)), []

        def members(region: str) -> dict[str, str]:
            together.wait(timeout=5)
            # The thread that asked is waiting for the reads by now.
            time.sleep(0.1)
            if region == self.REGIONS[0]:
                signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
            time.sleep(0.2)
            ended.append(region)
            return {}

        with self.assertRaises(KeyboardInterrupt):
            self.read(members)
        self.assertEqual(sorted(ended), self.REGIONS)

    def test_real_commands_at_once_each_answer_for_themselves_and_none_is_left_running(self) -> None:
        real = balancer._run
        with tempfile.TemporaryDirectory() as folder:
            gcloud, started = Path(folder) / "gcloud", Path(folder) / "started"
            # compute instance-groups managed list-instances GROUP --region REGION
            gcloud.write_text(f'echo "$7 $$" >>"{started}"\n'
                              'if [ "$7" = "$HANGS" ]; then exec sleep 60; fi\n'
                              """printf '[{"instance": "zones/z/instances/%s", "currentAction": "NONE"}]' "$5"\n""")

            def read(hangs: str, seconds: float):
                with mock.patch.dict(os.environ, {"HANGS": hangs}), mock.patch.object(
                        balancer, "_run", side_effect=lambda command, timeout: real(
                            ["bash", str(gcloud), *command[1:]], timeout)), \
                        reconciler._calls_until(time.monotonic() + seconds):
                    return reconciler.read_groups(self.FLEET)

            self.assertEqual(read("none", 60.0), reconciler.GroupListing(
                {(region, GROUPS[region]): "NONE" for region in self.REGIONS}, frozenset(GROUPS)))
            started.unlink()
            with self.assertRaises(reconciler.DeadlineExceeded):
                read("us-east4", 2.0)
            ran = dict(line.split() for line in started.read_text().splitlines())
            self.assertEqual(sorted(ran), self.REGIONS)
            for region, process in ran.items():
                with self.subTest(region), self.assertRaises(ProcessLookupError):
                    os.kill(int(process), 0)

    def test_with_no_instance_in_a_group_none_is_read(self) -> None:
        for instances in ([], [{"name": "elsewhere", "region": "southamerica-east1", "ip": CENTRAL}]):
            with mock.patch.object(balancer, "group_members", side_effect=AssertionError("a group was read")):
                self.assertEqual(reconciler.read_groups(instances), reconciler.GroupListing({}, frozenset()))


class PolicyNameTests(unittest.TestCase):
    """The rule: a policy name (the confidential and trusted names, and
    NYTE's confidential name) never takes the balancer's address, in any
    setting. It holds the instances that passed its tier's probe in this
    pass, by their own addresses, and nothing of it is asked through the
    balancer. The balancer can reach instances that probe has not covered:
    a region put back by --clear-drain-region, and an instance its group is
    deleting while the balancer still reports it HEALTHY."""

    def assert_policy_names(self, result, calls, instances: list[str]) -> None:
        self.assertEqual(result.code, 0, result.log)
        for record in POLICY_RECORDS:
            self.assertEqual(result.writes[record], instances, record)
        self.assertEqual([call for call in calls if call[0] == ADDRESS and host_of(call) in POLICY_HOSTS], [])

    def test_in_every_setting_a_policy_name_holds_the_instances_that_passed_its_probe(self) -> None:
        for mode in ("off", "mixed", "only"):
            for refused in ((), (WEST,)):
                with self.subTest(mode=mode, refused=refused):
                    result, calls = policy_pass(mode, refuses_policy=refused)
                    self.assert_policy_names(result, calls, sorted({CENTRAL, EAST, WEST} - set(refused)))
                    # The balancer was published where it may be, so the
                    # rule, not a withdrawal, kept it out of the policy names.
                    canonical = {"off": sorted([CENTRAL, EAST, WEST]), "mixed": sorted([CENTRAL, EAST, WEST, ADDRESS]),
                                 "only": [ADDRESS]}[mode]
                    self.assertEqual(result.writes[CANONICAL], canonical)
                    self.assertEqual(ADDRESS in result.writes[f"{reconciler.NYTE_API_HOSTS[0]}."], mode != "off")

    def test_an_instance_leaving_its_group_is_in_no_policy_name(self) -> None:
        # Its group is deleting it and the balancer still reports it HEALTHY,
        # so the balancer may still send it connections; it is never probed.
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                fake = four_regions()
                fake.leaving = {"east"}
                self.assertIn(("east", "HEALTHY"), fake.members["us-east4"])
                result, calls = policy_pass(mode, fake)
                self.assertNotIn("BALANCER WITHDRAWN", result.log)
                self.assert_policy_names(result, calls, [CENTRAL, WEST])
                self.assertEqual([call for call in calls if call[0] == EAST and call[3].get("confidential_host")], [])
        # With `off` no group is read, as before the balancer: the policy
        # names hold whatever passed their probe (the test above).

    def test_a_readmitted_region_cannot_put_a_policy_name_on_the_balancer(self) -> None:
        drained = {"us-east4": "rollout:7"}
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                fake = four_regions()
                fake.capacities["us-east4"] = 0.0
                # A pass while us-east4 is drained: its instance is in no name
                # and was never policy-probed.
                result, calls = policy_pass(mode, fake, drains=drained)
                self.assert_policy_names(result, calls, [CENTRAL, WEST])
                self.assertEqual([call for call in calls if call[0] == EAST and call[3].get("confidential_host")], [])
                # The clear: the region's capacity comes back after the
                # canonical attestation alone, and no A record is written.
                reads = iter([dict(drained)])
                readmission: list[tuple[str, dict]] = []
                with fake.installed(), \
                        mock.patch.object(reconciler, "persistent_drains", side_effect=lambda: next(reads, {})), \
                        mock.patch.object(reconciler, "observed_balancer_mode", return_value=mode), \
                        mock.patch.object(reconciler, "set_dns_txt"), \
                        mock.patch.object(reconciler, "canonical_excluded_regions", return_value=set()), \
                        mock.patch.object(reconciler, "discover_instances", return_value=[
                            {"name": "east", "zone": "us-east4-b", "region": "us-east4", "ip": EAST}]), \
                        mock.patch.object(reconciler, "trust_digests", return_value=[DIGEST]), \
                        mock.patch.object(reconciler, "recent_release_digests", return_value=[]), \
                        mock.patch.object(reconciler, "attest",
                                          side_effect=lambda ip, digest, *a, **kw: readmission.append((ip, kw)) or True), \
                        mock.patch.object(reconciler, "reconcile_dns_record",
                                          side_effect=AssertionError("the clear wrote an A record")), \
                        mock.patch.object(reconciler, "set_dns_ips",
                                          side_effect=AssertionError("the clear wrote an A record")), \
                        contextlib.redirect_stderr(io.StringIO()):
                    reconciler.update_persistent_drain("us-east4", enabled=False)
                self.assertEqual(fake.capacities["us-east4"], 1.0)
                self.assertEqual(readmission, [(EAST, {})])
                # The next pass, us-east4 behind the balancer again: its
                # instance joins the policy names only by its own address and
                # only if it passed their probe, and the balancer never does.
                for refused, instances in (((EAST,), [CENTRAL, WEST]), ((), [CENTRAL, EAST, WEST])):
                    result, calls = policy_pass(mode, fake, refuses_policy=refused)
                    self.assertIn(ADDRESS, result.writes[CANONICAL])
                    self.assert_policy_names(result, calls, instances)

    def test_nothing_trusted_goes_through_the_balancer_and_its_probes_use_only_the_signed_set(self) -> None:
        # The fleet attests only with Artifact Registry's fallback, so the
        # canonical set widens to a release outside the signed trust set. The
        # check through the balancer uses that wider set; the trusted probes
        # use only the signed one, and no trusted run goes through it.
        widened = "sha256:unsigned"
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                fake = four_regions()
                fake.capable = {DIGEST, widened}
                with mock.patch.object(reconciler, "attest_fleet_with_release_fallback",
                                       side_effect=lambda fleet, trusted: (
                                           [(inst, True) for inst in fleet], [*trusted, widened])):
                    result, calls = policy_pass(mode, fake)
                self.assert_policy_names(result, calls, [CENTRAL, EAST, WEST])
                trusted = [call for call in calls if host_of(call) in reconciler.TRUSTED_HOSTS]
                self.assertTrue(trusted)
                self.assertEqual({call[1] for call in trusted}, {DIGEST})
                self.assertEqual({call[0] for call in trusted}, {CENTRAL, EAST, WEST})
                through = [call for call in calls if call[0] == ADDRESS]
                self.assertTrue(through)
                self.assertEqual({call[1] for call in through}, {f"{DIGEST},{widened}"})


class PipelineTests(unittest.TestCase):
    """The derived names' probes start once a pass knows its instances and
    run while it checks the balancer (start_derived_probes); the records
    are the ones PolicyNameTests expects of every pass."""

    def test_the_policy_probes_run_while_the_balancer_is_checked(self) -> None:
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                probing = threading.Event()
                seen: dict[str, bool] = {}

                class Recorder(list):
                    def append(self, call) -> None:
                        super().append(call)
                        if call[3].get("confidential_host"):
                            probing.set()

                fake = four_regions()
                value = fake._value

                def health(name: str, result: object) -> object:
                    # The balancer's health is read only by its check, which
                    # waits here until a policy probe has begun.
                    if name == "health" and name not in seen:
                        seen[name] = probing.wait(5)
                    return value(name, result)

                fake._value = health
                calls: list = Recorder()
                with mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                        mock.patch.object(reconciler, "reconcile_trusted", RECONCILE_TRUSTED):
                    result = run_pass(mode, fake, serving=FOUR_REGIONS, real_confidential=True, attested=calls)
                self.assertEqual(seen, {"health": True})
                self.assertEqual(result.code, 0, result.log)
                for record in POLICY_RECORDS:
                    self.assertEqual(result.writes[record], sorted([CENTRAL, EAST, WEST]), record)
                self.assertEqual([call for call in calls if call[0] == ADDRESS and host_of(call) in POLICY_HOSTS], [])

    def test_in_the_job_the_balancer_is_checked_while_the_membership_records_are_written(self) -> None:
        # Each waits until the other has begun: run one after the other, the
        # first would wait out its five seconds, and the test fail. (Any other
        # pass writes them after the derived names, which wait for the check.)
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                writing, checking = threading.Event(), threading.Event()
                seen: dict[str, bool] = {}
                real_membership, real_check = reconciler.reconcile_membership, reconciler.evaluate_balancer

                def membership(*args, **kwargs):
                    writing.set()
                    seen.setdefault("the check began", checking.wait(5))
                    return real_membership(*args, **kwargs)

                def check(*args, **kwargs):
                    checking.set()
                    seen.setdefault("the membership began", writing.wait(5))
                    return real_check(*args, **kwargs)

                with mock.patch.object(reconciler, "reconcile_membership", side_effect=membership), \
                        mock.patch.object(reconciler, "evaluate_balancer", side_effect=check):
                    result = run_pass(mode, four_regions(), serving=FOUR_REGIONS, job=True)
                self.assertEqual(result.code, 0, result.log)
                self.assertEqual(seen, {"the check began": True, "the membership began": True})
                self.assertIn(f"reconcile: balancer setting is {mode}", result.log)
                for record in base.MEMBERSHIP_NAMES:
                    self.assertEqual(result.writes[record], sorted([CENTRAL, EAST, WEST]), record)


B7_ALARM = "reconcile: EMERGENCY gateway path check failed (B7); see docs/runbooks/gateway-balancer.md"


class CheckDeadlineTests(unittest.TestCase):
    """The balancer's check runs beside the writes. In the scheduled job the
    names that wait for it wait until their phase's deadline and no longer. A
    check that has not answered by then says nothing of the balancer: those
    names keep what they hold, none is written as if it had been withdrawn,
    the pass fails with its [FAIL] lines, and neither the lease's release nor
    the process waits for it. Outside the job it has no deadline."""

    ALERT = re.compile(r"^\[FAIL\] .*$", re.MULTILINE)
    DERIVED_CUT = ("[FAIL] the derived names (NYTE, confidential, Trusted) were not all reconciled: the derived "
                   "phase reached its deadline (the lines above say where); a name it cut short keeps its "
                   "last-good record")
    CANONICAL_CUT = ("[FAIL] the canonical phase reached its deadline (the ERROR line above): the canonical, "
                     "mirror and regional names it had not reconciled keep their last-good records")
    OUT_OF_TIME = "(?:the canonical phase|the balancer's check) reached its deadline"
    LAST_GOOD = {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": [CENTRAL, ADDRESS]}
                 for name in (CANONICAL, MIRROR)}

    def cut_pass(self, *, derived: float, canonical: float, hung: threading.Event, began=None, **kwargs):
        """A pass of the job under `mixed` whose balancer check waits for
        `hung`. Its derived phase ends `derived` real seconds after the run
        began, its canonical phase `canonical`."""
        real_check, over = reconciler.evaluate_balancer, threading.Event()

        def check(*args, **kwargs):
            if began is not None:
                began.append(threading.current_thread())
            hung.wait(30)
            # Left behind, it asks nothing: this pass's balancer is gone.
            return None if over.is_set() else real_check(*args, **kwargs)

        self.addCleanup(hung.set)
        job = 60.0
        with mock.patch.multiple(reconciler, RECONCILE_JOB_SECONDS=job, MEMBERSHIP_RESERVED_SECONDS=10.0,
                                 DERIVED_RESERVED_SECONDS=job - derived,
                                 CANONICAL_RESERVED_SECONDS=job - canonical), \
                mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "reconcile_trusted", RECONCILE_TRUSTED), \
                mock.patch.object(reconciler, "evaluate_balancer", side_effect=check):
            try:
                return run_pass("mixed", four_regions(), serving=FOUR_REGIONS, real_confidential=True, job=True,
                                lease=True, initial_dns={name: dict(record)
                                                         for name, record in self.LAST_GOOD.items()}, **kwargs)
            finally:
                over.set()

    def test_a_check_that_hangs_is_unknown_and_holds_up_neither_the_release_nor_the_process(self) -> None:
        hung, began = threading.Event(), []
        started = reconciler.time.monotonic()
        try:
            result = self.cut_pass(derived=1.0, canonical=1.5, hung=hung, began=began)
            took = reconciler.time.monotonic() - started
            # Still running, left behind: a daemon, which Python does not wait
            # for as the process exits.
            self.assertEqual([thread.is_alive() for thread in began], [True])
            self.assertEqual([thread.daemon for thread in began], [True])
        finally:
            hung.set()
            for thread in began:
                thread.join(10)
        self.assertLess(took, 20)
        self.assertEqual(result.code, 1, result.log)
        self.assertEqual(result.finished, [("execution-one", True)])
        self.assertEqual(self.ALERT.findall(result.log), [self.DERIVED_CUT, self.CANONICAL_CUT])
        # The membership records hold no balancer, and wait for no check of it.
        self.assertEqual({name for name in result.writes if not name.startswith("_acme-challenge.")},
                         set(base.MEMBERSHIP_NAMES))
        for name, record in self.LAST_GOOD.items():
            self.assertEqual(result.dns[name], record)
        for step in ("NYTE", "confidential", "Trusted"):
            self.assertIn(f"reconcile: {step} membership update failed: the derived phase reached its deadline\n",
                          result.log)
        # The wait for the check and the phase that waits end together: either
        # may say so first.
        self.assertRegex(result.log, f"reconcile: ERROR: {self.OUT_OF_TIME}; ")
        self.assertNotIn("BALANCER WITHDRAWN", result.log)
        self.assertNotIn("Publishing instance addresses", result.log)

    def test_a_check_late_for_the_derived_names_still_decides_the_canonical_ones(self) -> None:
        hung = threading.Event()
        real_stop = reconciler.stop_derived_probes

        def over(derived):
            # The derived phase is over; the check answers now.
            hung.set()
            return real_stop(derived)

        started = reconciler.time.monotonic()
        with mock.patch.object(reconciler, "stop_derived_probes", side_effect=over):
            result = self.cut_pass(derived=1.0, canonical=50.0, hung=hung)
        # The derived phase did not wait for it, which would have taken 30 s.
        self.assertLess(reconciler.time.monotonic() - started, 20)
        self.assertEqual(result.code, 1, result.log)
        self.assertEqual(result.finished, [("execution-one", True)])
        self.assertEqual(self.ALERT.findall(result.log), [self.DERIVED_CUT])
        for record in POLICY_RECORDS:
            self.assertNotIn(record, result.writes)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, WEST, ADDRESS]))
        self.assertEqual(result.writes[MIRROR], sorted([CENTRAL, EAST, WEST, ADDRESS]))
        self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
        self.assertEqual(result.log.count("reconcile: balancer setting is mixed; verified with"), 1)

    def test_below_the_floor_a_check_that_hangs_takes_the_address_out_of_no_record(self) -> None:
        for hangs in (True, False):
            hung, began = threading.Event(), []
            if not hangs:
                hung.set()
            with self.subTest(hangs=hangs):
                try:
                    result = self.cut_pass(derived=1.0 if hangs else 40.0, canonical=1.5 if hangs else 50.0,
                                           hung=hung, began=began, minimum=4)
                finally:
                    hung.set()
                    for thread in began:
                        thread.join(10)
                self.assertTrue(str(result.code).startswith("[FAIL] only 3 healthy (< MIN_HEALTHY=4); " + (
                    "the floor phase reached its deadline (the ERROR line above)" if hangs
                    else "refusing to shrink DNS")), result.code)
                self.assertEqual(result.finished, [("execution-one", False)])
                self.assertEqual(bool(re.search(
                    "(?m)^reconcile: ERROR: (?:the floor phase|the balancer's check) reached its deadline; the "
                    "canonical and mirror records it had not finished with are as they were", result.log)),
                    hangs, result.log)
                # The positive control: a check that answers takes it out.
                for name in (CANONICAL, MIRROR):
                    self.assertEqual(result.writes.get(name), None if hangs else [CENTRAL], name)

    def test_below_the_floor_the_probe_through_the_balancer_ends_by_the_canonical_deadline(self) -> None:
        # The check answers once the derived phase is over, so its verdict is
        # first read below the floor.
        hung, seen = threading.Event(), []
        real_stop, real_require = reconciler.stop_derived_probes, reconciler.BalancerPublisher.require_canonical

        def over(derived):
            hung.set()
            return real_stop(derived)

        def require(publisher, host):
            seen.append((reconciler._CALL.phase, reconciler._CALL.deadline))
            return real_require(publisher, host)

        started = balancer._monotonic()
        with mock.patch.object(reconciler, "stop_derived_probes", side_effect=over), \
                mock.patch.object(reconciler.BalancerPublisher, "require_canonical", require):
            result = self.cut_pass(derived=1.0, canonical=50.0, hung=hung, minimum=4)
        self.assertIn("[FAIL] only 3 healthy (< MIN_HEALTHY=4)", str(result.code))
        self.assertEqual([phase for phase, _deadline in seen], ["the floor phase"])
        self.assertAlmostEqual(seen[0][1] - started, 50.0, delta=10.0)

    def test_a_probe_of_the_check_that_is_cut_short_withdraws_nothing(self) -> None:
        # Two accepted images, one of them marked: the check attests every
        # target again, and one of those probes is cut at its deadline.
        fake = four_regions()
        fake.capable = {"sha256:new"}

        def again(fleet, digest):
            raise reconciler._deadline_reached()

        with mock.patch.object(reconciler, "attest_fleet_with_release_fallback",
                               side_effect=lambda fleet, trusted: (
                                   [(inst, True) for inst in fleet], ["sha256:old", "sha256:new"])), \
                mock.patch.object(reconciler, "_attest_instances", side_effect=again):
            result = run_pass("mixed", fake, serving=FOUR_REGIONS, job=True, lease=True,
                              initial_dns={name: dict(record) for name, record in self.LAST_GOOD.items()})
        self.assertEqual(result.code, 1, result.log)
        self.assertEqual(result.finished, [("execution-one", True)])
        self.assertEqual(self.ALERT.findall(result.log), [self.DERIVED_CUT, self.CANONICAL_CUT])
        self.assertIn("reconcile: ERROR: the balancer's check reached its deadline; ", result.log)
        for name, record in self.LAST_GOOD.items():
            self.assertEqual(result.dns[name], record)
        self.assertNotIn("BALANCER WITHDRAWN", result.log)

    def test_the_b7_alarm_is_raised_whatever_becomes_of_the_rest_of_the_check(self) -> None:
        # Its own answer is said as soon as it is in: by a pass that a changed
        # setting stops at its first write, before anything reads the check's
        # verdict, and by one whose deadline cuts the rest of the check short.
        # Once, as in the pass that reads the verdict. The pass that is stopped
        # is over before its check's worker has begun it: it is made all the
        # same (_end_run).
        def again(fleet, digest):
            raise reconciler._deadline_reached()

        for ends, later, code, failures in (
                ("ordinary", None, reconciler.BALANCER_EMERGENCY_STATUS, []), ("stopped", "off", 1, []),
                ("cut short", None, 1, [self.DERIVED_CUT, self.CANONICAL_CUT])):
            fake = four_regions()
            fake.spoof = True
            with self.subTest(ends=ends), contextlib.ExitStack() as stack:
                if ends == "cut short":
                    # As above: two accepted images, so every target is attested again.
                    fake.capable = {"sha256:new"}
                    stack.enter_context(mock.patch.object(
                        reconciler, "attest_fleet_with_release_fallback",
                        side_effect=lambda fleet, trusted: (
                            [(inst, True) for inst in fleet], ["sha256:old", "sha256:new"])))
                    stack.enter_context(mock.patch.object(reconciler, "_attest_instances", side_effect=again))
                if ends == "stopped":
                    stack.enter_context(base.held_until_shut_down("balancer-check"))
                result = run_pass("mixed", fake, later_mode=later, serving=FOUR_REGIONS, job=True, lease=True)
                self.assertEqual(result.code, code, result.log)
                self.assertEqual(self.ALERT.findall(result.log), failures)
                self.assertEqual("REFUSED: the balancer setting changed" in result.log, ends == "stopped")
                self.assertEqual("BALANCER WITHDRAWN" in result.log, ends == "ordinary")
                self.assertEqual(result.log.splitlines().count(B7_ALARM), 1, result.log)

    def test_a_check_not_begun_as_the_pass_ends_holds_up_the_release_until_its_deadline_at_most(self) -> None:
        # The check hangs. Begun as the run ends, it is left behind at the
        # canonical deadline; with that deadline already past, it never begins.
        for canonical, begins in ((1.5, 1), (0.0, 0)):
            hung, began = threading.Event(), []
            started = reconciler.time.monotonic()
            with self.subTest(begins=begins), base.held_until_shut_down("balancer-check"):
                try:
                    result = self.cut_pass(derived=0.0, canonical=canonical, hung=hung, began=began, later_mode="off")
                    took = reconciler.time.monotonic() - started
                finally:
                    hung.set()
                    for thread in began:
                        thread.join(10)
                self.assertEqual(len(began), begins)
                self.assertGreaterEqual(took, canonical)
                self.assertLess(took, 20)
                self.assertIn("REFUSED: the balancer setting changed", result.log)
                self.assertEqual((result.code, result.finished), (1, [("execution-one", False)]))

    def test_only_the_jobs_check_has_a_deadline_and_runs_where_it_can_be_left_behind(self) -> None:
        seen: list[tuple] = []
        real_check, real_answer_by = reconciler.evaluate_balancer, reconciler._answer_by
        waited: list[tuple] = []

        def check(*args, **kwargs):
            thread = threading.current_thread()
            seen.append((reconciler._CALL.deadline, reconciler._CALL.phase, thread.daemon))
            return real_check(*args, **kwargs)

        def answer_by(deadline, call, cut, *, worker):
            waited.append((deadline, cut, worker))
            return real_answer_by(deadline, call, cut, worker=worker)

        for job, bound, expected in (
                (True, (1155.0, "the balancer's check", True),
                 [(1155.0, "the balancer's check reached its deadline", "balancer-check")]),
                (False, (None, "the balancer's check", False), [])):
            seen.clear()
            waited.clear()
            with self.subTest(job=job), \
                    mock.patch.object(balancer, "_monotonic", return_value=1000.0), \
                    mock.patch.object(reconciler, "evaluate_balancer", side_effect=check), \
                    mock.patch.object(reconciler, "_answer_by", side_effect=answer_by):
                result = run_pass("mixed", four_regions(), serving=FOUR_REGIONS, job=job)
                self.assertEqual(result.code, 0, result.log)
                self.assertEqual(seen, [bound])
                self.assertEqual([call for call in waited if call[2] == "balancer-check"], expected)


class StayingTests(unittest.TestCase):
    """An instance that begins leaving its group after the derived names'
    probes started (start_derived_probes): once a step's probes have
    answered, and just before it writes, the pass reads the groups again
    (instances_staying) and leaves it out of that step's names and every
    one after, though its probes passed."""

    def test_an_instance_that_begins_leaving_after_its_probes_started_is_in_no_derived_name(self) -> None:
        for mode in ("mixed", "only"):
            for begins in ("before the NYTE step", "after the NYTE step"):
                with self.subTest(mode=mode, begins=begins):
                    self.assert_left_out(mode, begins)

    def assert_left_out(self, mode: str, begins: str) -> None:
        fake = four_regions()
        # The pass's own reads find nothing leaving; every read from then on,
        # east: from when the derived probes start, or from the confidential
        # step on.
        leaving = threading.Event()
        real_start, real_confidential = reconciler.start_derived_probes, reconciler.reconcile_confidential

        def start(*args, **kwargs):
            if begins == "before the NYTE step":
                leaving.set()
            return real_start(*args, **kwargs)

        def confidential(*args, **kwargs):
            leaving.set()
            return real_confidential(*args, **kwargs)

        fake.leaving = lambda groups: {"east"} if leaving.is_set() else set()
        calls: list = []
        with mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "reconcile_trusted", RECONCILE_TRUSTED), \
                mock.patch.object(reconciler, "start_derived_probes", side_effect=start), \
                mock.patch.object(reconciler, "reconcile_confidential", side_effect=confidential):
            result = run_pass(mode, fake, serving=FOUR_REGIONS, real_confidential=True, attested=calls)
        self.assertEqual(result.code, 0, result.log)
        nyte_policy = f"{reconciler.NYTE_API_HOSTS[1]}."
        for record in POLICY_RECORDS:
            expected = [CENTRAL, EAST, WEST] if record == nyte_policy and begins == "after the NYTE step" \
                else [CENTRAL, WEST]
            self.assertEqual(result.writes[record], sorted(expected), record)
        step = "NYTE" if begins == "before the NYTE step" else "confidential"
        self.assertIn(f"reconcile: leaving ['east'] out of the {step} names and every name after them",
                      result.log)
        if begins == "before the NYTE step":
            # East is a balancer target that the plain NYTE name no longer
            # has, so that name gets instance addresses, not the balancer's.
            self.assertEqual(result.writes[f"{reconciler.NYTE_API_HOSTS[0]}."], sorted([CENTRAL, WEST]))
        # The canonical names, written after those reads, leave it out of
        # their instance addresses; whether the balancer's address goes out
        # is decided on the set its verdict was checked against, as before.
        self.assertIn("reconcile: leaving ['east'] out of the canonical names", result.log)
        self.assertEqual(result.writes[CANONICAL],
                         sorted([CENTRAL, WEST, ADDRESS]) if mode == "mixed" else [ADDRESS])
        # Nor has the membership handed to the Route 53 copy, though the
        # pass's first read of its group found it staying.
        self.assertEqual(result.handover["addresses"], sorted([CENTRAL, WEST]))
        # No regional name has it, whatever its regional probe answered: the
        # regional probes start once the derived ones end, here before the
        # read that dropped it, and main() leaves its answer out
        # (ProbesAheadThroughTheLimiterTests has the probe skipped when the
        # drop comes first).
        self.assertNotIn("api-us-east4.quillrouter.com.", result.writes)
        self.assertLessEqual(len([call for call in calls if call[0] == EAST
                                  and host_of(call) == "api-us-east4.quillrouter.com"]), 1)
        self.assertIn("reconcile: leaving ['east'] out of the regional names", result.log)
        # Its group is read by the pass, and then before each step up to the
        # one that left it out; no step after reads it again.
        self.assertEqual(len([read for read in fake.leaving_asked if "us-east4" in read]),
                         2 if begins == "before the NYTE step" else 3)

    @contextlib.contextmanager
    def every_name(self):
        """Every derived name real; yields an event that is set once the derived probes start."""
        begun = threading.Event()
        real_start = reconciler.start_derived_probes

        def start(*args, **kwargs):
            begun.set()
            return real_start(*args, **kwargs)

        with mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "reconcile_trusted", RECONCILE_TRUSTED), \
                mock.patch.object(reconciler, "start_derived_probes", side_effect=start):
            yield begun

    UNREAD = "gcloud compute instance-groups managed failed after 3 attempts"

    @staticmethod
    def not_read(region: str, unread_from: str) -> str:
        # Who is staying is confirmed by the pass's first read alone.
        return f"reconcile: the instances of {GROUPS[region]} could not be read ({StayingTests.UNREAD}); " + (
            f"none of {region} is left out as leaving, or confirmed as staying, this pass"
            if unread_from == "the start" else f"no more of {region} is left out as leaving this pass")

    def test_a_group_that_cannot_be_read_changes_no_name(self) -> None:
        # One region's group, or every one, cannot be read, on any read of
        # the pass, or on any after its first. Each name is written as it is
        # when all can be, and the pass ends as it does then, in the job and
        # in any other pass. The membership records alone wait for their
        # members' own groups, if those cannot be read either (off_leaving
        # None), and with no marker they fail the pass, as they always did.
        for mode, job, regions in itertools.product(
                ("mixed", "only"), (True, False), (("us-west1",), ("us-central1", "us-east4", "us-west1"))):
            with self.every_name():
                readable = run_pass(mode, four_regions(), serving=FOUR_REGIONS, real_confidential=True, job=job)
            self.assertEqual(readable.code, 0, readable.log)
            for record in POLICY_RECORDS:
                self.assertEqual(readable.writes[record], sorted([CENTRAL, EAST, WEST]), record)
            for region, ip in (("us-central1", CENTRAL), ("us-east4", EAST), ("us-west1", WEST)):
                self.assertEqual(readable.writes[f"api-{region}.quillrouter.com."], [ip])
            for unread_from, members_leaving in (
                    ("the start", frozenset()), ("the start", None), ("the derived probes' start", frozenset())):
                fake = four_regions()
                with self.subTest(mode=mode, job=job, regions=regions, unread_from=unread_from,
                                  members_leaving=members_leaving), self.every_name() as begun:
                    def leaving(groups: dict[str, str]) -> set[str]:
                        if (begun.is_set() or unread_from == "the start") and groups.keys() & set(regions):
                            raise balancer.Unreadable(self.UNREAD)
                        return set()

                    fake.leaving = leaving
                    result = run_pass(mode, fake, serving=FOUR_REGIONS, real_confidential=True, job=job,
                                      off_leaving=members_leaving)
                    written, failures = dict(readable.writes), [
                        line for line in result.log.splitlines() if "[FAIL]" in line or "ERROR" in line]
                    if members_leaving is None:
                        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
                        failures = [line for line in failures if "membership" not in line]
                        for record in base.MEMBERSHIP_NAMES:
                            del written[record]
                    else:
                        self.assertEqual(result.code, 0, result.log)
                    self.assertEqual(result.writes, written)
                    self.assertEqual(failures, [])
                    self.assertNotIn("could not read again", result.log)
                    # Each is logged once, and not read again after that: the
                    # others are, for each of the four steps that ask.
                    for region in regions:
                        self.assertEqual(result.log.splitlines().count(self.not_read(region, unread_from)), 1,
                                         result.log)
                    self.assertEqual(result.log.count("could not be read ("), len(regions), result.log)
                    asked = [read[0] for read in fake.leaving_asked if isinstance(read, tuple)]
                    for region in ("us-central1", "us-east4", "us-west1"):
                        failed = 1 if unread_from == "the start" else 2
                        self.assertEqual(asked.count(region), failed if region in regions else 5, region)

    def test_beside_a_group_that_cannot_be_read_an_instance_leaving_another_is_left_out(self) -> None:
        # West's group cannot be read, on any read of the pass or on any after
        # its first; east begins leaving its own once the derived probes have
        # started. East leaves every name; west keeps its own.
        for mode, job, unread_from in itertools.product(
                ("mixed", "only"), (True, False), ("the start", "the derived probes' start")):
            fake = four_regions()
            with self.subTest(mode=mode, job=job, unread_from=unread_from), self.every_name() as begun:
                def leaving(groups: dict[str, str]) -> set[str]:
                    if "us-west1" in groups and (begun.is_set() or unread_from == "the start"):
                        raise balancer.Unreadable(self.UNREAD)
                    return {"east"} if begun.is_set() else set()

                fake.leaving = leaving
                result = run_pass(mode, fake, serving=FOUR_REGIONS, real_confidential=True, job=job)
                self.assertEqual(result.code, 0, result.log)
                self.assertNotIn("[FAIL]", result.log)
                for record in (*POLICY_RECORDS, f"{reconciler.NYTE_API_HOSTS[0]}."):
                    self.assertEqual(result.writes[record], sorted([CENTRAL, WEST]), record)
                self.assertEqual(result.writes[CANONICAL],
                                 sorted([CENTRAL, WEST, ADDRESS]) if mode == "mixed" else [ADDRESS])
                self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
                self.assertEqual(result.writes["api-us-west1.quillrouter.com."], [WEST])
                self.assertNotIn("api-us-east4.quillrouter.com.", result.writes)
                self.assertIn("reconcile: leaving ['east'] out of the NYTE names and every name after them", result.log)
                self.assertEqual(result.log.splitlines().count(self.not_read("us-west1", unread_from)), 1, result.log)

    def test_a_group_cut_short_beside_a_list_that_fails_ends_its_phase(self) -> None:
        # Once the derived probes have started, the list of running instances
        # fails, or answers what cannot be understood, while a group's read
        # beside it reaches its deadline. In the job that is the phase's
        # [FAIL], as it is with the list read; a list that fails beside groups
        # that answer pages nobody. In any other pass it is the read's 10 s,
        # and every name is written from probes made there.
        def fails() -> list[dict]:
            raise RuntimeError("gcloud compute instances list failed after 3 attempts")

        could_not = "could not read again which instances are still running and staying "
        lists = (("fails", fails, f"{could_not}(gcloud compute instances list failed after 3 attempts)"),
                 ("is not a list", lambda: {"items": []}, f"{could_not}(the instance listing could not be understood)"),
                 ("answers", lambda: base.FLEET_ROWS, None))
        for (listed, rows, failed), cut, job in itertools.product(lists, (True, False), (True, False)):
            if failed is None and not cut:
                continue
            fake = four_regions()
            with self.subTest(list=listed, cut=cut, job=job), self.every_name() as begun:
                def leaving(groups: dict[str, str]) -> set[str]:
                    if cut and begun.is_set() and "us-west1" in groups:
                        raise balancer.DeadlineReached("gcloud compute instance-groups managed reached its deadline")
                    return set()

                fake.leaving = leaving
                with mock.patch.object(reconciler, "_running_enclave_rows",
                                       side_effect=lambda: rows() if begun.is_set() else base.FLEET_ROWS):
                    result = run_pass("mixed", fake, serving=FOUR_REGIONS, real_confidential=True, job=job)
                alerts = CheckDeadlineTests.ALERT.findall(result.log)
                self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, WEST, ADDRESS]))
                if job:
                    self.assertEqual(result.code, 1, result.log)
                    self.assertEqual(alerts, [CheckDeadlineTests.DERIVED_CUT, CheckDeadlineTests.CANONICAL_CUT]
                                     if cut else [])
                    for record in (*POLICY_RECORDS, "api-us-central1.quillrouter.com."):
                        self.assertNotIn(record, result.writes)
                    self.assertIn("reconcile: NYTE membership update failed: " + (
                        "the derived phase reached its deadline while it read again which instances are still "
                        "running and staying" if cut else str(failed)) + "\n", result.log)
                else:
                    self.assertEqual(result.code, 0, result.log)
                    self.assertEqual(alerts, [])
                    for record in POLICY_RECORDS:
                        self.assertEqual(result.writes[record], sorted([CENTRAL, EAST, WEST]), record)
                    self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
                    self.assertIn(f"reconcile: {could_not}in 10 s; not using the nyte probes" if cut
                                  else f"reconcile: {failed}; not using the nyte probes", result.log)

    def test_with_the_setting_off_no_group_is_read_again(self) -> None:
        with untouched(), mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "reconcile_trusted", RECONCILE_TRUSTED):
            result = base.run_reconcile(pending=frozenset(), serving=FOUR_REGIONS, real_confidential=True)
        self.assertEqual(result.code, 0, result.log)
        for record in POLICY_RECORDS:
            self.assertEqual(result.writes[record], sorted([CENTRAL, EAST, WEST]), record)


class SentToTests(unittest.TestCase):
    """P4 judges the instances the balancer sends to: those it reports HEALTHY.

    A new instance answers its health check before it can attest (step 4,
    "Liveness answers before a VM can attest"; step 5, "Scale-out and the
    pass"). Listed and not HEALTHY, it gets no connection, so if it did not
    attest it is neither a failure nor counted."""

    def published(self, result) -> None:
        self.assertEqual(result.code, 0, result.log)
        self.assertNotIn("BALANCER WITHDRAWN", result.log)
        self.assertIn(ADDRESS, result.writes[CANONICAL])

    def withdrawn(self, result, reason: str) -> None:
        self.assertIn("BALANCER WITHDRAWN (setting mixed)", result.log)
        self.assertIn(reason, result.log)
        self.assertNotIn(ADDRESS, result.writes[CANONICAL])

    def test_a_new_instance_not_running_yet_keeps_the_balancer_published(self) -> None:
        for state in ("UNHEALTHY", "UNKNOWN", "DRAINING"):
            with self.subTest(state=state):
                fake = four_regions()
                fake.members["us-east4"].append(("fresh", state))
                result = run_pass("mixed", fake, serving=FOUR_REGIONS)
                self.published(result)
                self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, WEST, ADDRESS]))
                self.assertIn(f"reconcile: balancer: fresh in us-east4 did not attest, and the balancer "
                              f"reports it {state} and sends it nothing; it is not judged this pass", result.log)
                self.assertIn("reconcile: balancer setting is mixed; verified with 3 attested instance(s) behind "
                              "it; 1 listed instance(s) that the balancer sends nothing and that did not attest: "
                              "fresh in us-east4", result.log)

    def test_a_running_instance_not_ready_to_attest_keeps_the_balancer_published(self) -> None:
        fake = four_regions()
        fake.members["us-east4"] = [("east", "UNHEALTHY")]
        result = run_pass("mixed", fake, serving=FOUR_REGIONS, unhealthy=(EAST,))
        self.published(result)
        # Not attested, so under no name by its own address either.
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, WEST, ADDRESS]))

    def test_a_healthy_instance_that_fails_attestation_still_withdraws(self) -> None:
        result = run_pass("mixed", four_regions(), serving=FOUR_REGIONS, unhealthy=(EAST,))
        self.withdrawn(result, "balancer target east in us-east4 does not attest")
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, WEST]))
        fake = four_regions()
        fake.members["us-east4"].append(("stranger", "HEALTHY"))
        self.withdrawn(run_pass("mixed", fake, serving=FOUR_REGIONS),
                       "balancer target stranger in us-east4 was not reached by address")

    def test_health_that_cannot_be_read_still_withdraws(self) -> None:
        fake = four_regions()
        fake.health_error = balancer.Unreadable("the health listing was not a list")
        self.withdrawn(run_pass("mixed", fake, serving=FOUR_REGIONS), "the health listing was not a list")
        fake = four_regions()
        del fake.members["us-west1"]
        self.withdrawn(run_pass("mixed", fake, serving=FOUR_REGIONS),
                       "the balancer reported no health for us-west1's backend")

    def test_the_healthy_minimum_counts_only_healthy_attested_instances(self) -> None:
        # One healthy and attested; one attested but unhealthy; one healthy
        # in name only (it did not attest, so it withdraws on its own); and
        # unhealthy ones that did not attest. Only the first counts.
        fake = four_regions()
        fake.members["us-east4"] = [("east", "UNHEALTHY"), ("fresh", "UNHEALTHY")]
        fake.members["us-west1"] = [("west", "UNHEALTHY"), ("other", "UNKNOWN")]
        result = run_pass("mixed", fake, serving=FOUR_REGIONS)
        self.withdrawn(result, "only 1 attested, healthy instance(s) stand behind the balancer")
        # The same with a second healthy, attested instance is published.
        fake.members["us-west1"] = [("west", "HEALTHY"), ("other", "UNKNOWN")]
        self.published(run_pass("mixed", fake, serving=FOUR_REGIONS))

    def test_an_attested_instance_is_a_target_whatever_its_health(self) -> None:
        # So a name it does not qualify for keeps instance addresses (Q1).
        fake = four_regions()
        fake.members["us-west1"] = [("west", "UNHEALTHY")]
        with fake.installed(), contextlib.redirect_stderr(io.StringIO()):
            verdict = reconciler.evaluate_balancer(
                [({"name": n, "region": r, "ip": ip, "zone": f"{r}-a"}, True)
                 for n, r, ip in (("central", "us-central1", CENTRAL), ("east", "us-east4", EAST),
                                  ("west", "us-west1", WEST))],
                [DIGEST], set())
        self.assertTrue(verdict.eligible, verdict.reasons)
        self.assertEqual([inst["name"] for inst in verdict.targets], ["central", "east", "west"])
        self.assertEqual(verdict.unsent, ())

    def test_the_status_flag_and_the_mode_workflow_judge_the_same_way(self) -> None:
        fake = four_regions()
        fake.members["us-east4"].append(("fresh", "UNHEALTHY"))
        with fake.installed(), \
                mock.patch.object(reconciler, "trust_digests", return_value=[DIGEST]), \
                mock.patch.object(reconciler, "discover_instances", return_value=[
                    {"name": "central", "zone": "us-central1-a", "region": "us-central1", "ip": CENTRAL},
                    {"name": "east", "zone": "us-east4-b", "region": "us-east4", "ip": EAST},
                    {"name": "west", "zone": "us-west1-a", "region": "us-west1", "ip": WEST}]), \
                mock.patch.object(reconciler, "attest", return_value=True), \
                mock.patch.object(reconciler, "persistent_drains", return_value={}), \
                mock.patch.object(reconciler, "GCP_ENCLAVE_REGIONS", FOUR_REGIONS), \
                mock.patch.object(reconciler, "GCP_ENCLAVE_PENDING_REGIONS", frozenset()), \
                contextlib.redirect_stderr(io.StringIO()):
            publisher = reconciler.assess_balancer("mixed")
        self.assertTrue(publisher.eligible, publisher.withdrawn)
        self.assertEqual(publisher.verdict.unsent, ("fresh in us-east4",))
        self.assertEqual({region for region, _group in fake.leaving_asked}, {"us-central1", "us-east4", "us-west1"})

    def test_with_the_setting_off_nothing_is_judged_at_all(self) -> None:
        with untouched():
            result = base.run_reconcile(pending=frozenset(), serving=FOUR_REGIONS, unhealthy=(EAST,))
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, WEST]))
        self.assertNotIn("balancer", result.log.lower().replace("load balancer", ""))


class DrainFlagTests(unittest.TestCase):
    """With the balancer published, a drain takes the region out of it too."""

    def flag(self, mode: str, drains: dict, region: str, *, fake: Balancer | None = None,
             refusal: object = None, held: object = (), call=reconciler.update_persistent_drain, **kwargs):
        """`held` is what records_holding_the_balancer answers (asked with `off` only)."""
        fake = fake or Balancer()
        events: list[tuple] = []
        fake_set = fake._set_capacity

        def set_capacity(region_, value):
            events.append(("capacity", region_, value))
            return fake_set(region_, value)

        refusal_effect = refusal if isinstance(refusal, Exception) else None
        with fake.installed(), \
                mock.patch.object(balancer, "set_capacity", side_effect=set_capacity), \
                mock.patch.object(reconciler, "persistent_drains", return_value=dict(drains)), \
                mock.patch.object(reconciler, "observed_balancer_mode", return_value=mode), \
                mock.patch.object(reconciler, "set_dns_txt",
                                  side_effect=lambda zone, record, values: events.append(("txt", values))), \
                mock.patch.object(reconciler.time, "sleep",
                                  side_effect=lambda seconds: events.append(("sleep", seconds))), \
                mock.patch.object(reconciler, "region_balancer_refusal", return_value=refusal,
                                  side_effect=refusal_effect) as checked, \
                mock.patch.object(reconciler, "records_holding_the_balancer", return_value=list(held)
                                  if not isinstance(held, Exception) else None,
                                  side_effect=held if isinstance(held, Exception) else None) as asked, \
                contextlib.redirect_stderr(io.StringIO()) as log:
            try:
                returned = call(region, **kwargs)
            except Exception as exc:  # noqa: BLE001 - returned to the test
                returned = exc
        self.checked = checked
        self.asked = asked
        return returned, events, log.getvalue()

    def test_set_takes_the_region_out_then_waits_then_records_the_drain(self) -> None:
        returned, events, _ = self.flag("mixed", {}, "us-east4", enabled=True, origin="rollout:7")
        self.assertEqual(returned, {"us-east4": "rollout:7"})
        self.assertEqual(events, [
            ("capacity", "us-east4", 0),
            ("sleep", reconciler.BALANCER_DRAIN_SETTLE_SECONDS),
            ("txt", ['"v3;balancer=mixed;us-east4=rollout:7"']),
        ])
        self.assertEqual(reconciler.BALANCER_DRAIN_SETTLE_SECONDS, 90.0)

    def test_set_does_not_wait_when_the_region_was_already_out(self) -> None:
        fake = Balancer()
        fake.capacities["us-east4"] = 0.0
        _, events, _ = self.flag("only", {"us-east4": "rollout:7"}, "us-east4", fake=fake,
                                 enabled=True, origin="rollout:7")
        self.assertEqual(events, [("capacity", "us-east4", 0),
                                  ("txt", ['"v3;balancer=only;us-east4=rollout:7"'])])
        fake = Balancer()
        del fake.capacities["us-east4"]
        _, events, log = self.flag("mixed", {}, "us-east4", fake=fake, enabled=True)
        self.assertEqual([event[0] for event in events], ["capacity", "txt"])
        self.assertIn("not a backend", log)

    def test_start_takes_the_region_out_and_leaves_the_wait_and_the_record_to_others(self) -> None:
        settle = reconciler.BALANCER_DRAIN_SETTLE_SECONDS
        out = [("capacity", "us-east4", 0)]
        for mode, held in (("mixed", ()), ("only", ()), ("off", [CANONICAL]),
                           ("off", balancer.Unreadable("the balancer's address could not be read"))):
            with self.subTest(mode=mode, held=str(held)):
                returned, events, log = self.flag(mode, {}, "us-east4", held=held, call=reconciler.start_drain)
                self.assertEqual((returned, events), (settle, out))
                self.assertIn("us-east4's backend set to capacity 0", log)
        # Nothing to wait for: it was out, is no backend, or takes no callers.
        fake = Balancer()
        fake.capacities["us-east4"] = 0.0
        self.assertEqual(self.flag("only", {}, "us-east4", fake=fake, call=reconciler.start_drain)[:2], (0.0, out))
        fake = Balancer()
        del fake.capacities["us-east4"]
        self.assertEqual(self.flag("only", {}, "us-east4", fake=fake, call=reconciler.start_drain)[:2], (0.0, out))
        self.assertEqual(self.flag("off", {}, "us-east4", call=reconciler.start_drain)[:2], (0.0, []))
        # A region whose name is not one, or that cannot be taken out, is refused.
        returned, events, _ = self.flag("only", {}, "us-east4;x", call=reconciler.start_drain)
        self.assertIsInstance(returned, ValueError)
        self.assertEqual(events, [])
        fake = Balancer()
        fake.capacity_error = balancer.Unreadable("could not set the capacity of us-east4's backend to 0")
        returned, events, _ = self.flag("only", {}, "us-east4", fake=fake, call=reconciler.start_drain)
        self.assertIs(returned, fake.capacity_error)

    def test_a_set_after_a_start_records_the_drain_at_once(self) -> None:
        fake = Balancer()
        self.flag("only", {}, "us-east4", fake=fake, call=reconciler.start_drain)
        returned, events, _ = self.flag("only", {}, "us-east4", fake=fake, enabled=True, origin="rollout:7")
        self.assertEqual(returned, {"us-east4": "rollout:7"})
        self.assertEqual(events, [("capacity", "us-east4", 0),
                                  ("txt", ['"v3;balancer=only;us-east4=rollout:7"'])])

    def test_the_start_flag_prints_only_the_seconds_to_wait(self) -> None:
        for capacity, printed in ((1.0, "90\n"), (0.0, "0\n")):
            fake = Balancer()
            fake.capacities["us-east4"] = capacity
            with fake.installed(), \
                    mock.patch.object(reconciler, "persistent_drains", return_value={}), \
                    mock.patch.object(reconciler, "observed_balancer_mode", return_value="only"), \
                    mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt, \
                    mock.patch.object(reconciler.time, "sleep", side_effect=AssertionError("slept")), \
                    mock.patch.object(reconciler, "reconcile_singleflight", side_effect=AssertionError("lease")), \
                    mock.patch.object(sys, "argv", [str(base.SCRIPT), "--start-drain-region", "us-east4"]), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(reconciler.main(), 0)
            self.assertEqual(output.getvalue(), printed)
            self.assertEqual(fake.capacities["us-east4"], 0.0)
            set_dns_txt.assert_not_called()
        # One that cannot be taken out is a refusal, not a traceback, and prints no time.
        fake = Balancer()
        fake.capacity_error = balancer.Unreadable("could not set the capacity of us-east4's backend to 0")
        with fake.installed(), \
                mock.patch.object(reconciler, "persistent_drains", return_value={}), \
                mock.patch.object(reconciler, "observed_balancer_mode", return_value="only"), \
                mock.patch.object(sys, "argv", [str(base.SCRIPT), "--start-drain-region", "us-east4"]), \
                contextlib.redirect_stdout(io.StringIO()) as output, \
                self.assertRaises(SystemExit) as exit_:
            reconciler._main_unlocked()
        self.assertIn("[FAIL] us-east4 could not be taken out of the balancer", str(exit_.exception.code))
        self.assertEqual(output.getvalue(), "")

    def test_a_region_that_cannot_be_taken_out_is_not_recorded_as_drained(self) -> None:
        fake = Balancer()
        fake.capacity_error = balancer.Unreadable("could not set the capacity of us-east4's backend to 0")
        returned, events, _ = self.flag("mixed", {}, "us-east4", fake=fake, enabled=True)
        self.assertIsInstance(returned, balancer.Unreadable)
        self.assertEqual(events, [("capacity", "us-east4", 0)])
        # And the command line turns that into a refusal, not a traceback.
        with fake.installed(), \
                mock.patch.object(reconciler, "persistent_drains", return_value={}), \
                mock.patch.object(reconciler, "observed_balancer_mode", return_value="mixed"), \
                mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt, \
                mock.patch.object(sys, "argv", [str(base.SCRIPT), "--set-drain-region", "us-east4"]), \
                self.assertRaises(SystemExit) as exit_:
            reconciler._main_unlocked()
        self.assertIn("its drain was not recorded", str(exit_.exception.code))
        set_dns_txt.assert_not_called()

    def test_clear_records_first_and_then_puts_the_region_back(self) -> None:
        fake = Balancer()
        fake.capacities["us-east4"] = 0.0
        returned, events, _ = self.flag("mixed", {"us-east4": "rollout:7", "us-central1": "operator"},
                                        "us-east4", fake=fake, enabled=False)
        self.assertEqual(returned, {"us-central1": "operator"})
        self.assertEqual(events, [("txt", ['"v3;balancer=mixed;us-central1=operator"']),
                                  ("capacity", "us-east4", 1)])
        self.checked.assert_called_once_with("us-east4")

    def test_clear_leaves_a_region_out_when_it_may_not_take_balancer_traffic(self) -> None:
        for refusal in ("['east'] do not attest an image marked as reading the balancer's PROXY line",
                        balancer.Unreadable("the capability tags could not be listed"),
                        SystemExit("[FAIL] trust digest set looks wrong")):
            fake = Balancer()
            fake.capacities["us-east4"] = 0.0
            returned, events, log = self.flag("only", {"us-east4": "rollout:7"}, "us-east4",
                                              fake=fake, refusal=refusal, enabled=False)
            with self.subTest(refusal=refusal):
                # The drain is cleared all the same: the region is served by address.
                self.assertEqual(returned, {})
                self.assertEqual(events, [("txt", ['"v3;balancer=only"'])])
                self.assertEqual(fake.capacities["us-east4"], 0.0)
                self.assertIn("us-east4 stays OUT of the balancer", log)
                self.assertIn("--clear-drain-region us-east4 tries again", log)

    def test_clear_survives_a_capacity_that_cannot_be_restored(self) -> None:
        fake = Balancer()
        fake.capacities["us-east4"] = 0.0
        fake.capacity_error = balancer.Unreadable("could not set the capacity")
        returned, events, log = self.flag("mixed", {"us-east4": "rollout:7"}, "us-east4",
                                          fake=fake, enabled=False)
        self.assertEqual(returned, {})
        self.assertEqual(events, [("txt", ['"v3;balancer=mixed"']), ("capacity", "us-east4", 1)])
        self.assertIn("stays OUT of the balancer", log)

    def test_a_rollout_still_never_overwrites_an_operators_drain(self) -> None:
        returned, events, _ = self.flag("mixed", {"us-east4": "operator"}, "us-east4",
                                        enabled=True, origin="rollout:7")
        self.assertEqual(returned, {"us-east4": "operator"})
        self.assertEqual(events[-1], ("txt", ['"v3;balancer=mixed;us-east4=operator"']))

    def test_with_the_setting_off_no_capacity_is_touched_once_no_record_holds_the_balancer(self) -> None:
        for kwargs in ({"enabled": True}, {"enabled": False}):
            with untouched(), \
                    mock.patch.object(reconciler, "persistent_drains", return_value={"us-east4": "operator"}), \
                    mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt, \
                    mock.patch.object(reconciler.time, "sleep", side_effect=AssertionError("slept")), \
                    mock.patch.object(reconciler, "region_balancer_refusal",
                                      side_effect=AssertionError("checked")), \
                    mock.patch.object(reconciler, "records_holding_the_balancer", return_value=[]):
                reconciler.update_persistent_drain("us-east4", **kwargs)
            self.assertTrue(set_dns_txt.call_args.args[2][0].startswith('"v2'))

    def test_with_the_setting_off_drains_follow_the_balancer_while_a_record_holds_it(self) -> None:
        # The way back is not finished (below the floor with nothing to
        # publish in its place, say): callers still reach the balancer, so a
        # drain set now must take the region out of it, and a clear put it
        # back, as with the setting on. Unknown counts as held.
        for held in ([CANONICAL], [CANONICAL, MIRROR],
                     balancer.Unreadable("the balancer's address could not be read")):
            with self.subTest(held=str(held)):
                returned, events, log = self.flag("off", {}, "us-east4", held=held,
                                                  enabled=True, origin="rollout:7")
                self.assertEqual(returned, {"us-east4": "rollout:7"})
                self.assertEqual(events, [
                    ("capacity", "us-east4", 0),
                    ("sleep", reconciler.BALANCER_DRAIN_SETTLE_SECONDS),
                    ("txt", ['"v2;us-east4=rollout:7"']),
                ])
                self.assertIn("drains still follow the balancer", log)
                fake = Balancer()
                fake.capacities["us-east4"] = 0.0
                returned, events, _ = self.flag("off", {"us-east4": "rollout:7"}, "us-east4", fake=fake,
                                                held=held, enabled=False)
                self.assertEqual(returned, {})
                self.assertEqual(events, [("txt", ['"v2"']), ("capacity", "us-east4", 1)])
                self.checked.assert_called_once_with("us-east4")
        # With the setting on the records are not asked about.
        self.flag("mixed", {}, "us-east4", enabled=True)
        self.asked.assert_not_called()

    def test_with_the_setting_off_an_answer_that_says_nothing_counts_as_held(self) -> None:
        # Through the real reader (gcloud_json, then each record's listing):
        # an empty answer, or one that is not a list of record sets, is a
        # record that cannot be read, never one without the balancer's
        # address. So a drain set under `off` still takes the region out of
        # the balancer before it is recorded. Only [] is an absent record.
        for stdout, held in (("", True), (" \n", True), ("{}", True), ("null", True), ('{"error": 1}', True),
                             ("[1]", True), ('"text"', True), ("[]", False)):
            with self.subTest(stdout=stdout):
                fake = Balancer()
                events: list[tuple] = []

                def set_capacity(region: str, value: float, fake: Balancer = fake) -> str:
                    events.append(("capacity", region, value))
                    return fake._set_capacity(region, value)

                answer = subprocess.CompletedProcess([], 0, stdout=stdout, stderr="")
                with fake.installed(), \
                        mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                        mock.patch.object(reconciler.subprocess, "run", return_value=answer) as run, \
                        mock.patch.object(balancer, "set_capacity", side_effect=set_capacity), \
                        mock.patch.object(reconciler, "persistent_drains", return_value={}), \
                        mock.patch.object(reconciler, "observed_balancer_mode", return_value="off"), \
                        mock.patch.object(reconciler, "set_dns_txt",
                                          side_effect=lambda zone, record, values: events.append(("txt", values))), \
                        mock.patch.object(reconciler.time, "sleep"), \
                        contextlib.redirect_stderr(io.StringIO()) as log:
                    returned = reconciler.update_persistent_drain("us-east4", enabled=True, origin="rollout:7")
                self.assertEqual(returned, {"us-east4": "rollout:7"})
                recorded = ("txt", ['"v2;us-east4=rollout:7"'])
                if held:
                    self.assertEqual(events, [("capacity", "us-east4", 0), recorded])
                    self.assertIn("could not be read", log.getvalue())
                    self.assertIn("drains still follow the balancer", log.getvalue())
                else:
                    self.assertEqual(events, [recorded])
                self.assertNotIn(ADDRESS, log.getvalue())
                # Every command was a record listing, through the real reader.
                self.assertTrue(run.call_args_list)
                self.assertTrue(all(call.args[0][1:4] == ["dns", "record-sets", "list"]
                                    for call in run.call_args_list), run.call_args_list)

    def test_whether_a_record_holds_the_balancer_is_read_from_the_records_and_its_address(self) -> None:
        cases = {
            "the canonical name": ({CANONICAL: [ADDRESS], MIRROR: [CENTRAL]}, [CANONICAL]),
            "its mirror": ({CANONICAL: [CENTRAL, EAST], MIRROR: [CENTRAL, ADDRESS]}, [MIRROR]),
            "neither": ({CANONICAL: [CENTRAL, EAST], MIRROR: [CENTRAL, EAST]}, []),
            "no records": ({}, []),
            # Where reconcile_nyte publishes the balancer's address too.
            "the plain NYTE name": ({CANONICAL: [CENTRAL, EAST], NYTE: [ADDRESS]}, [NYTE]),
            "a GEO record": ({CANONICAL: {"geo": [CENTRAL, ADDRESS]}}, [CANONICAL]),
        }

        def row(record: str, values) -> dict:
            if isinstance(values, dict):
                items = [{"location": "us-east4", "rrdatas": values["geo"]}]
                return {"name": record, "type": "A", "routingPolicy": {"geo": {"items": items}}}
            return {"name": record, "type": "A", "rrdatas": values}

        for name, (records, held) in cases.items():
            with self.subTest(name), Balancer().installed(), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler, "current_dns_record", side_effect=lambda zone, record, kind: (
                        row(record, records[record]) if record in records else None)):
                self.assertEqual(reconciler.records_holding_the_balancer(), held)
        # Not where the NYTE names are not published.
        with Balancer().installed(), mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", False), \
                mock.patch.object(reconciler, "current_dns_record", side_effect=lambda zone, record, kind: (
                    row(record, [ADDRESS]) if record == NYTE else None)) as read:
            self.assertEqual(reconciler.records_holding_the_balancer(), [])
        self.assertNotIn(NYTE, [call.args[1] for call in read.call_args_list])
        fake = Balancer()
        fake.address = balancer.Unreadable("the balancer's address could not be read")
        with fake.installed(), self.assertRaises(balancer.Unreadable):
            reconciler.records_holding_the_balancer()

    # The record while a flag is busy. A set waits out the settle time and a
    # clear attests the region; an operator can write the record in either
    # wait, and the flag must not write over it from what it read before.

    def raced(self, record: str, region: str, *, during_settle=None, during_check=None,
              fake: Balancer | None = None, **kwargs):
        """The flag against a real record that `during_settle` / `during_check`
        may rewrite: called once, inside the settle wait or the clear's check."""
        fake = fake or Balancer()
        store = {"value": [record]}
        writes: list[list[str]] = []
        pending = {"settle": during_settle, "check": during_check}

        def once(name: str) -> None:
            hook, pending[name] = pending[name], None
            if hook is not None:
                hook()

        def set_dns_txt(zone, name, values):
            store["value"] = list(values)
            writes.append(list(values))

        def refusal(region_):
            once("check")
            return None

        # persistent_drains() runs for real here and remembers the setting it
        # read; the patch puts that memory back for the tests that follow.
        with fake.installed(), \
                mock.patch.object(reconciler, "_OBSERVED_BALANCER_MODE", "off"), \
                mock.patch.object(reconciler, "current_dns_txt",
                                  side_effect=lambda zone, name: list(store["value"])), \
                mock.patch.object(reconciler, "set_dns_txt", side_effect=set_dns_txt), \
                mock.patch.object(reconciler.time, "sleep", side_effect=lambda seconds: once("settle")), \
                mock.patch.object(reconciler, "region_balancer_refusal", side_effect=refusal), \
                contextlib.redirect_stderr(io.StringIO()) as log:
            try:
                returned = reconciler.update_persistent_drain(region, **kwargs)
            except Exception as exc:  # noqa: BLE001 - returned to the test
                returned = exc
        return types.SimpleNamespace(returned=returned, record=store["value"], writes=writes,
                                     fake=fake, log=log.getvalue())

    def test_an_off_set_during_the_settle_wait_is_not_undone(self) -> None:
        # The documented way back, from a laptop, while a rollout's drain waits.
        def operator() -> None:
            self.assertEqual(reconciler.set_balancer_mode("off"), 0)

        result = self.raced('"v3;balancer=mixed;us-central1=operator"', "us-east4",
                            during_settle=operator, enabled=True, origin="rollout:7")
        self.assertEqual(result.writes, [
            ['"v2;us-central1=operator"'],                       # the operator's off
            ['"v2;us-central1=operator;us-east4=rollout:7"'],    # the drain, still off
        ])
        self.assertEqual(reconciler.parse_drain_record(result.record),
                         ("off", {"us-central1": "operator", "us-east4": "rollout:7"}))
        self.assertEqual(result.returned, {"us-central1": "operator", "us-east4": "rollout:7"})
        self.assertEqual(result.fake.capacities["us-east4"], 0.0)

    def test_a_drain_recorded_during_the_settle_wait_is_kept(self) -> None:
        def operator() -> None:
            reconciler.update_persistent_drain("us-central1", enabled=True, origin="operator")

        result = self.raced('"v3;balancer=mixed"', "us-east4",
                            during_settle=operator, enabled=True, origin="rollout:7")
        self.assertEqual(reconciler.parse_drain_record(result.record),
                         ("mixed", {"us-central1": "operator", "us-east4": "rollout:7"}))
        self.assertEqual(result.fake.capacities["us-central1"], 0.0)
        self.assertEqual(result.fake.capacities["us-east4"], 0.0)
        # And a drain cleared meanwhile stays cleared.
        def cleared() -> None:
            reconciler.update_persistent_drain("us-central1", enabled=False)

        fake = Balancer()
        fake.capacities["us-central1"] = 0.0
        result = self.raced('"v3;balancer=mixed;us-central1=operator"', "us-east4", fake=fake,
                            during_settle=cleared, enabled=True, origin="rollout:7")
        self.assertEqual(reconciler.parse_drain_record(result.record), ("mixed", {"us-east4": "rollout:7"}))

    def test_an_operators_drain_of_the_same_region_during_the_wait_stays_the_operators(self) -> None:
        def operator() -> None:
            reconciler.update_persistent_drain("us-east4", enabled=True, origin="operator")

        result = self.raced('"v3;balancer=mixed"', "us-east4",
                            during_settle=operator, enabled=True, origin="rollout:7")
        self.assertEqual(reconciler.parse_drain_record(result.record), ("mixed", {"us-east4": "operator"}))
        self.assertEqual(result.returned, {"us-east4": "operator"})
        # An operator's own drain still takes a rollout's entry over.
        def rollout() -> None:
            reconciler.update_persistent_drain("us-east4", enabled=True, origin="rollout:7")

        result = self.raced('"v3;balancer=mixed"', "us-east4",
                            during_settle=rollout, enabled=True, origin="operator")
        self.assertEqual(reconciler.parse_drain_record(result.record), ("mixed", {"us-east4": "operator"}))

    def test_a_record_that_cannot_be_read_after_the_wait_is_not_written_from_memory(self) -> None:
        store_garbage: list = []

        def broken() -> None:
            store_garbage.append(True)
            raise_on_read["on"] = True

        raise_on_read = {"on": False}
        fake = Balancer()
        writes: list = []

        def current(zone, name):
            if raise_on_read["on"]:
                raise RuntimeError("gcloud dns record-sets list failed")
            return ['"v3;balancer=mixed"']

        with fake.installed(), \
                mock.patch.object(reconciler, "_OBSERVED_BALANCER_MODE", "off"), \
                mock.patch.object(reconciler, "current_dns_txt", side_effect=current), \
                mock.patch.object(reconciler, "set_dns_txt",
                                  side_effect=lambda zone, name, values: writes.append(values)), \
                mock.patch.object(reconciler.time, "sleep", side_effect=lambda seconds: broken()), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaisesRegex(RuntimeError, "record-sets list failed"):
            reconciler.update_persistent_drain("us-east4", enabled=True, origin="rollout:7")
        self.assertEqual(store_garbage, [True])
        self.assertEqual(writes, [])
        # Out of the balancer, not marked drained: the safe side of an interruption.
        self.assertEqual(fake.capacities["us-east4"], 0.0)

    def test_a_drain_recorded_while_a_clear_checks_the_region_keeps_it_out(self) -> None:
        def operator() -> None:
            reconciler.update_persistent_drain("us-east4", enabled=True, origin="operator")

        fake = Balancer()
        fake.capacities["us-east4"] = 0.0
        result = self.raced('"v3;balancer=mixed;us-east4=rollout:7"', "us-east4", fake=fake,
                            during_check=operator, enabled=False)
        self.assertEqual(reconciler.parse_drain_record(result.record), ("mixed", {"us-east4": "operator"}))
        # Marked drained, so it must not be a balancer target.
        self.assertEqual(fake.capacities["us-east4"], 0.0)
        self.assertNotIn(("set_capacity", "us-east4", 1), fake.calls)
        self.assertIn("us-east4 was drained again while this clear was checking it", result.log)
        self.assertNotIn("stays OUT of the balancer", result.log)

    def test_a_clear_that_cannot_read_the_record_again_leaves_the_region_out(self) -> None:
        fake = Balancer()
        fake.capacities["us-east4"] = 0.0
        reads = {"count": 0}

        def current(zone, name):
            reads["count"] += 1
            if reads["count"] > 1:
                raise RuntimeError("gcloud dns record-sets list failed")
            return ['"v3;balancer=mixed;us-east4=rollout:7"']

        with fake.installed(), \
                mock.patch.object(reconciler, "_OBSERVED_BALANCER_MODE", "off"), \
                mock.patch.object(reconciler, "current_dns_txt", side_effect=current), \
                mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt, \
                mock.patch.object(reconciler, "region_balancer_refusal", return_value=None), \
                contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertEqual(reconciler.update_persistent_drain("us-east4", enabled=False), {})
        set_dns_txt.assert_called_once()
        self.assertEqual(reads["count"], 2)
        self.assertEqual(fake.capacities["us-east4"], 0.0)
        self.assertIn("us-east4 stays OUT of the balancer", log.getvalue())


class RegionRefusalTests(unittest.TestCase):
    FLEET = [{"name": "east", "zone": "us-east4-b", "region": "us-east4", "ip": EAST},
             {"name": "east2", "zone": "us-east4-b", "region": "us-east4", "ip": "203.0.113.20"},
             {"name": "central", "zone": "us-central1-a", "region": "us-central1", "ip": CENTRAL}]

    def refusal(self, *, members=None, capable=("sha256:new",), trusted=("sha256:old", "sha256:new"),
                recent=(), failing=(), fleet=None, excluded=frozenset(), region="us-east4"):
        fake = Balancer()
        fake.members["us-east4"] = members if members is not None else [("east", "HEALTHY"), ("east2", "HEALTHY")]
        fake.capable = set(capable)
        self.asked: list[tuple] = []

        def attest_instances(instances, digest):
            self.asked.append((sorted(inst["name"] for inst in instances), digest))
            return [(inst, inst["name"] not in failing) for inst in instances]

        with fake.installed(), \
                mock.patch.object(reconciler, "discover_instances",
                                  return_value=self.FLEET if fleet is None else fleet), \
                mock.patch.object(reconciler, "trust_digests", return_value=list(trusted)), \
                mock.patch.object(reconciler, "recent_release_digests", return_value=list(recent)), \
                mock.patch.object(reconciler, "_attest_instances", side_effect=attest_instances), \
                mock.patch.object(reconciler, "canonical_excluded_regions", return_value=set(excluded)):
            return reconciler.region_balancer_refusal(region)

    def test_a_region_whose_instances_all_attest_a_marked_image_may_go_back(self) -> None:
        self.assertIsNone(self.refusal())
        self.assertEqual(self.asked, [(["east", "east2"], "sha256:new")])
        self.assertIsNone(self.refusal(trusted=("sha256:old",), recent=("sha256:new",)))

    def test_a_region_on_an_image_from_before_the_floor_stays_out(self) -> None:
        self.assertIn("['east2'] do not attest an image marked", self.refusal(failing=("east2",)))
        self.assertIn("no accepted image is marked", self.refusal(capable=("sha256:other",)))
        self.assertEqual(self.asked, [])

    def test_a_region_with_a_target_this_check_could_not_reach_stays_out(self) -> None:
        self.assertIn("lists ['hidden']", self.refusal(members=[("east", "HEALTHY"), ("hidden", "HEALTHY")]))
        self.assertIn("no running instance", self.refusal(fleet=[]))
        self.assertIn("excluded from canonical traffic", self.refusal(excluded=frozenset({"us-east4"})))
        self.assertIn("reported no health", self.refusal(region="us-west1", fleet=self.FLEET))


def template(name: str, reference: str) -> dict:
    return {"name": name, "properties": {"metadata": {"items": [
        {"key": "tee-env-QUILL_API_HOST", "value": "api.quillrouter.com"},
        {"key": "tee-image-reference", "value": reference}]}}}


class SetModeTests(unittest.TestCase):
    NEW, OLD = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    IMAGE = "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi"

    def set_mode(self, target: str, *, current: str = "off", drains: dict | None = None,
                 fake: Balancer | None = None, templates: dict | None = None, geo: bool = False,
                 eligible: bool = True, later_drains: dict | None = None, **kwargs):
        fake = fake or Balancer()
        fake.capable = {self.NEW}
        drains = dict(drains or {})
        events: list[tuple] = []
        reads = {"count": 0}

        def persistent() -> dict:
            reads["count"] += 1
            if later_drains is not None and reads["count"] > 1:
                return dict(later_drains)
            return dict(drains)

        def gcloud_json(args: list[str]) -> object:
            if args[:3] == ["compute", "instance-templates", "list"]:
                prefix = args[args.index("--filter") + 1]
                for region, answer in (templates or {}).items():
                    if GROUPS[region].replace("-mig-", "-tpl-") in prefix:
                        return answer
                short = prefix.split("quill-enclave-tpl-")[1].split("-[")[0]
                return [template(f"quill-enclave-tpl-{short}-009", f"{self.IMAGE}@{self.NEW}"),
                        template(f"quill-enclave-tpl-{short}-008", f"{self.IMAGE}:gcp-release-abc1234")]
            if args[:4] == ["artifacts", "docker", "images", "describe"]:
                return {"image_summary": {"digest": self.OLD if args[4].endswith("old") else self.NEW}}
            raise AssertionError(f"unexpected read: {args}")

        verdict = reconciler.BalancerVerdict(
            eligible=eligible, reasons=() if eligible else ("the balancer is not well",),
            emergency=False, inconsistent=False, address=ADDRESS, targets=(), capable=self.NEW)

        def assess(mode: str):
            events.append(("assess", mode, dict(fake.capacities)))
            return reconciler.BalancerPublisher(mode, verdict)

        with fake.installed(), \
                mock.patch.object(balancer, "gcloud_json", side_effect=gcloud_json), \
                mock.patch.object(reconciler, "CANONICAL_GEO", geo), \
                mock.patch.object(reconciler, "persistent_drains", side_effect=persistent), \
                mock.patch.object(reconciler, "observed_balancer_mode", return_value=current), \
                mock.patch.object(reconciler, "assess_balancer", side_effect=assess), \
                mock.patch.object(reconciler, "set_dns_txt",
                                  side_effect=lambda zone, record, values: events.append(("txt", values))), \
                contextlib.redirect_stderr(io.StringIO()) as log:
            code = reconciler.set_balancer_mode(target, **kwargs)
        self.fake = fake
        return code, events, log.getvalue()

    def test_off_is_never_refused_and_changes_no_capacity(self) -> None:
        for current in ("off", "mixed", "only"):
            with untouched():
                with mock.patch.object(reconciler, "persistent_drains",
                                       return_value={"us-east4": "rollout:7"}), \
                        mock.patch.object(reconciler, "observed_balancer_mode", return_value=current), \
                        mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt, \
                        mock.patch.object(reconciler, "assess_balancer", side_effect=AssertionError), \
                        contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(reconciler.set_balancer_mode("off"), 0)
            set_dns_txt.assert_called_once_with(
                reconciler.DNS_ZONE, reconciler.DRAIN_RECORD, ['"v2;us-east4=rollout:7"'])

    def test_only_is_held_to_everything_mixed_is_and_needs_no_override(self) -> None:
        # The refusal of `only` (and the flag that overrode it) is gone: `only`
        # earns the setting by the checks `mixed` does, and nothing more.
        fake = Balancer()
        fake.capacities.update({"us-central1": 0.0, "us-east4": 1.0})
        code, events, _ = self.set_mode("only", fake=fake, drains={"us-east4": "operator"})
        self.assertEqual(code, 0)
        self.assertEqual(events, [
            ("assess", "only", {"us-central1": 1.0, "us-east4": 0.0, "europe-west4": 1.0}),
            ("txt", ['"v3;balancer=only;us-east4=operator"']),
        ])
        code, events, log = self.set_mode("only", eligible=False)
        self.assertEqual(code, 1)
        self.assertEqual([event[0] for event in events], ["assess"])
        self.assertIn("balancer setting unchanged (off)", log)
        code, events, log = self.set_mode("only", later_drains={"us-east4": "rollout:7"})
        self.assertEqual(code, 1)
        self.assertFalse([event for event in events if event[0] == "txt"])
        self.assertIn("persistent drains changed", log)

    def test_mixed_normalizes_capacities_verifies_and_then_writes(self) -> None:
        fake = Balancer()
        fake.capacities.update({"us-central1": 0.0, "us-east4": 1.0})
        code, events, _ = self.set_mode("mixed", fake=fake, drains={"us-east4": "operator"})
        self.assertEqual(code, 0)
        # Assessed only after the drained region was taken out and the others put in.
        self.assertEqual(events, [
            ("assess", "mixed", {"us-central1": 1.0, "us-east4": 0.0, "europe-west4": 1.0}),
            ("txt", ['"v3;balancer=mixed;us-east4=operator"']),
        ])

    def test_mixed_is_refused_and_nothing_changes(self) -> None:
        old_template = {"us-east4": [template("quill-enclave-tpl-useast4-009", f"{self.IMAGE}@{self.NEW}"),
                                     template("quill-enclave-tpl-useast4-008", f"{self.IMAGE}:old")]}
        unpinned = {"us-east4": [template("quill-enclave-tpl-useast4-009", f"{self.IMAGE}@{self.OLD}")]}
        no_marker = Balancer()
        no_marker.marker = False
        unreadable = Balancer()
        unreadable.service_error = balancer.Unreadable("backend service could not be read")
        liveness = Balancer()
        liveness.readiness = False
        unreadable_check = Balancer()
        unreadable_check.readiness = balancer.Unreadable("health check tr-gateway-liveness could not be read")
        cases = {
            "the balancer's health check is not the gateway's readiness answer": {"fake": liveness},
            "health check tr-gateway-liveness could not be read": {"fake": unreadable_check},
            "a rollout drain is set for ['us-east4']": {"drains": {"us-east4": "rollout:7"}},
            "GEO routing is on": {"geo": True},
            "not marked as one whose backends Terraform leaves alone": {"fake": no_marker},
            "backend service could not be read": {"fake": unreadable},
            "us-east4: template quill-enclave-tpl-useast4-008 carries an image that is not marked": {
                "templates": old_template},
            "us-east4: template quill-enclave-tpl-useast4-009 carries an image that is not marked": {
                "templates": unpinned},
            "us-east4: no instance template was found": {"templates": {"us-east4": []}},
        }
        for target in ("mixed", "only"):
            for message, kwargs in cases.items():
                with self.subTest(target=target, message=message):
                    code, events, log = self.set_mode(target, **kwargs)
                    self.assertEqual((code, events), (1, []))
                    self.assertIn(message, log)
                    self.assertIn("nothing was changed", log)
                    self.assertFalse([call for call in self.fake.calls if call[0] == "set_capacity"])

    def test_a_balancer_that_is_not_publishable_now_leaves_the_setting_alone(self) -> None:
        code, events, log = self.set_mode("mixed", eligible=False)
        self.assertEqual(code, 1)
        self.assertEqual([event[0] for event in events], ["assess"])
        self.assertIn("balancer setting unchanged (off)", log)

    def test_a_capacity_that_cannot_be_set_leaves_the_setting_alone(self) -> None:
        fake = Balancer()
        fake.capacities["us-east4"] = 0.0
        fake.capacity_error = balancer.Unreadable("could not set the capacity")
        code, events, _ = self.set_mode("mixed", fake=fake)
        self.assertEqual((code, events), (1, []))

    def test_a_drain_set_while_it_checked_leaves_the_setting_alone(self) -> None:
        code, events, log = self.set_mode("mixed", later_drains={"us-east4": "rollout:7"})
        self.assertEqual(code, 1)
        self.assertFalse([event for event in events if event[0] == "txt"])
        self.assertIn("persistent drains changed", log)

    def test_the_two_newest_templates_are_what_a_rollback_would_restore(self) -> None:
        asked: list[list[str]] = []

        def gcloud_json(args: list[str]) -> object:
            asked.append(args)
            if args[:3] == ["compute", "instance-templates", "list"]:
                return [template("quill-enclave-tpl-useast4-002", f"{self.IMAGE}@{self.NEW}"),
                        template("quill-enclave-tpl-useast4-001", f"{self.IMAGE}:release")]
            return {"image_summary": {"digest": self.NEW}}

        backends = [balancer.Backend("us-east4", "quill-enclave-mig-useast4", 1.0)]
        with mock.patch.object(balancer, "gcloud_json", side_effect=gcloud_json), \
                mock.patch.object(balancer, "capable_digests", return_value={self.NEW}):
            self.assertEqual(reconciler.rollback_template_refusals(backends), [])
        self.assertEqual(asked[0], [
            "compute", "instance-templates", "list", "--filter", "name~^quill-enclave-tpl-useast4-[0-9]+$",
            "--sort-by=~creationTimestamp", "--limit", "2"])
        # A reference by tag is resolved to its digest; one by digest is read as it is.
        self.assertEqual(asked[1:], [["artifacts", "docker", "images", "describe", f"{self.IMAGE}:release"]])
        with mock.patch.object(balancer, "gcloud_json", side_effect=gcloud_json), \
                mock.patch.object(balancer, "capable_digests", return_value={self.OLD}):
            self.assertEqual(len(reconciler.rollback_template_refusals(backends)), 2)
        with mock.patch.object(balancer, "capable_digests", return_value={self.NEW}):
            self.assertIn("cannot name the templates", reconciler.rollback_template_refusals(
                [balancer.Backend("us-east4", "some-group", 1.0)])[0])


class CommandLineTests(unittest.TestCase):
    def run_main(self, *arguments: str, **patches: object):
        with contextlib.ExitStack() as stack:
            stack.enter_context(base.balancer_address_unread())
            stack.enter_context(mock.patch.object(sys, "argv", [str(base.SCRIPT), *arguments]))
            mocks = {name: stack.enter_context(mock.patch.object(reconciler, name, **spec))
                     for name, spec in patches.items()}
            out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            try:
                code: object = reconciler.main()
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue(), mocks

    def test_the_new_flags_take_no_reconcile_lease(self) -> None:
        lease = {"side_effect": AssertionError("took the lease")}
        code, out, _, _ = self.run_main(
            "--balancer-mode", reconcile_singleflight=lease,
            persistent_drains={"return_value": {}},
            observed_balancer_mode={"return_value": "mixed"})
        self.assertEqual((code, out), (0, "mixed\n"))
        code, _, _, mocks = self.run_main(
            "--set-balancer-mode", "off", reconcile_singleflight=lease,
            set_balancer_mode={"return_value": 0})
        self.assertEqual(code, 0)
        mocks["set_balancer_mode"].assert_called_once_with("off")
        code, _, _, mocks = self.run_main(
            "--set-balancer-mode=only", reconcile_singleflight=lease,
            set_balancer_mode={"return_value": 1})
        self.assertEqual(code, 1)
        mocks["set_balancer_mode"].assert_called_once_with("only")
        code, _, _, _ = self.run_main("--balancer-status", reconcile_singleflight=lease,
                                      report_balancer_status={"return_value": 1})
        self.assertEqual(code, 1)

    def test_the_setting_takes_the_three_values_and_the_old_override_is_gone(self) -> None:
        override = "--override-" + "only-blockers"  # spelled in two parts: see WiringTests
        for arguments in (("--set-balancer-mode", "only", override),
                          (override,), ("--set-balancer-mode", "on"),
                          ("--set-balancer-mode", "mixed", "--apply"),
                          ("--balancer-mode", "--balancer-status")):
            with mock.patch.object(sys, "argv", [str(base.SCRIPT), *arguments]), \
                    mock.patch.object(reconciler, "set_balancer_mode", side_effect=AssertionError), \
                    mock.patch.object(reconciler, "trust_digests", side_effect=AssertionError), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as refused:
                reconciler._main_unlocked()
            self.assertEqual(refused.exception.code, 2, arguments)

    def test_status_says_why_without_the_address(self) -> None:
        verdict = reconciler.BalancerVerdict(
            eligible=False, reasons=(f"something about {ADDRESS}",), emergency=False, inconsistent=False,
            address=ADDRESS, targets=(), capable="")
        publisher = reconciler.BalancerPublisher("mixed", verdict)
        # Read at the start of the run, or not: no address is printed either way.
        for answer, shown in ((ADDRESS, "<balancer>"), (balancer.Unreadable("no address"), "<address>")):
            with self.subTest(readable=not isinstance(answer, Exception)), \
                    mock.patch.object(balancer, "address", side_effect=[answer]):
                code, out, err, mocks = self.run_main(
                    "--balancer-status", persistent_drains={"return_value": {}},
                    observed_balancer_mode={"return_value": "off"},
                    assess_balancer={"return_value": publisher})
            self.assertEqual(code, 1)
            self.assertIn("balancer setting: off", out)
            self.assertIn(f"something about {shown}", out)
            self.assertNotIn(ADDRESS, out + err)
            # With the setting off it asks what mixed would need.
            mocks["assess_balancer"].assert_called_once_with("mixed")

    def test_status_raises_the_b7_alarm_once_and_exits_1(self) -> None:
        for spoof in (True, False):
            fake = four_regions()
            fake.spoof = spoof
            with self.subTest(spoof=spoof), fake.installed(), \
                    mock.patch.object(reconciler, "GCP_ENCLAVE_REGIONS", FOUR_REGIONS), \
                    mock.patch.object(reconciler, "GCP_ENCLAVE_PENDING_REGIONS", frozenset()):
                code, out, err, _ = self.run_main(
                    "--balancer-status", persistent_drains={"return_value": {}},
                    observed_balancer_mode={"return_value": "only"}, trust_digests={"return_value": [DIGEST]},
                    discover_instances={"return_value": [
                        {"name": "central", "zone": "us-central1-a", "region": "us-central1", "ip": CENTRAL},
                        {"name": "east", "zone": "us-east4-b", "region": "us-east4", "ip": EAST},
                        {"name": "west", "zone": "us-west1-a", "region": "us-west1", "ip": WEST}]},
                    attest={"return_value": True})
                self.assertEqual(code, 1 if spoof else 0, out + err)
                self.assertEqual((out + err).splitlines().count(B7_ALARM), 1 if spoof else 0, out + err)
                self.assertEqual(out, "balancer setting: only\n" + (
                    "the balancer could not be published now:\n  - the gateway path check failed (B7)\n" if spoof else
                    "the balancer could be published under the canonical name now: 3 attested instance(s) behind it\n"))

    def test_a_line_is_logged_in_one_write(self) -> None:
        # The balancer's check logs from its own thread: a newline written
        # after the rest of its line would let another line in between.
        written: list[str] = []

        class Stream(io.StringIO):
            def write(self, text: str) -> int:
                written.append(text)
                return super().write(text)

            def flush(self) -> None:
                written.append("flushed")

        with contextlib.redirect_stderr(Stream()):
            reconciler.log("one line")
        self.assertEqual(written, ["one line\n", "flushed"])

    def test_an_uncaught_error_does_not_print_the_address(self) -> None:
        def fails():
            raise RuntimeError(f"set_dns_ips(api.) failed: invalid rrdata {ADDRESS}")

        with mock.patch.object(reconciler, "_BALANCER_ADDRESS", ADDRESS), \
                self.assertRaises(RuntimeError) as raised:
            reconciler._without_the_address(fails)
        self.assertNotIn(ADDRESS, str(raised.exception))
        self.assertIn("<balancer>", str(raised.exception))
        # Not read (yet, or at all): any address could be it.
        with mock.patch.object(reconciler, "_BALANCER_ADDRESS", None), \
                mock.patch.object(reconciler, "_BALANCER_ADDRESS_UNREAD", True), \
                self.assertRaises(RuntimeError) as raised:
            reconciler._without_the_address(fails)
        self.assertNotIn(ADDRESS, str(raised.exception))
        self.assertIn("<address>", str(raised.exception))
        with mock.patch.object(reconciler, "_BALANCER_ADDRESS", ADDRESS), contextlib.redirect_stderr(
                io.StringIO()) as log:
            reconciler.log(f"canonical -> ['{ADDRESS}', '{CENTRAL}']")
        self.assertEqual(log.getvalue(), f"canonical -> ['<balancer>', '{CENTRAL}']\n")


def as_the_process(main):
    """`main` as `sys.exit(main())` runs it: a failure it raises, a
    cancellation (KeyboardInterrupt) included, is printed to stderr as Python
    prints it, and the status is not 0. An exit is raised as it is: Python
    prints only its message, which the test reads from its code."""
    def run() -> object:
        try:
            return main()
        except SystemExit:
            raise
        except BaseException as exc:  # noqa: BLE001 - printed, as the interpreter would
            sys.excepthook(type(exc), exc, exc.__traceback__)
            raise SystemExit(130 if isinstance(exc, KeyboardInterrupt) else 1) from None
    return run


# Any dotted IPv4 address, printed in any form.
ANY_ADDRESS = re.compile(r"[0-9]+(?:\.[0-9]+){3}")


class TheWayBackPrintsNoAddressTests(unittest.TestCase):
    """The way back (`off`) prints the balancer's address nowhere.

    A pass under `mixed` or `only` leaves the canonical name, its mirror and
    the NYTE name derived from it holding the balancer's address. The first
    pass under `off` takes it out of them, in the mode workflow's public log
    among others, and every run of the reconciler, whatever its setting and
    its flag, reads the address first so that it can redact it. If it cannot
    be read, no address is printed at all, and the run goes on as before.
    """

    NYTE = f"{reconciler.NYTE_API_HOSTS[0]}."
    LEFT = {"only": [ADDRESS], "mixed": sorted([CENTRAL, EAST, ADDRESS])}
    CASES = tuple((mode, readable) for mode in ("only", "mixed") for readable in (True, False))

    def fake(self, readable: bool) -> Balancer:
        fake = Balancer()
        if not readable:
            fake.address = balancer.Unreadable(f"address resource {balancer.ADDRESS} has no address")
        return fake

    def back(self, mode: str, readable: bool, **kwargs):
        """The first pass under `off` after one under `mode`: it, its balancer
        and what it printed on stdout."""
        left = {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": list(self.LEFT[mode])}
                for name in (CANONICAL, MIRROR, self.NYTE)}
        fake = self.fake(readable)
        with mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "main", side_effect=as_the_process(reconciler.main)), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            result = run_pass("off", fake, initial_dns=left, **kwargs)
        return result, fake, out.getvalue()

    def test_only_and_mixed_to_off_above_the_floor_print_no_address(self) -> None:
        for mode, readable in self.CASES:
            with self.subTest(mode=mode, readable=readable):
                result, fake, out = self.back(mode, readable)
                self.assertEqual(result.code, 0, result.log)
                self.assertNotIn(ADDRESS, result.log + out)
                # Read once, first, and nothing else of the balancer.
                self.assertEqual(fake.calls, [("address",)])
                # An address that cannot be read holds nothing up.
                for name in (CANONICAL, MIRROR, self.NYTE):
                    self.assertEqual(result.writes[name], [CENTRAL, EAST])
                if readable:
                    left = str(self.LEFT[mode]).replace(ADDRESS, "<balancer>")
                    self.assertIn(f"canonical {CANONICAL} {left} -> ['{CENTRAL}', '{EAST}']", result.log)
                else:
                    self.assertIn(f"canonical {CANONICAL} <{len(self.LEFT[mode])} address(es)> -> "
                                  "<2 address(es)>", result.log)
                    self.assertIn("the balancer's address could not be read", result.log)
                    self.assertIsNone(ANY_ADDRESS.search(result.log + out), result.log)

    def test_only_and_mixed_to_off_below_the_floor_print_no_address(self) -> None:
        # One instance attests: the pass stops at the floor. reconcile_nyte
        # qualifies its own instances in every pass, below the floor
        # included, and runs before the floor handles the canonical records
        # (canonical_below_the_floor): its change to the NYTE name, which
        # still holds the balancer's address, is logged first. Nothing
        # printed names the address, read or unreadable.
        for mode, readable in self.CASES:
            with self.subTest(mode=mode, readable=readable):
                result, fake, out = self.back(mode, readable, unhealthy=(EAST,))
                self.assertTrue(str(result.code).startswith("[FAIL] only 1 healthy"), result.log)
                self.assertNotIn(ADDRESS, result.log + out)
                # The NYTE name lost the address all the same, and the change
                # was logged.
                self.assertEqual(result.writes[self.NYTE], [CENTRAL])
                if readable:
                    # Read at the start of the run, so redacted, not counted.
                    left = str(self.LEFT[mode]).replace(ADDRESS, "<balancer>")
                    self.assertIn(f"NYTE API {self.NYTE} {left} -> ['{CENTRAL}']", result.log)
                else:
                    self.assertIn(f"NYTE API {self.NYTE} <{len(self.LEFT[mode])} address(es)> -> "
                                  "<1 address(es)>", result.log)
                    self.assertIsNone(ANY_ADDRESS.search(result.log + out), result.log)

    def test_a_failed_write_on_the_way_back_prints_no_address(self) -> None:
        # A refused change's message carries what gcloud printed, and that can
        # quote the record as it stands. The NYTE name's failure is logged and
        # the pass goes on; the canonical name's ends the pass, uncaught.
        said = f"ERROR: (gcloud.dns.record-sets) the record holds {ADDRESS}"
        failing = {(verb, name): said for verb in ("update", "create") for name in (CANONICAL, self.NYTE)}
        for mode, readable in self.CASES:
            with self.subTest(mode=mode, readable=readable):
                result, fake, out = self.back(mode, readable, failing=failing)
                self.assertEqual(result.code, 1, result.log)
                self.assertNotIn(CANONICAL, result.writes)
                self.assertIn(f"reconcile: NYTE membership update failed: set_dns_ips({self.NYTE}) failed",
                              result.log)
                self.assertIn(f"RuntimeError: set_dns_ips({CANONICAL}) failed", result.log)
                self.assertNotIn(ADDRESS, result.log + out)
                self.assertIn(f"the record holds {'<balancer>' if readable else '<address>'}", result.log)
                if not readable:
                    self.assertIsNone(ANY_ADDRESS.search(result.log + out), result.log)

    def test_set_balancer_mode_off_prints_no_address_and_is_never_refused(self) -> None:
        # The mode workflow's first step with `off`, and its rollback's: the
        # pass that follows is the one above. Its write's error carries what
        # gcloud printed too.
        said = f"ERROR: (gcloud.dns.record-sets) refused while the zone held {ADDRESS}"
        for mode, readable in self.CASES:
            for fails in (False, True):
                with self.subTest(mode=mode, readable=readable, fails=fails):
                    commands: list[list[str]] = []

                    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                        commands.append(list(argv))
                        return subprocess.CompletedProcess(argv, 1 if fails else 0, "", said if fails else "")

                    fake = self.fake(readable)
                    record = [{"name": reconciler.DRAIN_RECORD, "type": "TXT",
                               "rrdatas": [f'"v3;balancer={mode}"']}]
                    with contextlib.ExitStack() as stack:
                        # What the run sets is put back after it, as run_reconcile does.
                        stack.enter_context(mock.patch.object(
                            reconciler, "_OBSERVED_BALANCER_MODE", reconciler._OBSERVED_BALANCER_MODE))
                        stack.enter_context(fake.installed())
                        stack.enter_context(mock.patch.object(
                            sys, "argv", [str(base.SCRIPT), "--set-balancer-mode", "off"]))
                        stack.enter_context(mock.patch.object(reconciler, "gcloud_json", return_value=record))
                        stack.enter_context(mock.patch.object(reconciler.subprocess, "run", side_effect=run))
                        out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                        err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                        try:
                            code = as_the_process(reconciler.main)()
                        except SystemExit as exc:
                            code = exc.code
                    printed = out.getvalue() + err.getvalue()
                    self.assertNotIn(ADDRESS, printed)
                    self.assertEqual(fake.calls, [("address",)])
                    # Written whatever the address: the way back is never refused.
                    self.assertEqual([argv[3:5] for argv in commands[:1]], [["update", reconciler.DRAIN_RECORD]])
                    self.assertEqual(commands[0][commands[0].index("--rrdatas") + 1], '"v2"')
                    if fails:
                        self.assertEqual(code, 1, printed)
                        self.assertIn(f"RuntimeError: set_dns_txt({reconciler.DRAIN_RECORD}) failed", printed)
                        self.assertIn(f"the zone held {'<balancer>' if readable else '<address>'}", printed)
                    else:
                        self.assertEqual(code, 0, printed)
                        self.assertIn(f"balancer setting: {mode} -> off", printed)
                    if not readable:
                        self.assertIsNone(ANY_ADDRESS.search(printed), printed)



def printed(exc: BaseException) -> str:
    """What Python prints for `exc`, chained exceptions and notes included."""
    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))


@contextlib.contextmanager
def address_as_read(readable: bool):
    """The run's start read the balancer's address, or could not."""
    with mock.patch.object(reconciler, "_BALANCER_ADDRESS", ADDRESS if readable else None), \
            mock.patch.object(reconciler, "_BALANCER_ADDRESS_UNREAD", not readable):
        yield


class AnUncaughtFailurePrintsNoAddressTests(unittest.TestCase):
    """Whatever Python prints for a failure main() does not catch, not only its
    message: an error chained to it, a note, a cancellation or an exit raised
    while an error that names the address was handled."""

    ZONE = "quillrouter-com"
    CNAME = {"name": MIRROR, "type": "CNAME", "ttl": 300, "rrdatas": ["cold.quillrouter.com."]}
    SAID = f"DNS transaction for {MIRROR} failed: ERROR: (gcloud.dns.record-sets.transaction) {ADDRESS} rejected"

    def promote(self, again: BaseException) -> BaseException:
        """set_dns_ips promoting a CNAME: the transaction fails, quoting the
        address, and the read after it, which looks for a concurrent
        promotion, fails with `again`."""
        reads = iter([self.CNAME, again])

        def read(zone: str, record: str, kind: str) -> dict | None:
            answer = next(reads)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        with mock.patch.object(reconciler, "current_dns_record", side_effect=read), \
                mock.patch.object(reconciler, "replace_cname_with_ips", side_effect=RuntimeError(self.SAID)), \
                self.assertRaises(BaseException) as raised:
            reconciler._without_the_address(
                lambda: reconciler.set_dns_ips(self.ZONE, MIRROR, [CENTRAL, ADDRESS]))
        return raised.exception

    def test_a_failure_chained_to_one_that_names_the_address_prints_no_address(self) -> None:
        for readable in (True, False):
            with self.subTest(readable=readable), address_as_read(readable):
                again = RuntimeError("gcloud dns record-sets failed after 3 attempts: exit status 1")
                raised = self.promote(again)
                self.assertIs(type(raised), RuntimeError)
                self.assertEqual(str(raised), str(again))
                self.assertNotIn(ADDRESS, printed(raised))
                self.assertIn("exit status 1", printed(raised))

    def test_a_cancellation_while_such_a_failure_is_handled_prints_no_address(self) -> None:
        # GitHub cancels a step with SIGINT: a KeyboardInterrupt, raised
        # wherever the run is, here in the read after the failed transaction.
        for readable in (True, False):
            with self.subTest(readable=readable), address_as_read(readable):
                raised = self.promote(KeyboardInterrupt())
                self.assertIs(type(raised), KeyboardInterrupt)
                self.assertNotIn(ADDRESS, printed(raised))

    def test_an_exit_a_note_and_a_changed_drain_print_no_address_and_keep_their_kind(self) -> None:
        def raised_while_handled(error: BaseException):
            def run() -> None:
                try:
                    raise RuntimeError(self.SAID)
                except RuntimeError:
                    raise error
            return run

        for readable in (True, False):
            redacted = "<balancer>" if readable else "<address>"
            with self.subTest(readable=readable), address_as_read(readable):
                with self.assertRaises(SystemExit) as exit_:
                    reconciler._without_the_address(raised_while_handled(SystemExit(f"[FAIL] {ADDRESS} refused")))
                self.assertEqual(exit_.exception.code, f"[FAIL] {redacted} refused")
                # An exit keeps its status; Python prints nothing else of it.
                with self.assertRaises(SystemExit) as exit_:
                    reconciler._without_the_address(raised_while_handled(SystemExit(4)))
                self.assertEqual(exit_.exception.code, 4)
                self.assertNotIn(ADDRESS, printed(exit_.exception))
                # A note alone: nothing else of the failure names the address.
                noted = RuntimeError("the change was refused")
                noted.add_note(f"while the record held {ADDRESS}")

                def refused() -> None:
                    raise noted

                with self.assertRaises(RuntimeError) as error:
                    reconciler._without_the_address(refused)
                self.assertIsNone(noted.__context__)
                self.assertNotIn(ADDRESS, printed(error.exception))
                self.assertIn("the change was refused", printed(error.exception))
                # main() still tells a changed drain from any other failure.
                with self.assertRaises(reconciler.DrainsChangedError) as changed:
                    reconciler._without_the_address(raised_while_handled(
                        reconciler.DrainsChangedError("the drains changed during the pass")))
                self.assertNotIn(ADDRESS, printed(changed.exception))

    def test_a_failure_that_names_no_address_is_raised_as_it_was(self) -> None:
        for readable in (True, False):
            cause = ValueError("the zone answered 503")
            failure = RuntimeError("gcloud dns record-sets failed after 3 attempts: exit status 1")

            def run() -> None:
                try:
                    raise cause
                except ValueError:
                    raise failure

            with self.subTest(readable=readable):
                with address_as_read(readable), self.assertRaises(RuntimeError) as error:
                    reconciler._without_the_address(run)
                self.assertIs(error.exception, failure)
                self.assertIs(error.exception.__context__, cause)
                # Its chain is printed with it, as Python would print it.
                self.assertFalse(error.exception.__suppress_context__)
                self.assertIn("the zone answered 503", printed(error.exception))

    def test_a_kind_that_cannot_be_made_from_a_message_is_raised_as_a_runtime_error(self) -> None:
        for readable in (True, False):
            redacted = "<balancer>" if readable else "<address>"
            failure = subprocess.CalledProcessError(
                1, ["gcloud", "dns", "record-sets", "update", MIRROR, f"--rrdatas={CENTRAL},{ADDRESS}"])

            def run() -> None:
                raise failure

            with self.subTest(readable=readable):
                with address_as_read(readable), self.assertRaises(RuntimeError) as error:
                    reconciler._without_the_address(run)
                self.assertIs(type(error.exception), RuntimeError)
                self.assertIn(redacted, str(error.exception))
                self.assertNotIn(ADDRESS, printed(error.exception))

    def test_a_replacement_that_still_names_it_is_a_runtime_error(self) -> None:
        class Computed(Exception):
            def __str__(self) -> str:
                return f"computed from {ADDRESS}"

        def run() -> None:
            raise Computed("x")

        for readable in (True, False):
            with self.subTest(readable=readable):
                with address_as_read(readable), self.assertRaises(RuntimeError) as error:
                    reconciler._without_the_address(run)
                self.assertIs(type(error.exception), RuntimeError)
                self.assertNotIn(ADDRESS, printed(error.exception))

    def test_a_failure_whose_own_text_fails_keeps_its_kind(self) -> None:
        class Unprintable(Exception):
            def __str__(self) -> str:
                raise ValueError("no text")

        def run() -> None:
            try:
                raise RuntimeError(self.SAID)
            except RuntimeError:
                raise Unprintable()

        for readable in (True, False):
            with self.subTest(readable=readable):
                with address_as_read(readable), self.assertRaises(Unprintable) as error:
                    reconciler._without_the_address(run)
                self.assertNotIn(ADDRESS, printed(error.exception))

    def test_an_error_cut_short_is_redacted_before_it_is_cut(self) -> None:
        # Cut at 500 characters, an address across the cut would leave its
        # first octets behind, which neither redaction matches.
        long = "x" * 490 + ADDRESS + " and the rest"
        partial = ADDRESS.rsplit(".", 1)[0]

        def failed(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if argv[1:4] == ["dns", "record-sets", "list"]:
                # A read never quotes what gcloud printed (only its exit
                # status), but it does quote an error of the command itself.
                raise OSError(long)
            return subprocess.CompletedProcess(argv, 1, "", long)

        writes = {
            "a read": lambda: reconciler.gcloud_json(["dns", "record-sets", "list"]),
            "a membership marker": lambda: reconciler.set_membership_marker(
                "zone", "_membership.example.", '"t"', exists=True),
            "a membership record": lambda: reconciler.reconcile_membership_record(
                "zone", "members.example.", [CENTRAL], apply=True),
        }
        for readable in (True, False):
            for name, write in writes.items():
                with self.subTest(readable=readable, write=name), address_as_read(readable), \
                        mock.patch.object(reconciler.subprocess, "run", side_effect=failed), \
                        mock.patch.object(reconciler, "_sleep_bounded"), \
                        mock.patch.object(reconciler, "_check_pinned_drains"), \
                        mock.patch.object(reconciler, "current_dns_txt", return_value=['"t0"']), \
                        mock.patch.object(reconciler, "current_dns_record", return_value=None), \
                        mock.patch.object(reconciler, "replace_dns_record", side_effect=RuntimeError(long)), \
                        contextlib.redirect_stderr(io.StringIO()) as log, \
                        self.assertRaises(RuntimeError):
                    write()
                prefix = "error=OSError: " if name == "a read" else "error="
                self.assertIn(prefix + "x" * 490 + "<", log.getvalue())
                self.assertNotIn(partial, log.getvalue())


def run_as_the_process(*arguments: str, **patches: object) -> tuple[object, str]:
    """main() as the process runs it: its status, and what it printed.
    `patches` replace the reconciler's functions (balancer.address for
    `address`) with side effects."""
    with contextlib.ExitStack() as stack:
        # A state in which nothing is redacted, as an earlier run in this
        # process could leave it: main() must not start in it.
        stack.enter_context(mock.patch.object(reconciler, "_BALANCER_ADDRESS", None))
        stack.enter_context(mock.patch.object(reconciler, "_BALANCER_ADDRESS_UNREAD", False))
        stack.enter_context(mock.patch.object(sys, "argv", [str(base.SCRIPT), *arguments]))
        for name, value in patches.items():
            target = balancer if name == "address" else reconciler
            stack.enter_context(mock.patch.object(target, name, side_effect=value))
        out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        try:
            code: object = as_the_process(reconciler.main)()
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue() + err.getvalue()


class BeforeTheReadNothingIsKnownTests(unittest.TestCase):
    """Until a run has read the balancer's address, any address could be it:
    what is printed or raised before the read (the lease) and during it is
    redacted as if it could not be read."""

    QUOTED = f"gcloud compute addresses describe failed after 1 attempts: ERROR: {ADDRESS} timed out"

    def as_run(self, *arguments: str, **patches: object) -> tuple[object, str]:
        return run_as_the_process(*arguments, **patches)

    def test_a_cancellation_during_the_start_read_prints_no_address(self) -> None:
        # GitHub cancels a step with SIGINT, wherever the run is: here while a
        # failed read that quotes the address is handled.
        def address(**bounds: object) -> str:
            try:
                raise balancer.Unreadable(self.QUOTED)
            except balancer.Unreadable:
                raise KeyboardInterrupt()

        lease = lambda: contextlib.nullcontext(True)  # noqa: E731 - the lease, taken
        for arguments in (("--set-balancer-mode", "off"), ("--apply",)):
            with self.subTest(arguments=arguments):
                code, out = self.as_run(*arguments, address=address, reconcile_singleflight=lease)
                self.assertEqual(code, 130, out)
                self.assertIn("KeyboardInterrupt", out)
                self.assertNotIn(ADDRESS, out)

    def test_the_lease_prints_and_raises_no_address(self) -> None:
        # Taken before the read: its lines, and a failure raised while it is
        # taken, are printed with every address redacted.
        def skipped() -> None:
            reconciler.log(f"reconcile: single-flight skip; owner=job state=running at {ADDRESS}")

        code, out = self.as_run("--apply", acquire_reconcile_lease=skipped,
                                address=AssertionError("read without the lease"))
        self.assertEqual(code, 0, out)
        self.assertIn("single-flight skip", out)
        self.assertIn("<address>", out)
        self.assertNotIn(ADDRESS, out)
        code, out = self.as_run("--apply", acquire_reconcile_lease=RuntimeError(f"lease write refused by {ADDRESS}"),
                                address=AssertionError("read without the lease"))
        self.assertEqual(code, 1, out)
        self.assertIn("lease write refused by <address>", out)
        self.assertNotIn(ADDRESS, out)

    def test_a_refused_argument_is_printed_redacted(self) -> None:
        # argparse quotes the argument it refuses, and prints it itself,
        # before anything is read.
        lease = lambda: contextlib.nullcontext(True)  # noqa: E731 - the lease, taken
        for arguments in (("--set-balancer-mode", ADDRESS), (ADDRESS,), ("--drain-origin", ADDRESS),
                          ("--apply", f"--zone={ADDRESS}")):
            with self.subTest(arguments=len(arguments)):
                code, out = self.as_run(*arguments, address=AssertionError("read the address"),
                                        reconcile_singleflight=lease)
                self.assertEqual(code, 2, out)
                self.assertIn("usage:", out)
                self.assertIn("error:", out)
                self.assertIn("<address>", out)
                self.assertNotIn(ADDRESS, out)

    def test_a_module_that_never_read_it_prints_no_address(self) -> None:
        spec = importlib.util.spec_from_file_location("reconcile_enclave_dns_unread", base.SCRIPT)
        assert spec is not None and spec.loader is not None
        fresh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fresh)
        self.assertEqual(fresh._shown([ADDRESS, CENTRAL]), "<2 address(es)>")
        self.assertEqual(fresh._redacted(f"rejected {ADDRESS}"), "rejected <address>")

    # Every number read from the environment at import, before main().
    NUMBER_SETTINGS = {
        "QUILL_DNS_TTL": int, "QUILL_GCLOUD_ATTEMPTS": int, "QUILL_GCLOUD_TIMEOUT_SECONDS": float,
        "QUILL_ATTESTATION_SAMPLES": int, "QUILL_ATTESTATION_TIMEOUT_SECONDS": float,
        "QUILL_RECONCILE_LOCK_LEASE_SECONDS": float, "QUILL_RECONCILE_MIN_INTERVAL_SECONDS": float,
        "QUILL_RECONCILE_FAILURE_COOLDOWN_SECONDS": float, "QUILL_MIN_HEALTHY": int,
        "QUILL_MIN_HEALTHY_REGIONAL": int, "QUILL_ACCEPT_RECENT_RELEASE_DIGESTS": int, "QUILL_DRAIN_TTL": int,
        "QUILL_BALANCER_DRAIN_SETTLE_SECONDS": float, "QUILL_PROBE_REGION_PER_MINUTE": float,
        "QUILL_PROBE_IN_FLIGHT": int,
    }

    def test_a_setting_that_is_no_number_is_refused_without_its_value(self) -> None:
        # Read at import, before main() redacts anything: the refusal names
        # the setting, never its value, which could be an address.
        for name, kind in self.NUMBER_SETTINGS.items():
            with self.subTest(name=name), mock.patch.dict(os.environ, {name: ADDRESS}):
                spec = importlib.util.spec_from_file_location("reconcile_enclave_dns_refused", base.SCRIPT)
                assert spec is not None and spec.loader is not None
                fresh = importlib.util.module_from_spec(spec)
                with self.assertRaises(ValueError) as refused:
                    spec.loader.exec_module(fresh)
                self.assertNotIn(ADDRESS, printed(refused.exception))
                self.assertEqual(str(refused.exception),
                                 f"{name} must be {'an integer' if kind is int else 'a number'}")
        # As the process prints it. --help reads and changes nothing, should
        # the setting ever be taken.
        completed = subprocess.run(  # noqa: S603 - this interpreter, the script under test
            [sys.executable, str(base.SCRIPT), "--help"], capture_output=True, text=True, timeout=120,
            check=False, env={**os.environ, "QUILL_DNS_TTL": ADDRESS, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        self.assertIn("ValueError: QUILL_DNS_TTL must be an integer", completed.stderr)
        self.assertNotIn(ADDRESS, completed.stdout + completed.stderr)

    def test_every_number_setting_is_read_without_its_value_in_a_refusal(self) -> None:
        source = base.SCRIPT.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\b(?:int|float)\(\s*os\.environ", source))
        read = dict(re.findall(r'_setting\(\s*"([A-Z_]+)",\s*"[^"]*",\s*(int|float)\)', source))
        self.assertEqual(read, {name: kind.__name__ for name, kind in self.NUMBER_SETTINGS.items()})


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
def check_fails(at: str, failure: BaseException):
    """The check of what stops a run fails with `failure`: its formatting of
    the stopped failure ("the failure"), of the replacement made for it ("its
    replacement"), or its redaction of a traceback ("the redaction"). Yields
    a list that holds True once it has failed."""
    failed: list[bool] = []
    formatted, redacted = reconciler._printed, reconciler._redacted
    calls = {"count": 0}

    def formats(exc: BaseException) -> str:
        calls["count"] += 1
        if (at, calls["count"]) in (("the failure", 1), ("its replacement", 2)):
            failed.append(True)
            raise failure
        return formatted(exc)

    def redacts(text: str) -> str:
        if at == "the redaction" and "Traceback (most recent call last)" in text:
            failed.append(True)
            raise failure
        return redacted(text)

    with mock.patch.object(reconciler, "_printed", side_effect=formats), \
            mock.patch.object(reconciler, "_redacted", side_effect=redacts):
        yield failed


class AFailedCheckPrintsNoAddressTests(unittest.TestCase):
    """_without_the_address checks what stops a run for the address by
    formatting its traceback (_printed) and redacting that (_redacted). The
    check runs with nothing being handled, and a cancellation or an error
    that it raises is not what is raised: one of the stopped failure's broad
    kind, that carries nothing, is (_value_free)."""

    QUOTED = BeforeTheReadNothingIsKnownTests.QUOTED

    def stopped_by(self, then: BaseException):
        """The start read, failing with an error that quotes the address and
        stopped by `then` while that error is handled."""
        def address(**bounds: object) -> str:
            try:
                raise balancer.Unreadable(self.QUOTED)
            except balancer.Unreadable:
                raise then
        return address

    def test_a_cancellation_or_an_error_in_the_check_prints_no_address(self) -> None:
        lease = lambda: contextlib.nullcontext(True)  # noqa: E731 - the lease, taken
        runs = {
            # Raised to main()'s own check: the lease, refused quoting it.
            "a refused lease": (lambda: (("--apply",), {
                "acquire_reconcile_lease": RuntimeError(f"lease write refused by {ADDRESS}"),
                "address": AssertionError("read without the lease")}), 1),
            # Raised to the pass's check, inside the lease: a cancelled read.
            "a cancelled read": (lambda: (("--apply",), {
                "address": self.stopped_by(KeyboardInterrupt()), "reconcile_singleflight": lease}), 130),
            # The way back, stopped by an exit with a status.
            "an exit during the read": (lambda: (("--set-balancer-mode", "off"), {
                "address": self.stopped_by(SystemExit(4))}), 4),
        }
        for run, (setup, status) in runs.items():
            for at in ("the failure", "its replacement", "the redaction"):
                for kind, failure_of in FAILURES_OF_THE_CHECK.items():
                    with self.subTest(run=run, at=at, failure=kind):
                        failure = failure_of(ADDRESS)
                        arguments, patches = setup()
                        with check_fails(at, failure) as failed:
                            code, out = run_as_the_process(*arguments, **patches)
                        self.assertTrue(failed)
                        self.assertNotIn(ADDRESS, out)
                        self.assertNotIn("the check failed", out)
                        self.assertEqual(code, 130 if isinstance(failure, KeyboardInterrupt) else status, out)
                        if status == 1 and not isinstance(failure, KeyboardInterrupt):
                            self.assertIn(f"RuntimeError: {reconciler.UNCHECKED_FAILURE}", out)

    def test_a_changed_drain_whose_check_failed_is_still_one(self) -> None:
        # main() still tells it, and ends the run as a failure.
        def run() -> None:
            raise reconciler.DrainsChangedError(f"the drains changed while {ADDRESS} was written")

        for at in ("the failure", "its replacement", "the redaction"):
            with self.subTest(at=at):
                with address_as_read(False), check_fails(at, RuntimeError("the check failed")) as failed, \
                        self.assertRaises(reconciler.DrainsChangedError) as changed:
                    reconciler._without_the_address(run)
                self.assertTrue(failed)
                self.assertEqual(str(changed.exception), reconciler.UNCHECKED_FAILURE)
                self.assertNotIn(ADDRESS, printed(changed.exception))
                self.assertNotIn("the check failed", printed(changed.exception))

    def test_what_is_raised_in_place_keeps_only_the_kind(self) -> None:
        free = reconciler._value_free
        for code, kept in ((None, None), (3, 3), (f"[FAIL] {ADDRESS} refused", reconciler.UNCHECKED_FAILURE)):
            with self.subTest(code=type(code).__name__):
                replaced = free(SystemExit(code), RuntimeError("the check failed"))
                self.assertIs(type(replaced), SystemExit)
                self.assertEqual(replaced.code, kept)
        self.assertIs(type(free(ValueError(ADDRESS), KeyboardInterrupt())), KeyboardInterrupt)
        self.assertEqual(str(free(KeyboardInterrupt(ADDRESS), RuntimeError(ADDRESS))), "")
        self.assertIs(type(free(KeyboardInterrupt(ADDRESS), RuntimeError(ADDRESS))), KeyboardInterrupt)
        self.assertIs(type(free(ValueError(ADDRESS), RuntimeError(ADDRESS))), RuntimeError)
        self.assertEqual(str(free(ValueError(ADDRESS), RuntimeError(ADDRESS))), reconciler.UNCHECKED_FAILURE)


class TheAddressIsReadOnceABoundedReadTests(unittest.TestCase):
    """The start of every run reads the balancer's address for redaction: one
    attempt, within REDACTION_READ_SECONDS, and never a refusal. A pass that
    may publish it reuses that read, and reads again, with the full retries,
    only if it failed; nothing waits out the same failure twice in a run."""

    def test_the_start_reads_once_briefly_and_a_publishing_pass_reuses_it(self) -> None:
        fake = Balancer()
        with mock.patch.object(balancer, "_monotonic", return_value=1000.0):
            result = run_pass("mixed", fake)
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, ADDRESS]))
        self.assertEqual(fake.calls.count(("address",)), 1)
        self.assertEqual(fake.address_bounds, [
            {"attempts": 1, "deadline": 1000.0 + reconciler.REDACTION_READ_SECONDS}])
        self.assertLessEqual(reconciler.REDACTION_READ_SECONDS, 10.0)
        self.assertNotIn(ADDRESS, result.log)

    def test_a_start_that_could_not_read_it_is_followed_by_one_full_read(self) -> None:
        fake = Balancer()
        fake.address = [balancer.Unreadable("gcloud compute addresses describe failed after 1 attempts"), ADDRESS]
        result = run_pass("mixed", fake)
        self.assertEqual(result.code, 0, result.log)
        # Published: the second read, with every retry, found it.
        self.assertEqual(result.writes[CANONICAL], sorted([CENTRAL, EAST, ADDRESS]))
        self.assertEqual([sorted(bounds) for bounds in fake.address_bounds], [["attempts", "deadline"], []])
        self.assertNotIn(ADDRESS, result.log)
        # Known now, it is redacted, not counted.
        canonical = [line for line in result.log.splitlines() if line.startswith(f"reconcile: canonical {CANONICAL} ")]
        self.assertTrue(canonical, result.log)
        self.assertIn("<balancer>", canonical[0])
        self.assertNotIn("address(es)", canonical[0])

    def test_below_the_floor_a_failed_read_is_not_waited_out_again(self) -> None:
        fake = Balancer()
        fake.address = balancer.Unreadable("gcloud compute addresses describe failed after 3 attempts")
        # The last-good records hold addresses, so the floor asks for the
        # balancer's (canonical_below_the_floor returns before it otherwise).
        last_good = {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": [CENTRAL, EAST, ADDRESS]}
                     for name in (CANONICAL, MIRROR)}
        result = run_pass("mixed", fake, unhealthy=(EAST,), initial_dns=last_good)
        self.assertTrue(str(result.code).startswith("[FAIL] only 1 healthy"), result.log)
        # The start's one attempt, the pass's full read, and no third: below
        # the floor the pass's failure stands, and the records keep what
        # they hold, which is said.
        self.assertEqual(fake.calls.count(("address",)), 2)
        self.assertIn("the last-good records were not checked for the balancer's address", result.log)
        self.assertNotIn(CANONICAL, result.writes)
        self.assertNotIn(ADDRESS, result.log)

    def test_below_the_floor_an_unread_address_is_not_read_again_and_changes_nothing(self) -> None:
        # With the setting on (here `mixed`), a pass whose read failed checks
        # no last-good record for the address, reads it no third time, and
        # writes nothing: a record that holds it keeps it, and that is said.
        verdict = types.SimpleNamespace(address=None, emergency=False)
        row = {"name": CANONICAL, "type": "A", "ttl": 60, "rrdatas": [CENTRAL, ADDRESS]}
        with mock.patch.object(reconciler, "current_dns_record", return_value=row), \
                mock.patch.object(balancer, "address") as read, \
                mock.patch.object(reconciler, "set_dns_ips") as write, \
                contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertFalse(reconciler.canonical_below_the_floor("mixed", verdict, apply=True))
        read.assert_not_called()
        write.assert_not_called()
        self.assertIn("the last-good records were not checked for the balancer's address", log.getvalue())
        self.assertNotIn(ADDRESS, log.getvalue())

    def test_no_failure_to_read_it_refuses_the_way_back(self) -> None:
        # Whatever reading it raises, a RuntimeError included, `off` is written.
        for failure in (RecursionError("maximum recursion depth exceeded"), ValueError("no address"),
                        balancer.DeadlineReached("reached its deadline"), OSError("gcloud not found")):
            with self.subTest(failure=type(failure).__name__):
                fake = Balancer()
                fake.address = failure
                commands: list[list[str]] = []

                def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                    commands.append(list(argv))
                    return subprocess.CompletedProcess(argv, 0, "", "")

                record = [{"name": reconciler.DRAIN_RECORD, "type": "TXT", "rrdatas": ['"v3;balancer=only"']}]
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(
                        reconciler, "_OBSERVED_BALANCER_MODE", reconciler._OBSERVED_BALANCER_MODE))
                    stack.enter_context(fake.installed())
                    stack.enter_context(mock.patch.object(
                        sys, "argv", [str(base.SCRIPT), "--set-balancer-mode", "off"]))
                    stack.enter_context(mock.patch.object(reconciler, "gcloud_json", return_value=record))
                    stack.enter_context(mock.patch.object(reconciler.subprocess, "run", side_effect=run))
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    log = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                    code = reconciler.main()
                self.assertEqual(code, 0, log.getvalue())
                self.assertEqual(commands[0][commands[0].index("--rrdatas") + 1], '"v2"')
                self.assertIn("the balancer's address could not be read", log.getvalue())

    def test_flags_that_do_not_go_together_are_refused_before_anything_is_read(self) -> None:
        for arguments in (("--regions-only",), ("--github-run-id", "7"), ("--drain-origin", "rollout"),
                          ("--set-drain-region", "us-east4", "--drain-origin", "rollout"),
                          ("--set-drain-region", "us-east4", "--github-run-id", "7"),
                          ("--clear-drain-region", "us-east4", "--github-run-id", "7"),
                          ("--list-drain-regions", "--drain-origin", "rollout"),
                          ("--set-drain-region", "us-east4", "--regions-only"),
                          ("--start-drain-region", "us-east4", "--drain-origin", "rollout"),
                          ("--start-drain-region", "us-east4", "--github-run-id", "7"),
                          ("--start-drain-region", "us-east4", "--regions-only"),
                          ("--start-drain-region", "us-east4", "--set-drain-region", "us-east4"),
                          ("--clear-drain-region", "us-east4", "--regions-only"),
                          ("--set-balancer-mode", "on")):
            # A read answers an address, so that one made too early is
            # seen (below), not a failure of its own.
            with self.subTest(arguments=arguments), base.balancer_address_unread(), \
                    mock.patch.object(balancer, "address", return_value="198.51.100.7") as read, \
                    mock.patch.object(sys, "argv", [str(base.SCRIPT), *arguments]), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as refused:
                reconciler._main_unlocked()
            self.assertEqual(refused.exception.code, 2)
            read.assert_not_called()


# Code from before the balancer, as the real script ----------------------------

OLD_FLEET = [
    {"name": "central", "zone": "projects/p/zones/us-central1-a",
     "networkInterfaces": [{"accessConfigs": [{"natIP": CENTRAL}]}]},
    {"name": "east", "zone": "projects/p/zones/us-east4-b",
     "networkInterfaces": [{"accessConfigs": [{"natIP": EAST}]}]},
]
FAKE_GCLOUD = '''
import json, os, sys
args = sys.argv[1:]
with open(os.environ["CALLS"], "a") as log:
    log.write(json.dumps(args) + "\\n")
words = " ".join(args)
if "record-sets list" in words:
    kind = args[args.index("--type") + 1]
    name = args[args.index("--name") + 1]
    if kind == "TXT" and name.startswith("_rollout-drain."):
        print(json.dumps([{"name": name, "type": "TXT", "rrdatas": [os.environ["STATE"]]}]))
    else:
        print("[]")
elif "compute instances list" in words:
    print(os.environ["FLEET"])
elif "print-access-token" in words:
    print("token")
elif args[:2] == ["artifacts", "docker"]:
    pass
else:
    print("[]")
'''


class OldCodeLockoutTests(unittest.TestCase):
    """The reconciler from before the balancer, run for real against a record
    that says the balancer is published. It must write no record and its drain
    flags must fail: that is what keeps a writer that does not know the
    balancer, and a rollout that does not know capacity drains, out."""

    def run_old(self, state: str, *arguments: str) -> tuple[int, list[list[str]], str]:
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            tools = folder / "tools"
            tools.mkdir()
            shutil.copyfile(OLD_SOURCE, tools / "reconcile-enclave-dns.py")
            for helper in ("cloud_dns_records.py", "dns_geo_health.py", "gcp-enclave-migs.txt",
                           "gcp-enclave-migs-pending.txt"):
                shutil.copyfile(ROOT / "tools" / helper, tools / helper)
            (tools / "verify-attestation.py").write_text("")
            bin_dir = folder / "bin"
            bin_dir.mkdir()
            (bin_dir / "gcloud").write_text(f"#!{sys.executable}\n" + FAKE_GCLOUD)
            # Every attestation passes: nothing but the record stands in the way.
            (bin_dir / "uv").write_text("#!/bin/sh\nexit 0\n")
            for stub in ("gcloud", "uv"):
                (bin_dir / stub).chmod(0o755)
            digests = folder / "digests.txt"
            digests.write_text("sha256:" + "a" * 64)
            calls = folder / "calls.jsonl"
            result = subprocess.run(
                [sys.executable, str(tools / "reconcile-enclave-dns.py"), *arguments],
                env={**WATCH, "PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": directory, "CALLS": str(calls),
                     "STATE": state, "FLEET": json.dumps(OLD_FLEET),
                     "QUILL_API_HOST": "api.trustedrouter.com", "QUILL_DNS_ZONE": "trustedrouter-com",
                     "QUILL_TRUST_DIGEST_URL": digests.as_uri(), "QUILL_PUBLISH_REGIONAL": "1",
                     "QUILL_NYTE_API_ALIASES_ENABLED": "0", "QUILL_GCLOUD_ATTEMPTS": "1"},
                capture_output=True, text=True, timeout=120,
            )
            recorded = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
        return result.returncode, recorded, result.stdout + result.stderr

    @staticmethod
    def address_writes(calls: list[list[str]]) -> list[list[str]]:
        """Changes to an address or to the drain record (certificate delegations are not)."""
        changes = []
        for call in calls:
            if call[:2] == ["dns", "record-sets"] and call[2] in {"update", "create", "delete", "transaction"}:
                if "CNAME" in call and "_acme-challenge" in " ".join(call) and call[2] in {"create", "update"}:
                    continue
                changes.append(call)
        return changes

    # What the current code writes when the balancer is published, not a
    # literal: the old code must refuse the record as it is really written.
    PUBLISHED = (reconciler.encode_drain_rrdatas({}, "mixed")[0],
                 reconciler.encode_drain_rrdatas({"us-east4": "operator"}, "only")[0])

    def test_the_harness_sees_the_old_code_write_under_an_old_record(self) -> None:
        # The control: with a record it understands, the old code does write,
        # so "no write" below is not a harness that sees nothing.
        code, calls, output = self.run_old('"v2"', "--apply")
        self.assertEqual(code, 0, output)
        written = {call[3] for call in self.address_writes(calls)}
        self.assertIn(CANONICAL, written)
        self.assertIn(MIRROR, written)
        code, calls, output = self.run_old('"v2"', "--set-drain-region", "us-east4")
        self.assertEqual(code, 0, output)
        self.assertEqual([call[call.index("--rrdatas") + 1] for call in self.address_writes(calls)],
                         ['"v2;us-east4=operator"'])
        code, _, output = self.run_old('"v2;us-east4=operator"', "--list-drain-regions")
        self.assertEqual((code, output.strip()), (0, "us-east4\toperator"))

    def test_a_pass_writes_no_record_while_the_balancer_is_published(self) -> None:
        for state in self.PUBLISHED:
            for arguments in (("--apply",), ("--dry-run",)):
                with self.subTest(state=state, arguments=arguments):
                    code, calls, output = self.run_old(state, *arguments)
                    self.assertNotEqual(code, 0)
                    self.assertIn("unsupported payload", output)
                    self.assertEqual(self.address_writes(calls), [])

    def test_its_drain_flags_fail_so_its_rollout_cannot_start(self) -> None:
        for state in self.PUBLISHED:
            for arguments in (("--list-drain-regions",), ("--set-drain-region", "us-central1"),
                              ("--set-drain-region", "us-central1", "--drain-origin", "rollout",
                               "--github-run-id", "7"),
                              ("--clear-drain-region", "us-east4")):
                with self.subTest(state=state, arguments=arguments):
                    code, calls, output = self.run_old(state, *arguments)
                    self.assertNotEqual(code, 0)
                    self.assertIn("unsupported payload", output)
                    self.assertEqual(self.address_writes(calls), [])

    def test_the_rollout_reads_the_drains_before_it_drains_anything(self) -> None:
        # What makes the failing flag a stop: the capture step lists the
        # drains and refuses to roll if it cannot, before the first drain.
        workflow = (ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text()
        capture = workflow.index("uv run --script tools/reconcile-enclave-dns.py --list-drain-regions")
        refusal = workflow.index('echo "could not read pre-rollout drain state; refusing to roll" >&2')
        first_drain = workflow.index("--set-drain-region us-central1")
        self.assertLess(capture, refusal)
        self.assertLess(refusal, first_drain)


class ValueRuleReproTests(unittest.TestCase):
    """The reviewers' repros (round 7), through the real readers: a value
    the API never gives, read as if it said something."""

    INSTANCES = [{"name": name, "region": region, "ip": ip, "zone": f"{region}-a"}
                 for name, region, ip in (("central", "us-central1", CENTRAL), ("east", "us-east4", EAST),
                                          ("west", "us-west1", WEST))]

    def health_listing(self, east_state: str) -> list[dict]:
        def row(region: str, name: str, state: str) -> dict:
            return {"instance": f"{COMPUTE}/zones/{region}-a/instances/{name}", "healthState": state}

        def entry(region: str, rows: list[dict]) -> dict:
            return {"backend": f"{COMPUTE}/regions/{region}/instanceGroups/{GROUPS[region]}",
                    "status": {"healthStatus": rows} if rows else {}}

        return [entry("us-central1", [row("us-central1", "central", "HEALTHY")]),
                entry("us-east4", [row("us-east4", "east", east_state)]),
                entry("us-west1", [row("us-west1", "west", "HEALTHY")]),
                entry("europe-west4", [])]

    def verdict(self, east_state: str):
        fake = four_regions()

        def answer(args: list[str], **kwargs: object) -> object:
            self.assertIn("get-health", args)
            return self.health_listing(east_state)

        with (fake.installed(), mock.patch.object(balancer, "health", side_effect=REAL_HEALTH),
              mock.patch.object(balancer, "gcloud_json", side_effect=answer),
              contextlib.redirect_stderr(io.StringIO())):
            # East did not attest; central and west, healthy, did.
            return reconciler.evaluate_balancer(
                [(inst, inst["name"] != "east") for inst in self.INSTANCES], [DIGEST], set(), frozenset())

    def test_a_health_state_that_says_nothing_is_not_one_the_balancer_sends_nothing(self) -> None:
        # Read as a state other than HEALTHY, east (which did not attest)
        # was taken as sent nothing and not judged, and the balancer stayed
        # eligible on central and west.
        for state in ("", " ", "NOT_A_KNOWN_VALUE"):
            with self.subTest(state=state):
                verdict = self.verdict(state)
                self.assertFalse(verdict.eligible)
                self.assertIn("a health entry names no instance or state", " ".join(verdict.reasons))
        # Positive controls: UNHEALTHY is sent nothing, and not judged;
        # HEALTHY is sent to, and judged.
        self.assertTrue(self.verdict("UNHEALTHY").eligible, self.verdict("UNHEALTHY").reasons)
        self.assertFalse(self.verdict("HEALTHY").eligible)

    def test_an_instance_its_group_lists_twice_is_not_staying(self) -> None:
        # East listed DELETING and then NONE: read as one entry over the
        # other, the later one won, and a VM its group was deleting stood
        # in as a survivor below the floor.
        def entry(action: str) -> dict:
            return {"instance": f"{COMPUTE}/zones/us-east4-a/instances/east", "currentAction": action}

        east = [inst for inst in self.INSTANCES if inst["name"] == "east"]
        for actions in (("DELETING", "NONE"), ("NONE", "DELETING")):
            with (self.subTest(actions=actions),
                  mock.patch.object(balancer, "group_members", side_effect=REAL_GROUP_MEMBERS),
                  mock.patch.object(balancer, "gcloud_json", return_value=[entry(action) for action in actions]),
                  contextlib.redirect_stderr(io.StringIO()) as printed):
                listing = reconciler.read_groups(east)
                staying, unconfirmed = reconciler.staying_instances(listing, east)
                self.assertEqual(staying, [])
                self.assertEqual(unconfirmed, ["east (its region's group was not read)"])
                self.assertIn("quill-enclave-mig-useast4 lists an instance twice", printed.getvalue())
        # Positive control: listed once, NONE, it stays.
        with (mock.patch.object(balancer, "group_members", side_effect=REAL_GROUP_MEMBERS),
              mock.patch.object(balancer, "gcloud_json", return_value=[entry("NONE")])):
            self.assertEqual(reconciler.staying_instances(reconciler.read_groups(east), east), (east, []))


class InTheJob:
    """The tests of another class, each pass an execution of the scheduled
    job: the membership records before the derived names, every phase and the
    lease's release under a deadline. What the balancer does holds there too."""

    def setUp(self) -> None:
        super().setUp()  # type: ignore[misc]
        patch = mock.patch.object(base, "PASS_IN_THE_JOB", True)
        patch.start()
        self.addCleanup(patch.stop)  # type: ignore[attr-defined]


class OffInTheJobTests(InTheJob, OffIsTheReconcilerFromBeforeTheBalancer):
    pass


class MembershipInTheJobTests(InTheJob, MembershipTests):
    pass


class PublishedInTheJobTests(InTheJob, PublishedTests):
    pass


class WithdrawnInTheJobTests(InTheJob, WithdrawnTests):
    pass


class MembershipHandoverInTheJobTests(InTheJob, MembershipHandoverTests):
    def test_these_passes_are_the_jobs(self) -> None:
        # The order of the job, which no other pass has.
        for job, first in ((None, True), (False, False)):
            result = run_pass("only", Balancer(), real_confidential=True, job=job)
            written = [name for name, _kind in result.order]
            self.assertEqual(written.index("_gateway-vms.api.trustedrouter.com.")
                             < written.index("api.confidential.trustedrouter.com."), first)


class LeavingInTheJobTests(InTheJob, LeavingTests):
    pass


class PolicyNameInTheJobTests(InTheJob, PolicyNameTests):
    pass


class SentToInTheJobTests(InTheJob, SentToTests):
    pass


class NoAddressPrintedInTheJobTests(InTheJob, TheWayBackPrintsNoAddressTests):
    pass


class BeforeTheReadInTheJobTests(InTheJob, BeforeTheReadNothingIsKnownTests):
    pass


class TheAddressReadInTheJobTests(InTheJob, TheAddressIsReadOnceABoundedReadTests):
    pass


class WiringTests(unittest.TestCase):
    def workflow(self, name: str) -> str:
        return (ROOT / ".github/workflows" / name).read_text()

    def test_the_reconciler_image_and_its_deploy_carry_both_modules(self) -> None:
        docker = (ROOT / "tools/Dockerfile.reconciler").read_text()
        copy = next(line for line in docker.splitlines() if line.startswith("COPY "))
        deploy = self.workflow("deploy-enclave-dns-reconciler.yml")
        for module in ("gcp_gateway_balancer.py", "check_gcp_balancer_proxy_header.py"):
            self.assertIn(f" {module} ", copy)
            self.assertIn(f'      - "tools/{module}"\n', deploy)
        self.assertIn("python3 tools/test_reconcile_balancer.py", deploy)
        # Everything the reconciler imports from beside itself is in the image.
        source = base.SCRIPT.read_text()
        self.assertIn("import gcp_gateway_balancer as balancer", source)
        library = (ROOT / "tools/gcp_gateway_balancer.py").read_text()
        self.assertIn("import check_gcp_balancer_proxy_header as gate", library)

    def test_a_rollout_is_triggered_by_and_tests_the_new_tooling(self) -> None:
        deploy = self.workflow("deploy-enclave-gcp.yml")
        for path in ("tools/gcp_gateway_balancer.py", "tools/gcp-mig-autoscaler.sh",
                     "tools/tag-proxy-line-image.sh", "tools/test_reconcile_balancer.py",
                     "tools/test_gcp_gateway_balancer.py", "tools/tests/test-gcp-mig-autoscaler.sh",
                     "tools/test_balancer_off_is_today.py", "tools/test_sync_route53_balancer.py",
                     "tools/testdata/balancer-off/**", "tools/testdata/before-balancer/**",
                     "tools/testdata/before-step4/**"):
            self.assertIn(f'      - "{path}"\n', deploy)
        # The rollout's own test job runs every suite of this tooling before
        # anything is built, the comparison with the tooling from before the
        # balancer included; that one reads the workflow as YAML and gets the
        # parser ci.yml pins.
        job = deploy[deploy.index("\n  test:\n"):deploy.index("\n  train:\n")]
        for command in ("python3 tools/test_gcp_gateway_balancer.py", "python3 tools/test_reconcile_balancer.py",
                        "tools/tests/test-gcp-mig-autoscaler.sh", "python3 tools/test_sync_route53_balancer.py",
                        "uv run --no-project --with 'PyYAML==6.0.3' python3 tools/test_balancer_off_is_today.py"):
            self.assertEqual(job.count(f"          {command}\n"), 1, command)
        self.assertLess(job.index("/.github/actions/setup-uv@"), job.index("tools/test_balancer_off_is_today.py"))
        self.assertIn("uv pip install --python \"$RUNNER_TEMP/trust-validation/bin/python\" 'PyYAML==6.0.3'",
                      self.workflow("ci.yml"))
        self.assertNotIn("continue-on-error", job)
        ci = self.workflow("ci.yml")
        for command in ("python3 tools/test_gcp_gateway_balancer.py", "python3 tools/test_reconcile_balancer.py",
                        "python3 tools/test_balancer_off_is_today.py", "python3 tools/test_sync_route53_balancer.py",
                        "bash tools/tests/test-gcp-mig-autoscaler.sh"):
            self.assertIn(f"          {command}\n", ci)

    def test_the_verifier_contract_runs_where_the_verifier_is_installed(self) -> None:
        # It loads the verifier, which needs the locked attestation
        # dependencies: ci.yml installs them, in the same job, before the
        # step that runs it. The deploy workflows' test jobs use the runner's
        # own Python, so this file stays out of them, and the suites they run
        # load no verifier.
        ci = self.workflow("ci.yml")
        command = "          python3 tools/test_reconcile_verifier_contract.py\n"
        self.assertEqual(ci.count(command), 1)
        # The job repeats the step of the job before it.
        step = ci[ci.index("      - &attestation-dependencies\n"):].split("\n      - ", 1)[0]
        self.assertIn("\n        name: Install locked attestation dependencies in isolation\n", step + "\n")
        self.assertIn("--require-hashes -r \"$RUNNER_TEMP/attestation-requirements.txt\"", step)
        install = ci.index("      - *attestation-dependencies\n")
        self.assertLess(install, ci.index(command))
        jobs = [match.start() for match in re.finditer(r"^  [\w-]+:\n", ci, re.MULTILINE)]
        self.assertEqual(max(job for job in jobs if job < install),
                         max(job for job in jobs if job < ci.index(command)))
        for workflow in ("deploy-enclave-gcp.yml", "deploy-enclave-dns-reconciler.yml"):
            self.assertNotIn("test_reconcile_verifier_contract", self.workflow(workflow))
        for suite in ("test_reconcile_balancer.py", "test_reconcile_enclave_dns.py", "test_gcp_gateway_balancer.py"):
            self.assertNotRegex((ROOT / "tools" / suite).read_text(), r"(?m)^(import|from) test_verify_attestation")

    def test_the_standing_probe_is_the_last_step_of_the_five_minute_workflow(self) -> None:
        scheduled = self.workflow("reconcile-enclave-dns.yml")
        step = ("      - name: Check the gateway load balancer's path\n"
                "        run: python3 tools/gcp_gateway_balancer.py spoof-probe\n")
        self.assertTrue(scheduled.endswith(step))
        # It runs as the reconciler's own account, which can change no balancer.
        self.assertIn("service_account: enclave-dns-reconciler@quill-cloud-proxy.iam.gserviceaccount.com",
                      scheduled)
        self.assertNotIn("continue-on-error", scheduled)

    def test_the_mode_workflow_sets_every_value_alike_and_cannot_run_beside_a_rollout(self) -> None:
        mode = self.workflow("set-gateway-balancer-mode.yml")
        self.assertIn("concurrency:\n  group: deploy-enclave-gcp\n  cancel-in-progress: false\n", mode)
        self.assertIn('        options: ["off", "mixed", "only"]\n', mode)
        # `only` takes the path `mixed` does: no step of its own, no condition
        # on it but the revert's (which skips `off`), and no override.
        self.assertNotIn("Refuse only", mode)
        self.assertNotIn("inputs.mode == 'only'", mode)
        self.assertNotIn("inputs.mode == 'mixed'", mode)
        self.assertNotIn("continue-on-error", mode)
        self.assertNotIn("override", mode)
        self.assertEqual(mode.count('--set-balancer-mode "${MODE}"'), 1)
        self.assertEqual(mode.count("reconcile-enclave-dns.py --set-balancer-mode off"), 1)
        # Off again after a failure and after a cancellation, once the set
        # step has run: a run stopped between the write and its checks must
        # not leave the setting on.
        revert = mode[mode.index("      - name: Set off again after a failure or a cancellation\n"):]
        self.assertIn("        if: ${{ (failure() || cancelled()) && inputs.mode != 'off' && "
                      "(steps.set.outcome == 'success' || steps.set.outcome == 'cancelled') }}\n", revert)
        self.assertEqual(revert.count("\n      - "), 0)  # the last step
        self.assertLess(revert.index("--set-balancer-mode off"), revert.index("reconcile_and_copy_backup_dns"))
        # Every step has a limit, and the job's own is more than their sum, so
        # the job's limit cannot end the run before that last step has run.
        steps = re.findall(r"^      - (?:name|uses): .*\n(?:(?!      - )(?:.*\n))*", mode, re.MULTILINE)
        limits = [re.findall(r"^        timeout-minutes: (\d+)$", step, re.MULTILINE) for step in steps]
        self.assertEqual(len(steps), 9)
        self.assertTrue(all(len(limit) == 1 for limit in limits), limits)
        total = sum(int(limit[0]) for limit in limits)
        self.assertEqual(total, 40)
        job_limit = re.findall(r"^    timeout-minutes: (\d+)$", mode, re.MULTILINE)
        self.assertEqual(len(job_limit), 1)
        self.assertGreater(int(job_limit[0]), total)
        for line in ("QUILL_GEO_HEALTH_CHECK: ${{ vars.QUILL_GEO_HEALTH_CHECK }}",
                     "QUILL_CANONICAL_GEO: ${{ vars.QUILL_CANONICAL_GEO || '0' }}",
                     "QUILL_API_HOST: api.trustedrouter.com", "QUILL_DNS_ZONE: trustedrouter-com"):
            self.assertIn(line, mode)

    def test_no_workflow_or_tool_spells_the_old_override(self) -> None:
        # The flag that overrode the refusal of `only` went with it. Nothing
        # may pass it, and nothing may bring the refusal back by its name.
        override = "--override-" + "only-blockers"
        spelled = sorted(
            str(path.relative_to(ROOT))
            for folder in (".github", "tools", "docs") for path in (ROOT / folder).rglob("*")
            if path.is_file() and path.suffix in {".yml", ".sh", ".py", ".md"}
            and "testdata" not in path.parts
            and (override in path.read_text(errors="replace")
                 or "ONLY_" + "BLOCKERS" in path.read_text(errors="replace")))
        self.assertEqual(spelled, [])

    # What was true before `only` could be set, and was then left behind in
    # prose (the review of #1016 found five such sentences): that it cannot
    # be set, is refused, or that what it does is still to be decided. Read
    # per sentence, comment markers and line breaks removed, so a claim that
    # wraps is still one sentence; only a sentence that names `only` counts.
    STALE_ONLY = re.compile(
        r"can(?:not|'t|\s+not)\s+be\s+set|not\s+(?:yet\s+)?settable|\bis\s+(?:still\s+)?(?:refused|unpublished)\b"
        r"|\b(?:has|is\s+still|still)\s+to\s+be\s+decided\b|\bopen\s+choice\b|\bundecided\b"
        r"|\brefuses\s+`only`|scale[\s-]?in\b[^.]{0,40}\bunder\s+`only`", re.IGNORECASE)
    STALE_REFUSAL = re.compile(r"refusing\s+--set-balancer-mode\s+only\b")

    @classmethod
    def stale_only_sentences(cls, text: str) -> list[str]:
        text = re.sub(r"(?m)^\s*(?:#+|//+|\*)[ \t]?", " ", text)
        text = re.sub(r"\s+", " ", text)
        found = [sentence for sentence in re.split(r"(?<=[.!?;:])\s+", text)
                 if "`only`" in sentence and cls.STALE_ONLY.search(sentence)]
        return found + [match.group(0) for match in cls.STALE_REFUSAL.finditer(text)]

    def test_no_doc_workflow_or_tool_says_only_cannot_be_set(self) -> None:
        # The check itself, on the sentences the review found (split here so
        # that this file does not spell them).
        for sentence in (
            "A record that is the balancer's address alone (`only`) is left: what a pass "
            "should do then has to be " "decided before `only` can be set at all.",
            "nothing attested can take its place, and `only`, which writes that, cannot be " "set yet.",
            "# `only`, which cannot be\n# " "set yet: nothing attested can replace the address.",
            "Scale-in happens only then (the tooling lets an autoscaler scale " "in only under `only`).",
            "Whether the backup domains should stay on instance addresses (`only`) is an open " "choice.",
            "refusing --set-balancer-mode " "only. Two things have to change first",
        ):
            with self.subTest(sentence=sentence[:40]):
                self.assertTrue(self.stale_only_sentences(sentence))
        # And what is true now passes.
        for sentence in ("That was one of the two reasons `only` was refused here.",
                         "`only` is held to the same checks and to nothing more.",
                         "A stale number is " "refused only at the candidate."):
            with self.subTest(sentence=sentence[:40]):
                self.assertFalse(self.stale_only_sentences(sentence))
        stale = {
            str(path.relative_to(ROOT)): found
            for folder in (".github", "tools", "docs") for path in (ROOT / folder).rglob("*")
            if path.is_file() and path.suffix in {".yml", ".yaml", ".sh", ".py", ".md"}
            and "testdata" not in path.parts
            for found in [self.stale_only_sentences(path.read_text(errors="replace"))] if found
        }
        self.assertEqual(stale, {})


if __name__ == "__main__":
    unittest.main()
