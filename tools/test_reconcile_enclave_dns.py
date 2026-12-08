#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import hashlib
import http.client
import importlib.util
import io
import itertools
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from typing import Callable
from unittest import mock

from cloud_dns_records import listed_record, listed_record_ips, record_ips
import dns_geo_health
from malformed_answers import (NOT_AN_OBJECT, NOTHING, SENTINEL, cloud_dns_absent, cloud_dns_geo,
                               cloud_dns_listings, drain_payloads, leaks, value_shapes)


def setUpModule() -> None:
    # Any missed mock must fail here, never reach credentials or the network.
    real_run = subprocess.run

    def offline_run(command, *args, **kwargs):
        if isinstance(command, str) or Path(command[0]).name not in {"bash", "python3", "python", Path(sys.executable).name}:
            raise AssertionError(f"unmocked external command: {command}")
        return real_run(command, *args, **kwargs)

    for patch in (mock.patch.object(reconciler, "CANONICAL_GEO", False),
                  # The new independent DNS phase is exercised in test_trusted_api_dns.
                  mock.patch.object(reconciler, "provision_trusted_delegations"),
                  mock.patch.object(reconciler, "reconcile_trusted"),
                  mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", False),
                  mock.patch.object(subprocess, "run", side_effect=offline_run),
                  # Every run reads it first, in every setting (read_balancer_address).
                  mock.patch.object(reconciler.balancer, "address", return_value=BALANCER_ADDRESS)):
        patch.start()
        unittest.addModuleCleanup(patch.stop)
    for patch in (mock.patch.object(socket.socket, "connect", side_effect=AssertionError("unmocked network")),
                  mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("unmocked network"))):
        # A worker thread that outlives its test's mocks fails no test of its
        # own with that: the module does, at its end.
        unittest.addModuleCleanup(patch.start().assert_not_called)
        unittest.addModuleCleanup(patch.stop)


@contextlib.contextmanager
def worker_joined(name: str):
    """Wait, on the way out, for the worker threads called `name` that the
    reconciler left behind. Enter it inside the mocks such a worker uses, so
    that none is taken away under it: it would go on with the real thing."""
    try:
        yield
    finally:
        for thread in threading.enumerate():
            if thread.name == name:
                thread.join(10)
                assert not thread.is_alive(), f"{name} is still running"


def balancer_address_unread() -> contextlib.ExitStack:
    """What read_balancer_address sets, as a run finds it (not read yet, so
    unknown), and put back after: what an earlier test left never stands in
    for this run's read."""
    stack = contextlib.ExitStack()
    for name, unread in (("_BALANCER_ADDRESS", None), ("_BALANCER_ADDRESS_UNREAD", True)):
        if hasattr(reconciler, name):
            stack.enter_context(mock.patch.object(reconciler, name, unread))
    return stack


def tearDownModule() -> None:
    # pytest invokes unittest module hooks but does not run its cleanup stack.
    unittest.doModuleCleanups()


SCRIPT = Path(__file__).with_name("reconcile-enclave-dns.py")
# A mutation run's watch (check_balancer_mutations.run_gate), carried into
# every environment a test makes from nothing, so that what it starts runs
# under the watch too, and writes no bytecode where none is to be written
# (check_fresh_environments). Empty outside a run that asks for neither.
WATCH = {key: os.environ[key] for key in ("PYTHONPATH", "BALANCER_MUTANT_WATCH", "PYTHONDONTWRITEBYTECODE")
         if key in os.environ and ("BALANCER_MUTANT_WATCH" in os.environ or key == "PYTHONDONTWRITEBYTECODE")}
SPEC = importlib.util.spec_from_file_location("reconcile_enclave_dns", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
reconciler = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reconciler)


HEALTH_URL = dns_geo_health.health_check_url(reconciler.PROJECT, "canonical-dns-tcp")
HEALTH_CHECK = {"name": "canonical-dns-tcp", "kind": "compute#healthCheck",
               "selfLink": HEALTH_URL, "type": "TCP", "checkIntervalSec": 30,
               "timeoutSec": 5, "healthyThreshold": 2, "unhealthyThreshold": 2,
               "sourceRegions": ["us-east1", "europe-west1", "asia-east1"],
               "tcpHealthCheck": {"port": 443}}


class GcloudReadTests(unittest.TestCase):
    def test_transient_failure_is_retried_and_then_parsed(self) -> None:
        failed = mock.Mock(returncode=1, stdout="", stderr="UNAVAILABLE")
        succeeded = mock.Mock(returncode=0, stdout='[{"name": "ok"}]', stderr="")
        with (
            mock.patch.object(
                reconciler.subprocess,
                "run",
                side_effect=[failed, succeeded],
            ) as run,
            mock.patch.object(reconciler.time, "sleep") as sleep,
        ):
            result = reconciler.gcloud_json(["dns", "record-sets", "list"])

        self.assertEqual(result, [{"name": "ok"}])
        self.assertEqual(run.call_count, 2)
        self.assertEqual(
            run.call_args.kwargs["timeout"],
            reconciler.GCLOUD_TIMEOUT_SECONDS,
        )
        sleep.assert_called_once_with(0.5)

    def test_persistent_failure_names_its_exit_status_never_what_gcloud_said(self) -> None:
        # What gcloud prints for a failed read of a record can quote what
        # the record holds, the balancer's address included: neither its
        # stderr nor its stdout is logged or raised.
        failed = mock.Mock(returncode=1, stdout=f"{SENTINEL}\n", stderr=f"backend unavailable {SENTINEL}")
        printed = io.StringIO()
        with (
            mock.patch.object(
                reconciler.subprocess,
                "run",
                return_value=failed,
            ),
            mock.patch.object(reconciler.time, "sleep"),
            contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed),
            self.assertRaisesRegex(RuntimeError, "failed after 3 attempts: exit status 1$") as raised,
        ):
            reconciler.gcloud_json(["dns", "record-sets", "list"])
        self.assertFalse(leaks(str(raised.exception) + printed.getvalue()))
        self.assertNotIn("backend unavailable", str(raised.exception) + printed.getvalue())

    def test_an_empty_answer_is_retried_and_never_read_as_an_empty_list(self) -> None:
        # gcloud lists nothing as []; an empty answer says nothing at all.
        empty = mock.Mock(returncode=0, stdout="", stderr="")
        listed = mock.Mock(returncode=0, stdout="[]\n", stderr="")
        with (
            mock.patch.object(reconciler.subprocess, "run", side_effect=[empty, listed]) as run,
            mock.patch.object(reconciler.time, "sleep"),
        ):
            self.assertEqual(reconciler.gcloud_json(["dns", "record-sets", "list"]), [])
        self.assertEqual(run.call_count, 2)
        for stdout in ("", " \n"):
            with (
                self.subTest(stdout=stdout),
                mock.patch.object(reconciler.subprocess, "run",
                                  return_value=mock.Mock(returncode=0, stdout=stdout, stderr="")) as run,
                mock.patch.object(reconciler.time, "sleep"),
                self.assertRaisesRegex(RuntimeError, "the answer was empty"),
            ):
                reconciler.gcloud_json(["dns", "record-sets", "list"])
            self.assertEqual(run.call_count, reconciler.GCLOUD_ATTEMPTS)

    def test_a_listing_that_is_not_a_list_of_record_sets_cannot_be_read(self) -> None:
        # Not "no such record": not "no drains" for the drain record, not "no
        # balancer" for a canonical one. What it held is not said.
        record_set = {"name": "r.", "type": "A", "rrdatas": ["198.51.100.7"]}
        for rows in ({}, None, {"error": "198.51.100.7"}, [1], ["198.51.100.7"], "text", record_set):
            with self.subTest(rows=rows), mock.patch.object(reconciler, "gcloud_json", return_value=rows):
                with self.assertRaisesRegex(RuntimeError, "the A record r. could not be read") as raised:
                    reconciler.current_dns_record("z", "r.", "A")
                self.assertNotIn("198.51.100.7", str(raised.exception))
                with self.assertRaisesRegex(RuntimeError, "the TXT record r. could not be read"):
                    reconciler.current_dns_txt("z", "r.")
        with mock.patch.object(reconciler, "gcloud_json", return_value=[]):
            self.assertIsNone(reconciler.current_dns_record("z", "r.", "A"))
            self.assertEqual(reconciler.current_dns_txt("z", "r."), [])


class ConfidentialDNSPolicyTests(unittest.TestCase):
    def test_hostnames_are_serial_per_gateway_but_gateways_are_parallel(self) -> None:
        fleet = [{"ip": "34.1.1.1"}, {"ip": "34.2.2.2"}, {"ip": "34.1.1.1"}]
        lock = threading.Lock()
        active: set[str] = set()
        seen: set[tuple[str, str]] = set()
        overlap: list[str] = []
        first_hosts = threading.Barrier(len({item["ip"] for item in fleet}), timeout=5)

        def attest(ip, digest, *, api_host, confidential_host):
            self.assertEqual(digest, "sha256:release")
            self.assertEqual(api_host, confidential_host)
            with lock:
                seen.add((ip, api_host))
                if ip in active:
                    overlap.append(ip)
                    return False
                active.add(ip)
            try:
                # A global serial loop deadlocks here; independent gateways
                # must reach their first verification together.
                if api_host == reconciler.CONFIDENTIAL_HOSTS[0]:
                    first_hosts.wait()
                return True
            finally:
                with lock:
                    active.remove(ip)

        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "attest", side_effect=attest),
            mock.patch.object(reconciler, "reconcile_dns_record") as publish,
            mock.patch.object(reconciler, "current_dns_ips", return_value=[]),
        ):
            reconciler.reconcile_confidential(fleet, "sha256:release", apply=True)

        self.assertEqual(overlap, [])
        self.assertEqual(seen, {(item["ip"], host) for item in fleet
                                for host in reconciler.CONFIDENTIAL_HOSTS})
        self.assertEqual(publish.call_count, 2)
        for call in publish.call_args_list:
            self.assertEqual(call.args[2], sorted({item["ip"] for item in fleet}))

    def test_only_policy_qualified_instances_published(self) -> None:
        fleet = [{"ip": "34.1.1.1"}, {"ip": "34.2.2.2"}]
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "attest", side_effect=lambda ip, *_args, **_kwargs: ip == "34.2.2.2") as attest,
            mock.patch.object(reconciler, "reconcile_dns_record") as publish,
        ):
            reconciler.reconcile_confidential(fleet, "sha256:release", apply=True)
        self.assertEqual(publish.call_count, 2)
        for call in publish.call_args_list:
            self.assertEqual(call.args[2], ["34.2.2.2"])
        for call in attest.call_args_list:
            self.assertEqual(call.kwargs["confidential_host"], call.kwargs["api_host"])
            self.assertIn(call.kwargs["api_host"], reconciler.CONFIDENTIAL_HOSTS)
        self.assertEqual(attest.call_count, 8)

    def test_candidate_without_one_mirror_certificate_is_not_published(self) -> None:
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "attest", side_effect=lambda *_args, **kw: kw["api_host"] != "api.confidential.allyrouter.com"),
            mock.patch.object(reconciler, "reconcile_dns_record") as publish,
            mock.patch.object(reconciler, "current_dns_ips", return_value=[]),
        ):
            reconciler.reconcile_confidential([{"ip": "34.1.1.1"}], "sha256:release", apply=True)
        publish.assert_not_called()

    def test_challenge_delegation_does_not_publish_inference_addresses(self) -> None:
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler.subprocess, "run") as run,
        ):
            reconciler.provision_confidential_challenge_delegation(apply=True)
        command = run.call_args.args[0]
        self.assertIn("CNAME", command)
        self.assertIn("_acme-challenge.api.confidential.quillrouter.com.", command)
        self.assertIn("_acme-challenge.api-confidential-quillrouter.trustedrouter.com.", command)

    def test_confidential_dns_failures_do_not_skip_ordinary_updates(self) -> None:
        fleet = [{"ip": "100.64.1.1", "name": "one", "region": "us-central1"},
                 {"ip": "100.64.1.2", "name": "two", "region": "us-east4"}]
        for operation in ("provision_confidential_challenge_delegation", "reconcile_confidential"):
            with (
                self.subTest(operation=operation),
                mock.patch.object(sys, "argv", [str(SCRIPT), "--apply"]),
                mock.patch.object(reconciler, "provision_confidential_challenge_delegation"),
                mock.patch.object(reconciler, "reconcile_confidential"),
                mock.patch.object(reconciler, operation, side_effect=subprocess.TimeoutExpired("gcloud", 10)),
                mock.patch.object(reconciler, "trust_digests", return_value=["sha256:release"]),
                mock.patch.object(reconciler, "discover_instances", return_value=fleet),
                mock.patch.object(reconciler, "attest_fleet_with_release_fallback", return_value=([(item, True) for item in fleet], ["sha256:release"])),
                mock.patch.object(reconciler, "persistent_drains", return_value={}),
                mock.patch.object(reconciler, "EXCLUDE_CANONICAL_REGIONS", set()),
                mock.patch.object(reconciler, "current_dns_record", return_value=None),
                mock.patch.object(reconciler, "reconcile_dns_record") as publish,
                mock.patch.object(reconciler, "membership_leaving", return_value=frozenset()),
                mock.patch.object(reconciler, "replace_dns_record"),
                mock.patch.object(reconciler, "refresh_membership_marker"),
                mock.patch.object(reconciler, "PUBLISH_REGIONAL", False),
                balancer_address_unread(),
            ):
                self.assertEqual(reconciler._main_unlocked(), 1)
                publish.assert_any_call(reconciler.DNS_ZONE, reconciler.RECORD,
                                        ["100.64.1.1", "100.64.1.2"], apply=True, label="canonical", current_ips=[],
                                        floor_fallback=False)

    def test_zero_qualified_instances_removes_unsafe_records(self) -> None:
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "current_dns_ips", return_value=["34.1.1.1"]),
            mock.patch.object(reconciler.subprocess, "run") as run,
        ):
            reconciler.reconcile_confidential([], "sha256:release", apply=False)
            run.assert_not_called()
            reconciler.reconcile_confidential([], "sha256:release", apply=True)
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            self.assertIn("delete", call.args[0])
            self.assertTrue(call.kwargs["check"])

    def test_missing_confidential_dns_is_not_a_silent_success(self) -> None:
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "attest", return_value=False),
            mock.patch.object(reconciler, "current_dns_ips", return_value=[]),
            mock.patch.object(reconciler.subprocess, "run") as run,
            mock.patch.object(reconciler, "log") as log,
        ):
            reconciler.reconcile_confidential([{"ip": "34.1.1.1"}], "sha256:release", apply=True)
            run.assert_not_called()
            log.assert_any_call("reconcile: ERROR: no policy-qualified confidential gateway; confidential DNS remains fail-closed")

    def test_verifier_gets_policy_probe_flag(self) -> None:
        with mock.patch.object(reconciler.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
            self.assertTrue(reconciler.attest("34.1.1.1", "sha256:release", confidential_host="api.confidential.trustedrouter.com"))
        self.assertIn("--require-confidential-host", run.call_args.args[0])


class GcpEnclaveInventoryTests(unittest.TestCase):
    def test_discovery_excludes_regions_absent_from_rollout_inventory(self) -> None:
        rows = [
            {
                "name": "active",
                "zone": "projects/p/zones/us-central1-a",
                "networkInterfaces": [{"accessConfigs": [{"natIP": "203.0.113.1"}]}],
            },
            {
                "name": "retired",
                "zone": "projects/p/zones/southamerica-east1-a",
                "networkInterfaces": [{"accessConfigs": [{"natIP": "203.0.113.2"}]}],
            },
        ]
        with mock.patch.object(reconciler, "gcloud_json", return_value=rows):
            fleet = reconciler.discover_instances()

        self.assertEqual([instance["name"] for instance in fleet], ["active"])
        self.assertNotIn("southamerica-east1", reconciler.GCP_ENCLAVE_REGIONS)

    def pending_regions(self, contents: str | None) -> frozenset[str]:
        serving = frozenset({"us-central1", "europe-west4", "us-east4"})
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "gcp-enclave-migs-pending.txt"
            if contents is not None:
                path.write_text(contents, encoding="utf-8")
            with mock.patch.object(reconciler, "GCP_ENCLAVE_PENDING_INVENTORY", path):
                return reconciler.gcp_enclave_pending_regions(serving)

    def test_pending_inventory_is_parsed_like_the_main_one(self) -> None:
        self.assertEqual(
            self.pending_regions("us-west1:quill-enclave-mig-uswest1\n"),
            frozenset({"us-west1"}),
        )
        # After promotion the file stays in place, empty.
        self.assertEqual(self.pending_regions(""), frozenset())
        for contents, message in (
            ("us-west1\n", "invalid GCP enclave inventory entry"),
            ("# bootstrapping\n", "invalid GCP enclave inventory entry"),
            ("us-west1:a\nus-west1:b\n", "must contain unique regions"),
        ):
            with self.subTest(contents=contents):
                with self.assertRaisesRegex(ValueError, message):
                    self.pending_regions(contents)

    def test_region_cannot_be_both_serving_and_pending(self) -> None:
        with self.assertRaisesRegex(
            ValueError, r"both serving and pending: \['us-east4'\]"
        ):
            self.pending_regions(
                "us-west1:quill-enclave-mig-uswest1\n"
                "us-east4:quill-enclave-mig-useast4\n"
            )

    def test_absent_pending_inventory_means_no_pending_regions(self) -> None:
        # An image or checkout from before the file existed.
        self.assertEqual(self.pending_regions(None), frozenset())
        with mock.patch.object(reconciler, "GCP_ENCLAVE_PENDING_REGIONS", frozenset()):
            self.assertEqual(
                reconciler.known_enclave_regions(), reconciler.GCP_ENCLAVE_REGIONS
            )
            self.assertEqual(
                reconciler.canonical_excluded_regions(),
                reconciler.EXCLUDE_CANONICAL_REGIONS,
            )

    def test_repository_inventories_load(self) -> None:
        self.assertTrue(reconciler.GCP_ENCLAVE_REGIONS)
        self.assertFalse(
            reconciler.GCP_ENCLAVE_REGIONS & reconciler.GCP_ENCLAVE_PENDING_REGIONS
        )


def _instance(name: str, zone: str, ip: str) -> dict:
    return {
        "name": name,
        "zone": f"projects/p/zones/{zone}",
        "networkInterfaces": [{"accessConfigs": [{"natIP": ip}]}],
    }


# Captured from the reconciler as it was before pending regions existed
# (origin/main at cf22daf), driven by PendingRegionTests.reconcile() below.
WITHOUT_PENDING_LOG = """\
reconcile: ignoring west in non-inventory region us-west1
reconcile: ignoring retired in non-inventory region southamerica-east1
reconcile: 2 running enclave instances; accepting digest(s) sha256:release…
  [ok ] us-central1    203.0.113.1     central
  [ok ] us-east4       203.0.113.2     east
reconcile: 2 healthy across 2 regions ['us-central1', 'us-east4']
reconcile: canonical api.trustedrouter.com. [] -> ['203.0.113.1', '203.0.113.2']
reconcile: APPLIED canonical api.trustedrouter.com.
reconcile: compatibility mirror api.quillrouter.com. [] -> ['203.0.113.1', '203.0.113.2']
reconcile: APPLIED compatibility mirror api.quillrouter.com.
  [regional ok ] us-central1    203.0.113.1     api-us-central1.quillrouter.com
  [regional ok ] us-east4       203.0.113.2     api-us-east4.quillrouter.com
  regional api-us-central1.quillrouter.com. [] -> ['203.0.113.1']
  regional api-us-central1.quillrouter.com. APPLIED
  regional api-us-east4.quillrouter.com. [] -> ['203.0.113.2']
  regional api-us-east4.quillrouter.com. APPLIED
"""

CENTRAL, EAST, WEST, RETIRED = (
    "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4",
)
# A documentation address (RFC 5737) for the balancer's, held by no record here.
BALANCER_ELSEWHERE = "198.51.100.200"
# What a run reads as the balancer's address unless a test says otherwise
# (setUpModule). A documentation address (RFC 5737) that no other constant
# or record in this file uses.
BALANCER_ADDRESS = "198.51.100.77"
# The freshness markers' clock in a pass (membership_now): any fixed time.
NOW = 1_800_000_000
FLEET_ROWS = [
    _instance("central", "us-central1-a", CENTRAL),
    _instance("east", "us-east4-b", EAST),
    _instance("west", "us-west1-a", WEST),
    _instance("retired", "southamerica-east1-a", RETIRED),
]
SERVING = frozenset({"us-central1", "europe-west4", "us-east4"})
PENDING = frozenset({"us-west1"})
# The two membership records, by their exact names (reconcile_membership).
MEMBERSHIP_NAMES = frozenset({"_gateway-vms.api.trustedrouter.com.", "_gateway-vms.api.quillrouter.com."})


def marker(at: int, ips: tuple[str, ...] = (CENTRAL, EAST)) -> str:
    """A freshness marker as Cloud DNS lists it, computed here from the format
    the runbook and quill-router's collector document, not by the reconciler."""
    joined = "\n".join(sorted(set(ips)))
    return f'"v2 at={at} set={hashlib.sha256(joined.encode()).hexdigest()[:16]}"'
WEST_RECORD = "api-us-west1.quillrouter.com."
# Whether a pass is an execution of the scheduled job (run_reconcile's `job`)
# when its test does not say. Tests of what must hold in both orders are run
# again with it set (test_reconcile_balancer.InTheJob).
PASS_IN_THE_JOB = False


def run_reconcile(
    *,
    pending: frozenset[str],
    geo: bool = False,
    initial_dns: dict[str, dict] | None = None,
    minimum: int = 2,
    health_check=HEALTH_CHECK,
    health_url=HEALTH_URL,
    apply: bool = True,
    zone_config=None,
    serving: frozenset[str] = SERVING,
    env_excluded: frozenset[str] = frozenset(),
    drains: dict[str, str] | None = None,
    drain_reads: list[dict[str, str]] | None = None,
    drain_during_attestation: tuple[str, dict[str, str]] | None = None,
    drain_during_dns_read: tuple[str, dict[str, str], int] | None = None,
    drain_during_command: tuple[tuple[str, ...], dict[str, str]] | None = None,
    fail_command: tuple[str, ...] | None = None,
    cold_cnames: tuple[str, ...] = (),
    allow_promotion: frozenset[str] = frozenset(),
    unhealthy: tuple[str, ...] = (),
    real_confidential: bool = False,
    lease: bool = False,
    attested: list[tuple[str, str, tuple, dict]] | None = None,
    refuses_policy: tuple[str, ...] = (),
    handed_over: str | None = None,
    membership: bool = True,
    off_leaving: frozenset[str] | None = frozenset(),
    real_membership_leaving: bool = False,
    initial_txt: dict[str, list[str]] | None = None,
    now: int | None = None,
    extra_args: tuple[str, ...] = (),
    membership_change_errors: list[BaseException] | None = None,
    failing: dict[tuple[str, ...], str] | None = None,
    job: bool | None = None,
    real_release: bool = False,
    during_attestation: Callable[[str, str], None] | None = None,
) -> SimpleNamespace:
    """Drive the real main() over FLEET_ROWS with --apply. Only gcloud reads,
    attestation and the gcloud subprocesses that change DNS are faked: the
    write helpers (set_dns_ips, replace_cname_with_ips) run for real and every
    `gcloud dns record-sets` change they issue is recorded in `writes`.

    `drains` is what every read of the persistent drain record returns.
    `drain_reads` instead scripts the reads in order (the last value repeats).
    `drain_during_attestation` = (host substring, drains): from the first
    attestation of a host containing that substring on, every drain read
    returns those drains. `drain_during_dns_read` = (record, drains, nth) does
    the same from that record's nth read of its current A rrdatas on. On the
    ordinary A-record path — what the canonical and mirror tests drive — a
    record is read twice before it changes: once to see whether anything
    differs, once inside set_dns_ips. The second is the LAST read before the
    guard and the write, so nth=2 injects as late as anything can there. A
    cold CNAME's promotion is not that path: it leaves through the
    transaction after ONE A read, so inject into that one with
    `drain_during_command` instead.
    `drain_during_command` = (gcloud argv prefix after "record-sets", drains)
    does it when that change command is issued, e.g. ("transaction", "add"):
    a drain landing inside a DNS transaction, after it was prepared and
    before it is executed. All three are the race: a deploy setting a drain
    while this pass is busy elsewhere. `fail_command` is the same kind of
    prefix and makes that gcloud call exit non-zero, which is what sends
    set_dns_ips into its opposite-verb retry. Each prefix in `failing` makes
    every such call exit non-zero too, printing that prefix's value.
    `real_confidential` runs the real confidential phase instead of recording
    what it was given. `lease` enables the single-flight lease with the GCS
    calls faked; `finished` then records how the lease was released.
    `attested`, if given, receives every attestation the pass asks for, as
    (ip, digest, positional arguments, keyword arguments). An address in
    `refuses_policy` attests but fails every policy probe (an attestation
    with `confidential_host`), as a release that lost enforcement would.
    The membership the pass hands the Route 53 copy goes to a file of the
    test's own (QUILL_MEMBERSHIP_FILE), never a workflow's RUNNER_TEMP, and
    is returned as `handover` (its JSON, or None if there is no file);
    `handed_over` is what that file holds before the pass (one left by an
    earlier pass).
    `membership=False` replaces the membership step with one that writes
    nothing: what a pass did before the membership records existed.
    `off_leaving` is what membership_leaving, the groups' read for the
    membership records with `off` (or after the pass's own read failed),
    returns (None: the groups could not be read); with the setting on, the
    balancer tests' fake answers the pass's own read.
    `real_membership_leaving` runs the real membership_leaving instead, so
    that its balancer.instances_leaving call is what a test sees. `initial_txt` holds the TXT records (the freshness markers) by
    name; TXT writes go to `txt_writes` and `txt`, never to `writes`. `now` is
    the marker clock (membership_now), NOW by default. An atomic change whose
    additions and deletions all name the two membership records goes to
    `membership_changes`; any other, one that also touches another name
    included, goes to `changes`. A change deletes what it deletes from `dns`
    before it adds, as changes.create does. `order` is every record written,
    as (name, type), in the order written. `extra_args` follow the --apply
    or --dry-run on the command line. `membership_change_errors` are raised,
    one per attempt and in order, by the membership changes, which then do
    not land. Every read and change is bounded by the reconciler's deadline
    while one is set, as the real ones are (_bounded). `job` makes the run an
    execution of the scheduled Cloud Run job, the only one that writes the
    membership first and has deadlines for the whole pass; without it the run
    is a workflow's or an operator's (by default, PASS_IN_THE_JOB).
    `real_release` runs the real release of the lease, and `code` is then what
    it raised if its deadline cut it short. `during_attestation` is called in
    every attestation with its address and its host, and may raise."""
    job = PASS_IN_THE_JOB if job is None else job
    scripted = list(drain_reads) if drain_reads is not None else [dict(drains or {})]
    reads: list[dict[str, str]] = []
    flipped: list[dict[str, str]] = []
    a_reads: dict[str, int] = {}
    dns = dict(initial_dns or {})
    txt = {name: list(values) for name, values in (initial_txt or {}).items()}
    txt_writes: dict[str, list[str]] = {}
    changes: list[tuple[str, dict]] = []
    membership_changes: list[tuple[str, dict]] = []
    order: list[tuple[str, str]] = []

    bounded = getattr(reconciler, "_bounded", lambda timeout: timeout)
    change_errors = list(membership_change_errors or [])

    def gcloud_json(args: list[str]) -> list[dict]:
        bounded(10)
        if args[:3] == ["compute", "instances", "list"]:
            return FLEET_ROWS
        if args[:3] == ["dns", "managed-zones", "describe"]:
            return zone_config if zone_config is not None else {"visibility": "public", "dnssecConfig": {"state": "off"}}
        if args[:3] == ["compute", "health-checks", "describe"]:
            if isinstance(health_check, Exception):
                raise health_check
            return health_check
        if args[:3] != ["dns", "record-sets", "list"]:
            raise AssertionError(f"unexpected gcloud read: {args}")
        record = args[args.index("--name") + 1]
        record_type = args[args.index("--type") + 1]
        if record_type == "A":
            a_reads[record] = a_reads.get(record, 0) + 1
        if drain_during_dns_read is not None and record_type == "A":
            if record == drain_during_dns_read[0]:
                if a_reads[record] >= drain_during_dns_read[2]:
                    flipped.append(dict(drain_during_dns_read[1]))
        if record_type == "CNAME" and record in cold_cnames:
            return [{"name": record, "type": "CNAME", "ttl": 300,
                     "rrdatas": ["api.quillrouter.com."]}]
        if record_type == "A" and record in dns:
            return [dns[record]]
        if record_type == "TXT" and record in txt:
            return [{"name": record, "type": "TXT", "ttl": 60, "rrdatas": list(txt[record])}]
        return []

    def persistent_drains() -> dict[str, str]:
        bounded(10)
        if flipped:
            value = dict(flipped[-1])
        else:
            value = dict(scripted[min(len(reads), len(scripted) - 1)])
        reads.append(value)
        return value

    def attest(ip: str, digest: str, *args: object, **kwargs: object) -> bool:
        if attested is not None:
            attested.append((ip, digest, args, dict(kwargs)))
        host = kwargs.get("api_host") or (args[0] if args else reconciler.API_HOST)
        if drain_during_attestation is not None and drain_during_attestation[0] in str(host):
            flipped.append(dict(drain_during_attestation[1]))
        if during_attestation is not None:
            during_attestation(ip, str(host))
        if kwargs.get("confidential_host") and ip in refuses_policy:
            return False
        return ip not in unhealthy

    writes: dict[str, list[str]] = {}
    commands: list[list[str]] = []
    pending_transaction: dict[str, list[str]] = {}

    def submit_dns_change(zone: str, change: dict) -> None:
        # Classified by every name it touches, deletions included: a change
        # that deletes a canonical record beside a membership record's
        # addition is not a membership change.
        names = {record["name"] for record in [*change["additions"], *change["deletions"]]}
        membership_only = bool(names) and names <= MEMBERSHIP_NAMES
        bounded(10)
        if membership_only and change_errors:
            raise change_errors.pop(0)
        (membership_changes if membership_only else changes).append((zone, change))
        order.extend((record["name"], record["type"]) for record in change["additions"])
        # Model changes.create: validate all deletions before publishing the
        # replacement in ONE step. The record is never observably absent.
        for old in change["deletions"]:
            if old["type"] != "A" or old != dns.get(old["name"]):
                raise AssertionError("atomic deletion must match old record")
        added = {new["name"] for new in change["additions"]}
        for old in change["deletions"]:
            del dns[old["name"]]
            if old["name"] not in added:
                writes[old["name"]] = []
        for new in change["additions"]:
            assert record_ips(new), "cannot publish empty membership"
            dns[new["name"]] = new
            writes[new["name"]] = sorted(record_ips(new))

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        # The only subprocesses a pass may start are DNS changes, and only the
        # four verbs below. Anything else — another read smuggled in here,
        # another tool — fails the test rather than passing silently.
        commands.append(list(argv))
        if argv[:3] != ["gcloud", "dns", "record-sets"]:
            raise AssertionError(f"the reconcile harness must not run {argv}")
        verb = argv[3]
        if verb not in {"update", "create", "delete", "transaction"} or (
            verb == "transaction" and argv[4] not in {"start", "remove", "add", "execute"}
        ):
            raise AssertionError(f"unexpected DNS command in a pass: {argv}")
        if drain_during_command is not None:
            prefix = drain_during_command[0]
            if tuple(argv[3:3 + len(prefix)]) == prefix:
                flipped.append(dict(drain_during_command[1]))
        if fail_command is not None and tuple(argv[3:3 + len(fail_command)]) == fail_command:
            # What sends set_dns_ips into its retry: the record's existence
            # flipped under it, so the verb it chose was the wrong one.
            return subprocess.CompletedProcess(argv, 1, "", "record already exists")
        for prefix, output in (failing or {}).items():
            if tuple(argv[3:3 + len(prefix)]) == prefix:
                return subprocess.CompletedProcess(argv, 1, "", output)
        # Record the membership each call publishes; a delete publishes the
        # empty set, and a transaction publishes nothing until `execute`.
        if verb in {"update", "create"}:
            order.append((argv[4], argv[argv.index("--type") + 1]))
        if verb in {"update", "create"} and argv[argv.index("--type") + 1] == "TXT":
            txt[argv[4]] = txt_writes[argv[4]] = argv[argv.index("--rrdatas") + 1].split(",")
        elif verb in {"update", "create"}:
            writes[argv[4]] = argv[argv.index("--rrdatas") + 1].split(",")
        elif verb == "delete":
            writes[argv[4]] = []
        elif argv[4] == "add":
            pending_transaction[argv[argv.index("--name") + 1]] = list(argv[5:argv.index("--name")])
        elif argv[4] == "execute":
            writes.update(pending_transaction)
            pending_transaction.clear()
        return subprocess.CompletedProcess(argv, 0, "", "")

    constants = {
        "GCP_ENCLAVE_REGIONS": serving,
        "CANONICAL_GEO": geo,
        "GEO_HEALTH_CHECK": health_url,
        "GCP_ENCLAVE_PENDING_REGIONS": pending,
        # Empty is what an unset QUILL_EXCLUDE_CANONICAL_REGIONS parses to.
        "EXCLUDE_CANONICAL_REGIONS": set(env_excluded),
        "ALLOW_DRAINED_REGIONAL_PROMOTION_REGIONS": set(allow_promotion),
        "API_HOST": "api.trustedrouter.com",
        "DNS_ZONE": "trustedrouter-com",
        "RECORD": "api.trustedrouter.com.",
        "CANONICAL_MIRRORS": [("quillrouter-com", "api.quillrouter.com.")],
        "PUBLISH_REGIONAL": True,
        "REGIONAL_ZONE": "quillrouter-com",
        "REGIONAL_SUFFIX": "quillrouter.com",
        "MIN_HEALTHY": minimum,
        "MIN_HEALTHY_REGIONAL": 1,
        # Without a lease bucket main() runs the pass and returns its code.
        "RECONCILE_LOCK_BUCKET": "lock-bucket" if lease else "",
    }
    finished: list[tuple[str, bool]] = []
    fakes = {
        "gcloud_json": gcloud_json,
        "submit_dns_change": submit_dns_change,
        "trust_digests": lambda: ["sha256:release"],
        "attest": attest,
        # Consulted when an instance fails attestation; the real one runs gcloud.
        "recent_release_digests": lambda: [],
        "persistent_drains": persistent_drains,
        "provision_confidential_challenge_delegation": lambda **kwargs: None,
    }
    with contextlib.ExitStack() as stack:
        handover = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "membership.json"
        if handed_over is not None:
            handover.write_text(handed_over, encoding="utf-8")
        stack.enter_context(mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": str(handover)}))
        stack.enter_context(mock.patch.object(
            sys, "argv", [str(SCRIPT), "--apply" if apply else "--dry-run", *extra_args]))
        stack.enter_context(mock.patch.object(reconciler.subprocess, "run", side_effect=run))
        stack.enter_context(mock.patch.dict(os.environ))
        os.environ.pop("CLOUD_RUN_EXECUTION", None)
        if job:
            os.environ["CLOUD_RUN_EXECUTION"] = "execution-one"
        for name, value in constants.items():
            stack.enter_context(mock.patch.object(reconciler, name, value))
        for name, fake in fakes.items():
            stack.enter_context(mock.patch.object(reconciler, name, side_effect=fake))
        # What the run reads first (read_balancer_address).
        stack.enter_context(balancer_address_unread())
        if not membership:
            stack.enter_context(mock.patch.object(reconciler, "reconcile_membership", return_value=True))
        # Absent from the reconciler from before the membership records.
        if hasattr(reconciler, "membership_leaving"):
            if not real_membership_leaving:
                stack.enter_context(mock.patch.object(
                    reconciler, "membership_leaving", side_effect=lambda members, **kwargs: off_leaving))
            stack.enter_context(mock.patch.object(
                reconciler, "membership_now", return_value=NOW if now is None else now))
        confidential = (
            None if real_confidential
            else stack.enter_context(mock.patch.object(reconciler, "reconcile_confidential"))
        )
        if lease:
            stack.enter_context(mock.patch.object(
                reconciler, "acquire_reconcile_lease",
                return_value=reconciler.ReconcileLease("execution-one", 7, 100.0),
            ))
            if not real_release:
                stack.enter_context(mock.patch.object(
                    reconciler, "finish_reconcile_lease",
                    side_effect=lambda lease, *, succeeded: finished.append((lease.owner, succeeded)),
                ))
        log = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        try:
            code: object = reconciler.main()
        except SystemExit as exc:
            code = exc.code
        except (reconciler.DeadlineExceeded if real_release else ()) as exc:
            code = exc
        handed = json.loads(handover.read_text(encoding="utf-8")) if handover.exists() else None
    return SimpleNamespace(
        handover=handed,
        code=code,
        writes=writes,
        commands=commands,
        changes=changes,
        membership_changes=membership_changes,
        order=order,
        dns=dns,
        txt=txt,
        txt_writes=txt_writes,
        a_reads=a_reads,
        log=log.getvalue(),
        drain_reads=reads,
        finished=finished,
        confidential=[] if confidential is None else [
            instance["ip"] for call in confidential.call_args_list
            for instance in call.args[0]
        ],
    )


class PendingRegionTests(unittest.TestCase):
    """A region being bootstrapped: a regional record like any region's, and
    never canonical traffic. Drives the real _main_unlocked(); only gcloud
    reads, attestation and DNS writes are faked."""

    CENTRAL, EAST, WEST, RETIRED = CENTRAL, EAST, WEST, RETIRED
    SERVING = SERVING
    PENDING = PENDING
    WEST_RECORD = WEST_RECORD

    def reconcile(self, **kwargs: object) -> SimpleNamespace:
        return run_reconcile(**kwargs)  # type: ignore[arg-type]

    def test_pending_vm_gets_its_regional_record_and_never_canonical(self) -> None:
        # env_excluded is empty: nothing but the pending inventory keeps it out.
        result = self.reconcile(pending=self.PENDING)

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes["api.trustedrouter.com."], [self.CENTRAL, self.EAST])
        self.assertEqual(result.writes["api.quillrouter.com."], [self.CENTRAL, self.EAST])
        self.assertEqual(result.confidential, [self.CENTRAL, self.EAST])
        self.assertEqual(result.writes[self.WEST_RECORD], [self.WEST])
        self.assertEqual(
            result.log.count(
                "reconcile: pending regions get regional DNS only, never canonical: us-west1\n"
            ),
            1,
        )
        self.assertIn("reconcile: excluding from canonical us-west1\n", result.log)
        # A region in neither inventory is still ignored everywhere.
        self.assertIn(
            "reconcile: ignoring retired in non-inventory region southamerica-east1\n",
            result.log,
        )
        self.assertNotIn(self.RETIRED, [ip for ips in result.writes.values() for ip in ips])
        self.assertNotIn("api-southamerica-east1.quillrouter.com.", result.writes)

    def test_the_same_vm_is_canonical_once_its_region_is_serving(self) -> None:
        # Positive control: nothing else about this VM keeps it out of canonical.
        result = self.reconcile(pending=frozenset(), serving=self.SERVING | self.PENDING)

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(
            result.writes["api.trustedrouter.com."], [self.CENTRAL, self.EAST, self.WEST]
        )
        self.assertEqual(result.confidential, [self.CENTRAL, self.EAST, self.WEST])
        self.assertNotIn("pending regions", result.log)

    def test_pending_vm_cannot_hold_up_the_canonical_floor(self) -> None:
        result = self.reconcile(pending=self.PENDING, unhealthy=(self.EAST,))

        self.assertIn("only 1 healthy (< MIN_HEALTHY=2)", str(result.code))
        self.assertEqual(result.writes, {})
        # Positive control: as a serving region its VM would count.
        counted = self.reconcile(
            pending=frozenset(), serving=self.SERVING | self.PENDING, unhealthy=(self.EAST,)
        )
        self.assertEqual(counted.code, 0, counted.log)
        self.assertEqual(counted.writes["api.trustedrouter.com."], [self.CENTRAL, self.WEST])

    def test_pending_region_obeys_the_cold_cname_hold_and_its_override(self) -> None:
        held = self.reconcile(
            pending=self.PENDING,
            drains={"us-west1": "rollout:33807667585"},
            cold_cnames=(self.WEST_RECORD,),
        )
        self.assertEqual(held.code, 0, held.log)
        self.assertNotIn(self.WEST_RECORD, held.writes)
        self.assertIn(
            f"regional {self.WEST_RECORD}: rollout drain holds cold CNAME", held.log
        )

        promoted = self.reconcile(
            pending=self.PENDING,
            drains={"us-west1": "rollout:33807667585"},
            cold_cnames=(self.WEST_RECORD,),
            allow_promotion=frozenset({"us-west1"}),
        )
        self.assertEqual(promoted.writes[self.WEST_RECORD], [self.WEST])
        for result in (held, promoted):
            self.assertEqual(
                result.writes["api.trustedrouter.com."], [self.CENTRAL, self.EAST]
            )

    def test_regional_sni_is_probed_for_a_pending_region_and_no_unknown_one(self) -> None:
        healthy = [
            {"name": "west", "region": "us-west1", "ip": self.WEST},
            {"name": "retired", "region": "southamerica-east1", "ip": self.RETIRED},
        ]
        with (
            mock.patch.object(reconciler, "GCP_ENCLAVE_REGIONS", self.SERVING),
            mock.patch.object(reconciler, "GCP_ENCLAVE_PENDING_REGIONS", self.PENDING),
            mock.patch.object(reconciler, "REGIONAL_SUFFIX", "quillrouter.com"),
            mock.patch.object(reconciler, "attest", return_value=True) as attest,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            by_region = reconciler.attest_regional_instances(healthy, "sha256:release")

        self.assertEqual(by_region, {"us-west1": [self.WEST]})
        attest.assert_called_once_with(
            self.WEST, "sha256:release", "api-us-west1.quillrouter.com"
        )

    def test_without_a_pending_inventory_nothing_changes(self) -> None:
        # The complete log and every DNS write of the reconciler as it was
        # before pending regions existed, for this fleet. us-west1 is then just
        # another region in neither inventory.
        result = self.reconcile(pending=frozenset(), membership=False)

        self.assertEqual(result.code, 0)
        self.assertEqual(result.writes, {
            "api.trustedrouter.com.": [self.CENTRAL, self.EAST],
            "api.quillrouter.com.": [self.CENTRAL, self.EAST],
            "api-us-central1.quillrouter.com.": [self.CENTRAL],
            "api-us-east4.quillrouter.com.": [self.EAST],
        })
        self.assertEqual(result.log, WITHOUT_PENDING_LOG)


class DrainSnapshotTests(unittest.TestCase):
    """The drain set is read once per pass, and a deploy or the stockout-relief
    workflow can set or clear a drain at any later moment of that pass. Those
    workflows hold the deploy concurrency group, which keeps them apart from
    each other and from the scheduled GitHub reconcile; the Cloud Run job runs
    outside it, and `--set-drain-region` never takes the reconcile lease, so
    nothing keeps a workflow's drain apart from a Cloud Run pass. Every
    mutating gcloud call therefore re-reads the drains immediately before it
    runs, every attempt of it. These drive the real main() with the drain
    flipped from inside an attestation round, from inside the read of the
    record about to be changed, or from inside a failed first attempt."""

    CANONICAL = ("api.trustedrouter.com.", "api.quillrouter.com.")
    CONFIDENTIAL = ("api.confidential.trustedrouter.com.", "api.confidential.quillrouter.com.")
    # Written just before the canonical record (reconcile_membership); in the
    # scheduled job first, before the confidential names.
    MEMBERSHIP = ("_gateway-vms.api.trustedrouter.com.", "_gateway-vms.api.quillrouter.com.")
    DRAIN = {"us-east4": "rollout:12345678901"}

    def test_a_drain_set_during_the_confidential_round_stops_the_pass_before_any_write(self) -> None:
        # The snapshot sees nothing drained. While this pass attests the
        # confidential hosts, the deploy drains us-east4. The first change of
        # the pass is a confidential record; its re-read sees the drain.
        result = run_reconcile(
            pending=frozenset(),
            drain_during_attestation=("api.confidential.", self.DRAIN),
            real_confidential=True,
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {})
        self.assertEqual(result.commands, [])
        self.assertEqual(len(result.drain_reads), 2)
        self.assertIn(
            "reconcile: REFUSED: persistent drains changed during this pass: "
            "<none> -> us-east4 (rollout:12345678901).",
            result.log,
        )
        self.assertIn("the next pass reads the new set", result.log)

    def test_in_the_job_the_same_drain_stops_the_pass_at_the_confidential_write(self) -> None:
        # In the scheduled job the membership records came first, and were
        # written while the snapshot still held (each re-read matched). The
        # next change is a confidential record; its re-read sees the drain,
        # and nothing more is written.
        result = run_reconcile(
            pending=frozenset(),
            drain_during_attestation=("api.confidential.", self.DRAIN),
            real_confidential=True,
            job=True,
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {record: [CENTRAL, EAST] for record in self.MEMBERSHIP})
        # The commands are the two markers; the records are atomic changes.
        self.assertEqual([(argv[3], argv[4]) for argv in result.commands],
                         [("create", record) for record in self.MEMBERSHIP])
        # The snapshot, a re-read before each membership record and marker,
        # and the confidential record's, which refused.
        self.assertEqual(len(result.drain_reads), 1 + 4 + 1)
        self.assertEqual(result.drain_reads[-1], self.DRAIN)
        self.assertEqual(result.drain_reads[:-1], [{}] * 5)
        self.assertIn(
            "reconcile: REFUSED: persistent drains changed during this pass: "
            "<none> -> us-east4 (rollout:12345678901).",
            result.log,
        )
        self.assertIn("the next pass reads the new set", result.log)

    def test_the_same_pass_writes_everything_when_the_drains_hold_still(self) -> None:
        # Positive control: identical fleet, readings that never change.
        result = run_reconcile(pending=frozenset(), real_confidential=True)

        self.assertEqual(result.code, 0, result.log)
        for record in self.CANONICAL + self.CONFIDENTIAL + self.MEMBERSHIP:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
        self.assertEqual(result.writes["api-us-east4.quillrouter.com."], [EAST])
        # One snapshot, then one re-read per change: eight records and the
        # two membership markers were written.
        self.assertEqual(len(result.drain_reads), 1 + 8 + 2)
        self.assertNotIn("REFUSED", result.log)

    def test_a_drain_that_lands_during_the_read_before_the_canonical_write(self) -> None:
        # The confidential records were written while the snapshot was still
        # true. Then the deploy drains us-east4 during the SECOND read of the
        # canonical record's current rrdatas: the one inside set_dns_ips,
        # which is the last read before the guard and the write. A check any
        # earlier than that would miss this one.
        result = run_reconcile(
            pending=frozenset(),
            drain_during_dns_read=("api.trustedrouter.com.", self.DRAIN, 2),
            real_confidential=True,
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(sorted(result.writes), sorted(self.CONFIDENTIAL + self.MEMBERSHIP))
        self.assertIn("reconcile: REFUSED: persistent drains changed", result.log)

    def test_a_drain_that_lands_during_the_read_before_the_mirror_write(self) -> None:
        # Between the canonical write and its mirror's write there is another
        # read; a drain landing there must stop the mirror rather than publish
        # a set the pass already knows is stale. The two names then disagree
        # until a later pass reconciles both, which need not be the next one:
        # a pass that finds fewer than MIN_HEALTHY undrained instances exits
        # before writing either record.
        result = run_reconcile(
            pending=frozenset(),
            drain_during_dns_read=("api.quillrouter.com.", self.DRAIN, 2),
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(sorted(result.writes), sorted(("api.trustedrouter.com.", *self.MEMBERSHIP)))
        self.assertIn("reconcile: REFUSED", result.log)

    def test_a_drain_that_lands_during_a_failed_first_attempt_stops_the_retry(self) -> None:
        # set_dns_ips picks update or create from a read, and if the record's
        # existence flipped under it that call fails and it tries the other
        # verb. The retry is a second change, seconds later, and the reason it
        # happens — someone else just changed this record — is exactly when a
        # drain may have been set too. Here the canonical create fails and the
        # drain lands with it: the retry must not publish.
        result = run_reconcile(
            pending=frozenset(),
            fail_command=("create", "api.trustedrouter.com."),
            drain_during_command=(("create", "api.trustedrouter.com."), self.DRAIN),
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(sorted(result.writes), sorted(self.MEMBERSHIP))
        self.assertEqual(
            [argv[3] for argv in result.commands if argv[4] == "api.trustedrouter.com."],
            ["create"],
            "the retry never ran",
        )
        self.assertIn("reconcile: REFUSED", result.log)
        # Positive control: the same failed first attempt, no drain — the
        # retry runs with the other verb and publishes.
        retried = run_reconcile(
            pending=frozenset(), fail_command=("create", "api.trustedrouter.com.")
        )
        self.assertEqual(retried.code, 0, retried.log)
        self.assertEqual(retried.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertEqual(
            [argv[3] for argv in retried.commands if argv[4] == "api.trustedrouter.com."],
            ["create", "update"],
        )

    def test_a_drain_set_during_the_regional_round_stops_every_regional_write(self) -> None:
        # The snapshot sees nothing drained; the deploy drains us-west1 while
        # this pass is attesting the regional hosts. The first regional
        # change (us-central1, in sorted order) re-reads, sees it, and stops:
        # no regional record is touched, including the cold CNAME the drain
        # is meant to hold.
        result = run_reconcile(
            pending=PENDING,
            cold_cnames=(WEST_RECORD,),
            drain_during_attestation=("api-us-west1.", {"us-west1": "rollout:12345678901"}),
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(sorted(result.writes), sorted(self.CANONICAL + self.MEMBERSHIP))
        self.assertIn("reconcile: REFUSED", result.log)
        # Positive control: with the drains still clear the CNAME is promoted.
        promoted = run_reconcile(pending=PENDING, cold_cnames=(WEST_RECORD,))
        self.assertEqual(promoted.code, 0, promoted.log)
        self.assertEqual(promoted.writes[WEST_RECORD], [WEST])
        self.assertTrue(any(argv[3:5] == ["transaction", "execute"] for argv in promoted.commands))

    def test_a_drain_that_lands_inside_the_promotion_transaction_is_caught_before_execute(self) -> None:
        # A first-time region's cold CNAME becomes an A record in one DNS
        # transaction: start, remove, add, execute. Nothing changes in the
        # zone before execute, so that is where the last re-read belongs. Here
        # the deploy drains us-west1 after the transaction was prepared.
        result = run_reconcile(
            pending=PENDING,
            cold_cnames=(WEST_RECORD,),
            drain_during_command=(("transaction", "add"), {"us-west1": "rollout:12345678901"}),
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(
            sorted(result.writes),
            sorted(self.CANONICAL + self.MEMBERSHIP
                   + ("api-us-central1.quillrouter.com.", "api-us-east4.quillrouter.com.")),
        )
        self.assertNotIn(WEST_RECORD, result.writes)
        self.assertTrue(any(argv[3:5] == ["transaction", "add"] for argv in result.commands))
        self.assertFalse(any(argv[3:5] == ["transaction", "execute"] for argv in result.commands))
        self.assertIn("reconcile: REFUSED", result.log)

    def test_a_drain_cleared_during_the_pass_is_refused_the_same_way(self) -> None:
        # The other direction: the finalizer clears a drain mid-pass. Writing
        # would only keep the region out for one more pass, but the rule has
        # no direction: readings that differ mean the pass does not know what
        # it computed from, so it writes nothing.
        result = run_reconcile(
            pending=frozenset(),
            drains=self.DRAIN,
            drain_during_attestation=("api.confidential.", {}),
            real_confidential=True,
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {})
        self.assertIn("us-east4 (rollout:12345678901) -> <none>", result.log)

    def test_a_removal_of_the_confidential_record_re_reads_too(self) -> None:
        # No instance qualifies for the confidential hosts, and the record
        # exists: the pass deletes it. That delete is a change like any other.
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "attest", return_value=False),
            mock.patch.object(reconciler, "current_dns_ips", return_value=["34.1.1.1"]),
            mock.patch.object(reconciler, "persistent_drains", return_value=self.DRAIN),
            mock.patch.object(reconciler.subprocess, "run") as run,
            reconciler.pinned_drains({}),
            self.assertRaises(reconciler.DrainsChangedError),
        ):
            reconciler.reconcile_confidential([{"ip": "34.1.1.1"}], "sha256:release", apply=True)
        run.assert_not_called()

    def test_an_origin_change_alone_counts_as_a_change(self) -> None:
        with self.assertRaises(reconciler.DrainsChangedError) as raised, mock.patch.object(
            reconciler, "persistent_drains", return_value={"us-east4": "operator"}
        ):
            reconciler.require_drains_unchanged({"us-east4": "rollout:1"})
        self.assertIn("us-east4 (rollout:1) -> us-east4 (operator)", str(raised.exception))
        # Not a RuntimeError: the confidential phase's except clause treats
        # those as a failed confidential update and carries on, which is
        # exactly what must not happen here.
        self.assertNotIsInstance(raised.exception, RuntimeError)
        with mock.patch.object(reconciler, "persistent_drains", return_value={"us-east4": "rollout:1"}):
            reconciler.require_drains_unchanged({"us-east4": "rollout:1"})

    def test_outside_a_pass_the_write_helpers_do_not_read_drains(self) -> None:
        # The drain flags and direct callers write with nothing pinned.
        with (
            mock.patch.object(reconciler, "persistent_drains") as drains,
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler, "current_dns_ips", return_value=[]),
            mock.patch.object(reconciler.subprocess, "run", return_value=mock.Mock(returncode=0)),
        ):
            reconciler.set_dns_ips("zone", "api.example.", ["203.0.113.9"])
        drains.assert_not_called()

    def test_a_refusal_releases_the_lease_as_a_failure(self) -> None:
        # Through main() with the lease enabled: the refusal must end the
        # lease in its failure cooldown, not the success interval, so the
        # next execution may retry sooner.
        result = run_reconcile(
            pending=frozenset(),
            drain_during_attestation=("api.confidential.", self.DRAIN),
            real_confidential=True,
            lease=True,
        )
        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {})
        self.assertEqual(result.finished, [("execution-one", False)])
        # Positive control: a pass that writes releases it as a success.
        clean = run_reconcile(pending=frozenset(), real_confidential=True, lease=True)
        self.assertEqual(clean.code, 0, clean.log)
        self.assertEqual(clean.finished, [("execution-one", True)])


class MembershipRecordTests(unittest.TestCase):
    """The attested membership, as an A record beside the canonical name and
    its mirror (reconcile_membership): the set the canonical name gets with
    the balancer `off`, less any instance leaving its group, written
    before it (PassOrderTests), and left as it was below the floor; beside it,
    a freshness marker. quill-router's receipt-key collector reads both."""

    MEMBERSHIP = ("_gateway-vms.api.trustedrouter.com.", "_gateway-vms.api.quillrouter.com.")
    MARKER = marker(NOW)
    # quill-router infra/dns_reconciler_alerts.tf: textPayload=~"^\[FAIL\] ".
    ALERT = re.compile(r"^\[FAIL\] ", re.MULTILINE)

    def membership_commands(self, result: SimpleNamespace) -> list[list[str]]:
        """The gcloud commands that wrote a membership name: its markers."""
        return [argv for argv in result.commands if argv[4].startswith("_gateway-vms.")]

    def flat(self, name: str, ips: list[str], ttl: int = 60) -> dict:
        return {"name": name, "type": "A", "ttl": ttl, "rrdatas": ips}

    def matching(self, at: int | None = NOW - 60) -> dict:
        """initial_dns and initial_txt of a membership that is already right."""
        return {
            "initial_dns": {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": [CENTRAL, EAST]}
                            for name in self.MEMBERSHIP},
            "initial_txt": {} if at is None else {name: [marker(at)] for name in self.MEMBERSHIP},
        }

    def members(self, *names: str) -> list[dict]:
        rows = {"central": (CENTRAL, "us-central1"), "east": (EAST, "us-east4")}
        return [{"name": name, "ip": rows[name][0], "region": rows[name][1]} for name in names]

    def test_the_names_are_derived_from_each_canonical_record(self) -> None:
        self.assertEqual(reconciler.membership_record("api.trustedrouter.com."), self.MEMBERSHIP[0])
        self.assertEqual(reconciler.membership_record("api.quillrouter.com"), self.MEMBERSHIP[1])

    def test_each_name_gets_the_canonical_set_then_its_marker_before_the_canonical_record(self) -> None:
        result = run_reconcile(pending=frozenset())

        self.assertEqual(result.code, 0, result.log)
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
            self.assertEqual(result.txt_writes[record], [self.MARKER], record)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        for record in self.MEMBERSHIP:
            # The record, then its marker, then the canonical name.
            self.assertLess(result.order.index((record, "A")), result.order.index((record, "TXT")))
            self.assertLess(result.order.index((record, "TXT")),
                            result.order.index(("api.trustedrouter.com.", "A")))
        # Each record is one atomic change in the zone of its canonical
        # record: a flat A record with the canonical record's TTL.
        self.assertEqual(result.membership_changes, [
            ("trustedrouter-com", {"additions": [self.flat(self.MEMBERSHIP[0], [CENTRAL, EAST])], "deletions": []}),
            ("quillrouter-com", {"additions": [self.flat(self.MEMBERSHIP[1], [CENTRAL, EAST])], "deletions": []}),
        ])
        self.assertEqual(reconciler.TTL, 60)
        # And each marker a TXT write in that zone, with that TTL.
        zones = {argv[4]: argv[argv.index("--zone") + 1] for argv in self.membership_commands(result)}
        self.assertEqual(zones, {self.MEMBERSHIP[0]: "trustedrouter-com",
                                 self.MEMBERSHIP[1]: "quillrouter-com"})
        self.assertEqual(len(self.membership_commands(result)), 2)
        for argv in self.membership_commands(result):
            self.assertEqual(argv[argv.index("--type") + 1], "TXT")
            self.assertEqual(argv[argv.index("--ttl") + 1], str(reconciler.TTL))
        self.assertIn(
            f"reconcile: membership {self.MEMBERSHIP[0]} [] -> ['{CENTRAL}', '{EAST}']", result.log
        )
        self.assertIn(f"reconcile: APPLIED membership marker {self.MEMBERSHIP[0]} at={NOW}", result.log)
        self.assertIsNone(self.ALERT.search(result.log))

    def test_regions_without_canonical_traffic_are_not_members(self) -> None:
        cases = {
            "pending": {"pending": PENDING},
            "drained": {"pending": frozenset(), "drains": {"us-east4": "rollout:7"}, "minimum": 1},
            "excluded": {"pending": frozenset(), "env_excluded": frozenset({"us-east4"}), "minimum": 1},
        }
        expected = {"pending": [CENTRAL, EAST], "drained": [CENTRAL], "excluded": [CENTRAL]}
        for name, kwargs in cases.items():
            with self.subTest(case=name):
                result = run_reconcile(**kwargs)  # type: ignore[arg-type]
                self.assertEqual(result.code, 0, result.log)
                for record in self.MEMBERSHIP:
                    self.assertEqual(result.writes[record], expected[name])
                self.assertEqual(result.writes[self.MEMBERSHIP[0]], result.writes["api.trustedrouter.com."])

    def test_with_off_an_instance_leaving_its_group_is_no_member_and_the_canonical_name_is_unchanged(self) -> None:
        # With `off` the groups are read for the membership alone: the
        # canonical name keeps the instance, as it always did.
        result = run_reconcile(pending=frozenset(), serving=SERVING | PENDING,
                               off_leaving=frozenset({"east"}))

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST, WEST])
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], [CENTRAL, WEST])
        self.assertIn("reconcile: membership leaves out ['east']", result.log)

    UNREAD = "which instances their groups are deleting or abandoning could not be read"
    NO_ONE = "no instance is left to publish"

    def test_unreadable_groups_or_no_one_left_write_no_membership_and_fail_the_pass(self) -> None:
        alert = reconciler.MEMBERSHIP_MARKER_ALERT_SECONDS
        for leaving, why in ((None, self.UNREAD), (frozenset({"central", "east"}), self.NO_ONE)):
            # No marker, or one the alert age old: the reader refuses the
            # record within five minutes, so the pass fails now.
            for at in (None, NOW - alert, NOW - 3600):
                with self.subTest(leaving=leaving, at=at):
                    initial_txt = {} if at is None else {name: [marker(at)] for name in self.MEMBERSHIP}
                    result = run_reconcile(pending=frozenset(), off_leaving=leaving, initial_txt=initial_txt)

                    self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
                    self.assertEqual(self.membership_commands(result), [])
                    self.assertEqual(result.membership_changes, [])
                    self.assertEqual(result.txt_writes, {})
                    self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
                    self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])
                    for record in self.MEMBERSHIP:
                        self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: {why}", result.log)
                    self.assertNotIn("WARNING: membership", result.log)
                    self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)

    def test_unreadable_groups_with_a_young_marker_are_a_warning(self) -> None:
        # A read that failed: the next pass reads the groups again, and the
        # reader still trusts the last-good record for at least seven
        # minutes: no failure, no line for the alert, and still nothing written.
        alert = reconciler.MEMBERSHIP_MARKER_ALERT_SECONDS
        for age in (0, alert - 1):
            with self.subTest(age=age):
                result = run_reconcile(pending=frozenset(), off_leaving=None, **self.matching(at=NOW - age))

                self.assertEqual(result.code, 0, result.log)
                self.assertIsNone(self.ALERT.search(result.log), result.log)
                self.assertNotIn("reconcile: ERROR: membership", result.log)
                self.assertEqual(self.membership_commands(result), [])
                self.assertEqual(result.membership_changes, [])
                for record in self.MEMBERSHIP:
                    self.assertIn(f"reconcile: WARNING: membership {record} not reconciled ({self.UNREAD}); "
                                  f"its marker is {age} s old, and the next pass tries again", result.log)
        # No instance left is no read that failed: it fails the pass at once,
        # however young the marker.
        result = run_reconcile(pending=frozenset(), off_leaving=frozenset({"central", "east"}),
                               **self.matching(at=NOW))
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertNotIn("WARNING: membership", result.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: {self.NO_ONE}", result.log)
        self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)
        # One name young, the other old: the old one fails the pass alone.
        state = self.matching(at=NOW - 60)
        state["initial_txt"][self.MEMBERSHIP[1]] = [marker(NOW - alert)]
        result = run_reconcile(pending=frozenset(), off_leaving=None, **state)
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertIn(f"reconcile: WARNING: membership {self.MEMBERSHIP[0]} not reconciled", result.log)
        self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[1]} not reconciled", result.log)

    def test_a_dry_run_that_cannot_reconcile_the_membership_fails_whatever_the_marker(self) -> None:
        result = run_reconcile(pending=frozenset(), apply=False, off_leaving=None, **self.matching())

        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[0]} not reconciled: {self.UNREAD}",
                      result.log)

    def test_below_the_floor_the_membership_keeps_its_last_good_value(self) -> None:
        result = run_reconcile(pending=frozenset(), unhealthy=(EAST,))

        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertEqual(self.membership_commands(result), [])
        self.assertEqual(result.membership_changes, [])
        self.assertEqual(result.writes, {})
        self.assertEqual(result.txt_writes, {})

    def test_a_membership_that_already_matches_with_a_recent_marker_is_not_rewritten(self) -> None:
        result = run_reconcile(pending=frozenset(), **self.matching())

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(self.membership_commands(result), [])
        self.assertEqual(result.membership_changes, [])
        self.assertIn(f"reconcile: membership {self.MEMBERSHIP[0]} already correct (2 A)", result.log)

    def test_a_membership_with_the_right_addresses_but_another_ttl_or_shape_is_replaced(self) -> None:
        # Only the membership is compared whole: the canonical names' flat
        # writer still compares addresses alone, so the canonical record
        # with the same TTL is left as it is.
        geo = {"name": self.MEMBERSHIP[0], "type": "A", "ttl": 60, "routingPolicy": {"geo": {
            "enableFencing": False,
            "items": [{"location": "us-central1", "rrdatas": [CENTRAL]},
                      {"location": "us-east4", "rrdatas": [EAST]}]}}}
        cases = {
            "TTL 3600": (self.flat(self.MEMBERSHIP[0], [CENTRAL, EAST], ttl=3600), "(replacing TTL 3600)"),
            "a routing policy": (geo, "(replacing a routing policy)"),
        }
        for name, (current, said) in cases.items():
            with self.subTest(case=name):
                state = self.matching(at=NOW - reconciler.MEMBERSHIP_MARKER_REFRESH_SECONDS)
                state["initial_dns"][self.MEMBERSHIP[0]] = current
                state["initial_dns"]["api.trustedrouter.com."] = self.flat(
                    "api.trustedrouter.com.", [CENTRAL, EAST], ttl=3600)
                result = run_reconcile(pending=frozenset(), **state)

                self.assertEqual(result.code, 0, result.log)
                self.assertEqual(result.membership_changes, [("trustedrouter-com", {
                    "additions": [self.flat(self.MEMBERSHIP[0], [CENTRAL, EAST])], "deletions": [current]})])
                self.assertEqual(result.dns[self.MEMBERSHIP[0]], self.flat(self.MEMBERSHIP[0], [CENTRAL, EAST]))
                self.assertIn(f"reconcile: membership {self.MEMBERSHIP[0]} ['{CENTRAL}', '{EAST}'] -> "
                              f"['{CENTRAL}', '{EAST}'] {said}", result.log)
                # Repaired before its marker is refreshed.
                self.assertLess(result.order.index((self.MEMBERSHIP[0], "A")),
                                result.order.index((self.MEMBERSHIP[0], "TXT")))
                self.assertNotIn("api.trustedrouter.com.", result.writes)
                self.assertIn("reconcile: canonical api.trustedrouter.com. already correct (2 A)", result.log)

    def test_a_cname_at_a_membership_name_is_replaced_in_one_change(self) -> None:
        cname = {"name": self.MEMBERSHIP[0], "type": "CNAME", "ttl": 300, "rrdatas": ["api.trustedrouter.com."]}

        def lookup(zone: str, record: str, record_type: str) -> dict | None:
            return dict(cname) if (record, record_type) == (self.MEMBERSHIP[0], "CNAME") else None

        changes: list[tuple[str, dict]] = []
        with (
            mock.patch.object(reconciler, "current_dns_record", side_effect=lookup),
            mock.patch.object(reconciler, "submit_dns_change",
                              side_effect=lambda zone, change: changes.append((zone, change))),
            mock.patch.object(reconciler, "_check_pinned_drains"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            reconciler.reconcile_membership_record("trustedrouter-com", self.MEMBERSHIP[0],
                                                   [CENTRAL, EAST], apply=True)
        self.assertEqual(changes, [("trustedrouter-com", {
            "additions": [self.flat(self.MEMBERSHIP[0], [CENTRAL, EAST])], "deletions": [cname]})])

    def test_the_marker_is_rewritten_at_most_every_five_minutes_and_whenever_its_set_changes(self) -> None:
        refresh = reconciler.MEMBERSHIP_MARKER_REFRESH_SECONDS
        skew = reconciler.MEMBERSHIP_MARKER_SKEW_SECONDS
        self.assertEqual((refresh, skew), (300, 30))
        digest = marker(NOW)[len(f'"v2 at={NOW} set='):-1]
        cases = {
            "just written": ([marker(NOW)], False),
            "one second short": ([marker(NOW - refresh + 1)], False),
            "due": ([marker(NOW - refresh)], True),
            "hours old": ([marker(NOW - 7200)], True),
            "missing": (None, True),
            "ahead of this clock within the skew": ([marker(NOW + skew)], False),
            "further ahead": ([marker(NOW + skew + 1)], True),
            "for another set": ([marker(NOW, (CENTRAL,))], True),
            "for a set with one more address": ([marker(NOW, (CENTRAL, EAST, WEST))], True),
            # Two of one value is not a list of values (cloud_dns_records'
            # value rule): two values are two markers.
            "two values": ([marker(NOW), marker(NOW - 1)], True),
            "the version before the digest": ([f'"v1 at={NOW}"'], True),
            "no digest": ([f'"v2 at={NOW}"'], True),
            "a short digest": ([f'"v2 at={NOW} set={digest[:15]}"'], True),
            "an upper-case digest": ([f'"v2 at={NOW} set={digest.upper()}"'], True),
            "not a time": ([f'"v2 at=soon set={digest}"'], True),
            "padded": ([f'"v2  at={NOW} set={digest}"'], True),
            "two pairs of quotes": ([f'""v2 at={NOW} set={digest}""'], True),
            "unquoted": ([f"v2 at={NOW} set={digest}"], False),
        }
        for name, (current, rewritten) in cases.items():
            with self.subTest(case=name):
                state = self.matching(at=None)
                if current is not None:
                    state["initial_txt"] = {record: list(current) for record in self.MEMBERSHIP}
                result = run_reconcile(pending=frozenset(), **state)

                self.assertEqual(result.code, 0, result.log)
                # The A records were right: only markers may be written.
                self.assertEqual(result.membership_changes, [])
                if rewritten:
                    self.assertEqual(result.txt_writes, {record: [self.MARKER] for record in self.MEMBERSHIP})
                    verbs = [argv[3] for argv in self.membership_commands(result)]
                    self.assertEqual(verbs, ["create", "create"] if current is None else ["update", "update"])
                else:
                    self.assertEqual(result.txt_writes, {})

    def test_a_marker_records_its_pass_and_its_set_and_reads_back(self) -> None:
        digest = "1cf425381635d6d6"
        # The digest of the set, independently of this file's marker() too.
        self.assertEqual(reconciler.membership_set_digest([CENTRAL, EAST]), digest)
        self.assertEqual(self.MARKER, f'"v2 at={NOW} set={digest}"')
        self.assertEqual(reconciler.membership_marker_value(NOW, [EAST, CENTRAL, EAST]), self.MARKER)
        self.assertEqual(reconciler.membership_marker([self.MARKER]), (NOW, digest))
        self.assertEqual(reconciler.membership_marker([f"v2 at={NOW} set={digest}"]), (NOW, digest))
        self.assertEqual(reconciler.membership_marker([f' "v2 at={NOW} set={digest}" ']), (NOW, digest))
        for rrdatas in ([], [self.MARKER, self.MARKER], [f'"v1 at={NOW}"'], ['"v2 at= set="'],
                        [f'"v2 at={NOW} set={digest}" x'], [f'"v2 at={NOW}000 set={digest}"'],
                        [f'""v2 at={NOW} set={digest}""'], [f'"v2 at={NOW} set={digest}'],
                        [f'"v2 at={NOW} set={digest}0"'], [f'"V2 AT={NOW} SET={digest}"']):
            with self.subTest(rrdatas=rrdatas):
                self.assertIsNone(reconciler.membership_marker(rrdatas))
        with mock.patch.object(reconciler.time, "time", return_value=NOW + 0.9):
            self.assertEqual(reconciler.membership_now(), NOW)

    def test_the_set_digest_is_of_the_unique_addresses_sorted_as_strings(self) -> None:
        # The vectors quill-router's collector is tested against: each
        # address as its dotted quad, without duplicates, sorted as strings
        # (so .10 before .9), joined by newlines, with none at the end.
        vectors = {
            ("203.0.113.1", "203.0.113.2"): "1cf425381635d6d6",
            ("203.0.113.2", "203.0.113.1", "203.0.113.2"): "1cf425381635d6d6",
            ("203.0.113.1",): "a1ceb3dc7b127ea2",
            ("203.0.113.9", "203.0.113.10"): "90693cea8a0f4ff3",
        }
        for ips, digest in vectors.items():
            with self.subTest(ips=ips):
                self.assertEqual(reconciler.membership_set_digest(list(ips)), digest)
                self.assertEqual(hashlib.sha256("\n".join(sorted(set(ips))).encode()).hexdigest()[:16], digest)

    def write_marker(self, outcomes: list[object], exists: list[bool], *, initially: bool = True):
        """set_membership_marker against gcloud answers in order (an exit
        status, or an exception to raise) and TXT reads in order (whether the
        record exists). Returns the verbs issued, the sleeps, and what was raised."""
        issued: list[str] = []
        slept: list[float] = []
        answers = iter(outcomes)
        reads = iter(exists)

        def gcloud(argv, **kwargs):
            issued.append(argv[3])
            self.assertEqual(kwargs.get("timeout"), reconciler.GCLOUD_TIMEOUT_SECONDS)
            outcome = next(answers)
            if isinstance(outcome, BaseException):
                raise outcome
            return subprocess.CompletedProcess(argv, outcome, "", "" if outcome == 0 else "transient")

        raised: BaseException | None = None
        with (
            mock.patch.object(reconciler.subprocess, "run", side_effect=gcloud),
            mock.patch.object(reconciler, "current_dns_txt",
                              side_effect=lambda zone, record: [self.MARKER] if next(reads) else []),
            mock.patch.object(reconciler.time, "sleep", side_effect=slept.append),
            mock.patch.object(reconciler, "_check_pinned_drains"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            try:
                reconciler.set_membership_marker("trustedrouter-com", self.MEMBERSHIP[0],
                                                 self.MARKER, exists=initially)
            except RuntimeError as exc:
                raised = exc
        return issued, slept, raised

    def test_a_marker_write_retries_a_transient_failure_with_the_same_verb(self) -> None:
        self.assertEqual((reconciler.MEMBERSHIP_MARKER_WRITE_ATTEMPTS, reconciler.MEMBERSHIP_MARKER_RETRY_SECONDS),
                         (3, 2.0))
        # Failed once, the record still there: the same verb, after a backoff.
        self.assertEqual(self.write_marker([1, 0], [True]), (["update", "update"], [2.0], None))
        self.assertEqual(self.write_marker([1, 0], [False], initially=False), (["create", "create"], [2.0], None))
        # A write that timed out may have landed: the read says which verb is next.
        timeout = subprocess.TimeoutExpired("gcloud", 30)
        self.assertEqual(self.write_marker([timeout, 0], [True], initially=False),
                         (["create", "update"], [2.0], None))
        # Three attempts at most, the backoff doubling, then the failure is raised.
        issued, slept, raised = self.write_marker([1, 1, 1], [True, True])
        self.assertEqual((issued, slept), (["update", "update", "update"], [2.0, 4.0]))
        self.assertRegex(str(raised), r"set_membership_marker\(_gateway-vms\.api\.trustedrouter\.com\.\) "
                                      r"failed after 3 attempts: transient")

    def test_a_marker_write_changes_verb_only_when_the_record_appeared_or_disappeared(self) -> None:
        # Another writer deleted the record after it was read: create.
        self.assertEqual(self.write_marker([1, 0], [False]), (["update", "create"], [2.0], None))
        # Another writer created it: update.
        self.assertEqual(self.write_marker([1, 0], [True], initially=False), (["create", "update"], [2.0], None))
        # It flips back and forth: each retry follows the latest read.
        self.assertEqual(self.write_marker([1, 1, 0], [False, True]), (["update", "create", "update"], [2.0, 4.0], None))
        # Success on the first attempt reads nothing again and waits for nothing.
        self.assertEqual(self.write_marker([0], []), (["update"], [], None))

    def test_a_marker_write_rechecks_the_drains_every_attempt(self) -> None:
        issued: list[list[str]] = []

        def gcloud(argv, **kwargs):
            issued.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "transient")

        changed = {"us-east4": "rollout:7"}
        for reads, attempts in (([{}, changed], 1), ([{}, {}, changed], 2), ([changed], 0)):
            with self.subTest(reads=reads):
                issued.clear()
                answers = iter(reads)
                with (
                    mock.patch.object(reconciler, "persistent_drains", side_effect=lambda: next(answers)),
                    mock.patch.object(reconciler.subprocess, "run", side_effect=gcloud),
                    mock.patch.object(reconciler, "current_dns_txt", return_value=[self.MARKER]),
                    mock.patch.object(reconciler.time, "sleep"),
                    reconciler.pinned_drains({}, mode="off"),
                    contextlib.redirect_stderr(io.StringIO()),
                    self.assertRaises(reconciler.DrainsChangedError),
                ):
                    reconciler.set_membership_marker("trustedrouter-com", self.MEMBERSHIP[0],
                                                     self.MARKER, exists=True)
                # The attempts before the drain changed were issued; none after.
                self.assertEqual(len(issued), attempts)
        self.assertEqual(issued, [])
        issued.clear()
        with (
            mock.patch.object(reconciler, "persistent_drains", return_value={}),
            mock.patch.object(reconciler.subprocess, "run", side_effect=gcloud),
            mock.patch.object(reconciler, "current_dns_txt", return_value=[]),
            mock.patch.object(reconciler.time, "sleep"),
            reconciler.pinned_drains({}, mode="off"),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(RuntimeError, "set_membership_marker"),
        ):
            reconciler.set_membership_marker("trustedrouter-com", self.MEMBERSHIP[0], self.MARKER, exists=False)
        self.assertEqual([argv[3] for argv in issued], ["create", "create", "create"])
        self.assertEqual(issued[0][issued[0].index("--rrdatas") + 1], self.MARKER)

    def test_a_refresh_that_fails_while_the_marker_is_young_and_for_the_set_is_a_warning(self) -> None:
        # The next pass tries again, and the reader still has at least seven
        # minutes: no failure, no line for the alert.
        alert = reconciler.MEMBERSHIP_MARKER_ALERT_SECONDS
        self.assertEqual(alert, 480)
        for age in (reconciler.MEMBERSHIP_MARKER_REFRESH_SECONDS, alert - 1):
            with (
                self.subTest(age=age),
                mock.patch.object(reconciler, "set_membership_marker",
                                  side_effect=reconciler.MembershipMarkerNotWritten(
                                      "set_membership_marker failed after 3 attempts")),
            ):
                result = run_reconcile(pending=frozenset(), **self.matching(at=NOW - age))

                self.assertEqual(result.code, 0, result.log)
                self.assertIsNone(self.ALERT.search(result.log), result.log)
                self.assertNotIn("reconcile: ERROR: membership", result.log)
                for record in self.MEMBERSHIP:
                    self.assertIn(f"reconcile: WARNING: membership {record} not reconciled "
                                  f"(set_membership_marker failed after 3 attempts); its marker "
                                  f"is {age} s old, and the next pass tries again", result.log)
                self.assertEqual(result.txt, {record: [marker(NOW - age)] for record in self.MEMBERSHIP})

    def test_a_refresh_that_fails_with_no_usable_marker_fails_the_pass(self) -> None:
        alert = reconciler.MEMBERSHIP_MARKER_ALERT_SECONDS
        skew = reconciler.MEMBERSHIP_MARKER_SKEW_SECONDS
        cases = {
            "at the alert age": [marker(NOW - alert)],
            "missing": None,
            "too far ahead of this clock": [marker(NOW + skew + 1)],
            "not a marker": ['"v2 at=soon"'],
            "the version before the digest": [f'"v1 at={NOW - 60}"'],
            # Young, but for another set than the one verified: its reader
            # refuses the record now.
            "for another set": [marker(NOW - 60, (CENTRAL,))],
        }
        for name, current in cases.items():
            with (
                self.subTest(case=name),
                mock.patch.object(reconciler, "set_membership_marker",
                                  side_effect=reconciler.MembershipMarkerNotWritten(
                                      "set_membership_marker failed after 3 attempts")),
            ):
                state = self.matching(at=None)
                if current is not None:
                    state["initial_txt"] = {record: list(current) for record in self.MEMBERSHIP}
                result = run_reconcile(pending=frozenset(), **state)

                self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
                self.assertIsNotNone(self.ALERT.search(result.log))
                self.assertNotIn("WARNING: membership", result.log)
        # A marker that cannot be read at all: its age is not known.
        with mock.patch.object(reconciler, "current_dns_txt", side_effect=RuntimeError("gcloud dns record-sets failed")):
            result = run_reconcile(pending=frozenset(), **self.matching())
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[0]} not reconciled: "
                      "gcloud dns record-sets failed", result.log)

    def test_a_failed_marker_write_fails_the_membership_and_the_pass(self) -> None:
        # A publication that fails leaves the marker to age: the pass says so
        # in the line the alert reads, and its reader refuses the record once
        # the marker is old enough.
        with mock.patch.object(reconciler, "set_membership_marker",
                               side_effect=reconciler.MembershipMarkerNotWritten("set_membership_marker failed")):
            result = run_reconcile(pending=frozenset(), **self.matching(at=NOW - 3600))

        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: "
                          "set_membership_marker failed", result.log)
        self.assertEqual(result.txt, {record: [marker(NOW - 3600)] for record in self.MEMBERSHIP})
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertIsNotNone(self.ALERT.search(result.log))

    def test_a_dry_run_writes_no_membership_and_no_marker_and_says_what_it_would(self) -> None:
        result = run_reconcile(pending=frozenset(), apply=False)

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes, {})
        self.assertEqual(result.txt_writes, {})
        self.assertEqual(self.membership_commands(result), [])
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: DRY-RUN membership {record}", result.log)
            self.assertIn(f"reconcile: DRY-RUN membership marker {record} -> {self.MARKER} "
                          "(pass --apply to change DNS)", result.log)
        # A marker that is current is read and said to be.
        result = run_reconcile(pending=frozenset(), apply=False, **self.matching(at=NOW - 60))
        self.assertEqual((result.code, result.txt_writes), (0, {}), result.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: membership marker {record} is current (60 s old)", result.log)

    def test_a_dry_run_that_cannot_read_a_marker_fails(self) -> None:
        # Read, not written: an error reading it is an error, as any other
        # membership failure on a dry run is.
        with mock.patch.object(reconciler, "current_dns_txt", side_effect=RuntimeError("gcloud dns failed")):
            result = run_reconcile(pending=frozenset(), apply=False, **self.matching())
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: gcloud dns failed", result.log)
        self.assertEqual(result.txt_writes, {})

    def test_geo_routing_gets_a_flat_membership(self) -> None:
        result = run_reconcile(pending=frozenset(), geo=True)

        self.assertEqual(result.code, 0, result.log)
        self.assertTrue(result.changes, "the canonical record went out as a GEO policy")
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], [CENTRAL, EAST])
            self.assertEqual(result.txt_writes[record], [self.MARKER])

    def test_a_failed_write_is_reported_and_the_other_name_is_still_tried(self) -> None:
        tried: list[str] = []
        refreshed: list[str] = []
        failure: list[Exception] = []

        def reconcile_membership_record(zone, record, ips, *, apply):
            tried.append(record)
            if record == self.MEMBERSHIP[0]:
                raise failure[0]

        ages: dict[str, int | None] = {}
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
            mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
            mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("quillrouter-com", "api.quillrouter.com.")]),
            mock.patch.object(reconciler, "reconcile_membership_record", side_effect=reconcile_membership_record),
            mock.patch.object(reconciler, "refresh_membership_marker",
                              side_effect=lambda zone, record, ips, *, apply: refreshed.append(record)),
            mock.patch.object(reconciler, "membership_leaving", return_value=None),
            mock.patch.object(reconciler, "membership_marker_age",
                              side_effect=lambda zone, record, ips=None: ages.get(record)),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            members = self.members("central", "east")
            young = reconciler.MEMBERSHIP_MARKER_ALERT_SECONDS - 1
            # A write that failed after its retries fails the pass, however
            # young the record's marker.
            for age in (None, young, 0):
                with self.subTest(age=age):
                    refreshed.clear()
                    ages[self.MEMBERSHIP[0]] = age
                    failure[:] = [reconciler.MembershipRecordNotWritten(
                        "membership _gateway-vms.api.trustedrouter.com. not written after 3 attempts: "
                        "HTTP Error 503: Service Unavailable")]
                    self.assertFalse(reconciler.reconcile_membership(members, frozenset(), apply=True))
                    # The record that failed gets no new marker; the other does.
                    self.assertEqual(refreshed, [self.MEMBERSHIP[1]])
                    self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[0]} not reconciled: "
                                  "membership _gateway-vms.api.trustedrouter.com. not written after 3 attempts",
                                  log.getvalue())
                    self.assertNotIn("WARNING", log.getvalue())
            # The read before any write failed: that may wait while the
            # record's marker is young, and fails the pass once it is not.
            failure[:] = [RuntimeError("gcloud dns record-sets list failed after 3 attempts")]
            ages[self.MEMBERSHIP[0]] = young
            self.assertTrue(reconciler.reconcile_membership(members, frozenset(), apply=True))
            self.assertIn(f"reconcile: WARNING: membership {self.MEMBERSHIP[0]} not reconciled "
                          "(gcloud dns record-sets list failed after 3 attempts); its marker is "
                          f"{young} s old", log.getvalue())
            # ...but not on a strict pass.
            self.assertFalse(reconciler.reconcile_membership(members, frozenset(), apply=True, strict=True))
            ages[self.MEMBERSHIP[0]] = young + 1
            self.assertFalse(reconciler.reconcile_membership(members, frozenset(), apply=True))
            ages.clear()
            tried_before = list(tried)
            self.assertFalse(reconciler.reconcile_membership([], frozenset(), apply=True))
            self.assertFalse(reconciler.reconcile_membership(members, None, apply=True))
            self.assertFalse(reconciler.reconcile_membership(members, frozenset({"central", "east"}), apply=True))
            self.assertEqual(tried, tried_before, "nothing to publish, nothing tried")
        self.assertEqual(tried, list(self.MEMBERSHIP) * 6)

    def test_only_a_production_api_host_has_membership_records(self) -> None:
        with (
            mock.patch.object(reconciler, "API_HOST", "api.example.com"),
            mock.patch.object(reconciler, "RECORD", "api.example.com."),
            mock.patch.object(reconciler, "CANONICAL_MIRRORS", []),
            mock.patch.object(reconciler, "membership_leaving",
                              side_effect=AssertionError("no group read for another host")),
            mock.patch.object(reconciler, "reconcile_membership_record",
                              side_effect=AssertionError("no membership for another host")),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            self.assertTrue(reconciler.reconcile_membership(self.members("central"), None, apply=True))
        self.assertEqual(log.getvalue(), "reconcile: membership not published: api.example.com is not "
                                         "a production API host\n")
        for host in ("api.trustedrouter.com", "api.quillrouter.com"):
            with (
                self.subTest(host=host),
                mock.patch.object(reconciler, "API_HOST", host),
                mock.patch.object(reconciler, "membership_leaving", return_value=frozenset()),
                mock.patch.object(reconciler, "reconcile_membership_record") as record,
                mock.patch.object(reconciler, "refresh_membership_marker"),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertTrue(reconciler.reconcile_membership(self.members("central"), None, apply=True))
                self.assertTrue(record.called)

    def test_a_marker_age_is_none_unless_a_reader_would_trust_it(self) -> None:
        record = self.MEMBERSHIP[0]
        skew = reconciler.MEMBERSHIP_MARKER_SKEW_SECONDS
        cases = {
            "fresh": ([marker(NOW)], 0),
            "old": ([marker(NOW - 3600)], 3600),
            "missing": ([], None),
            "ahead of this clock within the skew": ([marker(NOW + skew)], 0),
            "further ahead": ([marker(NOW + skew + 1)], None),
            "not a marker": (['"v2 at=soon"'], None),
            "the version before the digest": ([f'"v1 at={NOW}"'], None),
            "two values": ([marker(NOW), marker(NOW - 1)], None),
            "one value twice": ([marker(NOW), marker(NOW)], None),
        }
        for name, (values, age) in cases.items():
            with (
                self.subTest(case=name),
                mock.patch.object(reconciler, "current_dns_txt", return_value=values),
                mock.patch.object(reconciler, "membership_now", return_value=NOW),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(reconciler.membership_marker_age("trustedrouter-com", record), age)
                # Given the set the pass verified, it must be that set's.
                self.assertEqual(reconciler.membership_marker_age("trustedrouter-com", record, [EAST, CENTRAL]), age)
                self.assertIsNone(reconciler.membership_marker_age("trustedrouter-com", record, [CENTRAL]))
        with (
            mock.patch.object(reconciler, "current_dns_txt", side_effect=RuntimeError("gcloud failed")),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            self.assertIsNone(reconciler.membership_marker_age("trustedrouter-com", record))
        self.assertIn(f"reconcile: membership marker {record} could not be read (gcloud failed)", log.getvalue())

    @staticmethod
    def failed_membership(*_args, failed: list[str], **_kwargs) -> bool:
        failed.append("_gateway-vms.api.trustedrouter.com.")
        return False

    def test_a_failed_membership_fails_the_pass_after_the_canonical_record(self) -> None:
        with mock.patch.object(reconciler, "reconcile_membership", side_effect=self.failed_membership):
            result = run_reconcile(pending=frozenset(), lease=True)

        # Its own status, so that a caller still copies the canonical names
        # to the backup domains (tools/enclave-rollout-drain-lib.sh).
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])
        # The line the reconciler's alert reads, once, after every write.
        alerts = self.ALERT.findall(result.log)
        self.assertEqual(len(alerts), 1, result.log)
        self.assertGreater(result.log.index("[FAIL] the gateway membership records"),
                           result.log.index("APPLIED canonical api.trustedrouter.com."))
        self.assertEqual(result.finished, [("execution-one", True)])

    def test_a_membership_failure_beside_another_failure_is_that_failure(self) -> None:
        with (
            mock.patch.object(reconciler, "reconcile_membership", side_effect=self.failed_membership),
            mock.patch.object(reconciler, "provision_nyte_challenge_delegation",
                              side_effect=RuntimeError("delegation failed")),
        ):
            result = run_reconcile(pending=frozenset())

        self.assertEqual(result.code, 1)
        self.assertIsNotNone(self.ALERT.search(result.log))

    def test_the_backup_copy_knows_the_membership_status(self) -> None:
        lib = (SCRIPT.parent / "enclave-rollout-drain-lib.sh").read_text(encoding="utf-8")
        found = re.search(r"^RECONCILE_MEMBERSHIP_FAILED_STATUS=([0-9]+)$", lib, re.MULTILINE)
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(int(found.group(1)), reconciler.MEMBERSHIP_FAILED_STATUS)
        self.assertNotIn(reconciler.MEMBERSHIP_FAILED_STATUS, (0, 1, 2, reconciler.BALANCER_EMERGENCY_STATUS))

    def test_a_drain_that_lands_before_the_membership_write_stops_it(self) -> None:
        result = run_reconcile(
            pending=frozenset(),
            drain_during_dns_read=(self.MEMBERSHIP[0], {"us-east4": "rollout:7"}, 2),
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {})
        self.assertEqual(result.txt_writes, {})
        self.assertIn("reconcile: REFUSED: persistent drains changed", result.log)

    def test_with_the_membership_left_out_a_pass_is_what_it_was(self) -> None:
        # Everything but the membership records is unchanged by them.
        def without(result: SimpleNamespace) -> dict:
            return {
                "code": result.code,
                "writes": {k: v for k, v in result.writes.items() if not k.startswith("_gateway-vms.")},
                # A DNS transaction's file lives in a fresh temporary directory each run.
                "commands": [["<transaction file>" if word.endswith("/transaction.yaml") else word
                              for word in argv]
                             for argv in result.commands if not argv[4].startswith("_gateway-vms.")],
                "log": [line for line in result.log.splitlines() if "_gateway-vms." not in line],
            }

        for kwargs in ({"pending": frozenset()}, {"pending": PENDING, "cold_cnames": (WEST_RECORD,)},
                       {"pending": frozenset(), "drains": {"us-east4": "operator"}, "minimum": 1}):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(without(run_reconcile(**kwargs)),  # type: ignore[arg-type]
                                 without(run_reconcile(**kwargs, membership=False)))  # type: ignore[arg-type]


    # What one membership A record's write can raise, and whether another
    # attempt is worth it (_transient_write_failure).
    @staticmethod
    def http_error(code: int) -> urllib.error.HTTPError:
        return urllib.error.HTTPError("https://dns.googleapis.com/", code, f"status {code}", {}, None)  # type: ignore[arg-type]

    def transient_failures(self) -> dict[str, BaseException]:
        return {
            "503": self.http_error(503),
            "500": self.http_error(500),
            "429": self.http_error(429),
            "409": self.http_error(409),
            "412": self.http_error(412),
            "a refused connection": urllib.error.URLError(ConnectionRefusedError("refused")),
            "a timeout": TimeoutError("timed out"),
            "a reset connection": http.client.RemoteDisconnected("closed"),
            "a truncated answer": http.client.IncompleteRead(b"{", 10),
            "a bad status line": http.client.BadStatusLine("HTTP/9"),
            "the token": subprocess.CalledProcessError(1, ["gcloud", "auth", "print-access-token"]),
            "the token timing out": subprocess.TimeoutExpired(["gcloud", "auth"], 10),
            "no change ID": RuntimeError("Cloud DNS returned no change ID; re-read before retrying"),
            "a read before the write": RuntimeError("gcloud dns record-sets list failed after 3 attempts"),
            "an answer that is not JSON": json.JSONDecodeError("Expecting value", "", 0),
        }

    def write_record(self, outcomes: list[BaseException | None]):
        """reconcile_membership_record over a record that differs, against
        replace_dns_record outcomes in order (None: it landed). Returns the
        attempts, the sleeps, what was raised, and the log."""
        attempts: list[int] = []
        slept: list[float] = []
        answers = iter(outcomes)

        def replace(zone, desired, **kwargs):
            # Each attempt is one change request: the conflict retry is
            # this loop's, not also replace_dns_record's own.
            assert kwargs == {"conflict_rereads": 0}, kwargs
            attempts.append(1)
            outcome = next(answers)
            if outcome is not None:
                raise outcome

        raised: BaseException | None = None
        with (
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler, "replace_dns_record", side_effect=replace),
            mock.patch.object(reconciler.time, "sleep", side_effect=slept.append),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            try:
                reconciler.reconcile_membership_record("trustedrouter-com", self.MEMBERSHIP[0],
                                                       [CENTRAL, EAST], apply=True)
            except Exception as exc:  # noqa: BLE001 - the test inspects it
                raised = exc
        return len(attempts), slept, raised, log.getvalue()

    def test_a_record_write_that_fails_transiently_is_tried_again(self) -> None:
        self.assertEqual((reconciler.MEMBERSHIP_RECORD_WRITE_ATTEMPTS, reconciler.MEMBERSHIP_RECORD_RETRY_SECONDS),
                         (3, 2.0))
        for name, failure in self.transient_failures().items():
            with self.subTest(failure=name):
                count, slept, raised, log = self.write_record([failure, None])
                self.assertEqual((count, slept, raised), (2, [2.0], None), log)
                self.assertIn(f"reconcile: membership {self.MEMBERSHIP[0]} not written attempt=1/3 error=", log)
                self.assertIn(f"reconcile: APPLIED membership {self.MEMBERSHIP[0]}", log)
                # Three attempts at most, the backoff doubling, then it is raised.
                count, slept, raised, log = self.write_record([failure, failure, failure])
                self.assertEqual((count, slept), (3, [2.0, 4.0]), log)
                self.assertIsInstance(raised, reconciler.MembershipRecordNotWritten)
                self.assertIs(raised.__cause__, failure)  # type: ignore[union-attr]
                self.assertIn("not written after 3 attempts", str(raised))
                self.assertNotIn("APPLIED", log)

    def test_a_record_write_that_fails_otherwise_is_not_tried_again(self) -> None:
        for name, failure in {"400": self.http_error(400), "403": self.http_error(403),
                              "404": self.http_error(404),
                              "an empty record": ValueError("refusing to publish an empty canonical record")}.items():
            with self.subTest(failure=name):
                count, slept, raised, _ = self.write_record([failure, None])
                self.assertEqual((count, slept), (1, []))
                self.assertIsInstance(raised, reconciler.MembershipRecordNotWritten)
                self.assertIs(raised.__cause__, failure)  # type: ignore[union-attr]
        # A drain or setting that changed is never retried, nor taken for a
        # membership failure: it stops the pass.
        count, _, raised, _ = self.write_record([reconciler.DrainsChangedError("persistent drains changed"), None])
        self.assertEqual(count, 1)
        self.assertIsInstance(raised, reconciler.DrainsChangedError)

    def test_each_attempt_reads_the_record_again_and_rechecks_the_drains(self) -> None:
        # The real replace_dns_record: each attempt reads the record (and,
        # with no A record, the CNAME a change would have to delete), checks
        # the drains, and only then submits.
        events: list[str] = []
        outcomes = iter([self.http_error(503), self.http_error(503), None])

        def lookup(zone, record, record_type):
            events.append(f"read {record_type}")
            return None

        def submit(zone, change):
            events.append("submit")
            outcome = next(outcomes)
            if outcome is not None:
                raise outcome

        with (
            mock.patch.object(reconciler, "current_dns_record", side_effect=lookup),
            mock.patch.object(reconciler, "submit_dns_change", side_effect=submit),
            mock.patch.object(reconciler, "_check_pinned_drains", side_effect=lambda: events.append("drains")),
            mock.patch.object(reconciler.time, "sleep"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            reconciler.reconcile_membership_record("trustedrouter-com", self.MEMBERSHIP[0], [CENTRAL, EAST],
                                                   apply=True)
        self.assertEqual(events, ["read A"] + ["read A", "read CNAME", "drains", "submit"] * 3)
        # A drain that changes before a retry stops it there.
        drains = iter([None, reconciler.DrainsChangedError("persistent drains changed")])

        def check() -> None:
            outcome = next(drains)
            if outcome is not None:
                raise outcome

        with (
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler, "submit_dns_change", side_effect=self.http_error(503)) as submitted,
            mock.patch.object(reconciler, "_check_pinned_drains", side_effect=check),
            mock.patch.object(reconciler.time, "sleep"),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(reconciler.DrainsChangedError),
        ):
            reconciler.reconcile_membership_record("trustedrouter-com", self.MEMBERSHIP[0], [CENTRAL, EAST],
                                                   apply=True)
        self.assertEqual(submitted.call_count, 1)

    def test_a_truncated_answer_from_the_real_change_request_is_caught_and_retried(self) -> None:
        # http.client.IncompleteRead is neither an OSError nor a RuntimeError:
        # it reaches reconcile_membership through submit_dns_change's own
        # json.load, and must be a membership failure, never the pass's.
        class Truncated:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, *args):
                raise http.client.IncompleteRead(b'{"id"', 20)

        token = subprocess.CompletedProcess(["gcloud"], 0, "token\n", "")
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
            mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
            mock.patch.object(reconciler, "CANONICAL_MIRRORS", []),
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler, "membership_marker_age", return_value=0),
            mock.patch.object(reconciler, "_check_pinned_drains"),
            mock.patch.object(reconciler.subprocess, "run", return_value=token),
            mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=lambda *a, **k: Truncated()) as sent,
            mock.patch.object(reconciler.time, "sleep"),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            self.assertFalse(reconciler.reconcile_membership(self.members("central", "east"), frozenset(),
                                                             apply=True))
        self.assertEqual(sent.call_count, 3)
        self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[0]} not reconciled: membership "
                      f"{self.MEMBERSHIP[0]} not written after 3 attempts: IncompleteRead", log.getvalue())

    def test_a_record_write_that_still_fails_fails_the_pass_at_once(self) -> None:
        # However young the marker: the record holds the wrong set now, and
        # its marker names the set it held. The canonical names are written
        # as usual, and the pass ends with the line the alert reads.
        for name in ("a server error", "a truncated answer"):
            failure = self.http_error(503) if name == "a server error" else http.client.IncompleteRead(b"", 1)
            with self.subTest(failure=name), mock.patch.object(reconciler.time, "sleep") as slept:
                state = self.matching(at=NOW)
                state["initial_dns"] = {}
                result = run_reconcile(pending=frozenset(), membership_change_errors=[failure] * 6, **state)

                self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
                self.assertEqual(result.membership_changes, [])
                self.assertEqual(result.txt_writes, {})
                self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
                self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])
                self.assertNotIn("WARNING: membership", result.log)
                for record in self.MEMBERSHIP:
                    self.assertEqual(result.log.count(f"reconcile: membership {record} not written attempt="), 3)
                    self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: membership {record} "
                                  "not written after 3 attempts", result.log)
                self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)
                self.assertEqual([call.args[0] for call in slept.call_args_list], [2.0, 4.0] * 2)
        # One transient failure is healed by the retry: no warning, no error.
        with mock.patch.object(reconciler.time, "sleep"):
            result = run_reconcile(pending=frozenset(), membership_change_errors=[self.http_error(503)])
        self.assertEqual(result.code, 0, result.log)
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], [CENTRAL, EAST])
            self.assertEqual(result.txt_writes[record], [self.MARKER])
        self.assertIsNone(self.ALERT.search(result.log))

    def test_a_strict_pass_fails_on_any_membership_failure_whatever_the_marker(self) -> None:
        # What the mode workflow runs entering `only` (--fail-on-membership,
        # tools/enclave-rollout-drain-lib.sh): the same young marker that
        # makes a failed read a warning fails the strict pass.
        for case, kwargs in {
            "the groups unread": {"off_leaving": None},
            "the marker not written": {},
        }.items():
            with self.subTest(case=case), mock.patch.object(
                    reconciler, "set_membership_marker",
                    side_effect=reconciler.MembershipMarkerNotWritten("set_membership_marker failed")):
                state = self.matching(at=NOW - reconciler.MEMBERSHIP_MARKER_REFRESH_SECONDS)
                lenient = run_reconcile(pending=frozenset(), **kwargs, **state)  # type: ignore[arg-type]
                strict = run_reconcile(pending=frozenset(), extra_args=("--strict-membership",),
                                       **kwargs, **state)  # type: ignore[arg-type]

                self.assertEqual(lenient.code, 0, lenient.log)
                self.assertIn("WARNING: membership", lenient.log)
                self.assertEqual(strict.code, reconciler.MEMBERSHIP_FAILED_STATUS, strict.log)
                self.assertNotIn("WARNING: membership", strict.log)
                self.assertEqual(len(self.ALERT.findall(strict.log)), 1, strict.log)
                self.assertEqual(strict.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        # A strict pass that reconciles the membership succeeds.
        self.assertEqual(run_reconcile(pending=frozenset(), extra_args=("--strict-membership",)).code, 0)

    def test_the_phase_deadline_is_45_seconds_and_leaves_a_minute_of_the_job(self) -> None:
        self.assertEqual((reconciler.MEMBERSHIP_PHASE_SECONDS, reconciler.MEMBERSHIP_RESERVED_SECONDS,
                          reconciler.RECONCILE_JOB_SECONDS), (45.0, 60.0, 180.0))
        for now, started, deadline in ((1000.0, 1000.0, 1045.0), (1100.0, 1000.0, 1120.0),
                                       (1200.0, 1000.0, 1120.0)):
            with self.subTest(now=now), mock.patch.object(reconciler.balancer, "_monotonic", return_value=now):
                self.assertEqual(reconciler.membership_deadline(started), deadline)
        # main() counts from when it began, the lease included, and passes
        # the deadline and the strictness on.
        seen: list[dict] = []
        real = reconciler.reconcile_membership
        times = [1000.0]

        def clock() -> float:
            # When main() began, then every later reading.
            value, times[0] = times[0], 1100.0
            return value

        with (
            mock.patch.object(reconciler.balancer, "_monotonic", side_effect=clock),
            mock.patch.object(reconciler, "reconcile_membership",
                              side_effect=lambda *args, **kwargs: (seen.append(kwargs), real(*args, **kwargs))[1]),
        ):
            result = run_reconcile(pending=frozenset(), extra_args=("--strict-membership",), **self.matching())
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(seen, [{"apply": True, "strict": True, "deadline": 1120.0, "failed": []}])
        self.assertIsNone(reconciler._RUN_STARTED)

    def test_a_phase_past_its_deadline_fails_and_the_canonical_names_are_written(self) -> None:
        # A pass that reached the membership late: every read it would make
        # is past the deadline. Nothing is written, whatever the marker's
        # age, the pass fails, and every other name is reconciled as usual.
        with mock.patch.object(reconciler, "membership_deadline",
                               side_effect=lambda started: reconciler.balancer._monotonic() - 1):
            result = run_reconcile(pending=frozenset(), **self.matching(at=NOW))

        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertEqual(self.membership_commands(result), [])
        self.assertEqual(result.membership_changes, [])
        self.assertNotIn("WARNING: membership", result.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: the membership phase "
                          "reached its deadline", result.log)
            self.assertEqual(result.a_reads.get(record), None)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])
        self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)

    def test_every_call_of_the_phase_is_bounded_by_its_deadline(self) -> None:
        # Cloud DNS hangs: every gcloud call runs to its timeout. Unbounded,
        # the phase would take minutes (each read is three attempts of ten
        # seconds, and each failure reads the marker too); bounded, it ends
        # by its deadline, with both records failed.
        clock = [1000.0]

        def hang(command, **kwargs):
            clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        def sleep(seconds: float) -> None:
            clock[0] += seconds

        def phase(deadline: float | None) -> tuple[bool, float, str]:
            clock[0] = 1000.0
            with (
                mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
                mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
                mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
                mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("quillrouter-com", "api.quillrouter.com.")]),
                mock.patch.object(reconciler, "membership_leaving", return_value=frozenset()),
                mock.patch.object(reconciler, "_check_pinned_drains"),
                mock.patch.object(reconciler.subprocess, "run", side_effect=hang),
                mock.patch.object(reconciler.time, "sleep", side_effect=sleep),
                mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]),
                contextlib.redirect_stderr(io.StringIO()) as log,
            ):
                reconciled = reconciler.reconcile_membership(self.members("central", "east"), None,
                                                             apply=True, deadline=deadline)
            return reconciled, clock[0] - 1000.0, log.getvalue()

        reconciled, elapsed, log = phase(None)
        self.assertFalse(reconciled)
        self.assertGreater(elapsed, 120.0, "the simulation must outlast the deadline unbounded")
        reconciled, elapsed, log = phase(1045.0)
        self.assertFalse(reconciled)
        self.assertLessEqual(elapsed, 45.0)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled", log)
        self.assertIn("the membership phase reached its deadline", log)
        self.assertIsNone(reconciler._CALL_DEADLINE, "the deadline ends with the phase")

    def test_every_write_of_the_phase_is_bounded_by_its_deadline(self) -> None:
        # The reads answer at once; one kind of write hangs to its timeout:
        # the marker's gcloud write, the change's access token, or the change
        # request itself. Unbounded, three attempts and two backoffs per name
        # outlast the phase; bounded, it ends by its deadline.
        clock = [1000.0]
        right = {"name": "", "type": "A", "ttl": 60, "rrdatas": [CENTRAL, EAST]}

        def advance(seconds: float) -> None:
            clock[0] += seconds

        def run(hanging: str):
            def gcloud(command, **kwargs):
                if hanging == "the marker" or (hanging == "the token" and "print-access-token" in command):
                    advance(kwargs["timeout"])
                    raise subprocess.TimeoutExpired(command, kwargs["timeout"])
                return subprocess.CompletedProcess(command, 0, "token\n", "")
            return gcloud

        def urlopen(request, timeout):
            advance(timeout)
            raise TimeoutError("timed out")

        def phase(hanging: str, deadline: float | None) -> tuple[bool, float, str]:
            clock[0] = 1000.0
            record = (lambda zone, name, record_type: dict(right, name=name) if record_type == "A" else None) \
                if hanging == "the marker" else (lambda zone, name, record_type: None)
            with (
                mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
                mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
                mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
                mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("quillrouter-com", "api.quillrouter.com.")]),
                mock.patch.object(reconciler, "current_dns_record", side_effect=record),
                mock.patch.object(reconciler, "current_dns_txt", return_value=[marker(NOW - 3600)]),
                mock.patch.object(reconciler, "membership_now", return_value=NOW),
                mock.patch.object(reconciler, "_check_pinned_drains"),
                mock.patch.object(reconciler.subprocess, "run", side_effect=run(hanging)),
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=urlopen),
                mock.patch.object(reconciler.time, "sleep", side_effect=advance),
                mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]),
                contextlib.redirect_stderr(io.StringIO()) as log,
            ):
                reconciled = reconciler.reconcile_membership(self.members("central", "east"), frozenset(),
                                                             apply=True, deadline=deadline)
            return reconciled, clock[0] - 1000.0, log.getvalue()

        for hanging in ("the marker", "the token", "the change request"):
            with self.subTest(hanging=hanging):
                reconciled, elapsed, log = phase(hanging, None)
                self.assertFalse(reconciled)
                self.assertEqual(elapsed, 72.0, log)
                reconciled, elapsed, log = phase(hanging, 1045.0)
                self.assertFalse(reconciled)
                self.assertEqual(elapsed, 45.0, log)
                for record in self.MEMBERSHIP:
                    self.assertIn(f"reconcile: ERROR: membership {record} not reconciled", log)
                self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[1]} not reconciled: the membership "
                              "phase reached its deadline", log)

    def test_the_groups_read_is_bounded_by_the_phase_deadline(self) -> None:
        asked: list[object] = []
        with (
            mock.patch.object(reconciler, "gcp_enclave_groups", return_value={"us-central1": "group"}),
            mock.patch.object(reconciler.balancer, "instances_leaving",
                              side_effect=lambda read, *, deadline=None: (asked.append(deadline), set())[1]),
        ):
            self.assertEqual(reconciler.membership_leaving(self.members("central"), deadline=1045.0), frozenset())
        self.assertEqual(asked, [1045.0])

    def test_a_groups_read_the_deadline_cuts_short_fails_the_pass_whatever_the_marker(self) -> None:
        # The real groups' read (balancer.gcloud_json) fails each attempt.
        # Where the deadline cuts it short, before an attempt or before a
        # backoff that would pass it, that is the deadline, not a read that
        # failed: an error, however young the markers, even with a second
        # left in which to read them. A read that fails with time to spare
        # is still one that may wait.
        clock = [1000.0]

        def advance(seconds: float) -> None:
            clock[0] += seconds

        def group(command: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            advance(0.5)
            return subprocess.CompletedProcess(command, 1, "", "the group could not be listed")

        def marker_read(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            # The markers: young, and for the set this pass would publish.
            name = command[command.index("--name") + 1]
            rows = [{"name": name, "type": "TXT", "ttl": 60, "rrdatas": [marker(NOW - 60)]}]
            return subprocess.CompletedProcess(command, 0, json.dumps(rows), "")

        def phase(deadline: float) -> tuple[bool, str]:
            clock[0] = 1000.0
            with (
                mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
                mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
                mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
                mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("quillrouter-com", "api.quillrouter.com.")]),
                mock.patch.object(reconciler, "gcp_enclave_groups",
                                  return_value={"us-central1": "group-central", "us-east4": "group-east"}),
                mock.patch.object(reconciler.balancer, "_run", side_effect=group),
                mock.patch.object(reconciler.balancer, "_sleep", side_effect=advance),
                mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]),
                mock.patch.object(reconciler.subprocess, "run", side_effect=marker_read),
                mock.patch.object(reconciler.time, "sleep", side_effect=advance),
                mock.patch.object(reconciler, "membership_now", return_value=NOW),
                contextlib.redirect_stderr(io.StringIO()) as log,
            ):
                reconciled = reconciler.reconcile_membership(self.members("central", "east"), None,
                                                             apply=True, deadline=deadline)
            return reconciled, log.getvalue()

        for case, deadline in {
            # One attempt, then a backoff of a second would reach the
            # deadline: a second is left, and the markers can be read in it.
            "before a backoff, a second left": 1001.5,
            "before the first attempt": 999.0,
        }.items():
            with self.subTest(case=case):
                reconciled, log = phase(deadline)
                self.assertFalse(reconciled, log)
                for record in self.MEMBERSHIP:
                    self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: the membership "
                                  "phase reached its deadline", log)
                self.assertNotIn("WARNING: membership", log)
                self.assertNotIn(self.UNREAD, log)
                self.assertLessEqual(clock[0], deadline if deadline > 1000.0 else 1000.0)
        # Three attempts that fail, with time to spare: a read that failed.
        reconciled, log = phase(1100.0)
        self.assertTrue(reconciled, log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: WARNING: membership {record} not reconciled ({self.UNREAD}); "
                          "its marker is 60 s old", log)
        self.assertNotIn("reached its deadline", log)

    def test_an_unreadable_record_whose_marker_names_another_set_fails_the_pass(self) -> None:
        # The record's own read fails after the pass knows the set it would
        # publish. A young marker for that set: the record holds it, and the
        # next pass tries again. A young marker for another set (here an
        # instance joined since it was written): the record holds a set this
        # pass would not publish, and its reader trusts it. That pages now.
        real = reconciler.current_dns_record

        def unreadable(zone: str, record: str, record_type: str) -> dict | None:
            if record.startswith("_gateway-vms.") and record_type == "A":
                raise RuntimeError("gcloud dns record-sets list failed after 3 attempts")
            return real(zone, record, record_type)

        why = "gcloud dns record-sets list failed after 3 attempts"
        with mock.patch.object(reconciler, "current_dns_record", side_effect=unreadable):
            same = run_reconcile(pending=frozenset(),
                                 initial_txt={name: [marker(NOW - 60)] for name in self.MEMBERSHIP})
            other = run_reconcile(pending=frozenset(),
                                  initial_txt={name: [marker(NOW - 60, (CENTRAL,))] for name in self.MEMBERSHIP})

        self.assertEqual(same.code, 0, same.log)
        self.assertIsNone(self.ALERT.search(same.log), same.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: WARNING: membership {record} not reconciled ({why}); "
                          "its marker is 60 s old, and the next pass tries again", same.log)
        self.assertEqual(other.code, reconciler.MEMBERSHIP_FAILED_STATUS, other.log)
        self.assertNotIn("WARNING: membership", other.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: membership marker {record} names another set than "
                          f"['{CENTRAL}', '{EAST}']", other.log)
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: {why}", other.log)
        self.assertEqual(len(self.ALERT.findall(other.log)), 1, other.log)
        for result in (same, other):
            self.assertEqual((result.membership_changes, result.txt_writes), ([], {}))
            self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
            self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])

    def test_a_conflict_on_a_membership_write_is_one_change_request_an_attempt(self) -> None:
        # Three attempts in all, as the runbook says, each one change
        # request: replace_dns_record's own immediate re-read on a conflict
        # would make it six.
        for code in (409, 412):
            submitted: list[dict] = []
            slept: list[float] = []

            def submit(zone: str, change: dict) -> None:
                submitted.append(change)
                raise self.http_error(code)

            with (
                self.subTest(code=code),
                mock.patch.object(reconciler, "current_dns_record", return_value=None),
                mock.patch.object(reconciler, "submit_dns_change", side_effect=submit),
                mock.patch.object(reconciler, "_check_pinned_drains"),
                mock.patch.object(reconciler.time, "sleep", side_effect=slept.append),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(reconciler.MembershipRecordNotWritten),
            ):
                reconciler.reconcile_membership_record("trustedrouter-com", self.MEMBERSHIP[0], [CENTRAL, EAST],
                                                       apply=True)
            self.assertEqual(len(submitted), reconciler.MEMBERSHIP_RECORD_WRITE_ATTEMPTS)
            self.assertEqual(slept, [2.0, 4.0])
        # The canonical writer keeps its one immediate re-read.
        with (
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler, "submit_dns_change", side_effect=self.http_error(409)) as canonical,
            mock.patch.object(reconciler, "_check_pinned_drains"),
            self.assertRaises(urllib.error.HTTPError),
        ):
            reconciler.replace_dns_record("trustedrouter-com", self.flat("api.trustedrouter.com.", [CENTRAL]))
        self.assertEqual(canonical.call_count, 2)

    # A change request's answer, from a real http.client.HTTPResponse over a
    # socket whose bytes arrive one piece per receive, each after wait().
    @staticmethod
    def answer(pieces: list[bytes], wait) -> http.client.HTTPResponse:
        class Receives(io.RawIOBase):
            def readable(self) -> bool:
                return True

            def readinto(self, buffer) -> int:  # type: ignore[override]
                if not pieces:
                    return 0
                piece = pieces.pop(0)
                wait()
                buffer[:len(piece)] = piece
                return len(piece)

        class Socket:
            def makefile(self, *args: object, **kwargs: object) -> io.BufferedReader:
                return io.BufferedReader(Receives())

        response = http.client.HTTPResponse(Socket())  # type: ignore[arg-type]
        response.begin()
        return response

    def change_request(self, urlopen) -> contextlib.ExitStack:
        """What submit_dns_change needs besides the request: a token, the drains, and `urlopen`."""
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(
            reconciler.subprocess, "run", return_value=subprocess.CompletedProcess(["gcloud"], 0, "token\n", "")))
        stack.enter_context(mock.patch.object(reconciler, "_check_pinned_drains"))
        stack.enter_context(mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=urlopen))
        return stack

    @staticmethod
    def join_the_change_request_worker() -> None:
        # The worker left behind ends at its next check of the deadline; wait
        # for it, so that it never reads a clock another test patches.
        for thread in threading.enumerate():
            if thread.name == "dns-change-request":
                thread.join(10)

    def test_a_change_request_whose_answer_trickles_in_ends_at_the_deadline(self) -> None:
        # Each receive comes well inside urlopen's per-operation timeout, so
        # only a deadline over the whole request ends it: the headers that
        # trickle in, or the body. Real time: the answer takes three seconds,
        # and the phase has half of one left.
        body = b'{"id": "1"' + b" " * 18 + b"}"
        header = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"
        trickles = {
            "the headers": [header[i:i + 2] for i in range(0, len(header), 2)] + [body],
            "the body": [header] + [body[i:i + 1] for i in range(len(body))],
        }
        for case, pieces in trickles.items():
            sent: list[float] = []

            def urlopen(request, timeout, pieces=pieces):
                sent.append(timeout)
                return self.answer(list(pieces), lambda: threading.Event().wait(0.1))

            with self.subTest(trickling=case), self.change_request(urlopen):
                started = time.monotonic()
                try:
                    with (
                        reconciler._calls_until(reconciler.balancer._monotonic() + 0.5),
                        self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                               "the membership phase reached its deadline"),
                    ):
                        reconciler.submit_dns_change("trustedrouter-com", {"additions": [], "deletions": []})
                    elapsed = time.monotonic() - started
                finally:
                    self.join_the_change_request_worker()
                self.assertLess(elapsed, 1.5)
                self.assertEqual(len(sent), 1)
                self.assertLessEqual(sent[0], 0.5)
        self.assertIsNone(reconciler._CALL_DEADLINE)

    def test_a_change_request_answer_past_the_deadline_fails_the_membership_by_it(self) -> None:
        # The same answer on the phase's clock: each receive takes nine
        # seconds, the phase starts at 80 s with its deadline at 120 s.
        # Read to its end, the answer would come back at 251 s, past the
        # job's 180 s timeout, before the canonical names were written.
        # Bounded, the worker stops at its first receive past the deadline,
        # the record is not written, and the pass fails on it.
        clock = [80.0]
        body = b'{"id":"123456789"}'
        header = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"

        def receive() -> None:
            clock[0] += 9.0

        sent: list[float] = []

        def urlopen(request, timeout):
            sent.append(timeout)
            return self.answer([header] + [body[i:i + 1] for i in range(len(body))], receive)

        def lookup(zone: str, record: str, record_type: str) -> None:
            reconciler._bounded(10)
            return None

        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
            mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
            mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("quillrouter-com", "api.quillrouter.com.")]),
            mock.patch.object(reconciler, "current_dns_record", side_effect=lookup),
            mock.patch.object(reconciler, "current_dns_txt", return_value=[]),
            mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(reconciler.time, "sleep", side_effect=lambda seconds: receive()),
            self.change_request(urlopen),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            try:
                reconciled = reconciler.reconcile_membership(self.members("central", "east"), frozenset(),
                                                             apply=True, deadline=120.0)
            finally:
                self.join_the_change_request_worker()

        self.assertFalse(reconciled)
        self.assertLessEqual(clock[0], 120.0 + 9.0, "read past the deadline")
        self.assertNotIn("APPLIED membership", log.getvalue())
        self.assertNotIn("WARNING: membership", log.getvalue())
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: the membership phase "
                          "reached its deadline", log.getvalue())
        # One request, given what was left of the phase: ten seconds a receive.
        self.assertEqual(sent, [10.0])

    def test_a_change_request_under_the_deadline_reads_its_whole_answer(self) -> None:
        # The bounded request reads the answer as read() did: whole, by its
        # Content-Length or its chunks, and one cut short is an IncompleteRead.
        whole = b'{"id": "7", "status": "pending"}'
        length = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(whole)).encode() + b"\r\n\r\n"
        chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        answers = {
            "by its length": [length, whole[:9], whole[9:]],
            "in chunks": [chunked, b"9\r\n" + whole[:9] + b"\r\n",
                          f"{len(whole) - 9:x}\r\n".encode() + whole[9:] + b"\r\n", b"0\r\n\r\n"],
            "without a change ID": [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", b"{}"],
            "cut short of its length": [b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n", whole[:9]],
            "cut short of its chunks": [chunked, b"20\r\n" + whole[:9]],
        }
        for case, pieces in answers.items():
            with (
                self.subTest(answer=case),
                self.change_request(lambda request, timeout, pieces=pieces: self.answer(list(pieces), lambda: None)),
                reconciler._calls_until(reconciler.balancer._monotonic() + 30.0),
            ):
                def change() -> None:
                    reconciler.submit_dns_change("trustedrouter-com", {"additions": [], "deletions": []})

                if case.startswith("cut short"):
                    with self.assertRaises(http.client.IncompleteRead):
                        change()
                elif case == "without a change ID":
                    with self.assertRaisesRegex(RuntimeError, "no change ID"):
                        change()
                else:
                    change()


class StrictMembershipEndToEndTests(unittest.TestCase):
    """The mode workflow's step entering `only`, run by bash as the runner
    runs it, through the shared library, to the real reconciler: only `uv`
    and the backup copy are stand-ins, and `uv` runs the real main() under
    this file's harness with the arguments it was given. The membership's
    groups cannot be read and its marker is young: a warning for any pass,
    a failure for the strict one."""

    STEP = "Reconcile DNS under the new setting"
    UV = ('#!/bin/bash\necho "uv $*" >> "${COMMAND_LOG}"\n'
          'case "$*" in\n'
          '  "run --script tools/reconcile-enclave-dns.py --apply"*) shift 4; exec "${REAL_PYTHON}" "${DRIVER}" "$@" ;;\n'
          'esac\nexit 0\n')
    PYTHON = '#!/bin/bash\necho "python3 $*" >> "${COMMAND_LOG}"\nexit 0\n'
    DRIVER = """
import os, sys
sys.path.insert(0, os.environ["TOOLS"])
import test_reconcile_enclave_dns as harness
harness.setUpModule()
try:
    names = sorted(harness.MEMBERSHIP_NAMES)
    result = harness.run_reconcile(
        pending=frozenset(), off_leaving=None, extra_args=tuple(sys.argv[1:]),
        initial_dns={name: {"name": name, "type": "A", "ttl": 60, "rrdatas": [harness.CENTRAL, harness.EAST]}
                     for name in names},
        initial_txt={name: [harness.marker(harness.NOW - 60)] for name in names})
finally:
    harness.tearDownModule()
sys.stderr.write(result.log)
sys.exit(result.code if isinstance(result.code, int) else 1)
"""

    def step(self) -> str:
        lines = (SCRIPT.parent.parent / ".github/workflows/set-gateway-balancer-mode.yml").read_text().splitlines()
        start = lines.index(f"      - name: {self.STEP}")
        begin = next(i for i in range(start + 1, len(lines)) if lines[i] == "        run: |") + 1
        body: list[str] = []
        for line in lines[begin:]:
            if line.strip() and not line.startswith("          "):
                break
            body.append(line[10:])
        return "\n".join(body).rstrip() + "\n"

    def run_step(self, mode: str) -> tuple[int, list[str], str]:
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for name, body in (("uv", self.UV), ("python3", self.PYTHON)):
                (folder / name).write_text(body)
                (folder / name).chmod(0o755)
            (folder / "driver.py").write_text(self.DRIVER)
            (folder / "step.sh").write_text(self.step())
            log = folder / "commands.log"
            done = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", str(folder / "step.sh")],
                cwd=SCRIPT.parent.parent, capture_output=True, text=True, timeout=120,
                env={**WATCH, "PATH": f"{folder}:/usr/bin:/bin", "COMMAND_LOG": str(log), "MODE": mode,
                     "REAL_PYTHON": sys.executable, "DRIVER": str(folder / "driver.py"),
                     "TOOLS": str(SCRIPT.parent)})
            commands = log.read_text().splitlines() if log.exists() else []
        return done.returncode, commands, done.stdout + done.stderr

    def test_entering_only_fails_on_a_young_marker_and_every_other_setting_goes_on(self) -> None:
        reconcile = "uv run --script tools/reconcile-enclave-dns.py --apply"
        copy = "python3 tools/sync-route53-api-aliases.py --apply"
        code, commands, output = self.run_step("only")
        self.assertEqual((code, commands), (4, [f"{reconcile} --strict-membership", copy]), output)
        self.assertIn("reconcile: ERROR: membership _gateway-vms.api.trustedrouter.com. not reconciled", output)
        self.assertRegex(output, re.compile(r"^\[FAIL\] the gateway membership records", re.MULTILINE))
        for mode in ("mixed", "off"):
            with self.subTest(mode=mode):
                code, commands, output = self.run_step(mode)
                self.assertEqual((code, commands), (0, [reconcile, copy]), output)
                self.assertIn("reconcile: WARNING: membership _gateway-vms.api.trustedrouter.com. not "
                              "reconciled", output)
                self.assertNotIn("[FAIL]", output)


# The real one, before setUpModule stands it in.
REAL_RECONCILE_TRUSTED = reconciler.reconcile_trusted


class PassOrderTests(unittest.TestCase):
    """Where the membership records fall in a pass, and the deadlines of the
    phases after them. In the scheduled job with flat records the membership
    comes before the NYTE, confidential and Trusted names; in every other
    pass after them, just before the canonical name (with GEO routing, after
    its checks); below the floor not at all. In the job the derived names have
    until derived_deadline, and the canonical, mirror and regional names until
    canonical_deadline: a name either deadline cuts short keeps its last-good
    record, and the pass still ends, with its [FAIL] line and its lease
    released, before the job's timeout. A pass that a workflow or a recovery
    runs has neither deadline: one that fails, or outlasts its step, can stop
    a rollout halfway."""

    DERIVED = (*(f"{host}." for host in reconciler.NYTE_API_HOSTS),
               *(f"{host}." for host in reconciler.CONFIDENTIAL_HOSTS[:2]),
               *(f"{host}." for _zone, host in reconciler.TRUSTED_GCP_ZONES))
    NYTE = tuple(f"{host}." for host in reconciler.NYTE_API_HOSTS)
    CONFIDENTIAL = tuple(f"{host}." for host in reconciler.CONFIDENTIAL_HOSTS[:2])
    TRUSTED = tuple(f"{host}." for _zone, host in reconciler.TRUSTED_GCP_ZONES)
    CANONICAL = ("api.trustedrouter.com.", "api.quillrouter.com.")
    # quill-router infra/dns_reconciler_alerts.tf: textPayload=~"^\[FAIL\] ".
    ALERT = re.compile(r"^\[FAIL\] .*$", re.MULTILINE)
    # When the run begins on the fake clock (main() sets _RUN_STARTED from it).
    START = 1000.0

    def positions(self, result: SimpleNamespace, names) -> list[int]:
        """Where each write of a record in `names` falls among the pass's writes."""
        found = [index for index, (name, _type) in enumerate(result.order) if name in names]
        self.assertTrue(found, f"none of {sorted(names)} written: {result.order}")
        return found

    def last_good(self, ips: list[str]) -> dict[str, dict]:
        """Every derived name and the mirror, holding `ips` before the pass."""
        return {name: {"name": name, "type": "A", "ttl": reconciler.TTL, "rrdatas": list(ips)}
                for name in (*self.CONFIDENTIAL, *self.TRUSTED, "api.quillrouter.com.")}

    def test_only_the_job_with_flat_records_writes_the_membership_before_the_derived_names(self) -> None:
        for geo, job in itertools.product((False, True), (True, False)):
            with self.subTest(geo=geo, job=job), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED):
                result = run_reconcile(pending=frozenset(), geo=geo, real_confidential=True, job=job)
                self.assertEqual(result.code, 0, result.log)
                membership = self.positions(result, MEMBERSHIP_NAMES)
                # Both records and both markers: the whole phase.
                self.assertEqual(sorted(result.order[index] for index in membership),
                                 sorted((name, kind) for name in MEMBERSHIP_NAMES for kind in ("A", "TXT")))
                derived = self.positions(result, self.DERIVED)
                self.assertEqual({result.order[index][0] for index in derived}, set(self.DERIVED))
                canonical = self.positions(result, self.CANONICAL)
                if job and not geo:
                    self.assertLess(max(membership), min(derived))
                else:
                    self.assertLess(max(derived), min(membership))
                self.assertLess(max(membership), min(canonical))

    def test_with_geo_the_membership_follows_the_health_check_and_the_zone_checks(self) -> None:
        calls: list[str] = []
        real = {name: getattr(reconciler, name)
                for name in ("verify_health_check", "verify_geo_zones", "reconcile_membership")}

        def recorded(name: str):
            def call(*args, **kwargs):
                calls.append(name)
                return real[name](*args, **kwargs)
            return call

        with contextlib.ExitStack() as stack:
            for name in real:
                stack.enter_context(mock.patch.object(reconciler, name, side_effect=recorded(name)))
            result = run_reconcile(pending=frozenset(), geo=True)
            self.assertEqual(result.code, 0, result.log)
            self.assertEqual(calls, ["verify_health_check", "verify_geo_zones", "reconcile_membership"])
            # A zone that fails its check stops the pass before the membership.
            calls.clear()
            with self.assertRaises(ValueError):
                run_reconcile(pending=frozenset(), geo=True, zone_config={"visibility": "private"})
            self.assertEqual(calls, ["verify_health_check", "verify_geo_zones"])

    def test_with_geo_a_health_check_the_deadline_cuts_short_is_not_an_invalid_one(self) -> None:
        # The read's backoff would pass the canonical phase's deadline, so it
        # is cut half a second before it: time enough to make the canonical
        # records flat, were the cut taken for a check that is invalid.
        cut = ("[FAIL] the canonical phase reached its deadline (the ERROR line above): the canonical, "
               "mirror and regional names it had not reconciled keep their last-good records")
        for fails, flat in ((lambda: reconciler._sleep_bounded(1.0), False),
                            (lambda: (_ for _ in ()).throw(RuntimeError("no such check")), True)):
            clock = [self.START]

            def check(*_args, **_kwargs) -> None:
                clock[0] = self.START + 154.5
                fails()

            with self.subTest(flat=flat), \
                    mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                    mock.patch.object(reconciler, "verify_health_check", side_effect=check):
                result = run_reconcile(pending=frozenset(), geo=True, lease=True, job=True, initial_dns={
                    record: {"name": record, "type": "A", "ttl": reconciler.TTL, "rrdatas": [CENTRAL]}
                    for record in self.CANONICAL})
                self.assertEqual(result.code, 1, result.log)
                self.assertEqual(result.finished, [("execution-one", True)])
                self.assertEqual("GEO health check invalid" in result.log, flat)
                for record in self.CANONICAL:
                    # Positive control: an invalid check does make them flat.
                    self.assertEqual(record in result.writes, flat, result.writes)
                    if not flat:
                        self.assertEqual(result.dns[record]["rrdatas"], [CENTRAL], record)
                self.assertEqual(cut in self.ALERT.findall(result.log), not flat, result.log)

    def test_below_the_floor_the_membership_and_canonical_names_keep_their_values(self) -> None:
        for job in (True, False):
            with self.subTest(job=job), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED):
                result = run_reconcile(pending=frozenset(), real_confidential=True, minimum=3, job=job)
                self.assertIn("refusing to shrink DNS", str(result.code))
                self.assertFalse(set(result.writes) & MEMBERSHIP_NAMES)
                self.assertNotIn("api.trustedrouter.com.", result.writes)
                # Every derived name is still written below the floor, as before.
                for record in self.DERIVED:
                    self.assertEqual(result.writes[record], [CENTRAL, EAST], record)

    def test_each_phase_has_its_own_deadline_and_none_outlives_it(self) -> None:
        # In the job, from the run's start: the membership 45 s from its own
        # start (the 120 s cap is later), the derived names 140 s, the
        # canonical phase 155 s; nothing after the pass. In any other pass,
        # the membership's alone.
        clock = [self.START]
        seen: list[tuple[str, float | None, str]] = []

        def recorded(name: str):
            real = getattr(reconciler, name)

            def call(*args, **kwargs):
                seen.append((name, reconciler._CALL_DEADLINE, reconciler._CALL_PHASE))
                return real(*args, **kwargs)
            return call

        steps = ("reconcile_membership_record", "reconcile_nyte", "reconcile_confidential",
                 "reconcile_canonical_record", "attest_regional_instances", "reconcile_regional")
        for geo, job in itertools.product((False, True), (True, False)):
            first = job and not geo
            membership = ("the membership phase", self.START + 45.0)
            derived = ("the derived phase", self.START + 140.0 if job else None)
            canonical = ("the canonical phase", self.START + 155.0 if job else None)
            with self.subTest(geo=geo, job=job), contextlib.ExitStack() as stack:
                seen.clear()
                stack.enter_context(mock.patch.object(reconciler.balancer, "_monotonic",
                                                      side_effect=lambda: clock[0]))
                stack.enter_context(mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True))
                stack.enter_context(mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED))
                for name in steps:
                    stack.enter_context(mock.patch.object(reconciler, name, side_effect=recorded(name)))
                result = run_reconcile(pending=frozenset(), geo=geo, real_confidential=True, job=job)
                self.assertEqual(result.code, 0, result.log)
                self.assertIsNone(reconciler._CALL_DEADLINE)
                expected = [
                    *([("reconcile_membership_record", *reversed(membership))] * 2 if first else []),
                    ("reconcile_nyte", *reversed(derived)),
                    # The confidential names, then the Trusted names through it.
                    ("reconcile_confidential", *reversed(derived)),
                    ("reconcile_confidential", *reversed(derived)),
                    *([] if first else [("reconcile_membership_record", *reversed(membership))] * 2),
                    ("reconcile_canonical_record", *reversed(canonical)),
                    ("reconcile_canonical_record", *reversed(canonical)),
                    ("attest_regional_instances", *reversed(canonical)),
                    ("reconcile_regional", *reversed(canonical)),
                ]
                self.assertEqual(seen, expected)

    def test_a_slow_derived_phase_leaves_the_membership_its_time(self) -> None:
        # 2026-12-06: the derived names' probes and writes took 80 s, and the
        # membership phase, then after them, began 121 s into the job's pass,
        # past the latest its deadline allows (membership_deadline: 120 s
        # after the run began). It had no time, and the pass failed. Now it
        # comes first there, with its whole 45 s, and the slow names after it
        # are written before their own deadline, 140 s in.
        clock = [self.START]
        seen: list[tuple[float, float]] = []
        real_membership, real_confidential = reconciler.reconcile_membership, reconciler.reconcile_confidential

        def membership(*args, **kwargs):
            seen.append((clock[0], kwargs["deadline"]))
            return real_membership(*args, **kwargs)

        def slow(*args, **kwargs):
            clock[0] += 130.0
            return real_confidential(*args, **kwargs)

        with mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(reconciler, "reconcile_membership", side_effect=membership), \
                mock.patch.object(reconciler, "reconcile_confidential", side_effect=slow):
            result = run_reconcile(pending=frozenset(), real_confidential=True, job=True)

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(seen, [(self.START, self.START + 45.0)])
        self.assertEqual(clock, [self.START + 130.0])
        self.assertNotIn("reached its deadline", result.log)
        self.assertIsNone(self.ALERT.search(result.log))
        for record in MEMBERSHIP_NAMES:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        # The membership's deadline bounds its own calls alone: the slow
        # names after it, and the canonical names, are written past it.
        for record in (*self.CONFIDENTIAL, *self.CANONICAL):
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertLess(max(self.positions(result, MEMBERSHIP_NAMES)),
                        min(self.positions(result, self.CONFIDENTIAL)))

    def test_a_membership_phase_cut_at_its_deadline_leaves_the_derived_names_their_time(self) -> None:
        # The other way round: Cloud DNS holds the membership's first read
        # until the phase's deadline. The derived names' deadline is later,
        # so they and the canonical names are still written after it; the
        # pass fails on the membership alone, with one [FAIL] line.
        clock = [self.START]
        real_current = reconciler.current_dns_record

        def current(zone: str, record: str, record_type: str) -> dict | None:
            if record in MEMBERSHIP_NAMES:
                clock[0] = max(clock[0], self.START + 45.0)
            return real_current(zone, record, record_type)

        with mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(reconciler, "current_dns_record", side_effect=current):
            result = run_reconcile(pending=frozenset(), real_confidential=True, job=True)

        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertFalse(set(result.writes) & MEMBERSHIP_NAMES)
        for record in sorted(MEMBERSHIP_NAMES):
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: the membership phase "
                          "reached its deadline", result.log)
        for record in (*self.CONFIDENTIAL, *self.CANONICAL):
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)

    def test_a_cut_membership_and_a_slow_derived_phase_still_end_the_pass_in_time(self) -> None:
        # The case the derived deadline is for. Cloud DNS holds the
        # membership's first read for its whole 45 s, and then the derived
        # names are slow: NYTE's take 50 s, the confidential names' 50 s
        # more, which is past the derived deadline (140 s in). Unbounded,
        # the pass would run on into the job's timeout, which kills the task
        # with no [FAIL] line and the lease still held. Here the confidential
        # and Trusted names keep their last-good records (nothing deleted),
        # the canonical names and the mirror are written, the pass fails with
        # its [FAIL] lines, the lease is released, and all of it ends well
        # before 165 s in, when the release must be over (cleanup_deadline).
        clock = [self.START]
        real_current = reconciler.current_dns_record
        real_nyte, real_confidential = reconciler.reconcile_nyte, reconciler.reconcile_confidential

        def current(zone: str, record: str, record_type: str) -> dict | None:
            if record in MEMBERSHIP_NAMES:
                clock[0] = max(clock[0], self.START + 45.0)
            return real_current(zone, record, record_type)

        def nyte(*args, **kwargs):
            clock[0] += 50.0
            return real_nyte(*args, **kwargs)

        def confidential(*args, **kwargs):
            if not kwargs.get("trusted_only"):
                clock[0] += 50.0
            return real_confidential(*args, **kwargs)

        with mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED), \
                mock.patch.object(reconciler, "current_dns_record", side_effect=current), \
                mock.patch.object(reconciler, "reconcile_nyte", side_effect=nyte), \
                mock.patch.object(reconciler, "reconcile_confidential", side_effect=confidential):
            result = run_reconcile(pending=frozenset(), real_confidential=True, lease=True, job=True,
                                   initial_dns=self.last_good([CENTRAL]))

        self.assertEqual(result.code, 1, result.log)
        self.assertEqual(clock, [self.START + 145.0])
        self.assertLess(clock[0], self.START + 165.0)
        self.assertEqual(result.finished, [("execution-one", True)])
        # The membership was cut; NYTE was written before the deadline.
        self.assertFalse(set(result.writes) & MEMBERSHIP_NAMES)
        for record in self.NYTE:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        # Past it, nothing is written or deleted: last-good stays.
        for record in (*self.CONFIDENTIAL, *self.TRUSTED):
            self.assertNotIn(record, result.writes)
            self.assertEqual(result.dns[record]["rrdatas"], [CENTRAL], record)
        self.assertFalse([argv for argv in result.commands if "delete" in argv], result.commands)
        for step in ("confidential", "Trusted"):
            self.assertIn(f"reconcile: {step} membership update failed: the derived phase reached "
                          "its deadline", result.log)
        # The canonical phase has until 155 s in: the canonical name, the
        # mirror and the regional name are written.
        for record in self.CANONICAL:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
        self.assertEqual(self.ALERT.findall(result.log), [
            "[FAIL] the gateway membership records were not all reconciled (the ERROR lines above "
            "say why); the canonical names do not depend on them and were reconciled as usual",
            "[FAIL] the derived names (NYTE, confidential, Trusted) were not all reconciled: the "
            "derived phase reached its deadline (the lines above say where); a name it cut short "
            "keeps its last-good record",
        ])

    def test_outside_the_job_a_pass_has_the_order_the_time_and_the_exit_it_always_had(self) -> None:
        # A pass that a workflow or a recovery runs, in a step that times out
        # after three or five minutes: what the job's reorder and deadlines
        # must leave alone. Each case is what the derived names take on the
        # fake clock and whether Cloud DNS then holds the membership until its
        # deadline (the canonical name and its mirror take 20 s each); then
        # the membership's deadline, the exit status, and when the pass ends.
        # A membership failure alone is the status the rollout library
        # forgives (tools/enclave-rollout-drain-lib.sh).
        real = {name: getattr(reconciler, name)
                for name in ("reconcile_nyte", "reconcile_confidential", "reconcile_membership",
                             "reconcile_canonical_record", "reconcile_regional", "current_dns_record")}
        failed = reconciler.MEMBERSHIP_FAILED_STATUS
        for derived, stalled, deadline, code, end in (
            # The derived names leave the membership no time. Written first, it
            # would be held its 45 s, and the pass would end 205 s in.
            (120.0, True, 120.0, failed, 160.0),
            (120.0, False, 120.0, failed, 160.0),
            # They leave it 20 s.
            (100.0, True, 120.0, failed, 160.0),
            (100.0, False, 120.0, 0, 140.0),
            # They leave it its whole 45 s.
            (30.0, True, 75.0, failed, 115.0),
            (30.0, False, 75.0, 0, 70.0),
            # Nothing but the membership is ever cut.
            (400.0, True, 120.0, failed, 440.0),
        ):
            clock = [self.START]
            steps: list[str] = []
            deadlines: list[float] = []

            def step(name: str, seconds: float = 0.0):
                def call(*args, **kwargs):
                    steps.append(name)
                    if name == "reconcile_membership":
                        deadlines.append(kwargs["deadline"] - self.START)
                    clock[0] += seconds
                    return real[name](*args, **kwargs)
                return call

            def current(zone: str, record: str, record_type: str) -> dict | None:
                if stalled and record in MEMBERSHIP_NAMES:
                    clock[0] = max(clock[0], self.START + deadline)
                return real["current_dns_record"](zone, record, record_type)

            patches = {
                "reconcile_nyte": step("reconcile_nyte", derived),
                "reconcile_confidential": step("reconcile_confidential"),
                "reconcile_membership": step("reconcile_membership"),
                "reconcile_canonical_record": step("reconcile_canonical_record", 20.0),
                "reconcile_regional": step("reconcile_regional"),
                "current_dns_record": current,
            }
            with self.subTest(derived=derived, stalled=stalled), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]))
                stack.enter_context(mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True))
                stack.enter_context(mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED))
                for name, fake in patches.items():
                    stack.enter_context(mock.patch.object(reconciler, name, side_effect=fake))
                result = run_reconcile(pending=frozenset(), real_confidential=True)
                # The confidential names, then the Trusted names through it.
                self.assertEqual(steps, ["reconcile_nyte", "reconcile_confidential", "reconcile_confidential",
                                         "reconcile_membership", "reconcile_canonical_record",
                                         "reconcile_canonical_record", "reconcile_regional"])
                self.assertEqual(deadlines, [deadline])
                self.assertEqual(result.code, code, result.log)
                self.assertEqual(clock, [self.START + end])
                for record in (*self.DERIVED, *self.CANONICAL):
                    self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
                self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
                self.assertEqual(MEMBERSHIP_NAMES <= set(result.writes), code == 0)
                self.assertEqual(self.ALERT.findall(result.log), [
                    "[FAIL] the gateway membership records were not all reconciled (the ERROR lines above "
                    "say why); the canonical names do not depend on them and were reconciled as usual",
                ] if code else [])

    def test_only_an_execution_of_the_job_counts_from_its_start(self) -> None:
        for value, started in ((None, None), ("", None), ("enclave-dns-reconciler-abcde", 900.0)):
            with self.subTest(value=value), mock.patch.dict(os.environ), \
                    mock.patch.object(reconciler, "_RUN_STARTED", 900.0):
                os.environ.pop("CLOUD_RUN_EXECUTION", None)
                # The lease's bucket, which an operator may set too, is not it.
                os.environ["QUILL_RECONCILE_LOCK_BUCKET"] = "lock-bucket"
                if value is not None:
                    os.environ["CLOUD_RUN_EXECUTION"] = value
                self.assertEqual(reconciler.job_started(), started)
        # Cloud Run sets it. Nothing of ours does: a workflow's pass with it
        # would have the job's order and deadlines, and fail where it used to
        # be slow.
        root = SCRIPT.parent.parent
        for path in (*(root / ".github").rglob("*.yml"), *(root / "tools").rglob("*.sh"),
                     *(root / "tools").glob("Dockerfile*")):
            self.assertNotIn("CLOUD_RUN_EXECUTION", path.read_text(), path)

    def test_a_pass_that_stops_after_a_cut_still_prints_its_fail_lines(self) -> None:
        # The derived names are cut, and then the pass stops on something
        # else: a drain that changed before the canonical write, the floor, or
        # another exit. What had failed is still said, at the start of a line,
        # and the lease is released as failed.
        derived = ("[FAIL] the derived names (NYTE, confidential, Trusted) were not all reconciled: the "
                   "derived phase reached its deadline (the lines above say where); a name it cut short "
                   "keeps its last-good record")
        membership = ("[FAIL] the gateway membership records were not all reconciled (the ERROR lines above "
                      "say why); the canonical names do not depend on them")
        real_current, real_confidential = reconciler.current_dns_record, reconciler.reconcile_confidential
        changed = {"drain_during_dns_read": ("api.trustedrouter.com.", {"us-east4": "rollout:12345678901"}, 2)}
        for stop, kwargs, stalled, lines in (
            ("drain", changed, False, [derived]),
            ("drain", changed, True, [membership, derived]),
            ("floor", {"minimum": 3}, False, [derived]),
            ("exit", {}, False, [derived]),
        ):
            clock = [self.START]

            def current(zone: str, record: str, record_type: str) -> dict | None:
                if stalled and record in MEMBERSHIP_NAMES:
                    clock[0] = max(clock[0], self.START + 45.0)
                return real_current(zone, record, record_type)

            def confidential(*args, **kwargs):
                clock[0] = self.START + 141.0
                return real_confidential(*args, **kwargs)

            def canonical(*_args, **_kwargs):
                raise SystemExit("another exit")

            with self.subTest(stop=stop, stalled=stalled), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]))
                stack.enter_context(mock.patch.object(reconciler, "current_dns_record", side_effect=current))
                stack.enter_context(mock.patch.object(reconciler, "reconcile_confidential", side_effect=confidential))
                if stop == "exit":
                    stack.enter_context(mock.patch.object(reconciler, "reconcile_canonical_record",
                                                          side_effect=canonical))
                result = run_reconcile(pending=frozenset(), real_confidential=True, lease=True, job=True, **kwargs)
                self.assertEqual(self.ALERT.findall(result.log), lines, result.log)
                self.assertEqual(result.finished, [("execution-one", False)])
                self.assertNotIn("api.trustedrouter.com.", result.writes)
                if stop == "drain":
                    self.assertEqual(result.code, 1, result.log)
                    self.assertIn("reconcile: REFUSED", result.log)
                elif stop == "floor":
                    self.assertIn("[FAIL] only 2 healthy", str(result.code))
                else:
                    self.assertEqual(result.code, "another exit")

    def test_a_membership_phase_that_stops_the_pass_still_prints_what_had_failed(self) -> None:
        # The first record fails: its write is refused, or its marker cannot
        # be written. Then the second finds that a drain changed, which stops
        # the pass from inside the phase.
        first, second = "_gateway-vms.api.trustedrouter.com.", "_gateway-vms.api.quillrouter.com."
        failures = {
            "its write": {"membership_change_errors": [
                urllib.error.HTTPError("https://dns.example", 403, "Forbidden", None, None)]},  # type: ignore[arg-type]
            "its marker": {"failing": {("create", first): "403 Forbidden"}},
            # Positive control: nothing had failed, so there is nothing to say.
            "nothing": {},
        }
        for (failure, kwargs), job in itertools.product(failures.items(), (True, False)):
            with self.subTest(failure=failure, job=job), mock.patch.object(reconciler.time, "sleep"):
                result = run_reconcile(pending=frozenset(), lease=True, job=job,
                                       drain_during_dns_read=(second, {"us-east4": "rollout:12345678901"}, 1),
                                       **kwargs)
                self.assertEqual(result.code, 1, result.log)
                self.assertEqual(result.finished, [("execution-one", False)])
                self.assertIn("reconcile: REFUSED: persistent drains changed", result.log)
                self.assertNotIn("api.trustedrouter.com.", result.writes)
                self.assertEqual(f"reconcile: ERROR: membership {first} not reconciled" in result.log,
                                 bool(kwargs), result.log)
                self.assertEqual(self.ALERT.findall(result.log), [
                    "[FAIL] the gateway membership records were not all reconciled (the ERROR lines above "
                    "say why); the canonical names do not depend on them",
                ] if kwargs else [])

    def test_a_canonical_phase_cut_at_its_deadline_keeps_the_last_good_records(self) -> None:
        # The canonical name is written; Cloud DNS then holds the pass until
        # the canonical phase's deadline, 155 s in. The mirror and the
        # regional names keep their last-good records, and the pass fails
        # with a [FAIL] line and releases its lease. With the membership cut
        # too, its line
        # no longer says the canonical names were reconciled as usual.
        canonical_line = ("[FAIL] the canonical phase reached its deadline (the ERROR line above): the "
                          "canonical, mirror and regional names it had not reconciled keep their "
                          "last-good records")
        membership_line = ("[FAIL] the gateway membership records were not all reconciled (the ERROR lines "
                           "above say why); the canonical names do not depend on them")
        for membership_cut, lines in ((False, [canonical_line]), (True, [membership_line, canonical_line])):
            clock = [self.START]
            real_canonical, real_current = reconciler.reconcile_canonical_record, reconciler.current_dns_record

            def canonical(zone: str, record: str, *args, **kwargs) -> None:
                if record == "api.quillrouter.com.":
                    clock[0] = max(clock[0], self.START + 155.0)
                return real_canonical(zone, record, *args, **kwargs)

            def current(zone: str, record: str, record_type: str) -> dict | None:
                if membership_cut and record in MEMBERSHIP_NAMES:
                    clock[0] = max(clock[0], self.START + 45.0)
                return real_current(zone, record, record_type)

            with self.subTest(membership_cut=membership_cut), \
                    mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                    mock.patch.object(reconciler, "reconcile_canonical_record", side_effect=canonical), \
                    mock.patch.object(reconciler, "current_dns_record", side_effect=current):
                result = run_reconcile(pending=frozenset(), real_confidential=True, lease=True, job=True,
                                       initial_dns=self.last_good([CENTRAL]))
                self.assertEqual(result.code, 1, result.log)
                self.assertEqual(clock, [self.START + 155.0])
                self.assertEqual(result.finished, [("execution-one", True)])
                self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
                self.assertNotIn("api.quillrouter.com.", result.writes)
                self.assertEqual(result.dns["api.quillrouter.com."]["rrdatas"], [CENTRAL])
                self.assertFalse([name for name in result.writes if name.startswith("api-")], result.writes)
                self.assertIn("reconcile: ERROR: the canonical phase reached its deadline; the canonical, "
                              "mirror and regional names it had not reconciled keep their last-good records",
                              result.log)
                self.assertEqual(self.ALERT.findall(result.log), lines)


class PhaseDeadlineCallTests(unittest.TestCase):
    """Every probe, DNS write and delete, and the last attempt of a read,
    inside a phase gets at most what is left of its deadline, and one that
    the deadline cuts short raises DeadlineExceeded, naming the phase: it is
    never taken for an answer. A probe cut short is not an instance that
    failed it, so it never empties or deletes a derived name."""

    DIGEST = "sha256:" + "1" * 64
    START = 1000.0
    DEADLINE = 1004.0
    LAST_GOOD = ["203.0.113.9"]

    def phase(self, deadline: float | None = DEADLINE, phase: str = "the derived phase") -> contextlib.ExitStack:
        """A fake clock at START, and a phase until `deadline` (None: no phase)."""
        self.clock = [self.START]
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: self.clock[0]))
        stack.enter_context(reconciler._calls_until(deadline, phase=phase))
        return stack

    def test_a_probe_the_deadline_cuts_short_raises_and_says_nothing_of_the_instance(self) -> None:
        timeouts: list[float] = []

        def run(command, **kwargs):
            timeouts.append(kwargs["timeout"])
            self.clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        with self.phase(), mock.patch.object(reconciler.subprocess, "run", side_effect=run):
            with self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the derived phase reached its deadline$"):
                reconciler.attest("203.0.113.10", self.DIGEST)
            # Past the deadline no probe starts at all.
            with self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the derived phase reached its deadline$"):
                reconciler.attest("203.0.113.10", self.DIGEST)
        self.assertEqual(timeouts, [self.DEADLINE - self.START])

    def test_a_probe_that_times_out_on_its_own_in_a_phase_still_fails_only_that_instance(self) -> None:
        with self.phase(self.START + 100.0), mock.patch.object(
                reconciler.subprocess, "run",
                side_effect=subprocess.TimeoutExpired("uv", reconciler.ATTESTATION_TIMEOUT_SECONDS)) as run:
            self.assertFalse(reconciler.attest("203.0.113.10", self.DIGEST))
        self.assertEqual(run.call_args.kwargs["timeout"], reconciler.ATTESTATION_TIMEOUT_SECONDS)

    def cut_probes(self, deadline: float | None) -> tuple[list[list[str]], list[tuple]]:
        """Run the NYTE, confidential and Trusted steps over two instances
        whose every probe runs until `deadline` and is cut there (with no
        deadline: until its own timeout), each name holding LAST_GOOD.
        Returns the deletes issued and the names published, and what each
        step raised."""
        deletes: list[list[str]] = []
        outcomes: list[tuple] = []

        def run(command, **kwargs):
            if command[:4] == ["gcloud", "dns", "record-sets", "delete"]:
                deletes.append(list(command))
                return subprocess.CompletedProcess(command, 0, "", "")
            if command[:1] != ["uv"]:
                raise AssertionError(f"unexpected command {command}")
            if deadline is not None:
                self.clock[0] = max(self.clock[0], deadline)
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        fleet = [{"ip": "203.0.113.10"}, {"ip": "203.0.113.11"}]
        steps = {
            "NYTE": lambda: reconciler.reconcile_nyte(fleet, self.DIGEST, apply=True),
            "confidential": lambda: reconciler.reconcile_confidential(fleet, self.DIGEST, apply=True),
            "Trusted": lambda: REAL_RECONCILE_TRUSTED(fleet, [self.DIGEST], apply=True),
        }
        for step, call in steps.items():
            with self.phase(deadline), \
                    mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    mock.patch.object(reconciler, "current_dns_ips", return_value=list(self.LAST_GOOD)), \
                    mock.patch.object(reconciler, "reconcile_dns_record") as publish:
                try:
                    call()
                except reconciler.DeadlineExceeded as exc:
                    outcomes.append((step, str(exc), publish.call_count))
                else:
                    outcomes.append((step, None, publish.call_count))
        return deletes, outcomes

    def test_a_derived_name_whose_probes_the_deadline_cuts_short_keeps_its_last_good_record(self) -> None:
        # Two things keep it: the probe cut short raises rather than failing
        # its instance (attest), and every write or delete after it is
        # refused by the same deadline (_run_by_the_deadline). Each has its
        # own test; this one is the property they give together.
        deletes, outcomes = self.cut_probes(self.DEADLINE)
        self.assertEqual(deletes, [])
        self.assertEqual(outcomes, [(step, "the derived phase reached its deadline", 0)
                                    for step in ("NYTE", "confidential", "Trusted")])
        # The positive control: probes that time out on their own fail their
        # instances, and a name with none left is deleted, as it always was.
        # So the check above would see a delete.
        deletes, outcomes = self.cut_probes(None)
        self.assertEqual(outcomes, [(step, None, 0) for step in ("NYTE", "confidential", "Trusted")])
        self.assertEqual(sorted(argv[4] for argv in deletes), sorted(
            [*(f"{host}." for host in reconciler.NYTE_API_HOSTS),
             *(f"{host}." for host in reconciler.CONFIDENTIAL_HOSTS[:2]),
             *(f"{host}." for _zone, host in reconciler.TRUSTED_GCP_ZONES)]))

    def test_a_delete_in_a_phase_gets_what_is_left_of_it(self) -> None:
        timeouts: list[tuple[str, object]] = []

        def run(command, **kwargs):
            timeouts.append((command[4], kwargs.get("timeout")))
            return subprocess.CompletedProcess(command, 0, "", "")

        fleet = [{"ip": "203.0.113.10"}]
        for deadline, expected in ((self.DEADLINE, self.DEADLINE - self.START),
                                   (self.START + 100.0, reconciler.GCLOUD_TIMEOUT_SECONDS)):
            timeouts.clear()
            with self.subTest(deadline=deadline), self.phase(deadline), \
                    mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler, "attest", return_value=False), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    mock.patch.object(reconciler, "current_dns_ips", return_value=list(self.LAST_GOOD)):
                reconciler.reconcile_nyte(fleet, self.DIGEST, apply=True)
                reconciler.reconcile_confidential(fleet, self.DIGEST, apply=True)
                self.assertEqual(timeouts, [(f"{host}.", expected) for host in reconciler.NYTE_API_HOSTS]
                                 + [(f"{host}.", expected) for host in reconciler.CONFIDENTIAL_HOSTS[:2]])

    def test_a_dns_write_in_a_phase_gets_what_is_left_of_it_and_none_outside_one(self) -> None:
        seen: list[tuple[str, object]] = []

        def run(command, **kwargs):
            seen.append((command[3], kwargs.get("timeout")))
            if "timeout" in kwargs:
                self.clock[0] += kwargs["timeout"]
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])
            return subprocess.CompletedProcess(command, 0, "", "")

        record = "api-us-east4.quillrouter.com."
        with mock.patch.object(reconciler, "current_dns_record", return_value=None), \
                mock.patch.object(reconciler, "current_dns_ips", return_value=list(self.LAST_GOOD)), \
                mock.patch.object(reconciler.subprocess, "run", side_effect=run):
            with self.phase(phase="the canonical phase"):
                with self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                            "^the canonical phase reached its deadline$"):
                    reconciler.set_dns_ips("quillrouter-com", record, ["203.0.113.1"])
            self.assertEqual(seen, [("update", self.DEADLINE - self.START)])
            # Outside a phase the write has no timeout, as it never had.
            seen.clear()
            with self.phase(None):
                reconciler.set_dns_ips("quillrouter-com", record, ["203.0.113.1"])
            self.assertEqual(seen, [("update", None)])

    def test_a_cold_cname_promotion_the_deadline_cuts_short_is_not_taken_for_a_lost_race(self) -> None:
        # A promotion that failed is read again, in case a concurrent pass
        # finished it; one the deadline cut short is not.
        cname = {"name": "api-us-east4.quillrouter.com.", "type": "CNAME", "ttl": 300,
                 "rrdatas": ["api.quillrouter.com."]}
        seen: list[tuple[str, object]] = []

        def run(command, **kwargs):
            seen.append((command[4], kwargs.get("timeout")))
            self.clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        with self.phase(phase="the canonical phase"), \
                mock.patch.object(reconciler, "current_dns_record", side_effect=[cname, None]) as read, \
                mock.patch.object(reconciler.subprocess, "run", side_effect=run):
            with self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                        "^the canonical phase reached its deadline$"):
                reconciler.set_dns_ips("quillrouter-com", cname["name"], ["203.0.113.1"])
        self.assertEqual(read.call_count, 1)
        self.assertEqual(seen, [("start", self.DEADLINE - self.START)])

    def test_a_change_request_whose_socket_timeout_is_the_deadline_raises_deadline_exceeded(self) -> None:
        # With less of the phase left than the request's own timeout, the
        # worker's socket times out as the wait for it does, and may be first:
        # wrapped by urlopen before the answer's headers, bare after them.
        # Either is the deadline. With more left it is the request's own
        # timeout, and another transport failure is always itself.
        def refused():
            return urllib.error.URLError(ConnectionRefusedError("refused"))

        shapes = {
            "before the headers": lambda: urllib.error.URLError(TimeoutError("timed out")),
            "after them": lambda: TimeoutError("timed out"),
        }
        for (shape, make), (left, cut) in itertools.product(
                [*shapes.items(), ("refused", refused)], ((4.0, True), (30.0, False))):
            with self.subTest(shape=shape, left=left), self.phase(self.START + left, "the canonical phase"), \
                    mock.patch.object(reconciler, "_check_pinned_drains"), \
                    mock.patch.object(reconciler.subprocess, "run", return_value=subprocess.CompletedProcess(
                        ["gcloud"], 0, "token\n", "")), \
                    mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=make()) as urlopen, \
                    worker_joined("dns-change-request"):
                with self.assertRaises(Exception) as raised:
                    reconciler.submit_dns_change("trustedrouter-com", {"additions": [], "deletions": []})
                self.assertEqual(urlopen.call_args.kwargs["timeout"],
                                 min(left, reconciler.GCLOUD_TIMEOUT_SECONDS))
                if cut and shape != "refused":
                    self.assertIs(type(raised.exception), reconciler.DeadlineExceeded)
                    self.assertEqual(str(raised.exception), "the canonical phase reached its deadline "
                                                            "before the change request answered")
                else:
                    self.assertIs(type(raised.exception), type(make()))

    def test_a_marker_write_whose_last_attempt_the_deadline_cuts_short_raises_deadline_exceeded(self) -> None:
        # Two attempts fail, six seconds of backoff; the third gets the nine
        # seconds left of the phase, less than its own timeout, and hangs.
        for deadline, expected in ((self.START + 15.0, reconciler.DeadlineExceeded),
                                   (None, reconciler.MembershipMarkerNotWritten)):
            timeouts: list[float] = []

            def run(command, **kwargs):
                timeouts.append(kwargs["timeout"])
                if len(timeouts) < 3:
                    return subprocess.CompletedProcess(command, 1, "", "transient")
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])

            def sleep(seconds: float) -> None:
                self.clock[0] += seconds

            with self.subTest(deadline=deadline), self.phase(deadline, "the membership phase"), \
                    mock.patch.object(reconciler, "_check_pinned_drains"), \
                    mock.patch.object(reconciler, "current_dns_txt", return_value=["marker"]), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    mock.patch.object(reconciler.time, "sleep", side_effect=sleep), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(RuntimeError) as raised:
                    reconciler.set_membership_marker("trustedrouter-com", "_gateway-vms.api.trustedrouter.com.",
                                                     "marker", exists=True)
                self.assertIs(type(raised.exception), expected)
                self.assertEqual(timeouts, [10.0, 10.0, 10.0 if deadline is None else 9.0])

    def test_the_change_token_in_a_phase_gets_what_is_left_of_it(self) -> None:
        def run(command, **kwargs):
            self.clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        with self.phase(phase="the canonical phase"), \
                mock.patch.object(reconciler.subprocess, "run", side_effect=run) as fake:
            with self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                        "^the canonical phase reached its deadline$"):
                reconciler.submit_dns_change("trustedrouter-com", {"additions": [], "deletions": []})
        self.assertEqual(fake.call_args.kwargs["timeout"], self.DEADLINE - self.START)

    def test_a_read_whose_last_attempt_the_deadline_cuts_short_raises_deadline_exceeded(self) -> None:
        # Two attempts fail at once, the third runs into the deadline. That
        # is the deadline's doing, as a backoff it cut short would be, not
        # a read that failed; without a deadline it is the read's failure.
        failed = subprocess.CompletedProcess(["gcloud"], 1, "", "UNAVAILABLE")

        def run(command, **kwargs):
            if len(timeouts) < 2:
                timeouts.append(kwargs["timeout"])
                return failed
            timeouts.append(kwargs["timeout"])
            self.clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        def sleep(seconds: float) -> None:
            self.clock[0] += seconds

        for deadline, raised, message in (
                (self.START + 3.0, reconciler.DeadlineExceeded, "^the canonical phase reached its deadline$"),
                (None, RuntimeError, "failed after 3 attempts: TimeoutExpired")):
            timeouts: list[float] = []
            with self.subTest(deadline=deadline), self.phase(deadline, phase="the canonical phase"), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    mock.patch.object(reconciler.time, "sleep", side_effect=sleep), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(raised, message) as caught:
                    reconciler.gcloud_json(["dns", "record-sets", "list"])
                self.assertEqual(type(caught.exception), raised)
                self.assertEqual(len(timeouts), 3)


class ReconcileLeaseTests(unittest.TestCase):
    def test_first_execution_acquires_atomic_object(self) -> None:
        with (
            mock.patch.object(reconciler, "RECONCILE_LOCK_BUCKET", "lock-bucket"),
            mock.patch.object(
                reconciler,
                "_storage_access_token",
                return_value="token",
            ),
            mock.patch.object(
                reconciler,
                "_read_reconcile_lock",
                return_value=None,
            ),
            mock.patch.object(
                reconciler,
                "_write_reconcile_lock",
                return_value=7,
            ) as write,
            mock.patch.dict(
                reconciler.os.environ,
                {"CLOUD_RUN_EXECUTION": "execution-one"},
            ),
        ):
            lease = reconciler.acquire_reconcile_lease(now=100.0)

        self.assertEqual(
            lease,
            reconciler.ReconcileLease(
                owner="execution-one",
                generation=7,
                acquired_at=100.0,
            ),
        )
        payload = write.call_args.args[1]
        self.assertEqual(payload["owner"], "execution-one")
        self.assertEqual(payload["state"], "running")
        self.assertEqual(payload["expires_at"], 340.0)
        self.assertEqual(write.call_args.kwargs["if_generation_match"], 0)

    def test_active_owner_makes_concurrent_execution_exit_cleanly(self) -> None:
        active = {
            "owner": "execution-one",
            "state": "running",
            "expires_at": 200.0,
        }
        with (
            mock.patch.object(reconciler, "RECONCILE_LOCK_BUCKET", "lock-bucket"),
            mock.patch.object(
                reconciler,
                "_storage_access_token",
                return_value="token",
            ),
            mock.patch.object(
                reconciler,
                "_read_reconcile_lock",
                return_value=(active, 4),
            ),
            mock.patch.object(reconciler, "_delete_reconcile_lock") as delete,
            mock.patch.object(reconciler, "_write_reconcile_lock") as write,
        ):
            lease = reconciler.acquire_reconcile_lease(now=100.0)

        self.assertIsNone(lease)
        delete.assert_not_called()
        write.assert_not_called()

    def test_expired_owner_is_replaced_with_generation_preconditions(self) -> None:
        expired = {
            "owner": "dead-execution",
            "state": "running",
            "expires_at": 99.0,
        }
        with (
            mock.patch.object(reconciler, "RECONCILE_LOCK_BUCKET", "lock-bucket"),
            mock.patch.object(
                reconciler,
                "_storage_access_token",
                return_value="token",
            ),
            mock.patch.object(
                reconciler,
                "_read_reconcile_lock",
                return_value=(expired, 4),
            ),
            mock.patch.object(
                reconciler,
                "_delete_reconcile_lock",
                return_value=True,
            ) as delete,
            mock.patch.object(
                reconciler,
                "_write_reconcile_lock",
                return_value=8,
            ),
            mock.patch.dict(
                reconciler.os.environ,
                {"CLOUD_RUN_EXECUTION": "execution-two"},
            ),
        ):
            lease = reconciler.acquire_reconcile_lease(now=100.0)

        self.assertIsNotNone(lease)
        self.assertEqual(lease.owner, "execution-two")
        self.assertEqual(lease.generation, 8)
        delete.assert_called_once_with("token", 4)

    def test_successful_completion_preserves_minimum_start_interval(self) -> None:
        lease = reconciler.ReconcileLease(
            owner="execution-one",
            generation=7,
            acquired_at=100.0,
        )
        with (
            mock.patch.object(reconciler, "RECONCILE_LOCK_BUCKET", "lock-bucket"),
            mock.patch.object(
                reconciler,
                "_storage_access_token",
                return_value="token",
            ),
            mock.patch.object(reconciler.time, "time", return_value=120.0),
            mock.patch.object(
                reconciler,
                "_write_reconcile_lock",
                return_value=8,
            ) as write,
        ):
            reconciler.finish_reconcile_lease(lease, succeeded=True)

        payload = write.call_args.args[1]
        self.assertEqual(payload["state"], "cooldown")
        self.assertEqual(payload["expires_at"], 190.0)
        self.assertEqual(write.call_args.kwargs["if_generation_match"], 7)

    def test_lost_ownership_cannot_release_another_execution(self) -> None:
        lease = reconciler.ReconcileLease(
            owner="execution-one",
            generation=7,
            acquired_at=100.0,
        )
        with (
            mock.patch.object(reconciler, "RECONCILE_LOCK_BUCKET", "lock-bucket"),
            mock.patch.object(
                reconciler,
                "_storage_access_token",
                return_value="token",
            ),
            mock.patch.object(reconciler.time, "time", return_value=120.0),
            mock.patch.object(
                reconciler,
                "_write_reconcile_lock",
                return_value=None,
            ),
            self.assertRaisesRegex(RuntimeError, "ownership changed"),
        ):
            reconciler.finish_reconcile_lease(lease, succeeded=True)


class LeaseReleaseTests(unittest.TestCase):
    """The scheduled job's release of its lease, run for real from main():
    finish_reconcile_lease, its token and its write, with only the sockets
    faked. Their timeouts bound each socket operation, so an answer that
    trickles in would hold the release past the job's timeout; the deadline
    over both (cleanup_deadline) ends it. The [FAIL] lines come first."""

    START = 1000.0
    ALERT = re.compile(r"^\[FAIL\] .*$", re.MULTILINE)

    def pass_released(self, *, at: float, slow: str | None = None, late: bool = False, refused: bool = False,
                      job: bool = True):
        """A pass whose derived names are cut, and whose lease release begins
        `at` seconds in. The answer to the `slow` request ("token" or "write")
        trickles in, a byte every tenth of a second, for over twenty seconds;
        once the pass is over it breaks off, or, if `late`, arrives whole, and
        the worker left behind is waited for. `refused` stops the pass on a
        changed drain, so that the lease is released as failed. Returns the
        pass, the requests made as (which, the thread's name), and how long
        the whole pass took."""
        clock = [self.START]
        stop = threading.Event()
        requests: list[tuple[str, str]] = []
        real_confidential, real_regional = reconciler.reconcile_confidential, reconciler.reconcile_regional

        def confidential(*args, **kwargs):
            clock[0] = self.START + 141.0
            return real_confidential(*args, **kwargs)

        def regional(*args, **kwargs):
            real_regional(*args, **kwargs)
            clock[0] = self.START + at
            if refused:
                raise reconciler.DrainsChangedError("the drains changed")

        def trickle() -> None:
            if stop.wait(0.1) and not late:
                raise ConnectionResetError("the test is over")

        def urlopen(request, timeout):
            which = "token" if request.full_url == reconciler._METADATA_TOKEN_URL else "write"
            requests.append((which, threading.current_thread().name))
            body = json.dumps({"access_token": "synthetic"} if which == "token" else
                              {"generation": "8", "name": "lock"}).encode() + b" " * 200
            header = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"
            return MembershipRecordTests.answer(
                [header, *(body[i:i + 1] for i in range(len(body)))],
                trickle if which == slow else (lambda: None))

        # The mocks outlive the worker.
        with mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(reconciler, "reconcile_confidential", side_effect=confidential), \
                mock.patch.object(reconciler, "reconcile_regional", side_effect=regional), \
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=urlopen), \
                worker_joined("lease-release"):
            started = time.monotonic()
            try:
                result = run_reconcile(pending=frozenset(), real_confidential=True, lease=True,
                                       real_release=True, job=job)
                took = time.monotonic() - started
            finally:
                # Past every deadline, as it is when the job would be over.
                clock[0] = self.START + reconciler.RECONCILE_JOB_SECONDS
                stop.set()
        return result, requests, took

    def test_the_release_ends_fifteen_seconds_before_the_jobs_timeout(self) -> None:
        for now, deadline in ((1100.0, 1165.0), (1163.0, 1165.0), (1164.0, 1166.0), (1170.0, 1172.0)):
            with self.subTest(now=now), mock.patch.object(reconciler.balancer, "_monotonic", return_value=now):
                # Too late for that, it still gets two seconds.
                self.assertEqual(reconciler.cleanup_deadline(self.START), deadline)

    def test_a_release_that_trickles_in_is_cut_at_its_deadline_after_the_fail_lines(self) -> None:
        # 0.4 s of real time is left when the release begins.
        for slow, asked in (("token", ["token"]), ("write", ["token", "write"])):
            with self.subTest(slow=slow), mock.patch.object(reconciler, "CLEANUP_MINIMUM_SECONDS", 0.1):
                result, requests, took = self.pass_released(at=164.6, slow=slow)
                self.assertIsInstance(result.code, reconciler.DeadlineExceeded, result.log)
                self.assertEqual(str(result.code), "the lease's release reached its deadline")
                self.assertEqual([which for which, _thread in requests], asked)
                self.assertLess(took, 10.0)
                # What had failed was said before the release was tried.
                self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)
                self.assertIn("[FAIL] the derived names", result.log)
                self.assertNotIn("single-flight released", result.log)

    def test_a_release_abandoned_while_it_fetched_its_token_writes_nothing(self) -> None:
        # The token arrives once nobody waits for the release any more.
        with mock.patch.object(reconciler, "CLEANUP_MINIMUM_SECONDS", 0.1):
            result, requests, _took = self.pass_released(at=164.6, slow="token", late=True)
        self.assertIsInstance(result.code, reconciler.DeadlineExceeded, result.log)
        self.assertEqual(requests, [("token", "lease-release")])

    def test_a_prompt_release_is_made_and_follows_the_fail_lines(self) -> None:
        # Positive control, and a release that begins past its deadline (170 s
        # in) is still tried: a lease left held makes the next runs skip.
        for at in (150.0, 170.0):
            with self.subTest(at=at):
                result, requests, _took = self.pass_released(at=at)
                self.assertEqual(result.code, 1, result.log)
                self.assertEqual(requests, [("token", "lease-release"), ("write", "lease-release")])
                self.assertLess(result.log.index("[FAIL] the derived names"),
                                result.log.index("reconcile: single-flight released into cooldown"))

    def test_the_release_of_a_failed_pass_is_cut_at_the_same_deadline(self) -> None:
        with mock.patch.object(reconciler, "CLEANUP_MINIMUM_SECONDS", 0.1):
            result, _requests, took = self.pass_released(at=164.6, slow="write", refused=True)
        self.assertEqual(result.code, 1, result.log)
        self.assertLess(took, 10.0)
        self.assertIn("reconcile: failed to close failed lease: the lease's release reached its deadline",
                      result.log)
        self.assertLess(result.log.index("[FAIL] the derived names"), result.log.index("failed to close"))

    def test_outside_the_job_the_release_is_what_it_always_was(self) -> None:
        # A run with a lease and no job timeout: on the run's own thread. (Its
        # slow derived names leave the membership after them no time.)
        result, requests, _took = self.pass_released(at=164.6, job=False)
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertEqual(requests, [("token", "MainThread"), ("write", "MainThread")])
        self.assertIn("reconcile: single-flight released into cooldown", result.log)


class AttestationProbeTests(unittest.TestCase):
    def test_dns_membership_uses_one_fresh_nonce_sample(self) -> None:
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(
            reconciler.subprocess,
            "run",
            return_value=completed,
        ) as run:
            self.assertTrue(
                reconciler.attest("203.0.113.10", "sha256:" + "1" * 64)
            )

        command = run.call_args.args[0]
        samples_index = command.index("--samples")
        self.assertEqual(
            command[samples_index + 1],
            str(reconciler.ATTESTATION_SAMPLES),
        )
        self.assertEqual(reconciler.ATTESTATION_SAMPLES, 1)
        self.assertEqual(
            run.call_args.kwargs["timeout"],
            reconciler.ATTESTATION_TIMEOUT_SECONDS,
        )

    def test_attestation_timeout_fails_closed_for_only_that_instance(self) -> None:
        with mock.patch.object(
            reconciler.subprocess,
            "run",
            side_effect=reconciler.subprocess.TimeoutExpired("uv", 30),
        ):
            self.assertFalse(
                reconciler.attest("203.0.113.10", "sha256:" + "1" * 64)
            )


class PersistentDrainTests(unittest.TestCase):
    def setUp(self) -> None:
        # With the setting `off` a drain flag first asks whether a canonical
        # record still holds the balancer's address (balancer_engaged); in
        # these tests none does, so the drain is the record alone, as it
        # always was. tools/test_reconcile_balancer.py tests the rest.
        patch = mock.patch.object(reconciler, "records_holding_the_balancer", return_value=[])
        patch.start()
        self.addCleanup(patch.stop)

    def test_drain_payload_round_trips_deterministically(self) -> None:
        encoded = reconciler.encode_drain_rrdatas(
            {
                "us-east4": "operator",
                "europe-west4": "rollout:33807667585",
                "us-central1": "rollout:33807667585",
            }
        )

        self.assertEqual(
            encoded,
            [
                '"v2;europe-west4=rollout:33807667585;'
                'us-central1=rollout:33807667585;us-east4=operator"'
            ],
        )
        self.assertEqual(
            reconciler.parse_drain_rrdatas(encoded),
            {
                "us-east4": "operator",
                "europe-west4": "rollout:33807667585",
                "us-central1": "rollout:33807667585",
            },
        )

    def test_recorded_legacy_payload_is_read_as_operator_drains(self) -> None:
        fixture = (
            Path(__file__).with_name("testdata") / "drain-rrdatas-v1.txt"
        ).read_text(encoding="utf-8").strip()

        self.assertEqual(
            reconciler.parse_drain_rrdatas([fixture]),
            {"southamerica-east1": "operator", "us-east4": "operator"},
        )

    def test_recorded_mixed_operator_and_rollout_payload(self) -> None:
        fixture = (
            Path(__file__).with_name("testdata") / "drain-rrdatas-v2.txt"
        ).read_text(encoding="utf-8").strip()

        drains = reconciler.parse_drain_rrdatas([fixture])

        self.assertEqual(drains["europe-west4"], "operator")
        self.assertEqual(drains["us-central1"], "rollout:33807667585")
        self.assertEqual(drains["southamerica-east1"], "rollout:33800000001")
        self.assertEqual(drains["us-east4"], "operator")

    def test_empty_versioned_payload_means_no_drains(self) -> None:
        self.assertEqual(reconciler.parse_drain_rrdatas(['"v1"']), {})
        self.assertEqual(reconciler.parse_drain_rrdatas(['"v2"']), {})

    def test_malformed_drain_payload_fails_closed(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "unsupported payload"):
            reconciler.parse_drain_rrdatas(['"us-central1"'])
        with self.assertRaisesRegex(RuntimeError, "invalid region"):
            reconciler.parse_drain_rrdatas(['"v1;US_CENTRAL1"'])
        with self.assertRaisesRegex(RuntimeError, "invalid drain origin"):
            reconciler.parse_drain_rrdatas(['"v2;us-central1=human"'])
        with self.assertRaisesRegex(RuntimeError, "invalid drain entry"):
            reconciler.parse_drain_rrdatas(
                ['"v2;us-central1=operator;us-central1=rollout:33807667585"']
            )
        with self.assertRaisesRegex(RuntimeError, "exactly one TXT"):
            reconciler.parse_drain_rrdatas(['"v1;us-central1"', '"v1;us-east4"'])

    def test_set_drain_preserves_other_regions(self) -> None:
        with (
            mock.patch.object(
                reconciler,
                "persistent_drains",
                return_value={"europe-west4": "operator"},
            ),
            mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt,
        ):
            regions = reconciler.update_persistent_drain(
                "us-central1",
                enabled=True,
            )

        self.assertEqual(
            regions,
            {"europe-west4": "operator", "us-central1": "operator"},
        )
        set_dns_txt.assert_called_once_with(
            reconciler.DNS_ZONE,
            reconciler.DRAIN_RECORD,
            ['"v2;europe-west4=operator;us-central1=operator"'],
        )

    def test_rollout_set_does_not_overwrite_operator_origin(self) -> None:
        with (
            mock.patch.object(
                reconciler,
                "persistent_drains",
                return_value={"us-central1": "operator"},
            ),
            mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt,
        ):
            drains = reconciler.update_persistent_drain(
                "us-central1",
                enabled=True,
                origin="rollout:33807667585",
            )

        self.assertEqual(drains, {"us-central1": "operator"})
        set_dns_txt.assert_called_once_with(
            reconciler.DNS_ZONE,
            reconciler.DRAIN_RECORD,
            ['"v2;us-central1=operator"'],
        )

    def test_clear_drain_keeps_marker_with_empty_version(self) -> None:
        with (
            mock.patch.object(
                reconciler,
                "persistent_drains",
                return_value={"us-central1": "rollout:33807667585"},
            ),
            mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt,
        ):
            regions = reconciler.update_persistent_drain(
                "us-central1",
                enabled=False,
            )

        self.assertEqual(regions, {})
        set_dns_txt.assert_called_once_with(
            reconciler.DNS_ZONE,
            reconciler.DRAIN_RECORD,
            ['"v2"'],
        )

    def test_list_prints_origins_and_regions_only_preserves_legacy_output(
        self,
    ) -> None:
        drains = {
            "us-central1": "rollout:33807667585",
            "europe-west4": "operator",
        }
        with (
            mock.patch.object(reconciler, "persistent_drains", return_value=drains),
            mock.patch.object(
                sys,
                "argv",
                [str(SCRIPT), "--list-drain-regions"],
            ),
            contextlib.redirect_stdout(io.StringIO()) as output,
            balancer_address_unread(),
        ):
            self.assertEqual(reconciler._main_unlocked(), 0)
        self.assertEqual(
            output.getvalue(),
            "europe-west4\toperator\nus-central1\trollout:33807667585\n",
        )

        with (
            mock.patch.object(reconciler, "persistent_drains", return_value=drains),
            mock.patch.object(
                sys,
                "argv",
                [str(SCRIPT), "--list-drain-regions", "--regions-only"],
            ),
            contextlib.redirect_stdout(io.StringIO()) as output,
            balancer_address_unread(),
        ):
            self.assertEqual(reconciler._main_unlocked(), 0)
        self.assertEqual(output.getvalue(), "europe-west4\nus-central1\n")

    def test_rollout_cli_records_the_github_run_id(self) -> None:
        with (
            mock.patch.object(
                reconciler,
                "update_persistent_drain",
                return_value={"us-central1": "rollout:33807667585"},
            ) as update,
            mock.patch.object(
                sys,
                "argv",
                [
                    str(SCRIPT),
                    "--set-drain-region",
                    "us-central1",
                    "--drain-origin",
                    "rollout",
                    "--github-run-id",
                    "33807667585",
                ],
            ),
            balancer_address_unread(),
        ):
            self.assertEqual(reconciler._main_unlocked(), 0)

        update.assert_called_once_with(
            "us-central1",
            enabled=True,
            origin="rollout:33807667585",
        )


class TrustDigestTests(unittest.TestCase):
    def test_reads_single_digest(self) -> None:
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"sha256:" + b"1" * 64
        with mock.patch.object(reconciler.urllib.request, "urlopen", return_value=response):
            self.assertEqual(reconciler.trust_digests(), ["sha256:" + "1" * 64])

    def test_reads_deduplicated_rollout_digest_set(self) -> None:
        old = "sha256:" + "1" * 64
        new = "sha256:" + "2" * 64
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = f"{old},{new},{old}\n".encode()
        with mock.patch.object(reconciler.urllib.request, "urlopen", return_value=response):
            self.assertEqual(reconciler.trust_digests(), [old, new])

    def test_rejects_malformed_rollout_digest_set(self) -> None:
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"sha256:not-a-digest"
        with (
            mock.patch.object(reconciler.urllib.request, "urlopen", return_value=response),
            self.assertRaisesRegex(SystemExit, "trust digest set looks wrong"),
        ):
            reconciler.trust_digests()


class ReleaseDigestFallbackTests(unittest.TestCase):
    def test_recent_release_lookup_retries_transient_failure(self) -> None:
        digest = "sha256:" + "a" * 64
        failed = subprocess.CompletedProcess([], 1, stdout="", stderr="unavailable")
        succeeded = subprocess.CompletedProcess([], 0, stdout=digest + "\n", stderr="")
        with (
            mock.patch.object(
                reconciler.subprocess,
                "run",
                side_effect=[failed, succeeded],
            ) as run,
            mock.patch.object(reconciler.time, "sleep") as sleep,
        ):
            self.assertEqual(reconciler.recent_release_digests(), [digest])

        self.assertEqual(run.call_count, 2)
        command = run.call_args_list[0].args[0]
        self.assertEqual(command[1:5], ["artifacts", "docker", "images", "list"])
        self.assertIn("--include-tags", command)
        sleep.assert_called_once_with(0.5)

    def test_stable_fleet_never_reads_artifact_registry(self) -> None:
        fleet = [
            {"name": "one", "zone": "us-central1-a", "region": "us-central1", "ip": "1"},
            {"name": "two", "zone": "us-east4-a", "region": "us-east4", "ip": "2"},
        ]
        trusted = ["sha256:" + "1" * 64]
        with (
            mock.patch.object(reconciler, "attest", return_value=True) as attest,
            mock.patch.object(reconciler, "recent_release_digests") as recent,
        ):
            results, allowed = reconciler.attest_fleet_with_release_fallback(fleet, trusted)

        self.assertTrue(all(ok for _instance, ok in results))
        self.assertEqual(allowed, trusted)
        self.assertEqual(attest.call_count, 2)
        recent.assert_not_called()

    def test_only_failed_instances_retry_with_recent_release_digest(self) -> None:
        fleet = [
            {"name": "old", "zone": "us-central1-a", "region": "us-central1", "ip": "1"},
            {"name": "new", "zone": "us-east4-a", "region": "us-east4", "ip": "2"},
        ]
        trusted = "sha256:" + "1" * 64
        recent = "sha256:" + "2" * 64

        def verify(ip: str, digests: str, _api_host: str = reconciler.API_HOST) -> bool:
            if ip == "1":
                return True
            return recent in digests

        with (
            mock.patch.object(reconciler, "attest", side_effect=verify) as attest,
            mock.patch.object(
                reconciler,
                "recent_release_digests",
                return_value=[recent],
            ) as lookup,
        ):
            results, allowed = reconciler.attest_fleet_with_release_fallback(fleet, [trusted])

        self.assertTrue(all(ok for _instance, ok in results))
        self.assertEqual(allowed, [trusted, recent])
        self.assertEqual(attest.call_count, 3)
        self.assertEqual(attest.call_args_list[-1].args[:2], ("2", f"{trusted},{recent}"))
        lookup.assert_called_once_with()


class CanonicalMirrorTests(unittest.TestCase):
    def test_defaults_are_symmetric_for_both_public_api_names(self) -> None:
        self.assertEqual(
            reconciler.default_canonical_mirrors("api.trustedrouter.com"),
            "quillrouter-com:api.quillrouter.com.",
        )
        self.assertEqual(
            reconciler.default_canonical_mirrors("api.quillrouter.com"),
            "trustedrouter-com:api.trustedrouter.com.",
        )
        self.assertEqual(
            reconciler.default_canonical_mirrors("api-us-east4.quillrouter.com"),
            "",
        )

    def test_parses_canonical_mirrors(self) -> None:
        self.assertEqual(
            reconciler.parse_canonical_mirrors(
                "quillrouter-com:api.quillrouter.com,backup-zone:api.backup.test."
            ),
            [
                ("quillrouter-com", "api.quillrouter.com."),
                ("backup-zone", "api.backup.test."),
            ],
        )

    def test_rejects_malformed_canonical_mirror(self) -> None:
        with self.assertRaisesRegex(ValueError, "zone:record"):
            reconciler.parse_canonical_mirrors("api.quillrouter.com")

    def test_apply_reconciles_mirror_to_exact_canonical_set(self) -> None:
        healthy = ["203.0.113.10", "203.0.113.11"]
        with (
            mock.patch.object(
                reconciler,
                "current_dns_ips",
                return_value=["198.51.100.7"],
            ),
            mock.patch.object(reconciler, "set_dns_ips") as set_dns_ips,
        ):
            reconciler.reconcile_dns_record(
                "quillrouter-com",
                "api.quillrouter.com.",
                healthy,
                apply=True,
                label="compatibility mirror",
            )

        set_dns_ips.assert_called_once_with(
            "quillrouter-com",
            "api.quillrouter.com.",
            healthy,
        )

    def test_dry_run_never_mutates_mirror(self) -> None:
        with (
            mock.patch.object(
                reconciler,
                "current_dns_ips",
                return_value=["198.51.100.7"],
            ),
            mock.patch.object(reconciler, "set_dns_ips") as set_dns_ips,
        ):
            reconciler.reconcile_dns_record(
                "quillrouter-com",
                "api.quillrouter.com.",
                ["203.0.113.10"],
                apply=False,
                label="compatibility mirror",
            )

        set_dns_ips.assert_not_called()


class RegionalDnsPromotionTests(unittest.TestCase):
    def test_cname_to_a_uses_one_cloud_dns_transaction(self) -> None:
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        cname = {
            "name": "api-us-east4.quillrouter.com.",
            "type": "CNAME",
            "ttl": 300,
            "rrdatas": ["api.quillrouter.com."],
        }

        with mock.patch.object(
            reconciler.subprocess,
            "run",
            return_value=completed,
        ) as run:
            reconciler.replace_cname_with_ips(
                "quillrouter-com",
                "api-us-east4.quillrouter.com.",
                cname,
                ["203.0.113.10", "203.0.113.11"],
            )

        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(
            [command[4] for command in commands],
            ["start", "remove", "add", "execute"],
        )
        self.assertIn("CNAME", commands[1])
        self.assertIn("api.quillrouter.com.", commands[1])
        self.assertIn("A", commands[2])
        self.assertIn("203.0.113.10", commands[2])
        self.assertIn("203.0.113.11", commands[2])
        transaction_files = {
            command[command.index("--transaction-file") + 1]
            for command in commands
        }
        self.assertEqual(len(transaction_files), 1)

    def test_set_dns_ips_promotes_existing_cname_without_separate_delete(self) -> None:
        cname = {
            "type": "CNAME",
            "ttl": 300,
            "rrdatas": ["api.quillrouter.com."],
        }
        with (
            mock.patch.object(
                reconciler,
                "current_dns_record",
                return_value=cname,
            ),
            mock.patch.object(reconciler, "replace_cname_with_ips") as replace,
            mock.patch.object(reconciler, "current_dns_ips") as current_ips,
        ):
            reconciler.set_dns_ips(
                "quillrouter-com",
                "api-us-east4.quillrouter.com.",
                ["203.0.113.10"],
            )

        replace.assert_called_once()
        current_ips.assert_not_called()

    def test_rollout_drain_holds_cold_cname_before_direct_canary(self) -> None:
        cname = {
            "type": "CNAME",
            "ttl": 300,
            "rrdatas": ["api.quillrouter.com."],
        }
        with (
            mock.patch.object(
                reconciler,
                "current_dns_record",
                return_value=cname,
            ),
            mock.patch.object(reconciler, "current_dns_ips") as current_ips,
            mock.patch.object(reconciler, "set_dns_ips") as set_ips,
        ):
            reconciler.reconcile_regional(
                {"us-east4": ["203.0.113.10"]},
                True,
                drained_regions={"us-east4"},
            )

        current_ips.assert_not_called()
        set_ips.assert_not_called()

    def test_direct_canary_override_allows_drained_cname_promotion(self) -> None:
        cname = {
            "type": "CNAME",
            "ttl": 300,
            "rrdatas": ["api.quillrouter.com."],
        }
        with (
            mock.patch.object(
                reconciler,
                "ALLOW_DRAINED_REGIONAL_PROMOTION_REGIONS",
                {"us-east4"},
            ),
            mock.patch.object(
                reconciler,
                "current_dns_record",
                return_value=cname,
            ),
            mock.patch.object(reconciler, "current_dns_ips", return_value=[]),
            mock.patch.object(reconciler, "set_dns_ips") as set_ips,
        ):
            reconciler.reconcile_regional(
                {"us-east4": ["203.0.113.10"]},
                True,
                drained_regions={"us-east4"},
            )

        set_ips.assert_called_once_with(
            reconciler.REGIONAL_ZONE,
            "api-us-east4.quillrouter.com.",
            ["203.0.113.10"],
        )

    def test_retired_region_is_never_reconciled(self) -> None:
        with (
            mock.patch.object(reconciler, "current_dns_record") as current_record,
            mock.patch.object(reconciler, "current_dns_ips") as current_ips,
            mock.patch.object(reconciler, "set_dns_ips") as set_ips,
        ):
            reconciler.reconcile_regional(
                {"southamerica-east1": ["35.247.235.153", "34.95.210.115"]},
                True,
            )

        current_record.assert_not_called()
        current_ips.assert_not_called()
        set_ips.assert_not_called()


class GeoCanonicalTests(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(reconciler, "GEO_HEALTH_CHECK", HEALTH_URL)
        patch.start()
        self.addCleanup(patch.stop)

    CANONICAL = "api.trustedrouter.com."
    MIRROR = "api.quillrouter.com."

    @staticmethod
    def flat(name, ips=None):
        return {"name": name, "type": "A", "ttl": 60,
                "rrdatas": [CENTRAL, EAST] if ips is None else ips}

    @staticmethod
    def geo_record(name, items=None):
        return {"name": name, "type": "A", "ttl": 60, "routingPolicy": {"healthCheck": HEALTH_URL, "geo": {
            "enableFencing": False,
            "items": items if items is not None else [
                {"location": "us-central1", "healthCheckedTargets": {"externalEndpoints": [CENTRAL]}},
                {"location": "us-east4", "healthCheckedTargets": {"externalEndpoints": [EAST]}},
            ],
        }}}

    def test_geo_shape_and_both_mirrors(self):
        result = run_reconcile(pending=PENDING, geo=True)
        self.assertEqual(result.code, 0)
        self.assertEqual(result.changes, [
            ("trustedrouter-com", {"additions": [self.geo_record(self.CANONICAL)], "deletions": []}),
            ("quillrouter-com", {"additions": [self.geo_record(self.MIRROR)], "deletions": []}),
        ])
        # The same region gets one item, with sorted/deduplicated healthy IPs.
        record = reconciler.canonical_geo_record(self.CANONICAL, [
            {"region": "us-central1", "ip": EAST},
            {"region": "us-central1", "ip": CENTRAL},
            {"region": "us-central1", "ip": CENTRAL},
        ])
        self.assertEqual(record["routingPolicy"]["geo"]["items"], [
            {"location": "us-central1", "healthCheckedTargets": {"externalEndpoints": [CENTRAL, EAST]}},
        ])

    def test_dead_region_is_omitted_and_regional_records_stay_flat(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        result = run_reconcile(pending=frozenset(), serving=SERVING | PENDING,
                               geo=True, unhealthy=(EAST,), initial_dns=old)
        expected = self.geo_record(self.CANONICAL, [
            {"location": "us-central1", "healthCheckedTargets": {"externalEndpoints": [CENTRAL]}},
            {"location": "us-west1", "healthCheckedTargets": {"externalEndpoints": [WEST]}},
        ])
        self.assertEqual(result.dns[self.CANONICAL], expected)
        self.assertEqual(result.changes[0][1]["deletions"], [old[self.CANONICAL]])
        self.assertEqual(result.writes[WEST_RECORD], [WEST])
        self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
        self.assertNotIn("api-us-east4.quillrouter.com.", result.writes)
        self.assertTrue(all(command[3] == "create" and "--rrdatas" in command
                            for command in result.commands))
        self.assertEqual({change["additions"][0]["name"] for _, change in result.changes},
                         {self.CANONICAL, self.MIRROR})

    def test_empty_policy_refused_even_with_zero_minimum(self):
        old = self.geo_record(self.CANONICAL)
        result = run_reconcile(pending=PENDING, geo=True, minimum=0,
                               unhealthy=(CENTRAL, EAST, WEST), initial_dns={self.CANONICAL: old})
        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertEqual(result.changes, [])
        self.assertEqual(result.dns[self.CANONICAL], old)
        with self.assertRaisesRegex(ValueError, "empty GEO"):
            reconciler.canonical_geo_record(self.CANONICAL, [])
        with self.assertRaisesRegex(ValueError, "empty canonical"):
            reconciler.replace_dns_record("zone", self.geo_record(self.CANONICAL, []))

    def test_one_survivor_removes_dead_region_below_minimum(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        for failed, location, survivor in ((EAST, "us-central1", CENTRAL),
                                           (CENTRAL, "us-east4", EAST)):
            with self.subTest(failed=failed):
                result = run_reconcile(pending=PENDING, geo=True, unhealthy=(failed,), initial_dns=old)
                self.assertEqual(result.code, 0)
                self.assertEqual(len(result.changes), 2)
                for name in old:
                    self.assertEqual(result.dns[name], self.geo_record(name, [
                        {"location": location, "healthCheckedTargets": {"externalEndpoints": [survivor]}}]))
                again = run_reconcile(pending=PENDING, geo=True, unhealthy=(failed,), initial_dns=result.dns)
                self.assertEqual(again.code, 0)
                self.assertEqual(again.changes, [])

    def test_off_reads_each_unchanged_canonical_once_and_needs_no_check(self):
        old = {name: self.flat(name) for name in (self.CANONICAL, self.MIRROR)}
        result = run_reconcile(pending=PENDING, initial_dns=old, health_url="", health_check=None)
        self.assertEqual(result.code, 0)
        self.assertEqual(result.changes, [])
        for name in old:
            self.assertEqual(result.a_reads[name], 1)
        # Below the floor `off` checks each record against the balancer's
        # address (canonical_below_the_floor); these hold only instances.
        with mock.patch.object(reconciler.balancer, "address", return_value=BALANCER_ELSEWHERE):
            result = run_reconcile(pending=PENDING, unhealthy=(EAST,), initial_dns=old)
        self.assertIn("MIN_HEALTHY=2", str(result.code))
        self.assertEqual(result.changes, [])

    def test_health_check_validation_refuses_missing_or_misconfigured_before_geo_write(self):
        bad = [None, {}, dict(HEALTH_CHECK, type="HTTPS"), dict(HEALTH_CHECK, region="us-east1"),
               dict(HEALTH_CHECK, selfLink=HEALTH_URL.replace("global", "regions/us-east1")),
               dict(HEALTH_CHECK, sourceRegions=["us-east1"]),
               dict(HEALTH_CHECK, sourceRegions=["us-east1"] * 3),
               dict(HEALTH_CHECK, checkIntervalSec=5), dict(HEALTH_CHECK, timeoutSec=60),
               dict(HEALTH_CHECK, healthyThreshold=10), dict(HEALTH_CHECK, unhealthyThreshold=10),
               dict(HEALTH_CHECK, kind="compute#httpHealthCheck"),
               dict(HEALTH_CHECK, httpHealthCheck={"port": 443})]
        bad += [dict(HEALTH_CHECK, tcpHealthCheck=dict(port=443, **extra)) for extra in (
            {"portName": "https"}, {"portSpecification": "USE_SERVING_PORT"},
            {"proxyHeader": "PROXY_V1"}, {"request": "hello"}, {"response": "hello"})]
        bad.append(dict(HEALTH_CHECK, tcpHealthCheck={"port": 80}))
        for check in bad:
            with self.subTest(check=check):
                result = run_reconcile(pending=PENDING, geo=True, health_check=check)
                self.assertEqual(result.code, 1)
                self.assertEqual(result.changes, [])
                self.assertNotIn(self.CANONICAL, result.writes)
                self.assertNotIn(self.MIRROR, result.writes)
                self.assertIn("ERROR: GEO health check invalid:", result.log)
        for url in ("", "https://example.com/check", HEALTH_URL.replace("global", "regions/us-east1"),
                    HEALTH_URL.replace(reconciler.PROJECT, "different-project")):
            with self.subTest(url=url), mock.patch.object(reconciler, "gcloud_json") as read:
                with self.assertRaises(ValueError):
                    dns_geo_health.verify_health_check(url, reconciler.PROJECT, read)
                read.assert_not_called()
        with mock.patch.object(reconciler, "verify_health_check", side_effect=RuntimeError("read denied")):
            result = run_reconcile(pending=PENDING, geo=True)
            self.assertEqual(result.code, 1)
            self.assertEqual(result.changes, [])
            self.assertIn("read denied", result.log)

    def test_invalid_attached_check_removes_dead_east_and_keeps_reconciling_flat(self):
        initial = run_reconcile(pending=PENDING, geo=True)
        self.assertEqual(initial.code, 0)
        for name in (self.CANONICAL, self.MIRROR):
            self.assertEqual(initial.dns[name], self.geo_record(name))
        bad = dict(HEALTH_CHECK, tcpHealthCheck={"port": 80})
        previous = initial.dns
        # Default MIN_HEALTHY=2: invalidate the attached check, then lose east
        # before the next pass. Only central attests. Later lose
        # central instead: degraded flat records must keep following attestation.
        for unhealthy, ips in (((EAST, WEST), [CENTRAL]),
                               ((CENTRAL, WEST), [EAST])):
            result = run_reconcile(pending=PENDING, geo=True,
                                   health_check=bad, unhealthy=unhealthy, initial_dns=previous)
            self.assertEqual(result.code, 1)
            self.assertIn("ERROR: GEO health check invalid:", result.log)
            self.assertIn("TCP connect-only on fixed port 443", result.log)
            self.assertEqual(result.changes, [
                (zone, {"deletions": [previous[name]], "additions": [self.flat(name, ips)]})
                for zone, name in (("trustedrouter-com", self.CANONICAL),
                                   ("quillrouter-com", self.MIRROR))])
            for name in (self.CANONICAL, self.MIRROR):
                self.assertEqual(result.dns[name], self.flat(name, ips))
                self.assertFalse(any(name in command for command in result.commands))
            previous = result.dns
        again = run_reconcile(pending=PENDING, geo=True, health_check=bad,
                              unhealthy=(CENTRAL, WEST), initial_dns=previous)
        self.assertEqual(again.code, 1)
        self.assertEqual(again.changes, [])
        self.assertIn("ERROR: GEO health check invalid:", again.log)

    def assert_degraded_east_filtered(self, **filters):
        initial = run_reconcile(pending=PENDING, geo=True)
        self.assertEqual(initial.code, 0)
        for name in (self.CANONICAL, self.MIRROR):
            self.assertEqual(initial.dns[name], self.geo_record(name))
        options = dict(pending=PENDING, geo=True,
                       health_check=dict(HEALTH_CHECK, tcpHealthCheck={"port": 80}))
        options.update(filters)
        # East still attests: only the named filter can remove it. The default
        # floor must not freeze the old GEO or later degraded flat membership.
        result = run_reconcile(**options, initial_dns=initial.dns)
        self.assertEqual(result.code, 1)
        self.assertIn("ERROR: GEO health check invalid:", result.log)
        self.assertEqual(result.changes, [
            (zone, {"deletions": [initial.dns[name]],
                    "additions": [self.flat(name, [CENTRAL])]})
            for zone, name in (("trustedrouter-com", self.CANONICAL),
                               ("quillrouter-com", self.MIRROR))])
        for name in (self.CANONICAL, self.MIRROR):
            self.assertEqual(result.dns[name], self.flat(name, [CENTRAL]))
        again = run_reconcile(**options, initial_dns=result.dns)
        self.assertEqual(again.code, 1)
        self.assertEqual(again.changes, [])
        self.assertEqual(again.dns, result.dns)

    def test_invalid_attached_check_removes_drained_east_below_minimum(self):
        self.assert_degraded_east_filtered(drains={"us-east4": "operator"})

    def test_invalid_attached_check_removes_excluded_east_below_minimum(self):
        self.assert_degraded_east_filtered(env_excluded=frozenset({"us-east4"}))

    def test_invalid_attached_check_removes_pending_east_below_minimum(self):
        self.assert_degraded_east_filtered(pending=PENDING | {"us-east4"})

    def test_fixed_health_check_resumes_geo_from_degraded_flat(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        degraded = run_reconcile(pending=PENDING, geo=True, minimum=1, initial_dns=old,
                                 unhealthy=(EAST,), health_check=None)
        self.assertEqual(degraded.code, 1)
        for name in old:
            self.assertEqual(degraded.dns[name], self.flat(name, [CENTRAL]))
        fixed = run_reconcile(pending=PENDING, geo=True, minimum=1,
                              unhealthy=(EAST,), initial_dns=degraded.dns)
        self.assertEqual(fixed.code, 0)
        self.assertNotIn("ERROR", fixed.log)
        self.assertEqual(len(fixed.changes), 2)
        for _, change in fixed.changes:
            name = change["additions"][0]["name"]
            self.assertEqual(change, {"deletions": [self.flat(name, [CENTRAL])],
                                      "additions": [self.geo_record(name, [
                {"location": "us-central1", "healthCheckedTargets": {"externalEndpoints": [CENTRAL]}}])]})

    def test_deleted_or_misconfigured_attached_check_degrades_both_names(self):
        for check, reason in (
            (None, "missing"), (RuntimeError("health check not found (404)"), "not found (404)"),
            (subprocess.TimeoutExpired("health-check describe", 30), "timed out"),
            (dict(HEALTH_CHECK, type="HTTPS"), "reviewed global TCP configuration"),
            (dict(HEALTH_CHECK, sourceRegions=["us-east1"]), "three reviewed source regions"),
        ):
            with self.subTest(check=check):
                old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
                for record in old.values():
                    record["ttl"] = 300
                result = run_reconcile(pending=PENDING, geo=True, minimum=1,
                                       initial_dns=old, unhealthy=(EAST,), health_check=check)
                self.assertEqual(result.code, 1)
                self.assertIn(reason, result.log)
                self.assertEqual(result.changes, [
                    (zone, {"deletions": [old[name]], "additions": [self.flat(name, [CENTRAL])]})
                    for zone, name in (("trustedrouter-com", self.CANONICAL),
                                       ("quillrouter-com", self.MIRROR))])

    def test_degraded_flat_uses_flat_filters_and_refuses_zero(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        for filters in ({"pending": PENDING},
                        {"pending": frozenset(), "serving": SERVING | PENDING, "env_excluded": PENDING},
                        {"pending": frozenset(), "serving": SERVING | PENDING,
                         "drains": {"us-west1": "operator"}}):
            with self.subTest(filters=filters):
                flat = run_reconcile(**filters)
                degraded = run_reconcile(**filters, geo=True, initial_dns=old, health_check=None)
                self.assertEqual(degraded.code, 1)
                self.assertEqual(len(degraded.changes), 2)
                for name in old:
                    self.assertEqual(flat.writes[name], [CENTRAL, EAST])
                    self.assertEqual(degraded.dns[name], self.flat(name, flat.writes[name]))
        unhealthy = (CENTRAL, EAST, WEST)
        for minimum in (2, 0):
            with self.subTest(minimum=minimum):
                flat = run_reconcile(pending=PENDING, minimum=minimum, unhealthy=unhealthy)
                degraded = run_reconcile(pending=PENDING, geo=True, minimum=minimum,
                                         unhealthy=unhealthy, initial_dns=old, health_check=None)
                self.assertEqual(degraded.code, flat.code)
                self.assertIn("refusing to shrink DNS", str(degraded.code))
                self.assertEqual(degraded.changes, [])
                for name in old:
                    self.assertEqual(degraded.dns[name], old[name])

    def test_degraded_flat_honors_dry_run_and_concurrent_drains(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        preview = run_reconcile(pending=PENDING, geo=True, initial_dns=old,
                                health_check=None, apply=False)
        self.assertEqual(preview.code, 1)
        self.assertEqual(preview.changes, [])
        self.assertEqual(preview.commands, [])
        self.assertIn("DRY-RUN canonical", preview.log)
        result = run_reconcile(pending=PENDING, geo=True, initial_dns=old, health_check=None,
                               lease=True, drain_during_dns_read=(self.CANONICAL, {"us-east4": "operator"}, 2))
        self.assertEqual(result.changes, [])
        self.assertEqual(result.code, 1)
        self.assertEqual(result.finished, [("execution-one", False)])

    def test_invalid_check_does_not_block_existing_when_other_name_is_absent(self):
        # Either ordering: an absent primary must not prevent mirror recovery.
        for name in (self.CANONICAL, self.MIRROR):
            with self.subTest(name=name):
                result = run_reconcile(pending=PENDING, geo=True, minimum=1, health_check=None,
                                       unhealthy=(EAST,), initial_dns={name: self.geo_record(name)})
                self.assertEqual(result.code, 1)
                self.assertEqual(len(result.changes), 1)
                # The membership records beside them are MembershipRecordTests'.
                canonical = {key: value for key, value in result.dns.items()
                             if not key.startswith("_gateway-vms.")}
                self.assertEqual(canonical, {name: self.flat(name, [CENTRAL])})
                self.assertIn("REFUSED new canonical", result.log)

    def test_off_with_invalid_check_keeps_byte_identical_logs_and_commands(self):
        baseline = run_reconcile(pending=frozenset(), membership=False)
        for check in (None, dict(HEALTH_CHECK, tcpHealthCheck={"port": 80})):
            with self.subTest(check=check), mock.patch.object(
                    reconciler, "verify_health_check", side_effect=AssertionError("OFF read health check")):
                result = run_reconcile(pending=frozenset(), geo=False, health_check=check, membership=False)
                self.assertEqual(result.code, 0)
                self.assertEqual(result.log.encode(), WITHOUT_PENDING_LOG.encode())
                self.assertEqual(json.dumps(result.commands).encode(), json.dumps(baseline.commands).encode())
                self.assertEqual(result.writes, baseline.writes)
                self.assertEqual(result.changes, [])

    def test_off_floor_keeps_byte_identical_failure_and_logs(self):
        # Snapshot from 839b558 with the default floor and only central eligible.
        expected_log = """\
reconcile: ignoring retired in non-inventory region southamerica-east1
reconcile: 3 running enclave instances; accepting digest(s) sha256:release…
  [ok ] us-central1    203.0.113.1     central
  [FAIL] us-east4       203.0.113.2     east
  [ok ] us-west1       203.0.113.3     west
reconcile: 1 healthy across 2 regions ['us-central1', 'us-west1']
reconcile: pending regions get regional DNS only, never canonical: us-west1
reconcile: excluding from canonical us-west1
"""
        old = {name: self.flat(name) for name in (self.CANONICAL, self.MIRROR)}
        # Below the floor `off` checks each record against the balancer's
        # address (canonical_below_the_floor), a read of its own; these hold
        # only instances, so nothing else differs.
        for check in (HEALTH_CHECK, None, dict(HEALTH_CHECK, tcpHealthCheck={"port": 80})):
            with self.subTest(check=check), mock.patch.object(
                    reconciler, "verify_health_check", side_effect=AssertionError("OFF read health check")), \
                    mock.patch.object(reconciler.balancer, "address", return_value=BALANCER_ELSEWHERE):
                result = run_reconcile(pending=PENDING, unhealthy=(EAST,),
                                       initial_dns=old, health_check=check)
                self.assertEqual(str(result.code).encode(), (
                    "[FAIL] only 1 healthy (< MIN_HEALTHY=2); refusing to shrink DNS — "
                    "leaving last-good record in place").encode())
                self.assertEqual(result.log.encode(), expected_log.encode())
                self.assertEqual(json.dumps(result.commands).encode(), b"[]")
                self.assertEqual(result.changes, [])
                self.assertEqual(result.writes, {})
                self.assertEqual(result.dns, old)

    def test_geo_zone_constraints_are_checked_for_both_names(self):
        for config in ({}, {"visibility": "private", "dnssecConfig": {"state": "off"}},
                       {"visibility": "public"}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                run_reconcile(pending=PENDING, geo=True, zone_config=config)
        fleet = [{"region": "us-central1", "ip": CENTRAL}, {"region": "us-central1", "ip": EAST}]
        public = {"visibility": "public", "dnssecConfig": {"state": "off"}}
        signed = {"visibility": "public", "dnssecConfig": {"state": "on"}}
        with (mock.patch.object(reconciler, "DNS_ZONE", "first"),
              mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("second", self.MIRROR)]),
              mock.patch.object(reconciler, "gcloud_json", side_effect=[public, signed]) as read):
            with self.assertRaisesRegex(ValueError, "at most one"):
                reconciler.verify_geo_zones(fleet)
            self.assertEqual(read.call_count, 2)
        result = run_reconcile(pending=PENDING, geo=True, zone_config=signed)
        self.assertEqual(result.code, 0)
        self.assertEqual(len(result.changes), 2)

    def test_operator_creation_is_explicit_and_verified(self):
        for create in (False, True):
            argv = ["dns_geo_health.py", "--project", reconciler.PROJECT]
            if create:
                argv.append("--create")
            response = SimpleNamespace(stdout=json.dumps(HEALTH_CHECK))
            with (mock.patch.object(sys, "argv", argv),
                  mock.patch.object(subprocess, "run", return_value=response) as run,
                  contextlib.redirect_stdout(io.StringIO()) as output):
                dns_geo_health.main()
            self.assertEqual(output.getvalue().strip(), HEALTH_URL)
            self.assertEqual(run.call_count, 2 if create else 1)
            self.assertEqual(run.call_args.args[0][1:5],
                             ["compute", "health-checks", "describe", "canonical-dns-tcp"])
            if create:
                command = run.call_args_list[0].args[0]
                for flag in ("--global", "--port=443", "--check-interval=30s", "--timeout=5s",
                             "--source-regions=us-east1,europe-west1,asia-east1"):
                    self.assertIn(flag, command)

    def test_flat_to_geo_is_one_change_even_when_membership_matches(self):
        old = {name: self.flat(name) for name in (self.CANONICAL, self.MIRROR)}
        result = run_reconcile(pending=PENDING, geo=True, initial_dns=old)
        self.assertEqual(len(result.changes), 2)
        for _, change in result.changes:
            name = change["additions"][0]["name"]
            self.assertEqual(change, {"deletions": [old[name]],
                                      "additions": [self.geo_record(name)]})
        self.assertFalse(any(command[3] == "delete" for command in result.commands))

    def test_geo_to_flat_is_one_change_even_when_membership_matches(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        result = run_reconcile(pending=PENDING, geo=False, initial_dns=old)
        self.assertEqual(len(result.changes), 2)
        for _, change in result.changes:
            name = change["additions"][0]["name"]
            self.assertEqual(change, {"deletions": [old[name]], "additions": [self.flat(name)]})
            self.assertEqual(result.dns[name], self.flat(name))
        self.assertFalse(any(command[3] == "delete" for command in result.commands))

    def test_geo_drains_pending_and_exclusions_apply_before_grouping(self):
        for kwargs in ({"pending": PENDING},
                       {"pending": frozenset(), "env_excluded": PENDING},
                       {"pending": frozenset(), "drains": {"us-west1": "operator"}}):
            with self.subTest(kwargs=kwargs):
                serving = SERVING if kwargs["pending"] else SERVING | PENDING
                result = run_reconcile(geo=True, serving=serving, **kwargs)
                self.assertEqual(result.dns[self.CANONICAL], self.geo_record(self.CANONICAL))
                self.assertEqual(result.dns[self.MIRROR], self.geo_record(self.MIRROR))
                self.assertEqual(result.writes[WEST_RECORD], [WEST])
                self.assertNotIn(WEST, result.confidential)

    def test_default_off_keeps_original_flat_output(self):
        # Import with no setting so this tests the actual environment default.
        with mock.patch.dict(os.environ, {}, clear=True):
            spec = importlib.util.spec_from_file_location("geo_default", SCRIPT)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        self.assertFalse(module.CANONICAL_GEO)
        result = run_reconcile(pending=frozenset(), geo=module.CANONICAL_GEO, membership=False)
        self.assertEqual(result.log, WITHOUT_PENDING_LOG)
        self.assertEqual(result.changes, [])

    def test_geo_idempotence_ttl_and_location_membership_are_compared(self):
        old = self.geo_record(self.CANONICAL)
        old["kind"] = "dns#resourceRecordSet"
        old["rrdatas"] = []
        old["routingPolicy"]["geo"].pop("enableFencing")
        old["routingPolicy"]["geo"]["items"].reverse()
        with (mock.patch.object(reconciler, "CANONICAL_GEO", True),
              mock.patch.object(reconciler, "current_dns_record", return_value=old),
              mock.patch.object(reconciler, "replace_dns_record") as replace):
            fleet = [{"region": "us-central1", "ip": CENTRAL}, {"region": "us-east4", "ip": EAST}]
            reconciler.reconcile_canonical_record("zone", self.CANONICAL, [CENTRAL, EAST],
                                                  fleet, apply=True, label="canonical")
            replace.assert_not_called()
            # Same flat IP union but assigned to different locations must update.
            fleet[0]["region"], fleet[1]["region"] = "us-east4", "us-central1"
            reconciler.reconcile_canonical_record("zone", self.CANONICAL, [CENTRAL, EAST],
                                                  fleet, apply=True, label="canonical")
            self.assertEqual(replace.call_count, 1)
            fleet = [{"region": "us-central1", "ip": CENTRAL}, {"region": "us-east4", "ip": EAST}]
            old["ttl"] = 300
            reconciler.reconcile_canonical_record("zone", self.CANONICAL, [CENTRAL, EAST],
                                                  fleet, apply=True, label="canonical")
            self.assertEqual(replace.call_args.args[1]["ttl"], 60)
            self.assertEqual(replace.call_count, 2)

    def test_dry_run_never_submits_geo_or_shape_switch(self):
        for enabled, old in ((True, self.flat(self.CANONICAL)),
                             (False, self.geo_record(self.CANONICAL))):
            with (self.subTest(enabled=enabled),
                  mock.patch.object(reconciler, "CANONICAL_GEO", enabled),
                  mock.patch.object(reconciler, "current_dns_record", return_value=old),
                  mock.patch.object(reconciler, "replace_dns_record") as replace):
                reconciler.reconcile_canonical_record("zone", self.CANONICAL, [CENTRAL, EAST],
                    [{"region": "us-central1", "ip": CENTRAL}, {"region": "us-east4", "ip": EAST}],
                    apply=False, label="canonical")
                replace.assert_not_called()

    def test_changed_drain_prevents_atomic_write_and_releases_failed_lease(self):
        result = run_reconcile(pending=PENDING, geo=True, lease=True,
                              drain_during_dns_read=(self.CANONICAL, {"us-east4": "operator"}, 2))
        self.assertEqual(result.code, 1)
        self.assertEqual(result.changes, [])
        self.assertEqual(result.finished, [("execution-one", False)])

    def test_atomic_api_request_contains_exact_deletion_and_no_standalone_delete(self):
        old = self.geo_record(self.CANONICAL)
        old["ttl"] = 300
        desired = self.flat(self.CANONICAL)
        requests = []
        def post(request, **kwargs):
            requests.append(request)
            return contextlib.closing(io.BytesIO(b'{"id":"123","status":"pending"}'))
        with (mock.patch.object(reconciler, "current_dns_record", return_value=old),
              mock.patch.object(reconciler.subprocess, "run", return_value=SimpleNamespace(stdout="token\n")) as run,
              mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=post),
              mock.patch.object(reconciler, "_check_pinned_drains") as guard):
            reconciler.replace_dns_record("trustedrouter-com", desired)
        self.assertEqual(len(requests), 1)
        request = requests[0]
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.full_url, "https://dns.googleapis.com/dns/v1/projects/"
                         + reconciler.PROJECT + "/managedZones/trustedrouter-com/changes")
        self.assertEqual(json.loads(request.data), {"deletions": [old], "additions": [desired]})
        self.assertEqual(request.get_header("Authorization"), "Bearer token")
        self.assertEqual(run.call_args.args[0][:3], ["gcloud", "auth", "print-access-token"])
        self.assertEqual(run.call_count, 1)
        self.assertEqual(guard.call_count, 2)

    def test_drain_set_during_token_fetch_blocks_post(self):
        def token(*args, **kwargs):
            drains["us-east4"] = "operator"
            return SimpleNamespace(stdout="token")
        drains = {}
        with (mock.patch.object(reconciler, "persistent_drains", side_effect=lambda: dict(drains)),
              mock.patch.object(reconciler.subprocess, "run", side_effect=token),
              mock.patch.object(reconciler.urllib.request, "urlopen") as post,
              reconciler.pinned_drains({}),
              self.assertRaises(reconciler.DrainsChangedError)):
            reconciler.submit_dns_change("zone", {"additions": [self.flat(self.CANONICAL)], "deletions": []})
        post.assert_not_called()

    def test_conflict_retries_with_fresh_exact_record_and_is_bounded(self):
        old = self.flat(self.CANONICAL)
        drifted = self.flat(self.CANONICAL, [CENTRAL, WEST])
        drifted["ttl"] = 300
        desired = self.geo_record(self.CANONICAL)
        conflict = reconciler.urllib.error.HTTPError("url", 412, "preconditionFailed", {}, None)
        with (mock.patch.object(reconciler, "current_dns_record", side_effect=[old, drifted]),
              mock.patch.object(reconciler, "submit_dns_change", side_effect=[conflict, None]) as submit):
            reconciler.replace_dns_record("zone", desired)
        self.assertEqual([call.args[1]["deletions"] for call in submit.call_args_list], [[old], [drifted]])
        with (mock.patch.object(reconciler, "current_dns_record", return_value=old),
              mock.patch.object(reconciler, "submit_dns_change", side_effect=conflict) as submit,
              self.assertRaises(reconciler.urllib.error.HTTPError)):
            reconciler.replace_dns_record("zone", desired)
        self.assertEqual(submit.call_count, 2)

    def test_ambiguous_failure_never_deletes_or_blindly_retries(self):
        old = self.flat(self.CANONICAL)
        desired = self.geo_record(self.CANONICAL)
        with (mock.patch.object(reconciler, "current_dns_record", return_value=old),
              mock.patch.object(reconciler, "submit_dns_change", side_effect=TimeoutError("ambiguous")) as submit,
              self.assertRaises(TimeoutError)):
            reconciler.replace_dns_record("zone", desired)
        self.assertEqual(submit.call_count, 1)
        self.assertEqual(submit.call_args.args[1], {"deletions": [old], "additions": [desired]})
        with (mock.patch.object(reconciler, "current_dns_record", return_value=desired),
              mock.patch.object(reconciler, "submit_dns_change") as submit):
            reconciler.replace_dns_record("zone", desired)
        submit.assert_not_called()

    def test_geo_keeps_release_digest_fallback(self):
        # The rejected signed-set probe is rescued by the existing release
        # fallback; its result must contribute to GEO like any attested VM.
        original = reconciler.attest_fleet_with_release_fallback
        def fallback(fleet, trusted):
            def attest(ip, digest, *args, **kwargs):
                return ip != EAST or "sha256:recent" in digest
            with (mock.patch.object(reconciler, "attest", side_effect=attest),
                  mock.patch.object(reconciler, "recent_release_digests", return_value=["sha256:recent"])):
                return original(fleet, trusted)
        with mock.patch.object(reconciler, "attest_fleet_with_release_fallback", side_effect=fallback):
            result = run_reconcile(pending=PENDING, geo=True)
        self.assertEqual(result.code, 0)
        self.assertEqual(result.dns[self.CANONICAL], self.geo_record(self.CANONICAL))


class GeoReaderTests(unittest.TestCase):
    @staticmethod
    def load_script(name):
        spec = importlib.util.spec_from_file_location(name.replace("-", "_"), SCRIPT.with_name(name + ".py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @staticmethod
    def legacy_geo(name):
        row = GeoCanonicalTests.geo_record(name)
        row["routingPolicy"].pop("healthCheck")
        for item in row["routingPolicy"]["geo"]["items"]:
            item["rrdatas"] = item.pop("healthCheckedTargets")["externalEndpoints"]
        return row

    def test_reconciler_reads_flat_and_geo_for_either_name(self):
        for name in (GeoCanonicalTests.CANONICAL, GeoCanonicalTests.MIRROR):
            for row in (GeoCanonicalTests.flat(name), GeoCanonicalTests.geo_record(name), self.legacy_geo(name)):
                with (self.subTest(name=name, row=row),
                      mock.patch.object(reconciler, "gcloud_json", return_value=[row])):
                    self.assertEqual(reconciler.current_dns_ips("zone", name), [CENTRAL, EAST])

    def test_route53_copies_complete_flat_and_geo_membership(self):
        sync = self.load_script("sync-route53-api-aliases")
        for shape in (GeoCanonicalTests.flat, GeoCanonicalTests.geo_record, self.legacy_geo):
            row = shape(sync.SOURCE_RECORD)
            # Route53 additionally refuses what `ipaddress` calls private, the
            # documentation ranges included: the shared address space of RFC
            # 6598 is reserved, and not.
            row = json.loads(json.dumps(row).replace(CENTRAL, "100.64.2.1").replace(EAST, "100.64.2.2"))
            # The gateway balancer's address is read in every setting and left
            # out of the copy; here it is in no record. The copy copies what
            # the pass before it published, as that pass handed it over.
            sync._VIEW.clear()
            with tempfile.TemporaryDirectory() as directory, \
                    mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": f"{directory}/handover.json"}), \
                    mock.patch.object(sync, "run_json", side_effect=lambda command, timeout=None: (
                        {"address": "100.64.0.9"} if "addresses" in command else [row])):
                sync.balancer.write_membership(None, [], mode="off", published={
                    (sync.SOURCE_ZONE, sync.SOURCE_RECORD): ["100.64.2.1", "100.64.2.2"]})
                self.assertEqual(sync.source_ips(), ["100.64.2.1", "100.64.2.2"])

    def test_unknown_or_malformed_policies_fail_closed(self):
        invalid_targets = [{"externalEndpoints": "34.1.1.1"}, {"internalLoadBalancers": []},
                           {"externalEndpoints": ["34.1.1.1"], "internalLoadBalancers": []},
                           {"externalEndpoints": [None]}]
        for targets in invalid_targets:
            row = GeoCanonicalTests.geo_record(GeoCanonicalTests.CANONICAL)
            row["routingPolicy"]["geo"]["items"][0]["healthCheckedTargets"] = targets
            with self.subTest(targets=targets), self.assertRaises(ValueError):
                record_ips(row)
        for row in ({}, {"routingPolicy": {"wrr": {"items": []}}},
                    {"routingPolicy": {"geo": {"items": "broken"}}},
                    {"routingPolicy": {"geo": {"items": [{"location": "us-central1"}]}}},
                    {"rrdatas": "34.1.1.1"}):
            with self.subTest(row=row), self.assertRaises(ValueError):
                record_ips(row)
        for rows in ([], [GeoCanonicalTests.flat(GeoCanonicalTests.CANONICAL, [])],
                     [GeoCanonicalTests.geo_record(GeoCanonicalTests.CANONICAL, [])]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                listed_record_ips(rows, GeoCanonicalTests.CANONICAL)

    def run_drain(self, row):
        # Run the actual shell gate with local shell functions replacing cloud
        # reads/sleep. No cloud executable or network is reachable from this test.
        script = '''
function gcloud() {
  if [ "$1" = compute ]; then printf '%s\\n' "$TEST_REGION_IP";
  else printf '%s\\n' "$TEST_RECORD"; fi
}
function sleep() { :; }
export -f gcloud sleep
source tools/wait-canonical-drained.sh us-east4
'''
        env = dict(os.environ, TEST_REGION_IP=EAST, TEST_RECORD=json.dumps(row),
                   QUILL_DRAIN_TTL_SECONDS="0", QUILL_DRAIN_MAX_ROUNDS="1", QUILL_DRAIN_SLEEP_SECONDS="0",
                   QUILL_API_HOST=GeoCanonicalTests.CANONICAL.rstrip("."))
        return subprocess.run(["bash", "-c", script], env=env, cwd=SCRIPT.parent.parent,
                              capture_output=True, text=True)

    def test_shell_drain_gate_cannot_mistake_geo_for_empty(self):
        for shape in (GeoCanonicalTests.flat, GeoCanonicalTests.geo_record, self.legacy_geo):
            row = shape(GeoCanonicalTests.CANONICAL)
            result = self.run_drain([row])
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("did not drain", result.stderr)
            if "routingPolicy" in row:
                row["routingPolicy"]["geo"]["items"].pop()
            else:
                row["rrdatas"].remove(EAST)
            result = self.run_drain([row])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("absent from authoritative", result.stdout)

    def test_shell_drain_gate_timeout_prints_the_regions_addresses_and_a_count(self):
        # The canonical record can hold the balancer's address (`mixed`, or
        # after the way back), in a log that may be public: on a timeout only
        # the region's addresses still in it are printed, and how many it holds.
        row = GeoCanonicalTests.flat(GeoCanonicalTests.CANONICAL)
        row["rrdatas"] = sorted([CENTRAL, EAST, BALANCER_ADDRESS])
        result = self.run_drain([row])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("did not drain", result.stderr)
        for other in (BALANCER_ADDRESS, CENTRAL):
            self.assertNotIn(other, result.stdout + result.stderr)
        self.assertIn(f"region IPs still in {GeoCanonicalTests.CANONICAL}:\n{EAST}\n", result.stderr)
        self.assertIn(f"{GeoCanonicalTests.CANONICAL} holds 3 address(es)", result.stderr)

    def test_shell_drain_gate_fails_on_missing_record(self):
        result = self.run_drain([])
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("absent from authoritative", result.stdout)

    def test_azure_deploy_refuses_canonical_or_mirror_dns_ownership(self):
        for host in ("api.trustedrouter.com", "api.quillrouter.com."):
            # Execute only the configuration prefix before any cloud operation.
            prefix = SCRIPT.with_name("deploy-azure-aci.sh").read_text().split("# Additional SNI names")[0]
            # A real script gives BASH_SOURCE[0] a value under strict Bash too.
            with tempfile.TemporaryDirectory() as tmp:
                script = Path(tmp) / "azure-config.sh"
                script.write_text(prefix)
                result = subprocess.run(["bash", str(script)], env=dict(os.environ, API_HOST=host),
                                        capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("fleet-managed", result.stderr)

    def test_workflow_writers_share_setting_and_image_contains_parser(self):
        root = SCRIPT.parent.parent
        for name in ("reconcile-enclave-dns.yml", "deploy-enclave-gcp.yml",
                     "relieve-mig-stockout.yml", "deploy-enclave-dns-reconciler.yml"):
            source = (root / ".github/workflows" / name).read_text()
            self.assertIn("QUILL_GEO_HEALTH_CHECK: ${{ vars.QUILL_GEO_HEALTH_CHECK }}", source)
            self.assertIn("QUILL_CANONICAL_GEO: ${{ vars.QUILL_CANONICAL_GEO || '0' }}", source)
        deploy = (root / ".github/workflows/deploy-enclave-dns-reconciler.yml").read_text()
        self.assertIn("QUILL_CANONICAL_GEO=${QUILL_CANONICAL_GEO}", deploy)
        self.assertIn('"tools/cloud_dns_records.py"', deploy)
        docker = SCRIPT.with_name("Dockerfile.reconciler").read_text()
        self.assertTrue(any(line.startswith("COPY ") and "cloud_dns_records.py" in line
                            for line in docker.splitlines()))
        self.assertIn("dns_geo_health.py", docker)
        self.assertIn("QUILL_GEO_HEALTH_CHECK=${QUILL_GEO_HEALTH_CHECK}", deploy)


class NyteDNSPolicyTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True))
        self.enterContext(mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"))

    def test_delegation_leaves_website_certificate_and_records_alone(self):
        with mock.patch.object(reconciler, "current_dns_record", return_value=None), \
             mock.patch.object(reconciler.subprocess, "run") as run:
            reconciler.provision_nyte_challenge_delegation(apply=True)
        self.assertEqual(run.call_count, 2)
        for host, call in zip(reconciler.NYTE_API_HOSTS, run.call_args_list, strict=True):
            command = call.args[0]
            self.assertIn(f"_acme-challenge.{host}.", command)
            self.assertNotIn("_acme-challenge.nytokenexchange.com.", command)
            self.assertIn("CNAME", command)
            self.assertIn(reconciler.NYTE_API_ZONE, command)

    def test_conflicting_delegation_is_not_overwritten(self):
        with mock.patch.object(reconciler, "current_dns_record", return_value={"rrdatas": ["elsewhere."]}), \
             mock.patch.object(reconciler.subprocess, "run") as run, \
             self.assertRaisesRegex(RuntimeError, "refusing to overwrite"):
            reconciler.provision_nyte_challenge_delegation(apply=True)
        run.assert_not_called()

    def test_each_host_requires_its_own_proof(self):
        def attest(ip, digest, *, api_host, confidential_host=None):
            self.assertEqual(digest, "sha256:release")
            if api_host == reconciler.NYTE_API_HOSTS[1]:
                self.assertEqual(confidential_host, api_host)
                return ip == "34.2.2.2"
            self.assertIsNone(confidential_host)
            return True
        with mock.patch.object(reconciler, "attest", side_effect=attest), \
             mock.patch.object(reconciler, "reconcile_dns_record") as publish:
            reconciler.reconcile_nyte([{"ip": "34.1.1.1"}, {"ip": "34.2.2.2"}], "sha256:release", apply=True)
        self.assertEqual(publish.call_count, 2)
        self.assertEqual(publish.call_args_list[0].args, (reconciler.NYTE_API_ZONE, "api.nytokenexchange.com.", ["34.1.1.1", "34.2.2.2"]))
        self.assertEqual(publish.call_args_list[1].args, (reconciler.NYTE_API_ZONE, "api.confidential.nytokenexchange.com.", ["34.2.2.2"]))

    def test_old_release_does_not_publish_new_hosts(self):
        with mock.patch.object(reconciler, "attest", return_value=False), \
             mock.patch.object(reconciler, "current_dns_ips", return_value=[]), \
             mock.patch.object(reconciler, "reconcile_dns_record") as publish, \
             mock.patch.object(reconciler.subprocess, "run") as run:
            reconciler.reconcile_nyte([{"ip": "34.1.1.1"}], "sha256:old", apply=True)
        publish.assert_not_called()
        run.assert_not_called()

    def test_unqualified_records_are_removed_and_drains_rechecked(self):
        with mock.patch.object(reconciler, "current_dns_ips", return_value=["34.1.1.1"]), \
             mock.patch.object(reconciler, "_check_pinned_drains") as drains, \
             mock.patch.object(reconciler.subprocess, "run") as run:
            reconciler.reconcile_nyte([], "sha256:release", apply=True)
        self.assertEqual(drains.call_count, 2)
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            self.assertIn("delete", call.args[0])
            self.assertNotIn("nytokenexchange.com.", call.args[0])


def gcloud_answers(answer_for: Callable[[list[str]], str]) -> Callable[..., subprocess.CompletedProcess]:
    """subprocess.run for every read of this tool: gcloud succeeds, and
    prints `answer_for(command)`."""
    def run(command, *args, **kwargs):
        return subprocess.CompletedProcess(command, 0, stdout=answer_for(command), stderr="")
    return run


def naming(record: str, answer: str, otherwise: str = "[]") -> Callable[[list[str]], str]:
    """gcloud's answer: `answer` to a listing of `record`, `otherwise` to anything else."""
    return lambda command: answer if command[command.index("--name") + 1] == record else otherwise


class StrictReaderTests(unittest.TestCase):
    """Every reader of this tool, fed every answer that says nothing
    (malformed_answers) through its real command runner (gcloud_json, and
    the balancer module's for what it reads through it): each raises the
    error a failed read raises, or its guard fails closed, and nothing it
    raises or prints says what the answer held. Only a well-formed empty
    listing is an absent record, and a well-formed record still reads."""

    A, TXT, CNAME = "203.0.113.5", '"v2"', "target.example."

    def setUp(self) -> None:
        for patch in (mock.patch.object(reconciler.time, "sleep"),
                      mock.patch.object(reconciler.balancer, "_sleep"),
                      mock.patch.object(reconciler, "_BALANCER_ADDRESS", None)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_read_that_fails_by_itself_near_a_deadline_is_not_one_the_deadline_cut(self) -> None:
        # Every attempt gets less than its own timeout, and none is cut: the
        # command does not start.
        with mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0), \
                mock.patch.object(reconciler.subprocess, "run", side_effect=FileNotFoundError("gcloud")) as run, \
                contextlib.redirect_stderr(io.StringIO()), \
                reconciler._calls_until(1009.0, phase="the canonical phase"), \
                self.assertRaises(RuntimeError) as raised:
            reconciler.gcloud_json(["dns", "record-sets", "list"])
        self.assertEqual([call.kwargs["timeout"] for call in run.call_args_list], [9.0] * 3)
        self.assertIs(type(raised.exception), RuntimeError)
        self.assertIn("failed after 3 attempts", str(raised.exception))

    def read(self, answer_for: Callable[[list[str]], str], call: Callable[[], object]) -> tuple[object, str]:
        """call(), with gcloud answering `answer_for(command)`: what it
        returned or raised, and what it printed."""
        printed = io.StringIO()
        run = gcloud_answers(answer_for)
        with mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                mock.patch.object(reconciler.balancer, "_run", side_effect=lambda command, timeout: run(command)), \
                contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            try:
                outcome: object = call()
            except Exception as exc:  # noqa: BLE001 - the outcome under test
                outcome = exc
        return outcome, printed.getvalue()

    def assert_unreadable(self, outcome: object, printed: str, kinds: tuple[type, ...] = (RuntimeError,)) -> None:
        self.assertIsInstance(outcome, kinds)
        assert isinstance(outcome, BaseException)
        shown = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
        self.assertFalse(leaks(shown + printed), shown + printed)

    def test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent(self) -> None:
        for record_type, good in (("A", self.A), ("TXT", self.TXT), ("CNAME", self.CNAME)):
            for label, answer in cloud_dns_listings("r.", record_type, good):
                with self.subTest(record_type=record_type, answer=label):
                    outcome, printed = self.read(lambda command: answer,
                                                 lambda: reconciler.current_dns_record("z", "r.", record_type))
                    self.assert_unreadable(outcome, printed)
                    self.assertRegex(str(outcome), f"the {record_type} record r. could not be read|failed after")
            # Positive controls: absent only from a well-formed listing, and
            # a well-formed record read as it is.
            for label, answer in cloud_dns_absent("r.", record_type, good):
                with self.subTest(record_type=record_type, absent=label):
                    self.assertIsNone(self.read(lambda command: answer,
                                                lambda: reconciler.current_dns_record("z", "r.", record_type))[0])
            well_formed = json.dumps([{"name": "r.", "type": record_type, "ttl": 60, "rrdatas": [good]}])
            self.assertEqual(self.read(lambda command: well_formed,
                                       lambda: reconciler.current_dns_record("z", "r.", record_type))[0],
                             {"name": "r.", "type": record_type, "ttl": 60, "rrdatas": [good]})
        # The TXT and A readers on top of it.
        for label, answer in cloud_dns_listings("r.", "TXT", self.TXT):
            with self.subTest(reader="current_dns_txt", answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, lambda: reconciler.current_dns_txt("z", "r.")))
        for label, answer in cloud_dns_listings("r.", "A", self.A):
            with self.subTest(reader="current_dns_ips", answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, lambda: reconciler.current_dns_ips("z", "r.")))
        self.assertEqual(self.read(lambda command: "[]", lambda: reconciler.current_dns_txt("z", "r."))[0], [])
        self.assertEqual(self.read(lambda command: "[]", lambda: reconciler.current_dns_ips("z", "r."))[0], [])
        self.assertEqual(self.read(lambda command: json.dumps([{"name": "r.", "type": "TXT", "rrdatas": ["a", "b"]}]),
                                   lambda: reconciler.current_dns_txt("z", "r."))[0], ["a", "b"])

    def test_an_empty_answer_is_a_read_that_failed_and_is_tried_again(self) -> None:
        """gcloud_json, this tool's runner, on its own: an answer that is
        empty, blank or not JSON is a read that failed. It is tried again,
        then refused, never read as [] and never said."""
        answers = iter(["", " \n", "[]"])
        self.assertEqual(self.read(lambda command: next(answers),
                                   lambda: reconciler.gcloud_json(["dns", "record-sets", "list"]))[0], [])
        for label, answer in NOTHING:
            with self.subTest(answer=label):
                calls: list[list[str]] = []
                outcome, printed = self.read(lambda command: calls.append(command) or answer,
                                             lambda: reconciler.gcloud_json(["dns", "record-sets", "list"]))
                self.assert_unreadable(outcome, printed)
                self.assertEqual(len(calls), reconciler.GCLOUD_ATTEMPTS)

    def test_the_value_rule_refuses_every_value_that_says_nothing(self) -> None:
        """The four checks every reader reads a value by (cloud_dns_records),
        each on its own: what it stops raises ValueError, never another
        error and never with the value, whatever its type."""
        from cloud_dns_records import identity, members, one_of, unique

        refused = {
            "identity": [(value,) for value in ("", " ", " \t\n", None, 5, [SENTINEL], {SENTINEL: 1}, b"x")],
            "members": [(value,) for value in ([], None, "", SENTINEL, {SENTINEL: 1}, (SENTINEL,), 5)],
            "unique": [([SENTINEL, SENTINEL],), (["a", "b", "a"],), ([("a", "b"), ("a", "b")],)],
            "one_of": [(value, ("HEALTHY", "UNHEALTHY")) for value in (
                "", " ", "healthy", "NOT_A_KNOWN_VALUE", None, 5, ["HEALTHY"], {"HEALTHY": 1}, ("HEALTHY",))],
        }
        checks = {"identity": identity, "members": members, "unique": unique, "one_of": one_of}
        for name, cases in refused.items():
            for args in cases:
                with self.subTest(check=name, args=repr(args)[:40]), self.assertRaises(ValueError) as raised:
                    checks[name](*args)
                self.assertFalse(leaks(str(raised.exception)))
        # The value shapes of a state (malformed_answers.value_shapes): empty,
        # blank, and one it does not know.
        for label, shaped in value_shapes({"state": "HEALTHY"},
                                          enums={"state": frozenset({"HEALTHY", "UNHEALTHY"})}):
            with self.subTest(one_of=label), self.assertRaises(ValueError) as raised:
                one_of(shaped["state"], ("HEALTHY", "UNHEALTHY"))
            self.assertFalse(leaks(str(raised.exception)))
        # Positive controls: what each lets through, as it was given.
        self.assertEqual(identity(" a "), " a ")
        self.assertEqual(members([0]), [0])
        self.assertEqual(unique(iter(["a", "b"])), ["a", "b"])
        self.assertEqual(one_of("HEALTHY", ("HEALTHY", "UNHEALTHY")), "HEALTHY")

    def test_the_shared_rule_and_the_drain_gates_cli_refuse_what_says_nothing(self) -> None:
        # cloud_dns_records.listed_record, which every tool here reads a
        # record set by, and listed_record_ips (wait-canonical-drained.sh).
        for label, answer in cloud_dns_listings("r.", "A", self.A):
            try:
                rows = json.loads(answer)
            except ValueError:
                continue  # not JSON: each tool's runner refuses it first
            with self.subTest(answer=label):
                with self.assertRaises(ValueError) as raised:
                    listed_record(rows, "r.", "A")
                self.assertFalse(leaks(str(raised.exception)))
                with self.assertRaises(ValueError) as raised:
                    listed_record_ips(rows, "r.")
                self.assertFalse(leaks(str(raised.exception)))
        # record_ips, which the readers built on the rule call on a record
        # set they hold, refuses values that are not a list of addresses.
        for values in (SENTINEL, None, 5, [5], [""], {"0": SENTINEL}):
            with self.subTest(record_ips=repr(values)), self.assertRaises(ValueError) as raised:
                record_ips({"name": "r.", "type": "A", "rrdatas": values})
            self.assertFalse(leaks(str(raised.exception)))
        self.assertIsNone(listed_record([], "r.", "A"))
        self.assertEqual(listed_record_ips([{"name": "r.", "type": "A", "rrdatas": [self.A]}], "r."), [self.A])
        # A GEO record is read whole: its rrdatas and its endpoints.
        self.assertEqual(listed_record_ips(json.loads(cloud_dns_geo("r.", self.A)), "r."), [self.A])
        self.assertEqual(self.read(lambda command: cloud_dns_geo("r.", self.A),
                                   lambda: reconciler.current_dns_ips("z", "r."))[0], [self.A, self.A])

    def test_a_drain_record_that_says_nothing_is_not_the_setting_off_without_drains(self) -> None:
        record = reconciler.DRAIN_RECORD
        for label, answer in (*cloud_dns_listings(record, "TXT", self.TXT), *drain_payloads(record)):
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(naming(record, answer), reconciler.persistent_drains))
        self.assertEqual(self.read(naming(record, "[]"), reconciler.persistent_drains)[0], {})
        self.assertEqual(reconciler.observed_balancer_mode(), "off")
        published = json.dumps([{"name": record, "type": "TXT", "rrdatas": ['"v3;balancer=mixed;us-east4=operator"']}])
        self.assertEqual(self.read(naming(record, published), reconciler.persistent_drains)[0],
                         {"us-east4": "operator"})
        self.assertEqual(reconciler.observed_balancer_mode(), "mixed")

    def test_with_the_setting_off_a_canonical_record_that_says_nothing_keeps_drains_following_the_balancer(self) -> None:
        address = "198.51.100.7"
        drain_record = json.dumps([{"name": reconciler.DRAIN_RECORD, "type": "TXT", "rrdatas": ['"v2"']}])

        def answers(canonical: str) -> Callable[[list[str]], str]:
            def answer(command: list[str]) -> str:
                name = command[command.index("--name") + 1]
                return {reconciler.RECORD: canonical, reconciler.DRAIN_RECORD: drain_record}.get(name, "[]")
            return answer

        with mock.patch.object(reconciler.balancer, "address", return_value=address):
            for label, answer in cloud_dns_listings(reconciler.RECORD, "A", self.A):
                with self.subTest(answer=label):
                    engaged, printed = self.read(answers(answer), lambda: reconciler.balancer_engaged("off"))
                    self.assertIs(engaged, True)
                    self.assertIn("could not be read", printed)
                    self.assertFalse(leaks(printed), printed)
                    # The guard: the region is out of the balancer (capacity
                    # 0) before its drain is recorded.
                    steps = mock.Mock()
                    with mock.patch.object(reconciler, "drain_balancer_backend", steps.drain), \
                            mock.patch.object(reconciler, "set_dns_txt", steps.record):
                        outcome, printed = self.read(answers(answer), lambda: reconciler.update_persistent_drain(
                            "us-east4", enabled=True))
                    self.assertEqual(outcome, {"us-east4": "operator"})
                    self.assertEqual([call[0] for call in steps.mock_calls], ["drain", "record"])
                    self.assertFalse(leaks(printed), printed)
            # A drain record that says nothing records no drain, and takes
            # nothing out of the balancer.
            for label, answer in cloud_dns_listings(reconciler.DRAIN_RECORD, "TXT", self.TXT):
                with self.subTest(drain_record=label):
                    steps = mock.Mock()
                    with mock.patch.object(reconciler, "drain_balancer_backend", steps.drain), \
                            mock.patch.object(reconciler, "set_dns_txt", steps.record):
                        outcome, printed = self.read(naming(reconciler.DRAIN_RECORD, answer),
                                                     lambda: reconciler.update_persistent_drain("us-east4", enabled=True))
                    self.assert_unreadable(outcome, printed)
                    self.assertEqual(steps.mock_calls, [])
            # Positive controls: read without the address, `off` is what it
            # always was; read holding it, drains follow the balancer.
            self.assertIs(self.read(answers("[]"), lambda: reconciler.balancer_engaged("off"))[0], False)
            holding = json.dumps([{"name": reconciler.RECORD, "type": "A", "rrdatas": [self.A, address]}])
            self.assertIs(self.read(answers(holding), lambda: reconciler.balancer_engaged("off"))[0], True)

    def test_a_membership_marker_that_says_nothing_is_one_no_reader_trusts(self) -> None:
        for label, answer in cloud_dns_listings("m.", "TXT", self.TXT):
            with self.subTest(answer=label):
                age, printed = self.read(lambda command: answer, lambda: reconciler.membership_marker_age("z", "m."))
                self.assertIsNone(age)
                self.assertIn("could not be read", printed)
                self.assertFalse(leaks(printed), printed)
        now = reconciler.membership_now()
        marker = json.dumps([{"name": "m.", "type": "TXT", "rrdatas": [
            reconciler.membership_marker_value(now - 5, [self.A])]}])
        age = self.read(lambda command: marker, lambda: reconciler.membership_marker_age("z", "m.", [self.A]))[0]
        self.assertIsInstance(age, int)
        self.assertIsNone(self.read(lambda command: "[]", lambda: reconciler.membership_marker_age("z", "m."))[0])
        # membership_marker itself (round 8), on the values of a TXT record
        # current_dns_txt has read: one value away from a marker, or a value
        # that is not one, is no marker.
        value = reconciler.membership_marker_value(now - 5, [self.A])
        payloads: list[tuple[str, object]] = list(value_shapes([value]))
        payloads += [(label, [text]) for label, text in (
            ("no quotes and no marker", SENTINEL), ("quotes around nothing", '""'), ("one quote", '"'),
            ("another version", value.replace('"v2 ', '"v1 ')), ("no time", value.replace("at=", "at= ")),
            ("a time that is not a number", f'"v2 at=x{now} set={"0" * 16}"'),
            ("a set that is not a digest", f'"v2 at={now} set={SENTINEL}"'),
            ("two pairs of quotes", f'"{value}"'), ("the marker and more", value[:-1] + ' extra"'))]
        payloads += [("two markers", [value, reconciler.membership_marker_value(now, [self.A])])]
        for label, rrdatas in payloads:
            with self.subTest(marker=label):
                self.assertIsNone(reconciler.membership_marker(rrdatas))
        # Positive controls: quoted as Cloud DNS lists it, and unquoted.
        self.assertEqual(reconciler.membership_marker([value]),
                         (now - 5, reconciler.membership_set_digest([self.A])))
        self.assertEqual(reconciler.membership_marker([value.strip('"')])[0], now - 5)

    def test_an_instance_listing_that_says_nothing_is_not_an_empty_fleet(self) -> None:
        zone = "https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a"

        def instance(**fields: object) -> dict[str, object]:
            return {"name": "i", "zone": zone,
                    "networkInterfaces": [{"accessConfigs": [{"natIP": SENTINEL}]}], **fields}

        def nic(**fields: object) -> dict[str, object]:
            return instance(networkInterfaces=[fields])

        shapes = [*NOTHING, ("null", "null"), ("an object", "{}"), ("a number", "5"), ("[null]", "[null]"),
                  ("[1]", "[1]"), ("[{}]", "[{}]"), ("a list of strings", json.dumps([SENTINEL]))]
        shapes += [(label, json.dumps([row])) for label, row in (
            ("an instance without a name", {key: value for key, value in instance().items() if key != "name"}),
            ("an instance without a zone", {key: value for key, value in instance().items() if key != "zone"}),
            ("an instance without interfaces",
             {key: value for key, value in instance().items() if key != "networkInterfaces"}),
            ("a name that is not text", instance(name=5)),
            ("a zone that is not text", instance(zone=[zone])),
            ("interfaces that are not a list", instance(networkInterfaces={"accessConfigs": []})),
            ("an interface that is not an object", instance(networkInterfaces=[SENTINEL])),
            ("access configs that are not a list", nic(accessConfigs={"natIP": SENTINEL})),
            ("an access config that is not an object", nic(accessConfigs=[SENTINEL])),
            ("an address that is not text", nic(accessConfigs=[{"natIP": [SENTINEL]}])),
        )]
        for label, answer in shapes:
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, reconciler.discover_instances))
        # Positive controls: no instance, an interface with no external
        # address (no accessConfigs), one whose address is not assigned (no
        # natIP), and one with an address.
        for answer, fleet in (
                ("[]", []),
                (json.dumps([nic()]), []),
                (json.dumps([nic(accessConfigs=[{"name": "external"}])]), []),
                (json.dumps([nic(accessConfigs=[{"natIP": self.A}])]),
                 [{"name": "i", "zone": "us-central1-a", "region": "us-central1", "ip": self.A}])):
            with self.subTest(well_formed=answer):
                self.assertEqual(self.read(lambda command: answer, reconciler.discover_instances)[0], fleet)
        # The value rule: every listing one value away from a well-formed
        # one (a blank name, zone or address, interfaces or access configs
        # listed but none, an instance listed twice in either order) is
        # unreadable, never an instance left out. Every interface is read,
        # the one after the first address too (the round 7 nit).
        good = [instance(name="i-1"), instance(name="i-2", networkInterfaces=[
            {"accessConfigs": [{"natIP": self.A}]}, {"accessConfigs": [{"natIP": "203.0.113.6"}]}])]
        self.assertEqual([vm["ip"] for vm in self.read(lambda command: json.dumps(good),
                                                       reconciler.discover_instances)[0]], [SENTINEL, self.A])
        for label, answer in value_shapes(good, keys={"": ("name",), "[].networkInterfaces": (),
                                                      "[].networkInterfaces[].accessConfigs": ()},
                                          may_be_empty=frozenset({""})):
            with self.subTest(value_rule=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(answer), reconciler.discover_instances))
        # Compute Engine names an instance once in its zone (both reviewers,
        # round 8): the same name in a zone the inventory leaves out is
        # another instance, ignored as any there is; in two zones the fleet
        # serves, or twice in one zone anywhere, it cannot be told apart.
        elsewhere = zone.replace("us-central1-a", "asia-south2-a")
        served = zone.replace("us-central1-a", "us-east4-a")
        twins = [instance(name="i-1", networkInterfaces=[{"accessConfigs": [{"natIP": self.A}]}]),
                 instance(name="i-1", zone=elsewhere)]
        self.assertEqual(self.read(lambda command: json.dumps(twins), reconciler.discover_instances)[0],
                         [{"name": "i-1", "zone": "us-central1-a", "region": "us-central1", "ip": self.A}])
        for label, rows in (("in two zones the fleet serves", [twins[0], dict(twins[1], zone=served)]),
                            ("twice in one zone the inventory leaves out", [twins[0], twins[1], twins[1]])):
            with self.subTest(twins=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(rows), reconciler.discover_instances))

    def test_a_managed_zone_that_says_nothing_refuses_geo(self) -> None:
        shapes = [*NOT_AN_OBJECT, ("an object without visibility", "{}")]
        shapes += [(label, json.dumps({"visibility": "public", **fields})) for label, fields in (
            ("no DNSSEC configuration", {}),
            ("a DNSSEC configuration that is not an object", {"dnssecConfig": SENTINEL}),
            ("a DNSSEC state that is not text", {"dnssecConfig": {"state": 5}}),
        )]
        for label, answer in shapes:
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, lambda: reconciler.verify_geo_zones([])),
                                       kinds=(RuntimeError, ValueError))
        public = json.dumps({"visibility": "public", "dnssecConfig": {"state": "off"}})
        self.assertIsNone(self.read(lambda command: public, lambda: reconciler.verify_geo_zones([]))[0])
        # The value rule: a visibility or a DNSSEC state that is blank, or
        # one the API does not name, refuses GEO.
        for label, answer in value_shapes(json.loads(public), enums={
                "visibility": frozenset({"public", "private"}), "dnssecConfig.state": frozenset({"on", "off", "transfer"})}):
            with self.subTest(value_rule=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(answer),
                                                  lambda: reconciler.verify_geo_zones([])),
                                       kinds=(RuntimeError, ValueError))

    def test_a_template_or_an_image_that_says_nothing_is_a_refusal(self) -> None:
        digest = "sha256:" + "c" * 64
        backend = reconciler.balancer.Backend("us-east4", "quill-enclave-mig-useast4", 0.0)

        def template(**fields: object) -> dict[str, object]:
            return {"name": "quill-enclave-tpl-useast4-001", "properties": {"metadata": {"items": [
                {"key": "tee-image-reference", "value": f"registry.example/enclave@{digest}"}]}}, **fields}

        def answers(listing: str, image: str = "{}") -> Callable[[list[str]], str]:
            return lambda command: image if "images" in command else listing

        shapes = [(label, answers(answer)) for label, answer in (
            *NOTHING, ("null", "null"), ("an object", "{}"), ("a number", "5"), ("[null]", "[null]"),
            ("[1]", "[1]"), ("[{}]", "[{}]"),
            ("properties that are not an object", json.dumps([template(properties=SENTINEL)])),
            ("metadata that is not an object", json.dumps([template(properties={"metadata": SENTINEL})])),
            ("items that are not a list", json.dumps([template(properties={"metadata": {"items": SENTINEL}})])),
            ("items missing", json.dumps([template(properties={"metadata": {}})])),
            ("an image reference that is a number", json.dumps([template(properties={"metadata": {"items": [
                {"key": "tee-image-reference", "value": 5}]}})])),
            ("an image reference that is a list", json.dumps([template(properties={"metadata": {"items": [
                {"key": "tee-image-reference", "value": [SENTINEL]}]}})])),
            ("an item that is not an object", json.dumps([template(properties={"metadata": {"items": [
                SENTINEL, {"key": "tee-image-reference", "value": f"registry.example/enclave@{digest}"}]}})])),
        )]
        by_tag = json.dumps([template(properties={"metadata": {"items": [
            {"key": "tee-image-reference", "value": "registry.example/enclave:tag"}]}})])
        shapes += [(f"an image that says nothing: {label}", answers(by_tag, answer)) for label, answer in (
            *NOT_AN_OBJECT,
            ("a summary that is not an object", json.dumps({"image_summary": SENTINEL})),
            ("a digest that is not text", json.dumps({"image_summary": {"digest": 5}})),
        )]
        with mock.patch.object(reconciler.balancer, "capable_digests", return_value={digest}):
            for label, answer_for in shapes:
                with self.subTest(answer=label):
                    outcome, printed = self.read(answer_for, lambda: reconciler.rollback_template_refusals([backend]))
                    if isinstance(outcome, BaseException):
                        self.assert_unreadable(outcome, printed, kinds=(reconciler.balancer.Unreadable,))
                    else:
                        self.assertTrue(outcome)
                        self.assertFalse(leaks(str(outcome) + printed))
            # Positive controls: a pinned capable image, and one by tag
            # whose digest is capable.
            self.assertEqual(self.read(answers(json.dumps([template()])),
                                       lambda: reconciler.rollback_template_refusals([backend]))[0], [])
            image = json.dumps({"image_summary": {"digest": digest}})
            self.assertEqual(self.read(answers(by_tag, image),
                                       lambda: reconciler.rollback_template_refusals([backend]))[0], [])
            # The value rule: a listing one value away from a well-formed
            # one (a blank name, key or image, no template or no item, a
            # template or a key listed twice in either order) is a refusal
            # that names no template it could not read (the round 7 should-fix).
            # The image describe answers as if any reference it were asked
            # about were capable, so that only the reader's own check refuses
            # a blank one (never asking gcloud about it).
            # Another item, whose value (which the reader does not read) the
            # API may leave out: only its key is the reader's.
            items = [{"key": "enable-oslogin"},
                     {"key": "tee-image-reference", "value": f"registry.example/enclave@{digest}"}]
            good = [template(name="quill-enclave-tpl-useast4-002", properties={"metadata": {"items": items}}),
                    template(properties={"metadata": {"items": items}})]
            self.assertEqual(self.read(answers(json.dumps(good), image),
                                       lambda: reconciler.rollback_template_refusals([backend]))[0], [])
            for label, answer in value_shapes(good, keys={"": ("name",), "[].properties.metadata.items": ("key",)}):
                with self.subTest(value_rule=label):
                    outcome, printed = self.read(answers(json.dumps(answer), image),
                                                 lambda: reconciler.rollback_template_refusals([backend]))
                    self.assertTrue(outcome and not isinstance(outcome, BaseException), outcome)
                    self.assertFalse(leaks(str(outcome) + printed))
            # A name that is not one of the region's templates is not said.
            named = [template(name=SENTINEL), template()]
            outcome, printed = self.read(answers(json.dumps(named)),
                                         lambda: reconciler.rollback_template_refusals([backend]))
            self.assertEqual(outcome, ["us-east4: the instance template listing could not be understood"])

    def test_a_cname_that_says_nothing_is_neither_replaced_nor_overwritten(self) -> None:
        writes: list[list[str]] = []

        def answers(cname: str) -> Callable[[list[str]], str]:
            def answer(command: list[str]) -> str:
                if "list" not in command:
                    writes.append(command)
                    return ""
                return cname if command[command.index("--type") + 1] == "CNAME" else "[]"
            return answer

        record = "_acme-challenge.api.confidential.quillrouter.com."
        target = "_acme-challenge.api-confidential-quillrouter.trustedrouter.com."
        calls = {
            "set_dns_ips": ("r.", lambda: reconciler.set_dns_ips("z", "r.", [self.A, "203.0.113.6"])),
            "the confidential delegation": (
                record, lambda: reconciler.provision_confidential_challenge_delegation(apply=True)),
            "a NYTE delegation": ("_acme-challenge.api.example.com.", lambda: reconciler.provision_challenge_delegations(
                [("z", "api.example.com")], apply=True)),
        }
        with mock.patch.object(reconciler, "_check_pinned_drains"):
            for reader, (name, call) in calls.items():
                for label, answer in cloud_dns_listings(name, "CNAME", self.CNAME):
                    with self.subTest(reader=reader, answer=label):
                        self.assert_unreadable(*self.read(answers(answer), call))
                        self.assertEqual(writes, [])
            # Positive control: the delegation already in place is left as it is.
            in_place = json.dumps([{"name": record, "type": "CNAME", "ttl": 60, "rrdatas": [target]}])
            self.assertIsNone(self.read(answers(in_place),
                                        lambda: reconciler.provision_confidential_challenge_delegation(apply=True))[0])
            self.assertEqual(writes, [])
            # And a NYTE name that holds no delegation yet is read as such,
            # and given its own.
            self.assertIsNone(self.read(answers("[]"), calls["a NYTE delegation"][1])[0])
            self.assertEqual([command[:5] for command in writes], [["gcloud", "dns", "record-sets", "create",
                                                                   "_acme-challenge.api.example.com."]])
            writes.clear()
            # replace_cname_with_ips itself (round 8): a CNAME one value away
            # from a good one, or whose TTL is not a number of seconds, starts
            # no transaction, and what it raises does not say what it held.
            good = {"name": "r.", "type": "CNAME", "ttl": 60, "rrdatas": [self.CNAME]}
            shapes: list[tuple[str, object]] = list(value_shapes(good, unread=frozenset({"name", "type"})))
            shapes += [(f"a TTL {label}", dict(good, ttl=ttl)) for label, ttl in (
                ("that is true", True), ("that is false", False), ("that is text", "60"), ("below zero", -1),
                ("that is a fraction", 1.5), ("null", None), ("that is a list", [60]),
                ("that is the sentinel", SENTINEL))]
            shapes += [("no rrdatas", {key: value for key, value in good.items() if key != "rrdatas"}),
                       ("rrdatas null", dict(good, rrdatas=None)), ("rrdatas that are text", dict(good, rrdatas=SENTINEL)),
                       ("rrdatas that hold a number", dict(good, rrdatas=[self.CNAME, 5]))]
            for label, cname in shapes:
                with self.subTest(replace=label):
                    self.assert_unreadable(*self.read(answers("[]"), lambda: reconciler.replace_cname_with_ips(
                        "z", "r.", cname, [self.A])))
                    self.assertEqual(writes, [])
            # Positive controls: a TTL of 0 is removed as 0, and one the
            # record does not list as TTL.
            without_ttl = {key: value for key, value in good.items() if key != "ttl"}
            for cname, listed in ((dict(good, ttl=0), "0"), (without_ttl, str(reconciler.TTL))):
                writes.clear()
                outcome, printed = self.read(answers("[]"), lambda: reconciler.replace_cname_with_ips(
                    "z", "r.", cname, [self.A]))
                self.assertIsNone(outcome, printed)
                remove = next(command for command in writes if "remove" in command)
                self.assertEqual(remove[remove.index("--ttl") + 1], listed)
                self.assertIn(self.CNAME, remove)

    def test_the_round_7_reviewers_repros(self) -> None:
        """Each as the reviewers ran it, through the real readers: once read
        as off with no drains, as a canonical record without the balancer,
        or with what the record held in the error."""
        payload = '"v3;balancer=only;us-east4=operator"'
        for label, rows in (("an empty drain name", [{"name": "", "type": "TXT", "rrdatas": [payload]}]),
                            ("an empty drain type", [{"name": reconciler.DRAIN_RECORD, "type": "",
                                                      "rrdatas": [payload]}])):
            with self.subTest(label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(rows), reconciler.persistent_drains))
        # An empty GEO policy under off: drains still follow the balancer.
        geo = json.dumps([{"name": reconciler.RECORD, "type": "A", "routingPolicy": {"geo": {"items": []}}}])
        with mock.patch.object(reconciler.balancer, "address", return_value="198.51.100.7"):
            engaged, printed = self.read(lambda command: geo, lambda: reconciler.balancer_engaged("off"))
        self.assertIs(engaged, True, printed)
        # Drain entries that are not drains, read before the balancer's
        # address is known: nothing raised or printed says what they hold.
        for payload in (f"v2;{SENTINEL}", f"v2;{SENTINEL}=operator", f"v2;us-east4={SENTINEL}", f"v1;{SENTINEL}"):
            raw = json.dumps([{"name": reconciler.DRAIN_RECORD, "type": "TXT", "rrdatas": [json.dumps(payload)]}])
            with self.subTest(payload=payload.replace(SENTINEL, "<sentinel>")):
                self.assert_unreadable(*self.read(lambda command: raw,
                                                  lambda: reconciler._without_the_address(reconciler.persistent_drains)))

    def test_the_round_8_reviewers_repros(self) -> None:
        """A GEO item whose address field says nothing, beside the other
        form holding an address that is not the balancer's: under off,
        drains still follow the balancer (a drain is not recorded without
        taking the region out of it)."""
        vm = "203.0.113.5"
        for label, item in (
                ("targets null beside rrdatas", {"rrdatas": [vm], "healthCheckedTargets": None}),
                ("endpoints empty beside rrdatas", {"rrdatas": [vm], "healthCheckedTargets": {"externalEndpoints": []}}),
                ("rrdatas empty beside endpoints", {"rrdatas": [], "healthCheckedTargets": {"externalEndpoints": [vm]}})):
            geo = json.dumps([{"name": reconciler.RECORD, "type": "A", "routingPolicy": {"geo": {"items": [
                {"location": "us-east4", **item}]}}}])
            with self.subTest(label), mock.patch.object(reconciler.balancer, "address", return_value="198.51.100.7"):
                engaged, printed = self.read(lambda command: geo, lambda: reconciler.balancer_engaged("off"))
                self.assertIs(engaged, True, printed)
        # Both forms well formed, neither holding the balancer: off is off.
        geo = json.dumps([{"name": reconciler.RECORD, "type": "A", "routingPolicy": {"geo": {"items": [
            {"location": "us-east4", "rrdatas": [vm], "healthCheckedTargets": {"externalEndpoints": ["203.0.113.6"]}}]}}}])
        with mock.patch.object(reconciler.balancer, "address", return_value="198.51.100.7"):
            engaged, printed = self.read(lambda command: geo if "--name" not in command or reconciler.RECORD in command
                                         else "[]", lambda: reconciler.balancer_engaged("off"))
        self.assertIs(engaged, False, printed)

    def test_a_change_answer_that_says_nothing_is_no_change(self) -> None:
        def sent(body: str) -> Callable[..., object]:
            return lambda request, timeout: contextlib.nullcontext(io.BytesIO(body.encode()))

        # A change request's answer that is not JSON at all fails as the
        # transport does; one that is JSON must name the change.
        shapes = [(label, answer) for label, answer in NOT_AN_OBJECT if answer not in dict(NOTHING).values()]
        shapes += [("no change ID", "{}"), ("an ID that is not text", json.dumps({"id": 5}))]
        # The value rule: an ID that is blank names no change.
        shapes += [(label, json.dumps(answer)) for label, answer in value_shapes({"id": "7"})]
        token = subprocess.CompletedProcess(["gcloud"], 0, "token\n", "")
        for label, answer in shapes:
            with self.subTest(answer=label), \
                    mock.patch.object(reconciler.subprocess, "run", return_value=token), \
                    mock.patch.object(reconciler, "_check_pinned_drains"), \
                    mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=sent(answer)), \
                    self.assertRaisesRegex(RuntimeError, "no change ID") as raised:
                reconciler.submit_dns_change("z", {"additions": [], "deletions": []})
            self.assertFalse(leaks(str(raised.exception)))
        with mock.patch.object(reconciler.subprocess, "run", return_value=token), \
                mock.patch.object(reconciler, "_check_pinned_drains"), \
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=sent('{"id": "7"}')):
            self.assertIsNone(reconciler.submit_dns_change("z", {"additions": [], "deletions": []}))


if __name__ == "__main__":
    unittest.main()
