#!/usr/bin/env python3
"""Offline tests of tools/gcp_gateway_balancer.py and tools/tag-proxy-line-image.sh.

gcloud is a function here (the module's one subprocess runner is replaced), the
two probes run against real TLS servers on the loopback interface, and the tag
script runs for real against stub git, skopeo and gcloud programs. Nothing
reaches a network or a credential.
"""

from __future__ import annotations

import contextlib
import http.client
import http.server
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Callable
from unittest import mock

import gcp_gateway_balancer as balancer
from malformed_answers import (NOT_AN_OBJECT, NOTHING, SENTINEL, cloud_dns_absent, cloud_dns_listings,
                               drain_payloads, leaks, value_shapes)

ROOT = Path(__file__).resolve().parents[1]
# A mutation run's watch (check_balancer_mutations.run_gate), carried into
# every environment a test makes from nothing, so that what it starts runs
# under the watch too, and writes no bytecode where none is to be written
# (check_fresh_environments). Empty outside a run that asks for neither.
WATCH = {key: os.environ[key] for key in ("PYTHONPATH", "BALANCER_MUTANT_WATCH", "PYTHONDONTWRITEBYTECODE")
         if key in os.environ and ("BALANCER_MUTANT_WATCH" in os.environ or key == "PYTHONDONTWRITEBYTECODE")}
COMPUTE = "https://www.googleapis.com/compute/v1/projects/quill-cloud-proxy"
# A documentation address stands in for the balancer's (RFC 5737).
ADDRESS = "203.0.113.9"
GROUPS = {
    "us-central1": "quill-enclave-mig-us",
    "us-east4": "quill-enclave-mig-useast4",
    "europe-west4": "quill-enclave-mig-eu",
    "us-west1": "quill-enclave-mig-uswest1",
}


def group_url(region: str) -> str:
    return f"{COMPUTE}/regions/{region}/instanceGroups/{GROUPS[region]}"


def service(capacities: dict[str, float | None] | None = None, **changes: object) -> dict:
    capacities = {region: 1.0 for region in GROUPS} if capacities is None else capacities
    backends = []
    for region, capacity in capacities.items():
        backend: dict[str, object] = {"group": group_url(region), "balancingMode": "UTILIZATION"}
        if capacity is not None:
            backend["capacityScaler"] = capacity
        backends.append(backend)
    document: dict[str, object] = {
        "name": balancer.BACKEND_SERVICE,
        "description": f"gateways {balancer.CAPACITY_OWNER_MARKER}",
        "backends": backends,
    }
    document.update(changes)
    return document


def completed(stdout: object = "", returncode: int = 0, stderr: str = "") -> subprocess.CompletedProcess[str]:
    text = stdout if isinstance(stdout, str) else json.dumps(stdout)
    return subprocess.CompletedProcess([], returncode, text, stderr)


class FakeGcloud:
    """Answers the module's gcloud commands from a small model of the balancer."""

    def __init__(self, capacities: dict[str, float | None] | None = None) -> None:
        self.capacities = {region: 1.0 for region in GROUPS} if capacities is None else dict(capacities)
        self.commands: list[list[str]] = []
        self.state_values: list[str] = []
        # The canonical A records: name -> record set (rrdatas, or a routing policy).
        self.a_records: dict[str, dict] = {}
        # When set, every A list answers this instead (an answer that is not a list).
        self.a_list_answer: object = None
        self.fail: dict[str, int] = {}
        self.update_takes_effect = True
        self.conflicts = 0

    def __call__(self, command: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        self.commands.append(command)
        words = " ".join(command)
        for needle, remaining in list(self.fail.items()):
            if needle in words and remaining:
                self.fail[needle] = remaining - 1
                return completed("", 1, f"ERROR: {ADDRESS} is unavailable")
        if "addresses describe" in words:
            return completed({"name": balancer.ADDRESS, "address": ADDRESS})
        if "backend-services describe" in words:
            return completed(service(self.capacities))
        if "backend-services update-backend" in words:
            if self.conflicts:
                self.conflicts -= 1
                return completed("", 1, "ERROR: Invalid fingerprint (conditionNotMet)")
            region = next(a.split("=", 1)[1] for a in command if a.startswith("--instance-group-region="))
            value = next(a.split("=", 1)[1] for a in command if a.startswith("--capacity-scaler="))
            if self.update_takes_effect:
                self.capacities[region] = float(value)
            return completed("")
        if "dns record-sets list" in words and command[command.index("--type") + 1] == "A":
            if self.a_list_answer is not None:
                return completed(self.a_list_answer)
            name = command[command.index("--name") + 1]
            record = self.a_records.get(name)
            return completed([{"name": name, "type": "A", **record}] if record is not None else [])
        if "dns record-sets list" in words:
            rows = [{"name": balancer.STATE_RECORD, "type": "TXT", "rrdatas": self.state_values}]
            return completed(rows if self.state_values else [])
        raise AssertionError(f"unexpected gcloud command: {command}")

    def mutations(self) -> list[list[str]]:
        return [c for c in self.commands if "update-backend" in c]


class ModuleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.gcloud = FakeGcloud()
        for patch in (
            mock.patch.object(balancer, "_run", side_effect=lambda c, t: self.gcloud(c, t)),
            mock.patch.object(balancer, "_sleep"),
        ):
            patch.start()
            self.addCleanup(patch.stop)


class SettingTests(unittest.TestCase):
    def test_payloads_from_before_the_balancer_mean_off(self) -> None:
        self.assertEqual(balancer.split_state_payload("v2"), ("off", []))
        self.assertEqual(balancer.split_state_payload("v1;us-east4"), ("off", ["us-east4"]))
        self.assertEqual(
            balancer.split_state_payload("v2;us-east4=operator;us-central1=rollout:7"),
            ("off", ["us-east4=operator", "us-central1=rollout:7"]),
        )

    def test_v3_names_a_mode_that_publishes_and_nothing_else(self) -> None:
        self.assertEqual(balancer.split_state_payload("v3;balancer=mixed"), ("mixed", []))
        self.assertEqual(
            balancer.split_state_payload("v3;balancer=only;us-east4=operator"),
            ("only", ["us-east4=operator"]),
        )
        for payload in ("v3", "v3;balancer=off", "v3;balancer=", "v3;us-east4=operator",
                        "v3;balancer=mixed-ish", "v3;Balancer=mixed", "v4;balancer=mixed", "", "mixed"):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                balancer.split_state_payload(payload)

    def test_off_is_written_as_the_payload_from_before_the_balancer(self) -> None:
        self.assertEqual(balancer.state_version("off"), ["v2"])
        self.assertEqual(balancer.state_version("mixed"), ["v3", "balancer=mixed"])
        self.assertEqual(balancer.state_version("only"), ["v3", "balancer=only"])
        with self.assertRaises(ValueError):
            balancer.state_version("on")
        for mode in balancer.MODES:
            payload = ";".join([*balancer.state_version(mode), "us-east4=operator"])
            self.assertEqual(balancer.split_state_payload(payload), (mode, ["us-east4=operator"]))


class ReadTests(ModuleTest):
    def test_the_setting_is_read_from_the_production_drain_record(self) -> None:
        self.assertEqual(balancer.current_mode(), "off")
        self.assertEqual(self.gcloud.commands, [[
            "gcloud", "dns", "record-sets", "list", "--zone", "trustedrouter-com",
            "--name", "_rollout-drain.api.trustedrouter.com.", "--type", "TXT",
            "--project", "quill-cloud-proxy", "--format=json",
        ]])
        for values, expected in (
            (['"v2"'], "off"),
            (['"v2;us-east4=operator"'], "off"),
            (['"v3;balancer=mixed;us-east4=operator"'], "mixed"),
            (['"v3;balancer=only"'], "only"),
        ):
            self.gcloud.state_values = values
            self.assertEqual(balancer.current_mode(), expected)

    def test_an_unreadable_setting_is_never_off(self) -> None:
        for values in (['"v3;balancer=sideways"'], ['"v2"', '"v3;balancer=mixed"'], ['"v9"']):
            self.gcloud.state_values = values
            with self.subTest(values=values), self.assertRaises(balancer.Unreadable):
                balancer.current_mode()
        self.gcloud.fail = {"dns record-sets list": 99}
        with self.assertRaises(balancer.Unreadable):
            balancer.current_mode()

    def test_a_drain_record_of_another_shape_is_never_off(self) -> None:
        # No list of values (none, or text that would read as no value), an
        # empty answer, and two rows: each value counts, the last row does
        # not stand for the others.
        row = {"name": balancer.STATE_RECORD, "type": "TXT"}
        for answer in ([dict(row, rrdatas=None)], [dict(row, rrdatas="")], [dict(row)], None,
                       [dict(row, rrdatas=['"v3;balancer=only"']), dict(row, rrdatas=['"v2"'])]):
            with self.subTest(answer=answer), self.assertRaises(balancer.Unreadable), \
                    mock.patch.object(balancer, "gcloud_json", return_value=answer):
                balancer.current_mode()

    def test_a_read_is_retried_and_then_gives_up_without_quoting_gcloud(self) -> None:
        self.gcloud.fail = {"addresses describe": 2}
        self.assertEqual(balancer.address(), ADDRESS)
        self.assertEqual(len(self.gcloud.commands), 3)
        self.gcloud.fail = {"addresses describe": 99}
        with self.assertRaises(balancer.Unreadable) as failure:
            balancer.address()
        # gcloud's own message named the address; ours must not.
        self.assertNotIn(ADDRESS, str(failure.exception))
        self.assertIn("3 attempts", str(failure.exception))

    def test_a_read_with_a_deadline_never_runs_past_it(self) -> None:
        # Every attempt hangs to its timeout; the backoff is a second, then two.
        clock = [100.0]
        timeouts: list[float] = []

        def hang(command, timeout):
            timeouts.append(timeout)
            clock[0] += timeout
            raise subprocess.TimeoutExpired(command, timeout)

        def sleep(seconds: float) -> None:
            clock[0] += seconds

        self.assertEqual((balancer.READ_ATTEMPTS, balancer.READ_TIMEOUT_SECONDS), (3, 15))
        cases = {
            # Unbounded: three full attempts and both backoffs.
            None: ([15, 15, 15], 48.0, "failed after 3 attempts"),
            # Time enough for all of it.
            148.0: ([15, 15, 15], 48.0, "failed after 3 attempts"),
            # The last attempt, with no backoff after it, is cut to what is left.
            140.0: ([15, 15, 7], 40.0, "reached its deadline after 3 attempts"),
            # The second is.
            125.0: ([15, 9], 25.0, "reached its deadline after 2 attempts"),
            # The backoff would pass it: no second attempt.
            115.5: ([15], 15.0, "reached its deadline after 1 attempts"),
            # Nor would a backoff that ends at it be waited out.
            116.0: ([15], 15.0, "reached its deadline after 1 attempts"),
            # Already passed: no attempt at all.
            100.0: ([], 0.0, "reached its deadline after 0 attempts"),
        }
        for deadline, (expected, elapsed, said) in cases.items():
            with (
                self.subTest(deadline=deadline),
                mock.patch.object(balancer, "_run", side_effect=hang),
                mock.patch.object(balancer, "_sleep", side_effect=sleep),
                mock.patch.object(balancer, "_monotonic", side_effect=lambda: clock[0]),
            ):
                clock[0] = 100.0
                timeouts.clear()
                with self.assertRaises(balancer.Unreadable) as failure:
                    balancer.gcloud_json(["compute", "instance-groups", "managed", "list-instances", "g"],
                                         deadline=deadline)
                self.assertEqual(timeouts, expected)
                self.assertEqual(clock[0] - 100.0, elapsed)
                if deadline is not None:
                    self.assertLessEqual(clock[0], deadline)
                self.assertIn(said, str(failure.exception))
                self.assertIs(type(failure.exception),
                              balancer.DeadlineReached if "deadline" in said else balancer.Unreadable)
        # The groups' read passes its deadline to every read.
        with mock.patch.object(balancer, "gcloud_json", return_value=[]) as read:
            balancer.instances_leaving({"us-east4": "g4", "us-central1": "g1"}, deadline=150.0)
        self.assertEqual([call.kwargs for call in read.call_args_list], [{"deadline": 150.0}] * 2)

    def test_the_address_must_be_an_ipv4_address(self) -> None:
        for value in (None, "", "2001:db8::1", "not-an-address", 7):
            with self.subTest(value=value), mock.patch.object(
                balancer, "gcloud_json", return_value={"address": value}
            ), self.assertRaises(balancer.Unreadable):
                balancer.address()

    def test_backends_are_regional_groups_with_a_capacity_or_an_unknown_one(self) -> None:
        found = balancer.backends(service({"us-central1": 1.0, "us-east4": 0.0, "us-west1": None}))
        self.assertEqual(found, [
            balancer.Backend("us-central1", "quill-enclave-mig-us", 1.0),
            balancer.Backend("us-east4", "quill-enclave-mig-useast4", 0.0),
            # No capacity in the answer is unknown, not 0 and not 1.
            balancer.Backend("us-west1", "quill-enclave-mig-uswest1", None),
        ])
        self.assertEqual(balancer.backends({"name": balancer.BACKEND_SERVICE}), [])
        for bad in (
            {"backends": "none"},
            {"backends": [{"group": f"{COMPUTE}/zones/us-central1-a/instanceGroups/x"}]},
            {"backends": [{"group": f"{COMPUTE}/regions/us-central1/networkEndpointGroups/x"}]},
            {"backends": [{}]},
            {"backends": [{"group": group_url("us-east4")}, {"group": group_url("us-east4")}]},
        ):
            with self.subTest(bad=bad), self.assertRaises(balancer.Unreadable):
                balancer.backends(bad)
        self.assertIsNone(balancer.backends(
            {"backends": [{"group": group_url("us-east4"), "capacityScaler": True}]})[0].capacity)
        # A capacity is a share from 0 to 1 (both reviewers, round 8): any
        # other number is none this can read, never one above 0 or 0.
        for raw in (float("nan"), float("inf"), float("-inf"), -1, -0.5, 1.5, 2, False, 10 ** 400,
                    json.loads("1e400")):
            with self.subTest(capacity=raw):
                self.assertIsNone(balancer.backends(
                    {"backends": [{"group": group_url("us-east4"), "capacityScaler": raw}]})[0].capacity)
        for raw, read in ((0, 0.0), (0.0, 0.0), (0.5, 0.5), (1, 1.0)):
            self.assertEqual(balancer.backends(
                {"backends": [{"group": group_url("us-east4"), "capacityScaler": raw}]})[0].capacity, read)

    def test_the_marker_says_terraform_leaves_the_backends_alone(self) -> None:
        self.assertTrue(balancer.capacity_is_owned_by_the_rollout(service()))
        for description in (None, "", "The GCP gateway fleet behind the gateway load balancer", 7):
            self.assertFalse(balancer.capacity_is_owned_by_the_rollout({"description": description}))

    def test_health_is_the_balancers_own_list_of_instances(self) -> None:
        listing = [
            {"backend": group_url("us-east4"), "status": {"healthStatus": [
                {"instance": f"{COMPUTE}/zones/us-east4-a/instances/quill-enclave-mig-useast4-aaaa",
                 "healthState": "HEALTHY", "ipAddress": "10.0.0.2", "port": 443},
                {"instance": f"{COMPUTE}/zones/us-east4-a/instances/quill-enclave-mig-useast4-bbbb",
                 "healthState": "UNHEALTHY"},
            ]}},
            {"backend": group_url("europe-west4"), "status": {}},
        ]
        with mock.patch.object(balancer, "gcloud_json", return_value=listing) as read:
            self.assertEqual(balancer.health(), {
                "us-east4": [("quill-enclave-mig-useast4-aaaa", "HEALTHY"),
                             ("quill-enclave-mig-useast4-bbbb", "UNHEALTHY")],
                "europe-west4": [],
            })
        read.assert_called_once_with(
            ["compute", "backend-services", "get-health", balancer.BACKEND_SERVICE, "--global"])
        # An empty answer (gcloud lists none as []) is not "no backend".
        for bad in (None, {}, [{"backend": "nowhere"}],
                    [{"backend": group_url("us-east4"), "status": {"healthStatus": [{"instance": "x"}]}}],
                    [{"backend": group_url("us-east4"), "status": {"healthStatus": [
                        {"instance": f"{COMPUTE}/zones/z/instances/a"}]}}]):
            with self.subTest(bad=bad), mock.patch.object(balancer, "gcloud_json", return_value=bad), \
                    self.assertRaises(balancer.Unreadable):
                balancer.health()

    TAGS = ("projects/quill-cloud-proxy/locations/us-central1/repositories/quill"
            "/packages/enclave-multi/tags")

    def tag(self, name: str, digest: str) -> dict:
        return {"name": f"{self.TAGS}/{name}", "version": f"{self.TAGS[:-5]}/versions/{digest}"}

    def test_the_tags_collection_is_named_from_the_image_path(self) -> None:
        self.assertEqual(balancer._ar_package_tags_path(balancer.AR_IMAGE), self.TAGS)
        self.assertEqual(
            balancer._ar_package_tags_path("europe-docker.pkg.dev/p/r/a/b"),
            "projects/p/locations/europe/repositories/r/packages/a%2Fb/tags")
        for bad in ("gcr.io/p/r/i", "us-central1-docker.pkg.dev/p/r", "us-central1-docker.pkg.dev/p//i"):
            with self.subTest(bad=bad), self.assertRaises(balancer.Unreadable):
                balancer._ar_package_tags_path(bad)

    def test_capable_digests_are_the_tagged_ones_filtered_by_the_api(self) -> None:
        digest_a, digest_b = "sha256:" + "a" * 64, "sha256:" + "b" * 64
        pages = [
            {"tags": [self.tag("gcp-proxy-line-1", digest_a)], "nextPageToken": "next"},
            {"tags": [self.tag("gcp-proxy-line-2", digest_b),
                      {"name": f"{self.TAGS}/gcp-proxy-line-3", "version": "not-a-digest"}]},
        ]
        token = completed("token-value\n")
        with mock.patch.object(balancer, "_run", return_value=token) as run, \
                mock.patch.object(balancer, "_get_json", side_effect=pages) as get, \
                mock.patch.object(balancer, "_sleep"):
            self.assertEqual(balancer.capable_digests(), {digest_a, digest_b})
        # One token, and never the whole-repository image listing.
        self.assertEqual([c.args[0][:3] for c in run.call_args_list], [["gcloud", "auth", "print-access-token"]])
        first, second = (c.args[0] for c in get.call_args_list)
        self.assertTrue(first.startswith(f"{balancer.ARTIFACT_REGISTRY_API}/{self.TAGS}?"))
        self.assertIn(urllib.parse.quote(f'name="{self.TAGS}/gcp-proxy-line-*"', safe=""), first)
        self.assertNotIn("pageToken", first)
        self.assertIn("pageToken=next", second)
        self.assertEqual({c.args[1] for c in get.call_args_list}, {"token-value"})

    def test_no_capability_tag_is_an_empty_set_not_an_error(self) -> None:
        with mock.patch.object(balancer, "_run", return_value=completed("t\n")), \
                mock.patch.object(balancer, "_get_json", return_value={}), \
                mock.patch.object(balancer, "_sleep"):
            self.assertEqual(balancer.capable_digests(), set())

    def test_a_listing_that_cannot_be_trusted_is_unreadable(self) -> None:
        digest = "sha256:" + "c" * 64
        outside = {"tags": [self.tag("gcp-release-1", digest)]}
        runaway = {"nextPageToken": "again"}
        for name, run, get in (
            ("no token", completed("", 1), None),
            ("empty token", completed("\n"), None),
            ("transport", completed("t\n"), OSError("down")),
            ("timeout", completed("t\n"), TimeoutError()),
            ("not an object", completed("t\n"), ["tags"]),
            ("tags not a list", completed("t\n"), {"tags": {}}),
            ("a tag outside the filter", completed("t\n"), outside),
            ("runaway pages", completed("t\n"), runaway),
            ("truncated answer", completed("t\n"), http.client.IncompleteRead(b'{"tags": [', 100)),
            ("garbled status line", completed("t\n"), http.client.BadStatusLine("garbage")),
            ("not JSON", completed("t\n"), json.JSONDecodeError("Expecting value", "<", 0)),
            ("nested past the recursion limit", completed("t\n"), RecursionError()),
        ):
            side = get if isinstance(get, BaseException) else None
            with self.subTest(name), \
                    mock.patch.object(balancer, "_run", return_value=run), \
                    mock.patch.object(balancer, "_get_json", side_effect=side, return_value=get) as fetch, \
                    mock.patch.object(balancer, "_sleep") as slept:
                with self.assertRaises(balancer.Unreadable) as raised:
                    balancer.capable_digests()
                self.assertIn("the capability tags could not be listed", str(raised.exception))
                # A second's wait before the first retry, two before the second.
                self.assertEqual(slept.call_args_list, [mock.call(1.0), mock.call(2.0)])
                if name == "runaway pages":
                    self.assertEqual(fetch.call_count, balancer.READ_ATTEMPTS * balancer.CAPABLE_LISTING_MAX_PAGES)

    def test_only_a_digest_of_this_package_counts(self) -> None:
        """A version that is not exactly a digest of the image's own package
        is left out, which can only refuse, never admit."""
        digest = "sha256:" + "d" * 64
        package = self.TAGS[:-5]
        listed = {"tags": [
            {"name": f"{self.TAGS}/gcp-proxy-line-1", "version": f"{package}/versions/{digest}"},
            {"name": f"{self.TAGS}/gcp-proxy-line-2", "version": f"{package}-other/versions/{'sha256:' + 'e' * 64}"},
            {"name": f"{self.TAGS}/gcp-proxy-line-3", "version": f"{package}/versions/{'sha256:' + 'f' * 64}x"},
            {"name": f"{self.TAGS}/gcp-proxy-line-4", "version": f"x{package}/versions/{'sha256:' + '1' * 64}"},
            {"name": f"{self.TAGS}/gcp-proxy-line-5", "version": f"{package}/versions/{'sha256:' + 'A' * 64}"},
            {"name": f"{self.TAGS}/gcp-proxy-line-7", "version": "sha256:" + "2" * 64},
            # The API's filter ignores case: such a tag is answered, and left out.
            {"name": f"{self.TAGS}/GCP-Proxy-Line-8", "version": f"{package}/versions/{'sha256:' + '3' * 64}"},
        ]}
        with mock.patch.object(balancer, "_run", return_value=completed("t\n")), \
                mock.patch.object(balancer, "_get_json", return_value=listed), \
                mock.patch.object(balancer, "_sleep"):
            self.assertEqual(balancer.capable_digests(), {digest})

    def test_every_page_shares_the_one_deadline(self) -> None:
        clock = iter([100.0])
        # The API leaves out a page's tags when it has none.
        pages = [{"nextPageToken": "a"}, {"nextPageToken": "b"}, {}]
        with mock.patch.object(balancer, "_run", return_value=completed("t\n")), \
                mock.patch.object(balancer, "_get_json", side_effect=pages) as get, \
                mock.patch.object(balancer, "_monotonic", side_effect=lambda: next(clock)):
            self.assertEqual(balancer._capability_tag_digests(), set())
        self.assertEqual([c.args[2] for c in get.call_args_list], [100.0 + balancer.READ_TIMEOUT_SECONDS] * 3)

    def test_a_page_asked_for_past_the_deadline_is_a_timeout_and_not_sent(self) -> None:
        with mock.patch.object(balancer, "_monotonic", return_value=50.0), \
                mock.patch.object(balancer, "_read_answer") as read, \
                self.assertRaises(TimeoutError):
            balancer._get_json("http://127.0.0.1:9/v1/x", "t", 50.0)
        read.assert_not_called()

    def test_the_call_ends_at_the_deadline_whatever_the_request_is_doing(self) -> None:
        """A request stuck anywhere (here before it has any answer at all)
        ends the call at the deadline; the worker it leaves is let go."""
        release = threading.Event()
        self.addCleanup(release.set)

        def stuck(*_args: object) -> bytes:
            release.wait(30)
            return b"{}"

        with mock.patch.object(balancer, "_read_answer", side_effect=stuck):
            began = time.monotonic()
            with self.assertRaises(TimeoutError):
                balancer._get_json("http://127.0.0.1:9/v1/x", "t", balancer._monotonic() + 0.3)
            self.assertLess(time.monotonic() - began, 1.5)

    def test_what_the_worker_raises_is_raised_and_what_it_reads_is_decoded_here(self) -> None:
        for failure in (urllib.error.URLError("down"), http.client.IncompleteRead(b"", 3), ValueError("big")):
            with self.subTest(type(failure).__name__), \
                    mock.patch.object(balancer, "_read_answer", side_effect=failure), \
                    self.assertRaises(type(failure)):
                balancer._get_json("http://127.0.0.1:9/v1/x", "t", balancer._monotonic() + 5)
        with mock.patch.object(balancer, "_read_answer", return_value=b'{"tags": []}'):
            self.assertEqual(balancer._get_json("http://127.0.0.1:9/v1/x", "t", balancer._monotonic() + 5),
                             {"tags": []})

    def test_digest_is_capable(self) -> None:
        digest_a, digest_b = "sha256:" + "a" * 64, "sha256:" + "b" * 64
        self.assertTrue(balancer.digest_is_capable(f"repo/image@{digest_a}", {digest_a}))
        self.assertFalse(balancer.digest_is_capable(f"repo/image@{digest_b}", {digest_a}))
        self.assertFalse(balancer.digest_is_capable("repo/image:gcp-release-abc", {digest_a}))


class ListingOverHttpTests(unittest.TestCase):
    """The listing through the real urllib path, against a loopback server
    that answers as Artifact Registry does, or breaks the way a network can."""

    TAGS = ReadTests.TAGS
    DIGEST = "sha256:" + "9" * 64

    def setUp(self) -> None:
        self.answer: tuple[str, object] = ("json", {})
        self.seen: list[tuple[str, str | None]] = []
        # Ends what the "endless headers" and "silent" answers hold open.
        self.release = threading.Event()
        test = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
                test.seen.append((self.path, self.headers.get("Authorization")))
                kind, body = test.answer
                if kind == "json":
                    raw = json.dumps(body).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif kind == "truncated":
                    self.send_response(200)
                    self.send_header("Content-Length", "4096")
                    self.end_headers()
                    self.wfile.write(b'{"tags": [')
                    self.wfile.flush()
                    self.connection.shutdown(socket.SHUT_RDWR)
                elif kind == "slow headers":
                    # Each byte of a header well inside urlopen's
                    # per-operation timeout, for longer than the deadline.
                    self.send_response(200)
                    self.flush_headers()  # the status line and the first headers
                    for byte in b"X-Slow: " + b"a" * 400 + b"\r\n":
                        try:
                            self.wfile.write(bytes([byte]))
                            self.wfile.flush()
                        except OSError:
                            return
                        time.sleep(0.01)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"{}")
                elif kind == "endless headers":
                    # One header, a byte at a time, until the client goes
                    # away or the test ends.
                    self.send_response(200)
                    self.flush_headers()
                    self.wfile.write(b"X-Slow: ")
                    while not test.release.wait(0.01):
                        try:
                            self.wfile.write(b"a")
                            self.wfile.flush()
                        except OSError:
                            return
                elif kind == "silent":
                    # Reads the request and answers nothing until the test ends.
                    test.release.wait(30)
                elif kind == "sized":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif kind == "unsized":
                    # No Content-Length: the body ends where the connection does.
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(body)
                elif kind == "trickle":
                    raw = json.dumps({"tags": []}).encode() + b" " * 400
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    for byte in raw:
                        try:
                            self.wfile.write(bytes([byte]))
                            self.wfile.flush()
                        except OSError:
                            return
                        time.sleep(0.01)
                elif kind == "redirect":
                    if self.path.startswith("/elsewhere"):
                        raw = json.dumps({"tags": []}).encode()
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                    else:
                        self.send_response(302)
                        self.send_header("Location", "/elsewhere")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                elif kind == "garbled":
                    self.wfile.write(b"NOT-HTTP\r\n\r\n")
                    self.wfile.flush()
                    self.connection.shutdown(socket.SHUT_RDWR)
                else:
                    self.send_error(int(kind))

            def log_message(self, *_args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.release.set)  # first: lets every held answer end
        api = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        self.url = f"{api}/x"
        for patch in (
            mock.patch.object(balancer, "ARTIFACT_REGISTRY_API", api),
            mock.patch.object(balancer, "_run", return_value=completed("loopback-token\n")),
            mock.patch.object(balancer, "_sleep"),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_good_answer_is_read(self) -> None:
        self.answer = ("json", {"tags": [{"name": f"{self.TAGS}/gcp-proxy-line-1",
                                          "version": f"{self.TAGS[:-5]}/versions/{self.DIGEST}"}]})
        self.assertEqual(balancer.capable_digests(), {self.DIGEST})
        ((path, authorization),) = self.seen
        self.assertTrue(path.startswith(f"/v1/{self.TAGS}?"))
        self.assertEqual(authorization, "Bearer loopback-token")

    def test_an_answer_that_trickles_in_is_a_timeout_at_the_deadline(self) -> None:
        """Each byte comes well inside urlopen's per-operation timeout, so only
        the deadline between receives ends it."""
        self.answer = ("trickle", None)
        with mock.patch.object(balancer, "READ_TIMEOUT_SECONDS", 0.5):
            began = time.monotonic()
            with self.assertRaises(TimeoutError):
                balancer._capability_tag_digests()
            self.assertLess(time.monotonic() - began, 2.0)

    def test_status_and_headers_that_trickle_in_are_a_timeout_at_the_deadline(self) -> None:
        """Before any body: each header byte comes well inside urlopen's
        per-operation timeout, and only the call's own deadline ends it."""
        self.answer = ("slow headers", None)
        with mock.patch.object(balancer, "READ_TIMEOUT_SECONDS", 0.5):
            began = time.monotonic()
            with self.assertRaises(TimeoutError):
                balancer._capability_tag_digests()
            self.assertLess(time.monotonic() - began, 2.0)

    @contextlib.contextmanager
    def workers(self):
        """Every worker thread the listing starts inside the block."""
        started: list[threading.Thread] = []
        real = threading.Thread

        class Recorded(real):  # type: ignore[misc, valid-type]
            def start(self) -> None:
                if self.name == "capability-tag-listing":
                    started.append(self)
                super().start()

        with mock.patch.object(balancer.threading, "Thread", Recorded):
            yield started

    def test_the_worker_left_behind_is_a_daemon(self) -> None:
        self.answer = ("endless headers", None)
        with self.workers() as started, self.assertRaises(TimeoutError):
            balancer._get_json(self.url, "t", balancer._monotonic() + 0.3)
        (worker,) = started
        self.assertTrue(worker.is_alive())  # still reading the headers
        self.assertTrue(worker.daemon)

    def test_a_server_that_never_finishes_its_headers_cannot_keep_the_process_alive(self) -> None:
        """The whole process, not only the call, is done at the deadline."""
        self.answer = ("endless headers", None)
        child = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import gcp_gateway_balancer as balancer\n"
            "try:\n"
            "    balancer._get_json(sys.argv[2], 't', balancer._monotonic() + 0.3)\n"
            "except TimeoutError:\n"
            "    print('timed out')\n"
        )
        began = time.monotonic()
        try:
            # -s -P, not -I: a mutation run's watch is on the path it is handed.
            done = subprocess.run([sys.executable, "-s", "-P", "-c", child, str(Path(balancer.__file__).parent),
                                   self.url], capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            self.fail("the process was still running 10 s after its listing's 0.3 s deadline")
        self.assertEqual((done.returncode, done.stdout), (0, "timed out\n"), done.stderr)
        self.assertLess(time.monotonic() - began, 5.0)

    def test_a_worker_left_behind_ends_when_a_socket_operation_times_out(self) -> None:
        # The server answers nothing at all and holds the connection open:
        # the worker ends at its socket's timeout, not when the server does.
        self.answer = ("silent", None)
        with self.workers() as started, self.assertRaises(TimeoutError):
            balancer._get_json(self.url, "t", balancer._monotonic() + 0.3)
        (worker,) = started
        worker.join(3.0)
        self.assertFalse(worker.is_alive())

    def test_the_worker_stops_reading_a_body_at_the_deadline(self) -> None:
        # Its own check between receives, not the caller's wait, is what ends
        # a worker that a body trickling in would otherwise keep reading.
        self.answer = ("trickle", None)
        began = time.monotonic()
        with self.assertRaises(TimeoutError):
            balancer._read_answer(self.url, "t", balancer._monotonic() + 0.3, 5.0)
        self.assertLess(time.monotonic() - began, 2.0)

    def test_an_error_answer_is_closed_before_it_is_raised(self) -> None:
        for kind in ("503", "redirect"):
            self.answer = (kind, None)
            with self.subTest(kind), self.assertRaises(urllib.error.HTTPError) as raised:
                balancer._read_answer(self.url, "t", balancer._monotonic() + 5, 5.0)
            self.assertTrue(raised.exception.fp.closed)

    def test_an_answer_over_the_cap_is_refused(self) -> None:
        cap = 64
        exactly = b'{}'.ljust(cap)
        with mock.patch.object(balancer, "CAPABLE_LISTING_MAX_BYTES", cap):
            for kind in ("sized", "unsized"):
                with self.subTest(kind=kind):
                    # At the cap it is read; one byte over it is not.
                    self.answer = (kind, exactly)
                    self.assertEqual(balancer.capable_digests(), set())
                    self.answer = (kind, exactly + b" ")
                    self.seen.clear()
                    with self.assertRaises(balancer.Unreadable) as raised:
                        balancer.capable_digests()
                    self.assertEqual(str(raised.exception), "the capability tags could not be listed (ValueError)")
                    self.assertEqual(len(self.seen), balancer.READ_ATTEMPTS)

    def test_a_redirect_is_refused_and_never_followed(self) -> None:
        self.answer = ("redirect", None)
        with self.assertRaises(balancer.Unreadable) as raised:
            balancer.capable_digests()
        self.assertEqual(str(raised.exception), "the capability tags could not be listed (HTTPError)")
        # One request an attempt, each to the API, none to where it pointed.
        self.assertEqual(len(self.seen), balancer.READ_ATTEMPTS)
        self.assertFalse([path for path, _ in self.seen if path.startswith("/elsewhere")])
        self.assertEqual({authorization for _, authorization in self.seen}, {"Bearer loopback-token"})

    def test_a_broken_answer_is_unreadable_after_every_attempt(self) -> None:
        for kind, name in (("truncated", "IncompleteRead"), ("garbled", "BadStatusLine"),
                           ("403", "HTTPError"), ("503", "HTTPError")):
            self.answer = (kind, None)
            self.seen.clear()
            with self.subTest(kind):
                with self.assertRaises(balancer.Unreadable) as raised:
                    balancer.capable_digests()
                self.assertEqual(str(raised.exception), f"the capability tags could not be listed ({name})")
                self.assertEqual(len(self.seen), balancer.READ_ATTEMPTS)


HEALTH_CHECK_URL = f"{COMPUTE}/global/healthChecks/tr-gateway-liveness"


def health_check(**http: object) -> dict:
    """The balancer's health check, switched to the readiness answer, as gcloud describes it."""
    check = {"port": 8081, "proxyHeader": "NONE", "requestPath": "/ready", "response": "ready"}
    check.update(http)
    return {"name": "tr-gateway-liveness", "type": "HTTP", "checkIntervalSec": 5,
            "httpHealthCheck": {key: value for key, value in check.items() if value is not None}}


class ReadinessCheckTests(unittest.TestCase):
    """Is the balancer's health check the gateway's readiness answer?"""

    def requires(self, described: object) -> bool:
        backend = service(healthChecks=[HEALTH_CHECK_URL])
        with mock.patch.object(balancer, "gcloud_json", return_value=described) as read:
            answer = balancer.health_check_requires_readiness(backend)
        read.assert_called_once_with(["compute", "health-checks", "describe", "tr-gateway-liveness", "--global"])
        return answer

    def test_the_readiness_path_port_and_body_together(self) -> None:
        self.assertTrue(self.requires(health_check()))
        self.assertTrue(self.requires(health_check(portSpecification="USE_FIXED_PORT", proxyHeader=None)))
        # What the gateway answers there is what the check must ask for.
        self.assertEqual((balancer.HEALTH_PORT, balancer.READINESS_PATH, balancer.READINESS_RESPONSE),
                         (8081, "/ready", "ready"))
        source = (ROOT / "enclave-go/cmd/enclave/shutdown.go").read_text()
        self.assertIn('const readinessPath = "/ready"', source)
        self.assertIn('_, _ = io.WriteString(w, "ready\\n")', source)

    def test_anything_else_is_not_the_readiness_answer(self) -> None:
        for name, described in {
            "today's liveness check": health_check(requestPath="/", response=None),
            "the liveness path even with the body": health_check(requestPath="/"),
            "the path without the body": health_check(response=None),
            "the liveness body": health_check(response="ok"),
            "another port": health_check(port=8080),
            "a named port": health_check(portSpecification="USE_NAMED_PORT"),
            "another path": health_check(requestPath="/readyz"),
            "a PROXY header": health_check(proxyHeader="PROXY_V1"),
            "TCP": {"name": "tr-gateway-liveness", "type": "TCP", "tcpHealthCheck": {"port": 8081}},
            "HTTPS": dict(health_check(), type="HTTPS"),
        }.items():
            with self.subTest(name=name):
                self.assertFalse(self.requires(described))

    def test_what_cannot_be_read_raises(self) -> None:
        backend = service(healthChecks=[HEALTH_CHECK_URL])
        for checks in ([], [HEALTH_CHECK_URL, HEALTH_CHECK_URL], "x", [7],
                       [f"{COMPUTE}/regions/us-east4/healthChecks/tr-gateway-liveness"]):
            with self.subTest(checks=checks), self.assertRaises(balancer.Unreadable), \
                    mock.patch.object(balancer, "gcloud_json", side_effect=AssertionError("read")):
                balancer.health_check_requires_readiness(service(healthChecks=checks))
        with self.assertRaises(balancer.Unreadable), mock.patch.object(balancer, "gcloud_json", side_effect=AssertionError):
            balancer.health_check_requires_readiness({"name": balancer.BACKEND_SERVICE})
        for described in (None, [], {"name": "another-check", "type": "HTTP"}):
            with self.subTest(described=described), self.assertRaises(balancer.Unreadable), \
                    mock.patch.object(balancer, "gcloud_json", return_value=described):
                balancer.health_check_requires_readiness(backend)
        with self.assertRaises(balancer.Unreadable), mock.patch.object(
                balancer, "gcloud_json", side_effect=balancer.Unreadable("gcloud compute health-checks failed")):
            balancer.health_check_requires_readiness(backend)


def managed(name: str, action: str, zone: str = "us-east4-a") -> dict:
    return {"currentAction": action, "instanceStatus": "RUNNING", "name": name,
            "instance": f"{COMPUTE}/zones/{zone}/instances/{name}",
            "version": {"instanceTemplate": f"{COMPUTE}/global/instanceTemplates/quill-enclave-tpl-useast4-009"}}


class LeavingTests(unittest.TestCase):
    def test_deleting_and_abandoning_are_leaving_and_nothing_else_is(self) -> None:
        answers = {
            "quill-enclave-mig-useast4": [managed("e-1", "DELETING"), managed("e-2", "NONE"),
                                          managed("e-3", "ABANDONING"), managed("e-4", "CREATING")],
            "quill-enclave-mig-us": [managed("c-1", "RECREATING", "us-central1-b"),
                                     managed("c-2", "VERIFYING", "us-central1-b")],
            "quill-enclave-mig-eu": [],  # gcloud lists an empty group as []
        }
        asked: list[list[str]] = []

        def read(args: list[str], *, deadline: float | None = None) -> object:
            asked.append(args)
            self.assertIsNone(deadline)
            return answers[args[4]]

        with mock.patch.object(balancer, "gcloud_json", side_effect=read):
            leaving = balancer.instances_leaving({
                "us-east4": "quill-enclave-mig-useast4", "us-central1": "quill-enclave-mig-us",
                "europe-west4": "quill-enclave-mig-eu"})
        self.assertEqual(leaving, {"e-1", "e-3"})
        self.assertEqual(balancer.LEAVING_ACTIONS, frozenset({"DELETING", "ABANDONING"}))
        self.assertEqual(asked, [
            ["compute", "instance-groups", "managed", "list-instances", "quill-enclave-mig-eu",
             "--region", "europe-west4"],
            ["compute", "instance-groups", "managed", "list-instances", "quill-enclave-mig-us",
             "--region", "us-central1"],
            ["compute", "instance-groups", "managed", "list-instances", "quill-enclave-mig-useast4",
             "--region", "us-east4"],
        ])
        with mock.patch.object(balancer, "gcloud_json", side_effect=AssertionError("read")):
            self.assertEqual(balancer.instances_leaving({}), set())

    def test_an_answer_that_cannot_be_understood_is_never_nothing_leaving(self) -> None:
        # An empty answer (exit 0, nothing printed) included (group_members):
        # it would keep an instance its group is deleting in the membership
        # records.
        for answer in (None, {}, "x", [{"currentAction": "DELETING"}],
                       [{"instance": "nowhere", "currentAction": "NONE"}],
                       [dict(managed("e-1", "DELETING"), currentAction=None)],
                       [dict(managed("e-1", "DELETING"), currentAction="")], [7]):
            with self.subTest(answer=answer), self.assertRaises(balancer.Unreadable), \
                    mock.patch.object(balancer, "gcloud_json", return_value=answer):
                balancer.instances_leaving({"us-east4": "quill-enclave-mig-useast4"})
        with self.assertRaises(balancer.Unreadable), mock.patch.object(
                balancer, "gcloud_json", side_effect=balancer.Unreadable("failed after 3 attempts")):
            balancer.instances_leaving({"us-east4": "quill-enclave-mig-useast4"})


class GroupMembersTests(unittest.TestCase):
    def test_each_instance_with_the_action_its_group_names(self) -> None:
        listing = [managed("e-1", "DELETING"), managed("e-2", "NONE"), managed("e-3", "ABANDONING"),
                   managed("e-4", "CREATING"), managed("e-5", "VERIFYING"), managed("e-6", "RECREATING")]
        with mock.patch.object(balancer, "gcloud_json", return_value=listing) as read:
            members = balancer.group_members("us-east4", "quill-enclave-mig-useast4")
        self.assertEqual(members, {"e-1": "DELETING", "e-2": "NONE", "e-3": "ABANDONING",
                                   "e-4": "CREATING", "e-5": "VERIFYING", "e-6": "RECREATING"})
        read.assert_called_once_with(["compute", "instance-groups", "managed", "list-instances",
                                      "quill-enclave-mig-useast4", "--region", "us-east4"], deadline=None)
        self.assertEqual(balancer.LEAVING_ACTIONS, frozenset({"DELETING", "ABANDONING"}))
        self.assertEqual(balancer.STAYING_ACTIONS, frozenset({"NONE", "VERIFYING", "REFRESHING"}))
        self.assertFalse(balancer.LEAVING_ACTIONS & balancer.STAYING_ACTIONS)
        # gcloud lists an empty group as [].
        with mock.patch.object(balancer, "gcloud_json", return_value=[]):
            self.assertEqual(balancer.group_members("us-east4", "quill-enclave-mig-useast4"), {})

    def test_an_answer_that_cannot_be_understood_is_never_an_empty_group(self) -> None:
        # An empty answer (exit 0, nothing printed) included: it would list
        # no instance as leaving, and confirm none as gone.
        for answer in (None, {}, "x", [{"currentAction": "DELETING"}],
                       [{"instance": "nowhere", "currentAction": "NONE"}],
                       [dict(managed("e-1", "DELETING"), currentAction=None)],
                       [dict(managed("e-1", "DELETING"), currentAction="")], [7]):
            with self.subTest(answer=answer), self.assertRaises(balancer.Unreadable), \
                    mock.patch.object(balancer, "gcloud_json", return_value=answer):
                balancer.group_members("us-east4", "quill-enclave-mig-useast4")
        with self.assertRaises(balancer.Unreadable), mock.patch.object(
                balancer, "gcloud_json", side_effect=balancer.Unreadable("failed after 3 attempts")):
            balancer.group_members("us-east4", "quill-enclave-mig-useast4")


class ProxyHeaderTests(unittest.TestCase):
    """The pass repeats the deploy's own preflight and adds the named proxy."""

    def proxy(self, **changes: object) -> dict:
        document = {
            "name": balancer.TARGET_PROXY, "proxyHeader": "PROXY_V1",
            "service": f"{COMPUTE}/global/backendServices/{balancer.BACKEND_SERVICE}",
        }
        document.update(changes)
        return document

    def require(self, proxy: object, check: object = None) -> list:
        import check_gcp_balancer_proxy_header as gate

        with mock.patch.object(gate, "check", side_effect=check) as checked, \
                mock.patch.object(balancer, "gcloud_json", return_value=proxy), \
                mock.patch.object(balancer, "_sleep") as slept:
            try:
                balancer.require_proxies_write_the_line()
            finally:
                self.calls = checked.call_count
                self.slept = [call.args[0] for call in slept.call_args_list]
        return []

    def test_passes_when_every_proxy_writes_the_line_and_ours_fronts_our_service(self) -> None:
        self.require(self.proxy())
        self.assertEqual(self.calls, 1)

    def test_refuses_what_the_preflight_refuses_after_trying_again(self) -> None:
        import check_gcp_balancer_proxy_header as gate

        with self.assertRaises(balancer.Refused):
            self.require(self.proxy(), check=gate.Refused("target TCP proxy x does not write the PROXY line"))
        self.assertEqual(self.calls, balancer.READ_ATTEMPTS)
        # A second's wait before the first retry, two before the second.
        self.assertEqual(self.slept, [1.0, 2.0])
        # One failed read does not withdraw the balancer.
        self.require(self.proxy(), check=[gate.Refused("could not run gcloud"), ["ok"]])
        self.assertEqual(self.calls, 2)

    def test_refuses_our_proxy_without_the_line_or_in_front_of_another_service(self) -> None:
        for proxy in (self.proxy(proxyHeader="NONE"), self.proxy(proxyHeader=None),
                      self.proxy(service=f"{COMPUTE}/global/backendServices/other"),
                      self.proxy(service=f"{COMPUTE}/regions/us-east4/backendServices/{balancer.BACKEND_SERVICE}")):
            with self.subTest(proxy=proxy), self.assertRaises(balancer.Refused):
                self.require(proxy)
        for proxy in (None, [], {"name": "another"}):
            with self.subTest(proxy=proxy), self.assertRaises(balancer.Unreadable):
                self.require(proxy)


# A key MembershipTests.document leaves out.
ABSENT = object()


class MembershipTests(unittest.TestCase):
    """What a reconcile pass hands the Route 53 copy: where it is kept, what is
    written, and every way a file is refused."""

    PUBLISHED = [{"zone": "trustedrouter-com", "record": "api.trustedrouter.com.",
                  "addresses": ["203.0.113.1", "203.0.113.2"]}]

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.path = self.directory / "membership.json"
        patch = mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": str(self.path)})
        patch.start()
        self.addCleanup(patch.stop)

    def document(self, **changes: object) -> None:
        document = {"version": 3, "written_at": time.time(), "mode": "mixed", "drained": ["us-east4"],
                    "published": self.PUBLISHED, "addresses": ["203.0.113.1", "203.0.113.2"], **changes}
        for key in [key for key, value in changes.items() if value is ABSENT]:
            del document[key]
        self.path.write_text(json.dumps(document), encoding="utf-8")
        self.path.chmod(0o600)

    def test_a_file_one_value_away_from_a_good_one_is_refused(self) -> None:
        """The value rule (malformed_answers.value_shapes): a record or zone
        that is blank, an address or a drained region that is blank or
        listed twice, a record listed twice in either order, and addresses
        listed but none, are refused, never read. What may be empty is: no
        drains, nothing published, and a record published empty (a policy
        name whose backup names are deleted)."""
        good = {"version": 3, "written_at": time.time(), "mode": "mixed", "drained": ["us-east4", "europe-west4"],
                "published": [*self.PUBLISHED, {"zone": "quillrouter-com", "record": "api.quillrouter.com.",
                                                "addresses": ["203.0.113.1"]}],
                "addresses": ["203.0.113.1", "203.0.113.2"]}
        self.document(**good)
        self.assertEqual(len(balancer.read_membership().published), 2)
        for empty in ({"drained": []}, {"published": []},
                      {"published": [dict(self.PUBLISHED[0], addresses=[])]}):
            with self.subTest(may_be_empty=empty):
                self.document(**dict(good, **empty))
                balancer.read_membership()
        for label, answer in value_shapes(good, keys={"published": ("zone", "record")},
                                          may_be_empty=frozenset({"drained", "published", "published[].addresses"})):
            with self.subTest(value_rule=label):
                self.document(**answer)
                with self.assertRaises(ValueError) as raised:
                    balancer.read_membership()
                self.assertNotIsInstance(raised.exception, balancer.MembershipAbsent)
                self.assertNotIn("203.0.113", str(raised.exception))

    def test_where_it_is_kept(self) -> None:
        with mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": "/somewhere/m.json", "RUNNER_TEMP": "/runner"}):
            self.assertEqual(balancer.membership_file(), Path("/somewhere/m.json"))
        # Only where the caller says: a workflow's RUNNER_TEMP is no default,
        # since a file there would outlive the pass that wrote it.
        for unset in ({"QUILL_MEMBERSHIP_FILE": "", "RUNNER_TEMP": "/runner"},
                      {"QUILL_MEMBERSHIP_FILE": " ", "RUNNER_TEMP": ""}):
            with self.subTest(unset=unset), mock.patch.dict(os.environ, unset):
                self.assertIsNone(balancer.membership_file())
                # Nothing is written or removed then, and nothing can be read:
                # that is a failure, not "nothing handed over".
                balancer.write_membership(["203.0.113.1"], [], mode="mixed")
                balancer.clear_membership()
                with self.assertRaisesRegex(ValueError, "no handover file is configured") as refused:
                    balancer.read_membership()
                self.assertNotIsInstance(refused.exception, balancer.MembershipAbsent)
        self.assertFalse(Path("/runner").exists())

    def test_what_is_written_is_read_back(self) -> None:
        balancer.write_membership(
            ["203.0.113.2", "203.0.113.1"], {"us-east4": "rollout:7"}, now=1000.0, mode="only",
            published={("trustedrouter-com", "api.trustedrouter.com."): ["203.0.113.2", "203.0.113.1"],
                       ("trustedrouter-com", "api.trusted.trustedrouter.com."): []})
        self.assertTrue(self.path.is_file(), "the membership is written at its own path")
        self.assertEqual(json.loads(self.path.read_text()), {
            "version": 3, "written_at": 1000.0, "mode": "only", "drained": ["us-east4"],
            "published": [
                {"zone": "trustedrouter-com", "record": "api.trusted.trustedrouter.com.", "addresses": []},
                {"zone": "trustedrouter-com", "record": "api.trustedrouter.com.",
                 "addresses": ["203.0.113.1", "203.0.113.2"]}],
            "addresses": ["203.0.113.1", "203.0.113.2"]})
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(item.name for item in self.directory.iterdir()), ["membership.json"])
        read = balancer.read_membership(now=1600.0)
        self.assertEqual(read.addresses, ["203.0.113.1", "203.0.113.2"])
        self.assertEqual(read.mode, "only")
        self.assertEqual(read.drained, frozenset({"us-east4"}))
        self.assertEqual(read.published_in("trustedrouter-com", "api.trustedrouter.com."),
                         frozenset({"203.0.113.1", "203.0.113.2"}))
        self.assertEqual(read.published_in("trustedrouter-com", "api.trusted.trustedrouter.com."), frozenset())
        # A record the pass did not reconcile, or one of the same name in
        # another zone, is not one it published anything in.
        self.assertIsNone(read.published_in("trustedrouter-com", "api.confidential.trustedrouter.com."))
        self.assertIsNone(read.published_in("quillrouter-com", "api.trustedrouter.com."))
        # As fresh as allowed both ways: ten minutes old, a minute ahead.
        balancer.read_membership(now=940.0)
        # No membership handed over (the setting off): published records still are.
        balancer.write_membership(None, [], now=1000.0, mode="off", published={("z", "r."): ["203.0.113.9"]})
        read = balancer.read_membership(now=1000.0)
        self.assertIsNone(read.addresses)
        self.assertEqual(read.mode, "off")
        self.assertEqual(read.published_in("z", "r."), frozenset({"203.0.113.9"}))
        # A pass runs under one of the settings; anything else is refused,
        # and nothing is written.
        for mode in ("on", "", "OFF", None):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "one of the settings"):
                balancer.write_membership(None, [], now=1200.0, mode=mode)  # type: ignore[arg-type]
            self.assertEqual(json.loads(self.path.read_text())["written_at"], 1000.0)
        balancer.clear_membership()
        self.assertFalse(self.path.exists())
        balancer.clear_membership()  # nothing there: nothing happens

    def test_nothing_current_is_told_apart_from_a_file_that_cannot_be_used(self) -> None:
        now = time.time()
        absent = {
            "it is not there": (lambda: None, "no reconcile pass in this job handed anything over"),
            "it is too old": (lambda: self.document(written_at=now - 601), "601 s old"),
        }
        for name, (make, reason) in absent.items():
            with self.subTest(name):
                self.path.unlink(missing_ok=True)
                make()
                with self.assertRaisesRegex(balancer.MembershipAbsent, reason):
                    balancer.read_membership(now=now)

    def test_every_other_file_is_refused(self) -> None:
        now = time.time()
        cases = {
            "it is from the future": (lambda: self.document(written_at=now + 61), "-61 s old"),
            "it has no time": (lambda: self.document(written_at=None), "has no time"),
            "its time is a truth value": (lambda: self.document(written_at=True), "has no time"),
            # json writes and reads NaN and Infinity; NaN passes every age check.
            "its time is not a number": (lambda: self.document(written_at=float("nan")), "has no time"),
            "its time is infinitely old": (lambda: self.document(written_at=float("-inf")), "has no time"),
            "its time is infinitely late": (lambda: self.document(written_at=float("inf")), "has no time"),
            # An integer no float holds is no time either (round 8).
            "its time is too large for a float": (lambda: self.document(written_at=10 ** 400), "has no time"),
            # Version 2 said nothing of the setting the pass ran under.
            "it is of the version before": (lambda: self.document(version=2), "not of a version this reads"),
            "it is of an older version": (lambda: self.document(version=1), "not of a version this reads"),
            "it is of another version": (lambda: self.document(version=4), "not of a version this reads"),
            # JSON true equals 1 in Python.
            "its version is a truth value": (lambda: self.document(version=True), "not of a version this reads"),
            "it has no version": (lambda: self.document(version=None), "not of a version this reads"),
            "it is not JSON": (lambda: self.path.write_text("{", encoding="utf-8"), "is not JSON"),
            "it is not an object": (lambda: self.path.write_text("[]", encoding="utf-8"),
                                    "not of a version this reads"),
            "its addresses are not a list": (lambda: self.document(addresses="203.0.113.1"), "cannot be understood"),
            "its addresses are an empty list": (lambda: self.document(addresses=[]), "cannot be understood"),
            "an address is not text": (lambda: self.document(addresses=["203.0.113.1", 7]), "cannot be understood"),
            "its drains are not a list": (lambda: self.document(drained=None), "cannot be understood"),
            # Never taken for `off` (or for a setting that is on): the copy
            # goes on without the balancer's address only after `off`.
            "it names no setting": (lambda: self.document(mode=ABSENT), "cannot be understood"),
            "its setting is none": (lambda: self.document(mode=None), "cannot be understood"),
            "its setting is not one": (lambda: self.document(mode="on"), "cannot be understood"),
            "its setting is not text": (lambda: self.document(mode=["off"]), "cannot be understood"),
            "it has no published records": (lambda: self.document(published=None), "cannot be understood"),
            "a published record has no zone": (
                lambda: self.document(published=[{"record": "r.", "addresses": []}]), "cannot be understood"),
            "a published record has more": (
                lambda: self.document(published=[dict(self.PUBLISHED[0], drained=[])]), "cannot be understood"),
            "a published address is not text": (
                lambda: self.document(published=[dict(self.PUBLISHED[0], addresses=[7])]), "cannot be understood"),
            "a published record is not an object": (
                lambda: self.document(published=["api.trustedrouter.com."]), "cannot be understood"),
            "a published record is a list of its field names": (
                lambda: self.document(published=[["zone", "record", "addresses"]]), "cannot be understood"),
            "a published zone is not text": (
                lambda: self.document(published=[dict(self.PUBLISHED[0], zone=5)]), "cannot be understood"),
            "a published record name is not text": (
                lambda: self.document(published=[dict(self.PUBLISHED[0], record=["r."])]), "cannot be understood"),
            "a record is published twice": (
                lambda: self.document(published=self.PUBLISHED * 2), "names a record twice"),
            "others can write it": (lambda: (self.document(), self.path.chmod(0o620)), "no one else can write"),
            "anyone can write it": (lambda: (self.document(), self.path.chmod(0o602)), "no one else can write"),
            "it is a directory": (lambda: self.path.mkdir(), "not a plain file"),
            # Refused before it is opened: a read of a pipe with no writer
            # would wait for ever.
            "it is a pipe": (lambda: os.mkfifo(self.path, 0o600), "not a plain file"),
            "it is larger than a membership can be": (
                lambda: self.document(addresses=["203.0.113.1"] * 6000), "larger than 65536 bytes"),
            "it is not text": (lambda: self.path.write_bytes(b"\xff\xfe"), "could not be read"),
        }
        for name, (make, reason) in cases.items():
            with self.subTest(name):
                if self.path.is_dir() and not self.path.is_symlink():
                    self.path.rmdir()
                else:
                    self.path.unlink(missing_ok=True)
                make()
                with self.assertRaisesRegex(ValueError, reason) as refused:
                    balancer.read_membership(now=now)
                # Something is wrong: never "nothing handed over".
                self.assertNotIsInstance(refused.exception, balancer.MembershipAbsent)
                # It says why, never what the file holds.
                self.assertNotIn("203.0.113", str(refused.exception))

    def test_a_write_leaves_nothing_behind_and_follows_no_name_left_for_it(self) -> None:
        # A write that fails part way leaves no temporary file, and the old
        # membership, if any, stands as it was.
        self.document()
        before = self.path.read_bytes()
        for failing in ("json.dump", "os.replace"):
            with self.subTest(failing=failing):
                target = balancer.json if failing == "json.dump" else balancer.os
                with mock.patch.object(target, failing.split(".")[1], side_effect=OSError(28, "no space")), \
                        self.assertRaises(OSError):
                    balancer.write_membership(["203.0.113.9"], [], mode="mixed")
                self.assertEqual(sorted(item.name for item in self.directory.iterdir()), ["membership.json"])
                self.assertEqual(self.path.read_bytes(), before)
        # The temporary file is a new one of its own, made exclusively: a
        # link someone left under the name the old code used is not
        # followed, and its target is untouched.
        target = self.directory / "elsewhere"
        target.write_text("untouched", encoding="utf-8")
        (self.directory / f"membership.json.{os.getpid()}.tmp").symlink_to(target)
        balancer.write_membership(["203.0.113.1", "203.0.113.2"], [], mode="mixed")
        self.assertEqual(target.read_text(encoding="utf-8"), "untouched")
        self.assertEqual(balancer.read_membership().addresses, ["203.0.113.1", "203.0.113.2"])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_a_link_or_a_file_of_another_user_is_refused_before_a_byte_is_read(self) -> None:
        self.document()
        target = self.directory / "elsewhere.json"
        self.path.rename(target)
        self.path.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "is a link"):
            balancer.read_membership()
        self.path.unlink()
        target.rename(self.path)
        balancer.read_membership()
        opened: list[str] = []
        real_fdopen = balancer.os.fdopen

        def fdopen(*args: object, **kwargs: object):
            handle = real_fdopen(*args, **kwargs)
            read = handle.read

            def reading(*a: object) -> bytes:
                opened.append("read")
                return read(*a)

            handle.read = reading  # type: ignore[method-assign]
            return handle

        for name, patch in (("another user", mock.patch.object(balancer.os, "getuid", return_value=os.getuid() + 1)),
                            ("others can write it", contextlib.nullcontext())):
            with self.subTest(name):
                if name == "others can write it":
                    self.path.chmod(0o622)
                opened.clear()
                with patch, mock.patch.object(balancer.os, "fdopen", side_effect=fdopen), \
                        self.assertRaisesRegex(ValueError, "not a plain file of this user's"):
                    balancer.read_membership()
                self.assertEqual(opened, [])


class CapacityTests(ModuleTest):
    def test_a_backend_is_set_to_0_and_read_back(self) -> None:
        self.assertEqual(balancer.set_capacity("us-east4", 0), "changed")
        self.assertEqual(self.gcloud.capacities["us-east4"], 0.0)
        self.assertEqual(self.gcloud.mutations(), [[
            "gcloud", "compute", "backend-services", "update-backend", "tr-gateway-backend",
            "--global", "--instance-group=quill-enclave-mig-useast4",
            "--instance-group-region=us-east4", "--capacity-scaler=0",
            "--project", "quill-cloud-proxy", "--quiet",
        ]])
        # Read before, changed, read after: the other regions were not touched.
        self.assertEqual({r: c for r, c in self.gcloud.capacities.items() if r != "us-east4"},
                         {"us-central1": 1.0, "europe-west4": 1.0, "us-west1": 1.0})

    def test_nothing_is_changed_when_it_already_reads_as_asked(self) -> None:
        self.gcloud.capacities["us-east4"] = 0.0
        self.assertEqual(balancer.set_capacity("us-east4", 0), "unchanged")
        self.assertEqual(balancer.set_capacity("us-central1", 1), "unchanged")
        self.assertEqual(self.gcloud.mutations(), [])

    def test_a_region_that_is_not_a_backend_is_reported_and_left_alone(self) -> None:
        self.gcloud.capacities.pop("us-west1")
        self.assertEqual(balancer.set_capacity("us-west1", 0), "absent")
        self.assertEqual(self.gcloud.mutations(), [])

    def test_a_conflicting_writer_is_retried_from_a_fresh_read(self) -> None:
        self.gcloud.conflicts = 2
        self.assertEqual(balancer.set_capacity("us-east4", 0), "changed")
        self.assertEqual(len(self.gcloud.mutations()), 3)
        # A change waits twice a read's backoff: two seconds, then four.
        self.assertEqual(balancer._sleep.call_args_list, [mock.call(2.0), mock.call(4.0)])

    def test_a_change_that_does_not_read_back_is_a_failure(self) -> None:
        self.gcloud.update_takes_effect = False
        with self.assertRaises(balancer.Unreadable):
            balancer.set_capacity("us-east4", 0)
        self.gcloud.update_takes_effect = True
        self.gcloud.capacities["us-east4"] = None
        self.gcloud.fail = {"update-backend": 99}
        with self.assertRaises(balancer.Unreadable):
            balancer.set_capacity("us-east4", 0)

    def test_an_unknown_capacity_is_never_taken_for_the_one_asked(self) -> None:
        self.gcloud.capacities["us-east4"] = None
        self.assertEqual(balancer.set_capacity("us-east4", 0), "changed")
        self.assertEqual(len(self.gcloud.mutations()), 1)

    def test_only_0_and_1_can_be_asked_for(self) -> None:
        for value in (0.5, 2, -1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                balancer.set_capacity("us-east4", value)
        self.assertEqual(self.gcloud.commands, [])


class PrerollTests(ModuleTest):
    def run_preroll(self, region: str = "us-east4") -> tuple[int, str]:
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = balancer.main(["preroll", region])
        return code, err.getvalue()

    def test_with_the_setting_off_it_reads_the_setting_and_the_canonical_records_and_nothing_else(self) -> None:
        self.gcloud.a_records = {"api.trustedrouter.com.": {"rrdatas": ["203.0.113.1", "203.0.113.2"]}}
        self.assertEqual(self.run_preroll(), (0, ""))
        tail = ["--project", "quill-cloud-proxy", "--format=json"]
        self.assertEqual(self.gcloud.commands, [
            ["gcloud", "dns", "record-sets", "list", "--zone", "trustedrouter-com", "--name",
             balancer.STATE_RECORD, "--type", "TXT", *tail],
            ["gcloud", "compute", "addresses", "describe", balancer.ADDRESS, "--global", *tail],
            ["gcloud", "dns", "record-sets", "list", "--zone", "trustedrouter-com", "--name",
             "api.trustedrouter.com.", "--type", "A", *tail],
            ["gcloud", "dns", "record-sets", "list", "--zone", "quillrouter-com", "--name",
             "api.quillrouter.com.", "--type", "A", *tail],
            ["gcloud", "dns", "record-sets", "list", "--zone", "exchange-nytokenexchange-com", "--name",
             "api.nytokenexchange.com.", "--type", "A", *tail],
        ])

    def test_with_the_setting_off_a_record_that_still_holds_the_address_needs_capacity_0(self) -> None:
        # The way back is not finished: callers still reach the balancer.
        for name, record in (("api.trustedrouter.com.", {"rrdatas": [ADDRESS]}),
                             ("api.quillrouter.com.", {"rrdatas": ["203.0.113.1", ADDRESS]}),
                             # The plain NYTE name takes it under `mixed` and `only` too.
                             ("api.nytokenexchange.com.", {"rrdatas": [ADDRESS]}),
                             ("api.trustedrouter.com.", {"routingPolicy": {"geo": {"items": [
                                 {"location": "us-east4", "rrdatas": [ADDRESS]}]}}}),
                             # A GEO item's health-checked targets are addresses too.
                             ("api.trustedrouter.com.", {"routingPolicy": {"geo": {"items": [
                                 {"location": "us-east4",
                                  "healthCheckedTargets": {"externalEndpoints": [ADDRESS]}}]}}})):
            with self.subTest(name=name, record=record):
                self.gcloud.a_records = {name: record}
                self.gcloud.capacities["us-east4"] = 1.0
                code, message = self.run_preroll()
                self.assertEqual(code, 1)
                self.assertIn(f"the balancer is published (off, but {name} still hold its address)", message)
                self.assertNotIn(ADDRESS, message)
                self.gcloud.capacities["us-east4"] = 0.0
                self.assertEqual(self.run_preroll(), (0, ""))
        # Unknown is not "out of every record".
        self.gcloud.capacities["us-east4"] = 1.0
        for failing in ("addresses describe", "--type A"):
            with self.subTest(failing=failing):
                self.gcloud.fail = {failing: 99}
                self.assertEqual(self.run_preroll()[0], 1)
        self.gcloud.fail = {}
        with self.subTest("an answer that is not a list"):
            self.gcloud.a_list_answer = {"name": "api.trustedrouter.com.", "rrdatas": [ADDRESS]}
            code, message = self.run_preroll()
            self.assertEqual(code, 1)
            self.assertIn("could not be read: the answer is not a list of record sets", message)
        self.gcloud.a_list_answer = None
        # An empty answer is not an absent record, and a record that cannot
        # be understood is not one without the address.
        for answer, reason in ((None, "not a list of record sets"),
                               ([{"name": "api.trustedrouter.com.", "type": "A", "rrdatas": None}],
                                "has no list of values"),
                               ([{"name": "api.trustedrouter.com.", "type": "A",
                                  "routingPolicy": {"wrr": {}}}], "unsupported DNS routing policy")):
            with self.subTest(answer=answer), mock.patch.object(balancer, "gcloud_json", return_value=answer), \
                    self.assertRaisesRegex(balancer.Unreadable, reason) as raised:
                balancer.records_holding(ADDRESS)
            self.assertNotIn(ADDRESS, str(raised.exception))
        # Through the real reader: gcloud's empty answer and one that is
        # not a list are a record that cannot be read, never an absent one.
        for stdout in ("", "  \n", "{}", '{"error": 1}', "null"):
            with self.subTest(stdout=stdout), \
                    mock.patch.object(balancer, "_run", return_value=subprocess.CompletedProcess(
                        [], 0, stdout=stdout, stderr="")), mock.patch.object(balancer, "_sleep"), \
                    self.assertRaisesRegex(balancer.Unreadable, "could not be read|empty|not JSON") as raised:
                balancer.records_holding(ADDRESS)
            self.assertNotIn(ADDRESS, str(raised.exception))
        self.assertEqual(self.gcloud.mutations(), [])

    def test_a_published_balancer_needs_the_region_at_capacity_0(self) -> None:
        self.gcloud.state_values = ['"v3;balancer=mixed"']
        code, message = self.run_preroll()
        self.assertEqual(code, 1)
        self.assertIn("not at capacity 0", message)
        self.assertIn("--set-drain-region", message)
        self.gcloud.capacities["us-east4"] = None
        self.assertEqual(self.run_preroll()[0], 1)
        self.gcloud.capacities["us-east4"] = 0.0
        self.assertEqual(self.run_preroll(), (0, ""))
        # A group that is no backend takes no balancer traffic.
        self.gcloud.capacities.pop("us-west1")
        self.assertEqual(self.run_preroll("us-west1"), (0, ""))
        self.assertEqual(self.gcloud.mutations(), [])

    def test_what_cannot_be_read_refuses_the_roll(self) -> None:
        self.gcloud.fail = {"dns record-sets list": 99}
        self.assertEqual(self.run_preroll()[0], 1)
        self.gcloud.fail = {"backend-services describe": 99}
        self.gcloud.state_values = ['"v3;balancer=only"']
        self.assertEqual(self.run_preroll()[0], 1)

    def test_mode_prints_the_setting(self) -> None:
        self.gcloud.state_values = ['"v3;balancer=mixed"']
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(balancer.main(["mode"]), 0)
        self.assertEqual(out.getvalue(), "mixed\n")
        self.gcloud.fail = {"dns record-sets list": 99}
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(balancer.main(["mode"]), 1)
        self.assertEqual(out.getvalue(), "")


# Probes against real sockets ----------------------------------------------

OPENSSL_CONFIG = """[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = localhost
[ext]
subjectAltName = DNS:localhost
"""


class Server:
    """A TLS server on the loopback interface. `swallow_line` models a gateway
    behind a balancer that does NOT write the PROXY line: it takes the first
    line off the stream, whoever wrote it, and then speaks TLS."""

    def __init__(self, cert: Path, key: Path, *, swallow_line: bool) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.swallow_line = swallow_line
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        while True:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(raw,), daemon=True).start()

    def handle(self, raw: socket.socket) -> None:
        raw.settimeout(5)
        try:
            if self.swallow_line and raw.recv(6, socket.MSG_PEEK) == b"PROXY ":
                line = b""
                while not line.endswith(b"\r\n") and len(line) < 108:
                    line += raw.recv(1)
            with self.context.wrap_socket(raw, server_side=True) as tls:
                tls.recv(1)
        except (OSError, ssl.SSLError):
            pass
        finally:
            with contextlib.suppress(OSError):
                raw.close()

    def close(self) -> None:
        self.listener.close()


class ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("openssl") is None:
            raise AssertionError("openssl is required to make the probe tests' certificate")
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        folder = Path(cls.directory.name)
        (folder / "openssl.cnf").write_text(OPENSSL_CONFIG)
        cls.cert, cls.key = folder / "cert.pem", folder / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-keyout", str(cls.key), "-out", str(cls.cert), "-config", str(folder / "openssl.cnf")],
            check=True, capture_output=True, timeout=60,
        )
        cls.trusting = ssl.create_default_context(cafile=str(cls.cert))
        cls.writes_the_line = Server(cls.cert, cls.key, swallow_line=False)
        cls.takes_any_line = Server(cls.cert, cls.key, swallow_line=True)
        cls.addClassCleanup(cls.writes_the_line.close)
        cls.addClassCleanup(cls.takes_any_line.close)
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        cls.closed_port = closed.getsockname()[1]
        closed.close()

    def control(self, port: int, **kwargs: object) -> bool:
        return balancer.control_handshake("127.0.0.1", "localhost", port=port, timeout=3,
                                          context=kwargs.pop("context", self.trusting), **kwargs)

    def spoof(self, port: int) -> bool:
        return balancer.spoof_handshake("127.0.0.1", "localhost", port=port, timeout=3)

    def test_a_gateway_that_expects_tls_first_refuses_our_line(self) -> None:
        # What the balancer's own line makes of ours: bytes where TLS belongs.
        self.assertTrue(self.control(self.writes_the_line.port))
        self.assertFalse(self.spoof(self.writes_the_line.port))

    def test_a_path_that_takes_our_line_for_the_balancers_completes_the_handshake(self) -> None:
        self.assertTrue(self.control(self.takes_any_line.port))
        self.assertTrue(self.spoof(self.takes_any_line.port))

    def test_a_dead_path_refuses_both_which_is_why_the_control_exists(self) -> None:
        self.assertFalse(self.control(self.closed_port))
        self.assertFalse(self.spoof(self.closed_port))

    def test_the_control_checks_the_certificate_and_the_spoof_does_not(self) -> None:
        self.assertFalse(self.control(self.writes_the_line.port, context=ssl.create_default_context()))
        self.assertTrue(self.spoof(self.takes_any_line.port))

    def test_the_line_sent_is_one_valid_proxy_v1_line_of_documentation_addresses(self) -> None:
        self.assertEqual(balancer.SPOOF_LINE, b"PROXY TCP4 192.0.2.1 192.0.2.2 12345 443\r\n")
        self.assertLessEqual(len(balancer.SPOOF_LINE), 107)


class StandingProbeTests(unittest.TestCase):
    def run_probe(self, *, address: object = ADDRESS, spoof: bool = False, control: bool = True) -> tuple[int, str]:
        side_effect = address if isinstance(address, Exception) else None
        with mock.patch.object(balancer, "address", return_value=address, side_effect=side_effect), \
                mock.patch.object(balancer, "spoof_handshake", return_value=spoof) as spoofed, \
                mock.patch.object(balancer, "control_handshake", return_value=control), \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            code = balancer.main(["spoof-probe"])
        if not isinstance(address, Exception):
            spoofed.assert_called_once_with(ADDRESS, "api.trustedrouter.com")
        return code, out.getvalue() + err.getvalue()

    def test_refused_with_the_control_passing_is_ok(self) -> None:
        code, output = self.run_probe()
        self.assertEqual(code, 0)
        self.assertTrue(output.startswith("ok: "))

    def test_a_completed_handshake_fails_with_one_generic_line(self) -> None:
        code, output = self.run_probe(spoof=True)
        self.assertEqual(code, 1)
        self.assertEqual(output, balancer.GENERIC_FAILURE + "\n")
        # It names the runbook and says nothing about what was found.
        for word in ("PROXY", "spoof", "header", "address", "handshake", "caller"):
            self.assertNotIn(word, output)

    def test_it_fails_even_when_the_control_does_not_pass(self) -> None:
        self.assertEqual(self.run_probe(spoof=True, control=False)[0], 1)

    def test_a_path_that_is_down_or_unreadable_is_inconclusive_not_ok(self) -> None:
        for kwargs in ({"control": False}, {"address": balancer.Unreadable("no")}):
            code, output = self.run_probe(**kwargs)
            self.assertEqual(code, 0)
            self.assertTrue(output.startswith("inconclusive: "), output)

    def test_no_outcome_prints_the_address(self) -> None:
        for kwargs in ({}, {"spoof": True}, {"control": False}, {"address": balancer.Unreadable(ADDRESS)}):
            self.assertNotIn(ADDRESS, self.run_probe(**kwargs)[1])
        self.assertEqual(balancer.redact(f"a {ADDRESS} b {ADDRESS}", ADDRESS), "a <balancer> b <balancer>")
        self.assertEqual(balancer.redact("nothing", None), "nothing")


# The build job's tag script --------------------------------------------------

STUBS = {
    "git": '#!/bin/bash\necho "git $*" >> "${COMMAND_LOG}"\nexit "${GIT_STATUS:-0}"\n',
    "skopeo": '#!/bin/bash\necho "skopeo $*" >> "${COMMAND_LOG}"\n[ "${SKOPEO_STATUS:-0}" = 0 ] || exit 1\nprintf \'%s\' "${TAGS}"\n',
    "gcloud": (
        '#!/bin/bash\necho "gcloud $*" >> "${COMMAND_LOG}"\n'
        'case "$*" in\n'
        '  *"images describe"*) printf \'%s\\n\' "${TAG_NAMES:-}" ;;\n'
        '  *"tags add"*) exit "${ADD_STATUS:-0}" ;;\n'
        'esac\n'
    ),
    "sleep": "#!/bin/bash\nexit 0\n",
}
REPOSITORY = "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi"
DIGEST = "sha256:" + "d" * 64
OTHER = "sha256:" + "e" * 64


class TagScriptTests(unittest.TestCase):
    def tag(self, *, tags: list[str] | None = None, arguments: list[str] | None = None,
            **environment: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        self.assertIsNotNone(shutil.which("jq"), "jq is required by the script under test")
        with tempfile.TemporaryDirectory() as directory:
            bin_dir = Path(directory) / "bin"
            bin_dir.mkdir()
            for name, body in STUBS.items():
                (bin_dir / name).write_text(body)
                (bin_dir / name).chmod(0o755)
            (bin_dir / "python3").symlink_to(sys.executable)
            (bin_dir / "jq").symlink_to(shutil.which("jq"))
            log = Path(directory) / "commands.log"
            result = subprocess.run(
                ["/bin/bash", str(ROOT / "tools/tag-proxy-line-image.sh"),
                 *(arguments or [REPOSITORY, DIGEST, "abc1234"])],
                env={**WATCH, "PATH": f"{bin_dir}:/usr/bin:/bin", "COMMAND_LOG": str(log),
                     "TMPDIR": tempfile.gettempdir(),
                     "TAGS": json.dumps({"Tags": tags if tags is not None else ["gcp-release-abc1234"]}),
                     **environment},
                capture_output=True, text=True, timeout=60,
            )
            return result, (log.read_text().splitlines() if log.exists() else [])

    def test_an_image_whose_commit_descends_from_the_floor_is_tagged(self) -> None:
        result, commands = self.tag()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(commands, [
            f"git merge-base --is-ancestor {balancer.FLOOR_COMMIT} HEAD",
            f"skopeo list-tags docker://{REPOSITORY}",
            f"gcloud artifacts docker tags add {REPOSITORY}@{DIGEST} {REPOSITORY}:gcp-proxy-line-abc1234 --quiet",
        ])

    def test_an_image_from_before_the_floor_is_left_unmarked(self) -> None:
        result, commands = self.tag(GIT_STATUS="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("is not marked", result.stdout)
        self.assertEqual(len(commands), 1)

    def test_history_that_cannot_answer_fails_the_build(self) -> None:
        # A shallow checkout: unknown must not read as "older than the floor".
        result, commands = self.tag(GIT_STATUS="128")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(commands), 1)

    def test_an_existing_tag_is_kept_only_if_it_names_this_digest(self) -> None:
        tags = ["gcp-release-abc1234", "gcp-proxy-line-abc1234"]
        result, commands = self.tag(tags=tags, TAG_NAMES=DIGEST)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any("tags add" in command for command in commands))
        result, commands = self.tag(tags=tags, TAG_NAMES=OTHER)
        self.assertEqual(result.returncode, 1)
        self.assertIn("refusing to move it", result.stderr)
        self.assertFalse(any("tags add" in command for command in commands))

    def test_a_tag_that_cannot_be_written_fails_after_three_attempts(self) -> None:
        result, commands = self.tag(ADD_STATUS="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(sum("tags add" in command for command in commands), 3)
        result, commands = self.tag(SKOPEO_STATUS="1")
        self.assertEqual(result.returncode, 1)
        self.assertFalse(any("tags add" in command for command in commands))

    def test_malformed_arguments_are_refused_before_anything_runs(self) -> None:
        for arguments in ([REPOSITORY, "sha256:short", "abc1234"], [REPOSITORY, DIGEST, "not-hex"],
                          [REPOSITORY, DIGEST]):
            result, commands = self.tag(arguments=arguments)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(commands, [])

    def test_the_build_job_runs_it_with_the_released_digest(self) -> None:
        workflow = (ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text()
        # Bounded: the script's registry calls have no timeout of their own.
        step = ('      - name: Mark the image as reading the balancer\'s PROXY line\n'
                '        timeout-minutes: 5\n'
                '        run: bash tools/tag-proxy-line-image.sh "${IMAGE_REF%:*}" "${DIGEST}" "${SHA}"\n')
        self.assertEqual(workflow.count(step), 1)
        # After the digest is resolved and before any trust artifact names it;
        # in the job that checks out the whole history.
        self.assertLess(workflow.index("name: Resolve image digest"), workflow.index(step))
        self.assertLess(workflow.index(step), workflow.index("name: Build verified transitional Stage D accepted set"))
        build = workflow[workflow.index("  build-and-release:"):workflow.index(step)]
        self.assertIn("fetch-depth: 0", build)
        self.assertIn('      - "tools/tag-proxy-line-image.sh"\n', workflow)
        self.assertEqual(len(balancer.FLOOR_COMMIT), 40)


class StrictReaderTests(unittest.TestCase):
    """Every reader of this module, fed every answer that says nothing
    (malformed_answers) through its real command runner (gcloud_json over
    _run): each raises Unreadable (or Refused), and each guard on top of it
    refuses: no roll into a region the balancer may still serve, no
    capacity reported set that did not read back. Nothing raised or printed
    says what the answer held. Only a well-formed empty listing is an absent
    record, and a well-formed answer still reads."""

    STATE, CANONICAL = balancer.STATE_RECORD, balancer.CANONICAL_RECORDS[0][1]

    def setUp(self) -> None:
        patch = mock.patch.object(balancer, "_sleep")
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_read_that_fails_by_itself_near_a_deadline_is_not_one_the_deadline_cut(self) -> None:
        # Every attempt gets less than its own timeout, and none is cut: the
        # command does not start.
        with mock.patch.object(balancer, "_monotonic", return_value=1000.0), \
                mock.patch.object(balancer, "_run", side_effect=FileNotFoundError("gcloud")) as run, \
                self.assertRaises(balancer.Unreadable) as raised:
            balancer.gcloud_json(["compute", "addresses", "describe"], deadline=1009.0)
        self.assertEqual([call.args[1] for call in run.call_args_list], [9.0] * 3)
        self.assertIs(type(raised.exception), balancer.Unreadable)

    def test_the_last_attempt_alone_says_whether_the_deadline_cut_the_read_short(self) -> None:
        # An attempt that the deadline cut short, then two that failed by
        # themselves, on a clock that does not move: the read failed. In any
        # other order the last attempt is the one cut short, or none is.
        cut = subprocess.TimeoutExpired(["gcloud"], 9.0)
        failed = subprocess.CompletedProcess(["gcloud"], 1, "", "")
        missing = FileNotFoundError("gcloud")
        for attempts, kind, said in (
            ((cut, failed, failed), balancer.Unreadable, "failed after 3 attempts (exit status 1)"),
            ((cut, cut, failed), balancer.Unreadable, "failed after 3 attempts (exit status 1)"),
            ((failed, cut, missing), balancer.Unreadable, "failed after 3 attempts (FileNotFoundError)"),
            ((failed, failed, cut), balancer.DeadlineReached, "reached its deadline after 3 attempts (TimeoutExpired)"),
            ((cut, failed, cut), balancer.DeadlineReached, "reached its deadline after 3 attempts (TimeoutExpired)"),
        ):
            with self.subTest(attempts=attempts), \
                    mock.patch.object(balancer, "_monotonic", return_value=1000.0), \
                    mock.patch.object(balancer, "_run", side_effect=attempts):
                with self.assertRaises(balancer.Unreadable) as raised:
                    balancer.gcloud_json(["compute", "addresses", "describe"], deadline=1009.0)
                self.assertIs(type(raised.exception), kind)
                self.assertEqual(str(raised.exception), f"gcloud compute addresses describe {said}")

    def read(self, answer_for: Callable[[list[str]], str], call: Callable[[], object]) -> tuple[object, str]:
        """call(), with gcloud printing `answer_for(command)`: what it
        returned or raised, and what it printed."""
        printed = io.StringIO()
        with mock.patch.object(balancer, "_run", side_effect=lambda command, timeout: completed(answer_for(command))), \
                contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            try:
                outcome: object = call()
            except Exception as exc:  # noqa: BLE001 - the outcome under test
                outcome = exc
        return outcome, printed.getvalue()

    def assert_unreadable(self, outcome: object, printed: str,
                          kinds: tuple[type, ...] = (balancer.Unreadable,)) -> None:
        self.assertIsInstance(outcome, kinds)
        assert isinstance(outcome, BaseException)
        shown = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
        self.assertFalse(leaks(shown + printed), shown + printed)

    @staticmethod
    def production(state: str = "[]", canonical: str = "[]", address: str | None = None,
                   backend: str | None = None) -> Callable[[list[str]], str]:
        """gcloud's answers: the drain record, the canonical record (the
        others are absent), the address resource and the backend service."""
        address = json.dumps({"name": balancer.ADDRESS, "address": ADDRESS}) if address is None else address
        backend = json.dumps(service()) if backend is None else backend

        def answer(command: list[str]) -> str:
            if "record-sets" in command:
                name = command[command.index("--name") + 1]
                return {StrictReaderTests.STATE: state, StrictReaderTests.CANONICAL: canonical}.get(name, "[]")
            if "addresses" in command:
                return address
            if "backend-services" in command:
                return backend
            raise AssertionError(f"unexpected command: {command}")
        return answer

    def test_an_empty_answer_is_a_read_that_failed_and_is_tried_again(self) -> None:
        answers = iter(["", " \n", "[]"])
        self.assertEqual(self.read(lambda command: next(answers), lambda: balancer.gcloud_json(["x"]))[0], [])
        for label, answer in NOTHING:
            with self.subTest(answer=label):
                calls: list[list[str]] = []
                outcome, printed = self.read(lambda command: calls.append(command) or answer,
                                             lambda: balancer.gcloud_json(["dns", "record-sets", "list"]))
                self.assert_unreadable(outcome, printed)
                self.assertEqual(len(calls), balancer.READ_ATTEMPTS)

    def test_a_setting_that_says_nothing_is_not_off(self) -> None:
        for label, answer in (*cloud_dns_listings(self.STATE, "TXT", '"v2"'), *drain_payloads(self.STATE)):
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(self.production(state=answer), balancer.current_mode))
        for label, answer in cloud_dns_absent(self.STATE, "TXT", '"v3;balancer=only"'):
            with self.subTest(absent=label):
                self.assertEqual(self.read(self.production(state=answer), balancer.current_mode)[0], "off")
        mixed = json.dumps([{"name": self.STATE, "type": "TXT", "rrdatas": ['"v3;balancer=mixed"']}])
        self.assertEqual(self.read(self.production(state=mixed), balancer.current_mode)[0], "mixed")

    def test_a_canonical_record_that_says_nothing_is_not_one_without_the_balancer(self) -> None:
        for label, answer in cloud_dns_listings(self.CANONICAL, "A", "203.0.113.5"):
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(self.production(canonical=answer),
                                                  lambda: balancer.records_holding(ADDRESS)))
        for label, answer in cloud_dns_absent(self.CANONICAL, "A", ADDRESS):
            with self.subTest(absent=label):
                self.assertEqual(self.read(self.production(canonical=answer),
                                           lambda: balancer.records_holding(ADDRESS))[0], [])
        holding = json.dumps([{"name": self.CANONICAL, "type": "A", "rrdatas": ["203.0.113.5", ADDRESS]}])
        self.assertEqual(self.read(self.production(canonical=holding),
                                   lambda: balancer.records_holding(ADDRESS))[0], [self.CANONICAL])

    def test_the_roll_guard_refuses_whatever_says_nothing(self) -> None:
        off = json.dumps([{"name": self.STATE, "type": "TXT", "rrdatas": ['"v2"']}])
        mixed = json.dumps([{"name": self.STATE, "type": "TXT", "rrdatas": ['"v3;balancer=mixed"']}])
        holding = json.dumps([{"name": self.CANONICAL, "type": "A", "rrdatas": [ADDRESS]}])
        drained = json.dumps(service({"us-east4": 0.0}))
        cases: list[tuple[str, Callable[[list[str]], str]]] = []
        cases += [(f"the setting: {label}", self.production(state=answer, backend=drained))
                  for label, answer in cloud_dns_listings(self.STATE, "TXT", '"v2"')]
        cases += [(f"off, the canonical record: {label}", self.production(state=off, canonical=answer))
                  for label, answer in cloud_dns_listings(self.CANONICAL, "A", "203.0.113.5")]
        cases += [(f"off, the address: {label}", self.production(state=off, address=answer))
                  for label, answer in (*NOT_AN_OBJECT, ("no address", json.dumps({"name": balancer.ADDRESS})),
                                        ("an address that is not text", json.dumps({"address": [SENTINEL]})),
                                        ("an address that is not one", json.dumps({"address": SENTINEL + ".1"})))]
        backend_shapes = [*NOT_AN_OBJECT, ("no name", json.dumps({"backends": []})),
                          ("backends that are not a list", json.dumps(service(backends=SENTINEL))),
                          ("backends null", json.dumps(service(backends=None))),
                          ("backends a number", json.dumps(service(backends=5))),
                          ("a backend that is not an object", json.dumps(service(backends=[SENTINEL]))),
                          ("a backend without a group", json.dumps(service(backends=[{"capacityScaler": 0}]))),
                          ("a group that is not text", json.dumps(service(backends=[{"group": 5}])))]
        for label, answer in backend_shapes:
            cases.append((f"mixed, the backend service: {label}", self.production(state=mixed, backend=answer)))
            cases.append((f"off and held, the backend service: {label}",
                          self.production(state=off, canonical=holding, backend=answer)))
        # The value rule: a backend service and an address one value away
        # from well-formed ones (a blank name or group, no backends listed,
        # a region listed twice, a blank address) refuse the roll.
        served = service({"us-central1": 1.0, "us-east4": 0.0, "europe-west4": 1.0})
        for label, answer in value_shapes(served, keys={"backends": ("group",)},
                                          unread=frozenset({"description", "backends[].balancingMode"})):
            cases.append((f"mixed, the backend service, the value rule: {label}",
                          self.production(state=mixed, backend=json.dumps(answer))))
        for label, answer in value_shapes({"name": balancer.ADDRESS, "address": ADDRESS},
                                          unread=frozenset({"name"})):
            cases.append((f"off, the address, the value rule: {label}",
                          self.production(state=off, address=json.dumps(answer))))
        # A capacity that is not a number is unknown: neither drained nor serving.
        for label, capacity in (("text", "0"), ("true", True), ("false", False), ("null", None),
                                ("missing", "missing")):
            backend = {"group": group_url("us-east4")}
            if capacity != "missing":
                backend["capacityScaler"] = capacity
            cases.append((f"mixed, a capacity that is {label}",
                          self.production(state=mixed, backend=json.dumps(service(backends=[backend])))))
        for label, answer_for in cases:
            with self.subTest(case=label):
                code, printed = self.read(answer_for, lambda: balancer.preroll("us-east4"))
                self.assertEqual(code, 1, printed)
                self.assertFalse(leaks(printed) or ADDRESS in printed, printed)
        # Positive controls: under off with no record holding the address it
        # rolls without reading the backends; drained, it rolls; a region
        # that is no backend (a service that lists none) is not served.
        for label, answer_for in (
                ("off, held by no record", self.production(state=off, backend="not read")),
                ("absent setting, held by no record", self.production(backend="not read")),
                ("mixed, drained", self.production(state=mixed, backend=drained)),
                ("mixed, drained among others", self.production(state=mixed, backend=json.dumps(served))),
                ("off and held, drained", self.production(state=off, canonical=holding, backend=drained)),
                ("mixed, no backends", self.production(state=mixed, backend=json.dumps(
                    {"name": balancer.BACKEND_SERVICE})))):
            with self.subTest(well_formed=label):
                self.assertEqual(self.read(answer_for, lambda: balancer.preroll("us-east4")), (0, ""))

    def test_a_health_listing_that_says_nothing_is_not_an_empty_one(self) -> None:
        instance = f"{COMPUTE}/zones/us-east4-a/instances/e-1"

        def entry(**fields: object) -> dict[str, object]:
            return {"backend": group_url("us-east4"),
                    "status": {"healthStatus": [{"instance": instance, "healthState": "HEALTHY"}]}, **fields}

        shapes = [*NOTHING, ("null", "null"), ("an object", "{}"), ("[null]", "[null]"), ("[1]", "[1]"),
                  ("[{}]", "[{}]")]
        shapes += [(label, json.dumps([value])) for label, value in (
            ("a backend that is not text", entry(backend=5)),
            ("no status", {"backend": group_url("us-east4")}),
            ("a status that is not an object", entry(status=SENTINEL)),
            ("health that is not a list", entry(status={"healthStatus": SENTINEL})),
            ("health of [1]", entry(status={"healthStatus": [1]})),
            ("health of [{}]", entry(status={"healthStatus": [{}]})),
            ("an instance that is not text", entry(status={"healthStatus": [{"instance": 5, "healthState": "HEALTHY"}]})),
            ("a state that is not text", entry(status={"healthStatus": [{"instance": instance, "healthState": 5}]})),
        )]
        for label, answer in shapes:
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, balancer.health))
        # Positive controls: a group with no instances lists no healthStatus.
        self.assertEqual(self.read(lambda command: json.dumps([entry(status={"kind": "health"})]), balancer.health)[0],
                         {"us-east4": []})
        self.assertEqual(self.read(lambda command: json.dumps([entry()]), balancer.health)[0],
                         {"us-east4": [("e-1", "HEALTHY")]})
        self.assertEqual(self.read(lambda command: "[]", balancer.health)[0], {})
        # The value rule (malformed_answers.value_shapes): every listing one
        # value away from a well-formed one is unreadable. A blank state (the
        # round 7 reviewers' repro) is not one the balancer judges unhealthy;
        # a region or an instance listed twice is not one listing of it; a
        # healthStatus that is listed is never empty (the API leaves it out).
        def member(name: str, zone: str, state: str) -> dict[str, str]:
            return {"instance": f"{COMPUTE}/zones/{zone}/instances/{name}", "healthState": state}

        good = [entry(status={"healthStatus": [member("e-1", "us-east4-a", "HEALTHY"),
                                               member("e-2", "us-east4-b", "UNHEALTHY")]}),
                {"backend": group_url("europe-west4"),
                 "status": {"healthStatus": [member("e-3", "europe-west4-a", "HEALTHY")]}}]
        self.assertEqual(self.read(lambda command: json.dumps(good), balancer.health)[0],
                         {"us-east4": [("e-1", "HEALTHY"), ("e-2", "UNHEALTHY")],
                          "europe-west4": [("e-3", "HEALTHY")]})
        for label, answer in value_shapes(good, keys={"": ("backend",), "[].status.healthStatus": ("instance",)},
                                          enums={"[].status.healthStatus[].healthState": balancer.HEALTH_STATES},
                                          may_be_empty=frozenset({""})):
            with self.subTest(value_rule=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(answer), balancer.health))

    def test_a_health_check_that_says_nothing_cannot_be_the_readiness_answer(self) -> None:
        backend = service(healthChecks=[HEALTH_CHECK_URL])
        for label, answer in (*NOT_AN_OBJECT, ("no name", json.dumps({"type": "HTTP"}))):
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer,
                                                  lambda: balancer.health_check_requires_readiness(backend)))
        # The backend service's own list of health checks.
        for label, checks in (("missing", None), ("text", HEALTH_CHECK_URL), ("an object", {"0": HEALTH_CHECK_URL}),
                              ("[null]", [None]), ("[5]", [5]), ("two", [HEALTH_CHECK_URL, HEALTH_CHECK_URL])):
            with self.subTest(health_checks=label):
                named = service() if checks is None else service(healthChecks=checks)
                self.assert_unreadable(*self.read(lambda command: json.dumps(health_check()),
                                                  lambda: balancer.health_check_requires_readiness(named)))
        # An HTTP check whose HTTP settings cannot be read is not the
        # readiness answer.
        for label, http in (("missing", "missing"), ("null", None), ("text", SENTINEL), ("a list", [SENTINEL])):
            check = {key: value for key, value in health_check().items() if key != "httpHealthCheck"}
            if http != "missing":
                check["httpHealthCheck"] = http
            with self.subTest(http=label):
                self.assertIs(self.read(lambda command: json.dumps(check),
                                        lambda: balancer.health_check_requires_readiness(backend))[0], False)
        # Positive controls: the API leaves out a field at its default.
        for check in (health_check(), health_check(portSpecification=None, proxyHeader=None)):
            self.assertIs(self.read(lambda command: json.dumps(check),
                                    lambda: balancer.health_check_requires_readiness(backend))[0], True)
        # The value rule: a check one value away from the readiness answer
        # is unreadable or is not the readiness answer (False, a refusal),
        # and so is a service whose list of checks is.
        for label, answer in value_shapes(health_check(), enums={
                "type": frozenset({"HTTP", "HTTPS", "HTTP2", "TCP", "SSL", "GRPC"}),
                "httpHealthCheck.proxyHeader": frozenset({"NONE", "PROXY_V1"})}):
            with self.subTest(value_rule=label):
                outcome, printed = self.read(lambda command: json.dumps(answer),
                                             lambda: balancer.health_check_requires_readiness(backend))
                if outcome is not False:
                    self.assert_unreadable(outcome, printed)
        for label, named in value_shapes(backend, keys={}, unread=frozenset({"name", "description", "backends"})):
            with self.subTest(value_rule_of_the_service=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(health_check()),
                                                  lambda: balancer.health_check_requires_readiness(named)))

    def test_a_group_listing_that_says_nothing_is_not_an_empty_group(self) -> None:
        shapes = [*NOTHING, ("null", "null"), ("an object", "{}"), ("[null]", "[null]"), ("[1]", "[1]"),
                  ("[{}]", "[{}]"), ("no action", json.dumps([dict(managed("e-1", "NONE"), currentAction=None)])),
                  ("an empty action", json.dumps([dict(managed("e-1", "NONE"), currentAction="")])),
                  ("an action that is a number", json.dumps([dict(managed("e-1", "NONE"), currentAction=5)])),
                  ("an action that is a list", json.dumps([dict(managed("e-1", "NONE"), currentAction=["NONE"])])),
                  ("an instance that is not text", json.dumps([dict(managed("e-1", "NONE"), instance=5)]))]
        for label, answer in shapes:
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer,
                                                  lambda: balancer.group_members("us-east4", GROUPS["us-east4"])))
        self.assertEqual(self.read(lambda command: "[]",
                                   lambda: balancer.group_members("us-east4", GROUPS["us-east4"]))[0], {})
        self.assertEqual(self.read(lambda command: json.dumps([managed("e-1", "NONE")]),
                                   lambda: balancer.group_members("us-east4", GROUPS["us-east4"]))[0], {"e-1": "NONE"})
        # The value rule: every listing one value away from a well-formed
        # one is unreadable. An instance listed deleting and then not (the
        # round 7 reviewers' repro), or the other way round, is not one
        # instance under one action; an action the API does not name is not
        # one whose meaning is known.
        good = [managed("e-1", "NONE"), managed("e-2", "DELETING")]
        self.assertEqual(self.read(lambda command: json.dumps(good),
                                   lambda: balancer.group_members("us-east4", GROUPS["us-east4"]))[0],
                         {"e-1": "NONE", "e-2": "DELETING"})
        for label, answer in value_shapes(good, keys={"": ("instance",)},
                                          enums={"[].currentAction": balancer.KNOWN_ACTIONS},
                                          may_be_empty=frozenset({""}),
                                          unread=frozenset({"[].instanceStatus", "[].name", "[].version"})):
            with self.subTest(value_rule=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(answer),
                                                  lambda: balancer.group_members("us-east4", GROUPS["us-east4"])))
        # Every action the API names is read as it is.
        for action in sorted(balancer.KNOWN_ACTIONS):
            with self.subTest(known=action):
                self.assertEqual(self.read(lambda command: json.dumps([managed("e-1", action)]),
                                           lambda: balancer.group_members("us-east4", GROUPS["us-east4"]))[0],
                                 {"e-1": action})

    def test_a_target_proxy_that_says_nothing_does_not_write_the_line(self) -> None:
        import check_gcp_balancer_proxy_header as gate

        proxy = {"name": balancer.TARGET_PROXY, "proxyHeader": "PROXY_V1",
                 "service": f"{COMPUTE}/global/backendServices/{balancer.BACKEND_SERVICE}"}
        with mock.patch.object(gate, "check"):
            for label, answer in (*NOT_AN_OBJECT, ("no name", json.dumps({"proxyHeader": "PROXY_V1"})),
                                  ("a header that is not text", json.dumps(dict(proxy, proxyHeader=[1]))),
                                  ("a service that is not text", json.dumps(dict(proxy, service=5)))):
                with self.subTest(answer=label):
                    self.assert_unreadable(*self.read(lambda command: answer, balancer.require_proxies_write_the_line),
                                           kinds=(balancer.Unreadable, balancer.Refused))
            self.assertIsNone(self.read(lambda command: json.dumps(proxy), balancer.require_proxies_write_the_line)[0])
            # The value rule: a proxy one value away from ours, a header the
            # API does not name among them, is unreadable or refused.
            for label, answer in value_shapes(proxy, enums={"proxyHeader": frozenset({"NONE", "PROXY_V1"})}):
                with self.subTest(value_rule=label):
                    self.assert_unreadable(*self.read(lambda command: json.dumps(answer),
                                                      balancer.require_proxies_write_the_line),
                                           kinds=(balancer.Unreadable, balancer.Refused))

    def test_a_tag_listing_that_says_nothing_names_no_capable_image(self) -> None:
        tags = ReadTests.TAGS
        digest = "sha256:" + "d" * 64
        good = {"name": f"{tags}/gcp-proxy-line-1", "version": f"{tags[:-5]}/versions/{digest}"}
        for label, answer in (("null", None), ("a list", []), ("a string", SENTINEL), ("a number", 5),
                              ("tags that are not a list", {"tags": SENTINEL}), ("tags of [1]", {"tags": [1]}),
                              ("tags null", {"tags": None}), ("tags an empty object", {"tags": {}}),
                              ("tags an empty string", {"tags": ""}),
                              ("tags of [{}]", {"tags": [{}]}),
                              ("a tag without a version", {"tags": [{"name": good["name"]}]}),
                              ("a version that is not text", {"tags": [dict(good, version=[SENTINEL])]}),
                              ("a name that is not text", {"tags": [dict(good, name=5)]}),
                              ("a page token that is not text", {"tags": [good], "nextPageToken": 5})):
            with self.subTest(answer=label), mock.patch.object(balancer, "_run", return_value=completed("t\n")), \
                    mock.patch.object(balancer, "_get_json", return_value=answer) as fetched:
                with self.assertRaises(balancer.Unreadable) as raised:
                    balancer.capable_digests()
                self.assertFalse(leaks(str(raised.exception)))
                # Each attempt stops at the page it cannot read: a page token
                # that is not text is not followed.
                self.assertEqual(fetched.call_count, balancer.READ_ATTEMPTS)
        # An access token that is empty or blank is a read that failed too
        # (_access_token, swept as text).
        for token in ("", " \n"):
            with self.subTest(token=token), mock.patch.object(balancer, "_run", return_value=completed(token)), \
                    mock.patch.object(balancer, "_get_json", return_value={"tags": [good]}) as fetched, \
                    self.assertRaises(balancer.Unreadable):
                balancer.capable_digests()
            fetched.assert_not_called()
        # Positive controls: a page with no tags lists none.
        for answer, expected in (({}, set()), ({"tags": [good]}, {digest})):
            with mock.patch.object(balancer, "_run", return_value=completed("t\n")), \
                    mock.patch.object(balancer, "_get_json", return_value=answer):
                self.assertEqual(balancer.capable_digests(), expected)
        # The value rule: a page one value away from a well-formed one (a
        # blank name or version, tags listed but none, a tag listed twice in
        # either order) is unreadable, never a page of fewer tags.
        other = {"name": f"{tags}/gcp-proxy-line-2", "version": f"{tags[:-5]}/versions/sha256:{'e' * 64}"}
        page = {"tags": [good, other]}
        shapes = [(label, answer) for label, answer in value_shapes(page, keys={"tags": ("name",)})]
        # A tag listed on one page and again on the next is listed twice too.
        shapes.append(("a tag on two pages", [{"tags": [good], "nextPageToken": "next"}, {"tags": [good]}]))
        # The last page names no next one (None, or the API's default "");
        # a page token that is anything else and not text, or is blank, is
        # not taken for the last page (the round 7 nit), and not followed.
        shapes += [(f"a page token {token!r}", {"tags": [good], "nextPageToken": token})
                   for token in (0, False, [], {}, " \t", 5)]
        for label, answer in shapes:
            pages = answer if isinstance(answer, list) else [answer]
            with self.subTest(value_rule=label), mock.patch.object(balancer, "_run", return_value=completed("t\n")), \
                    mock.patch.object(balancer, "_get_json", side_effect=pages * balancer.READ_ATTEMPTS), \
                    self.assertRaises(balancer.Unreadable) as raised:
                balancer.capable_digests()
            self.assertFalse(leaks(str(raised.exception)))
        for token in (None, ""):
            with mock.patch.object(balancer, "_run", return_value=completed("t\n")), \
                    mock.patch.object(balancer, "_get_json", return_value={"tags": [good, other], "nextPageToken": token}):
                self.assertEqual(balancer.capable_digests(), {digest, "sha256:" + "e" * 64})

    def test_a_capacity_that_reads_back_as_nothing_is_not_set(self) -> None:
        for label, answer in (*NOT_AN_OBJECT, ("no name", json.dumps({"backends": []})),
                              ("backends that are not a list", json.dumps(service(backends=SENTINEL))),
                              ("a capacity that is not a number",
                               json.dumps(service(backends=[{"group": group_url("us-east4"), "capacityScaler": "0"}])))):
            describes = iter([json.dumps(service({"us-east4": 1.0}))])

            def answer_for(command: list[str], answer: str = answer) -> str:
                if "update-backend" in command:
                    return ""
                return next(describes, answer)

            with self.subTest(answer=label):
                outcome, printed = self.read(answer_for, lambda: balancer.set_capacity("us-east4", 0))
                self.assert_unreadable(outcome, printed)
        # The value rule: a read-back one value away from a well-formed one
        # (a blank name or group, no backends listed, a region listed twice)
        # is unreadable, never a capacity set.
        for label, answer in value_shapes(service({"us-east4": 0.0, "europe-west4": 1.0}),
                                          keys={"backends": ("group",)},
                                          unread=frozenset({"description", "backends[].balancingMode"})):
            describes = iter([json.dumps(service({"us-east4": 1.0, "europe-west4": 1.0}))])

            def answer_for(command: list[str], answer: str = json.dumps(answer)) -> str:
                return "" if "update-backend" in command else next(describes, answer)

            with self.subTest(value_rule=label):
                outcome, printed = self.read(answer_for, lambda: balancer.set_capacity("us-east4", 0))
                self.assert_unreadable(outcome, printed)
        # Positive control: one that reads back.
        describes = iter([json.dumps(service({"us-east4": 1.0})), json.dumps(service({"us-east4": 0.0}))])
        self.assertEqual(self.read(lambda command: "" if "update-backend" in command else next(describes),
                                   lambda: balancer.set_capacity("us-east4", 0))[0], "changed")


if __name__ == "__main__":
    unittest.main()
