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
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest import mock

import gcp_gateway_balancer as balancer

ROOT = Path(__file__).resolve().parents[1]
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
        with mock.patch.object(balancer, "gcloud_json", return_value=None):
            self.assertEqual(balancer.health(), {})
        for bad in ({}, [{"backend": "nowhere"}],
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
        runaway = {"tags": [], "nextPageToken": "again"}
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
                    mock.patch.object(balancer, "_sleep"):
                with self.assertRaises(balancer.Unreadable) as raised:
                    balancer.capable_digests()
                self.assertIn("the capability tags could not be listed", str(raised.exception))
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
            {"name": f"{self.TAGS}/gcp-proxy-line-6"},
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
        pages = [{"tags": [], "nextPageToken": "a"}, {"tags": [], "nextPageToken": "b"}, {"tags": []}]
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
            done = subprocess.run([sys.executable, "-I", "-c", child, str(Path(balancer.__file__).parent), self.url],
                                  capture_output=True, text=True, timeout=10)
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
        exactly = b'{"tags": []}'.ljust(cap)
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
            "quill-enclave-mig-eu": None,  # an empty group answers nothing
        }
        asked: list[list[str]] = []

        def read(args: list[str]) -> object:
            asked.append(args)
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
        for answer in ({}, "x", [{"currentAction": "DELETING"}], [{"instance": "nowhere", "currentAction": "NONE"}],
                       [dict(managed("e-1", "DELETING"), currentAction=None)],
                       [dict(managed("e-1", "DELETING"), currentAction="")], [7]):
            with self.subTest(answer=answer), self.assertRaises(balancer.Unreadable), \
                    mock.patch.object(balancer, "gcloud_json", return_value=answer):
                balancer.instances_leaving({"us-east4": "quill-enclave-mig-useast4"})
        with self.assertRaises(balancer.Unreadable), mock.patch.object(
                balancer, "gcloud_json", side_effect=balancer.Unreadable("failed after 3 attempts")):
            balancer.instances_leaving({"us-east4": "quill-enclave-mig-useast4"})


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
                mock.patch.object(balancer, "_sleep"):
            try:
                balancer.require_proxies_write_the_line()
            finally:
                self.calls = checked.call_count
        return []

    def test_passes_when_every_proxy_writes_the_line_and_ours_fronts_our_service(self) -> None:
        self.require(self.proxy())
        self.assertEqual(self.calls, 1)

    def test_refuses_what_the_preflight_refuses_after_trying_again(self) -> None:
        import check_gcp_balancer_proxy_header as gate

        with self.assertRaises(balancer.Refused):
            self.require(self.proxy(), check=gate.Refused("target TCP proxy x does not write the PROXY line"))
        self.assertEqual(self.calls, balancer.READ_ATTEMPTS)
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


class DarkListenerTests(unittest.TestCase):
    """A region's test listener is read by name and must lead to that region
    alone, on the port the checks use, or it is refused: a check through it
    would prove nothing. Only gcloud's own not-found answer means it does not
    exist yet. gcloud is the module's subprocess runner, faked here."""

    NAME = "tr-gateway-test-useast4"
    TEST_IP = "198.51.100.77"
    NOT_FOUND = ("ERROR: (gcloud.compute.forwarding-rules.describe) Could not fetch resource:\n"
                 " - The resource 'projects/quill-cloud-proxy/global/forwardingRules/tr-gateway-test-useast4' "
                 "was not found\n")
    DENIED = ("ERROR: (gcloud.compute.forwarding-rules.describe) Could not fetch resource:\n"
              " - Required 'compute.forwardingRules.get' permission for "
              "'projects/quill-cloud-proxy/global/forwardingRules/tr-gateway-test-useast4'\n")

    def resources(self, **changes: object) -> dict[str, object]:
        found: dict[str, object] = {
            "rule": {"name": self.NAME, "IPAddress": self.TEST_IP, "IPProtocol": "TCP", "portRange": "443-443",
                     "target": f"{COMPUTE}/global/targetTcpProxies/{self.NAME}"},
            "address": {"name": self.NAME, "address": self.TEST_IP},
            "proxy": {"name": self.NAME, "proxyHeader": "PROXY_V1",
                      "service": f"{COMPUTE}/global/backendServices/{self.NAME}"},
            "service": service({"us-east4": 1.0}, name=self.NAME),
            # What a filtered list answers when the caller may not read the
            # rules: exit 0, nothing listed, the refusal on standard error.
            "list": completed([], stderr="WARNING: Some requests did not succeed:\n - Required "
                                         "'compute.forwardingRules.list' permission\n"),
        }
        found.update(changes)
        return found

    def listener(self, found: dict[str, object], region: str = "us-east4",
                 group: str = "quill-enclave-mig-useast4") -> tuple[object, list[list[str]]]:
        asked: list[list[str]] = []

        def run(command: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            args = command[1:command.index("--project")]
            asked.append(args)
            kind = {("forwarding-rules", "describe"): "rule", ("forwarding-rules", "list"): "list",
                    ("addresses", "describe"): "address", ("target-tcp-proxies", "describe"): "proxy",
                    ("backend-services", "describe"): "service"}[(args[1], args[2])]
            answer = found[kind]
            if isinstance(answer, subprocess.CompletedProcess):
                return answer
            return completed(answer)

        with mock.patch.object(balancer, "_run", side_effect=run), mock.patch.object(balancer, "_sleep"):
            return balancer.dark_listener(region, group), asked

    def test_the_name_comes_from_the_groups_key(self) -> None:
        self.assertEqual(balancer.dark_listener_name("quill-enclave-mig-useast4"), self.NAME)
        self.assertEqual(balancer.dark_listener_name("quill-enclave-mig-us"), "tr-gateway-test-us")
        for group in ("quill-enclave-mig-", "other-group", "quill-enclave-mig-Bad_Name"):
            with self.subTest(group=group), self.assertRaises(balancer.Refused):
                balancer.dark_listener_name(group)

    def test_a_listener_that_leads_to_the_region_alone_gives_its_address(self) -> None:
        for port_range in ("443-443", "443", "1-65535"):
            with self.subTest(port_range=port_range):
                rule = {**self.resources()["rule"], "portRange": port_range}
                found, asked = self.listener(self.resources(rule=rule))
                self.assertEqual(found, self.TEST_IP)
                self.assertEqual([args[:4] for args in asked], [
                    ["compute", "forwarding-rules", "describe", self.NAME],
                    ["compute", "addresses", "describe", self.NAME],
                    ["compute", "target-tcp-proxies", "describe", self.NAME],
                    ["compute", "backend-services", "describe", self.NAME],
                ])

    def test_only_gclouds_not_found_answer_means_there_is_no_listener(self) -> None:
        found, asked = self.listener(self.resources(rule=completed("", returncode=1, stderr=self.NOT_FOUND)))
        self.assertIsNone(found)
        self.assertEqual(len(asked), 1)
        # Not found for another resource, or in another project, is no answer.
        for stderr in (self.NOT_FOUND.replace("tr-gateway-test-useast4", "tr-gateway-test-us"),
                       self.NOT_FOUND.replace("projects/quill-cloud-proxy", "projects/other")):
            with self.subTest(stderr=stderr[-60:]), self.assertRaises(balancer.Unreadable):
                self.listener(self.resources(rule=completed("", returncode=1, stderr=stderr)))

    def test_a_refusal_to_read_the_rule_is_never_no_listener(self) -> None:
        # With a filtered list, a refusal read as "no listener": the list
        # exited 0 with nothing in it, and the gate warned and passed.
        for answer in (completed("", returncode=1, stderr=self.DENIED), completed("[]"), completed("null"),
                       completed("not json"), completed("", returncode=1)):
            with self.subTest(answer=(answer.returncode, answer.stdout, answer.stderr[-40:])), \
                    self.assertRaises(balancer.Unreadable):
                self.listener(self.resources(rule=answer))

    def test_a_listener_that_may_lead_elsewhere_is_refused(self) -> None:
        rule, proxy = self.resources()["rule"], self.resources()["proxy"]
        refused = {
            "rule on another address": {"rule": {**rule, "IPAddress": "198.51.100.78"}},
            "rule to a non-TCP proxy": {"rule": {**rule, "target": f"{COMPUTE}/global/targetHttpProxies/{self.NAME}"}},
            "rule on another port": {"rule": {**rule, "portRange": "8443-8443"}},
            "rule below the port": {"rule": {**rule, "portRange": "80-442"}},
            "rule without a port": {"rule": {key: value for key, value in rule.items() if key != "portRange"}},
            "rule with a port that cannot be read": {"rule": {**rule, "portRange": "https"}},
            "rule not TCP": {"rule": {**rule, "IPProtocol": "UDP"}},
            "rule without a protocol": {"rule": {key: value for key, value in rule.items() if key != "IPProtocol"}},
            "proxy without the line": {"proxy": {**proxy, "proxyHeader": "NONE"}},
            "proxy line missing": {"proxy": {key: value for key, value in proxy.items() if key != "proxyHeader"}},
            "regional service": {"proxy": {**proxy, "service": f"{COMPUTE}/regions/us-east4/backendServices/{self.NAME}"}},
            "the balancer's own service": {"proxy": {**proxy, "service": f"{COMPUTE}/global/backendServices/{balancer.BACKEND_SERVICE}"}},
            "another region": {"service": service({"us-central1": 1.0}, name=self.NAME)},
            "this region and another": {"service": service({"us-east4": 1.0, "us-central1": 1.0}, name=self.NAME)},
            "no backend": {"service": service({}, name=self.NAME)},
            "another group in the region": {"service": {"name": self.NAME, "backends": [
                {"group": f"{COMPUTE}/regions/us-east4/instanceGroups/quill-enclave-mig-other"}]}},
        }
        for label, changes in refused.items():
            with self.subTest(label), self.assertRaises(balancer.Refused):
                self.listener(self.resources(**changes))

    def test_what_cannot_be_read_is_unreadable_never_none(self) -> None:
        unreadable = {
            "rule of another name": {"rule": {**self.resources()["rule"], "name": "another"}},
            "address unreadable": {"address": completed("", returncode=1)},
            "address not IPv4": {"address": {"name": self.NAME, "address": "2001:db8::1"}},
            "address missing": {"address": {"name": self.NAME}},
            "proxy another name": {"proxy": {"name": "another"}},
            "service another name": {"service": {"name": "another"}},
            "service backend not a group": {"service": {"name": self.NAME, "backends": [{"group": "x"}]}},
        }
        for label, changes in unreadable.items():
            with self.subTest(label), self.assertRaises(balancer.Unreadable):
                self.listener(self.resources(**changes))

    def test_errors_never_carry_the_address(self) -> None:
        rule = self.resources()["rule"]
        for changes in ({"rule": {**rule, "IPAddress": "198.51.100.78"}},
                        {"address": {"name": self.NAME, "address": "not-an-address"}},
                        {"rule": completed("", returncode=1, stderr=f"denied for {self.TEST_IP}")}):
            with self.subTest(changes=str(changes)[:60]):
                try:
                    self.listener(self.resources(**changes))
                except (balancer.Refused, balancer.Unreadable) as exc:
                    self.assertNotIn(self.TEST_IP, str(exc))
                    self.assertNotIn("198.51.100.78", str(exc))
                else:
                    self.fail("no error")


class MembershipTests(unittest.TestCase):
    """The attested membership a reconcile pass hands the Route 53 copy: where
    it is kept, what is written, and every way a file is refused."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.path = self.directory / "membership.json"
        patch = mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": str(self.path)})
        patch.start()
        self.addCleanup(patch.stop)

    def document(self, **changes: object) -> None:
        document = {"version": 1, "written_at": time.time(), "drained": ["us-east4"],
                    "addresses": ["203.0.113.1", "203.0.113.2"], **changes}
        self.path.write_text(json.dumps(document), encoding="utf-8")
        self.path.chmod(0o600)

    def test_where_it_is_kept(self) -> None:
        with mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": "/somewhere/m.json", "RUNNER_TEMP": "/runner"}):
            self.assertEqual(balancer.membership_file(), Path("/somewhere/m.json"))
        with mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": "", "RUNNER_TEMP": "/runner"}):
            self.assertEqual(balancer.membership_file(), Path("/runner/quill-canonical-membership.json"))
        with mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": " ", "RUNNER_TEMP": ""}):
            self.assertIsNone(balancer.membership_file())
            # Nothing is written or removed then, and nothing can be read.
            balancer.write_membership(["203.0.113.1"], [])
            balancer.clear_membership()
            with self.assertRaisesRegex(ValueError, "no membership file is configured"):
                balancer.read_membership()

    def test_what_is_written_is_read_back(self) -> None:
        balancer.write_membership(["203.0.113.2", "203.0.113.1"], {"us-east4": "rollout:7"}, now=1000.0)
        self.assertEqual(json.loads(self.path.read_text()), {
            "version": 1, "written_at": 1000.0, "drained": ["us-east4"],
            "addresses": ["203.0.113.1", "203.0.113.2"]})
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(item.name for item in self.directory.iterdir()), ["membership.json"])
        self.assertEqual(balancer.read_membership(now=1600.0),
                         balancer.Membership(["203.0.113.1", "203.0.113.2"], frozenset({"us-east4"})))
        # As fresh as allowed both ways: ten minutes old, a minute ahead.
        balancer.read_membership(now=940.0)
        balancer.clear_membership()
        self.assertFalse(self.path.exists())
        balancer.clear_membership()  # nothing there: nothing happens

    def test_every_other_file_is_refused(self) -> None:
        now = time.time()
        cases = {
            "it is not there": (lambda: None, "no reconcile pass in this job handed over"),
            "it is too old": (lambda: self.document(written_at=now - 601), "601 s old"),
            "it is from the future": (lambda: self.document(written_at=now + 61), "-61 s old"),
            "it has no time": (lambda: self.document(written_at=None), "has no time"),
            "its time is a truth value": (lambda: self.document(written_at=True), "has no time"),
            "it is of another version": (lambda: self.document(version=2), "not of a version this reads"),
            "it has no version": (lambda: self.document(version=None), "not of a version this reads"),
            "it is not JSON": (lambda: self.path.write_text("{", encoding="utf-8"), "is not JSON"),
            "it is not an object": (lambda: self.path.write_text("[]", encoding="utf-8"),
                                    "not of a version this reads"),
            "its addresses are not a list": (lambda: self.document(addresses="203.0.113.1"), "cannot be understood"),
            "an address is not text": (lambda: self.document(addresses=["203.0.113.1", 7]), "cannot be understood"),
            "its drains are not a list": (lambda: self.document(drained=None), "cannot be understood"),
            "others can write it": (lambda: (self.document(), self.path.chmod(0o620)), "no one else can write"),
            "anyone can write it": (lambda: (self.document(), self.path.chmod(0o602)), "no one else can write"),
            "it is a directory": (lambda: self.path.mkdir(), "could not be read"),
            "it is not text": (lambda: self.path.write_bytes(b"\xff\xfe"), "could not be read"),
        }
        for name, (make, reason) in cases.items():
            with self.subTest(name):
                if self.path.is_dir():
                    self.path.rmdir()
                else:
                    self.path.unlink(missing_ok=True)
                make()
                with self.assertRaisesRegex(ValueError, reason) as refused:
                    balancer.read_membership(now=now)
                # It says why, never what the file holds.
                self.assertNotIn("203.0.113", str(refused.exception))

    def test_a_link_or_a_file_of_another_user_is_refused(self) -> None:
        self.document()
        target = self.directory / "elsewhere.json"
        self.path.rename(target)
        self.path.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "is a link"):
            balancer.read_membership()
        self.path.unlink()
        target.rename(self.path)
        balancer.read_membership()
        with mock.patch.object(balancer.os, "getuid", return_value=os.getuid() + 1), \
                self.assertRaisesRegex(ValueError, "not a plain file of this user's"):
            balancer.read_membership()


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
        ])

    def test_with_the_setting_off_a_record_that_still_holds_the_address_needs_capacity_0(self) -> None:
        # The way back is not finished: callers still reach the balancer.
        for name, record in (("api.trustedrouter.com.", {"rrdatas": [ADDRESS]}),
                             ("api.quillrouter.com.", {"rrdatas": ["203.0.113.1", ADDRESS]}),
                             ("api.trustedrouter.com.", {"routingPolicy": {"geo": {"items": [
                                 {"location": "us-east4", "rrdatas": [ADDRESS]}]}}})):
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
            self.assertIn("could not be listed", message)
            self.assertNotIn(ADDRESS, message)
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
                env={"PATH": f"{bin_dir}:/usr/bin:/bin", "COMMAND_LOG": str(log),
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


if __name__ == "__main__":
    unittest.main()
