"""Offline tests of the balancer PROXY header preflight, against a fake gcloud.

Each test runs the real script as the deploy does, with a `gcloud` on PATH
that answers from files and records every command it was given.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import check_gcp_balancer_proxy_header as gate

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "check_gcp_balancer_proxy_header.py"
COMPUTE = f"https://www.googleapis.com/compute/v1/projects/{gate.PROJECT}"
GATEWAY, SERVICE = "tr-gateway-tcp-proxy", "tr-gateway-backend"
REGION = "us-central1"
GROUPS = [{"group": f"{COMPUTE}/regions/r{i}/instanceGroups/g{i}"} for i in range(4)]
DENIED = ("ERROR: (gcloud.compute.target-tcp-proxies.list) Some requests did not succeed:\n"
          " - Required 'compute.targetTcpProxies.list' permission for 'projects/quill-cloud-proxy'\n")
COMMAND = "python3 tools/check_gcp_balancer_proxy_header.py"

FAKE_GCLOUD = r"""#!/bin/bash
# Answers from files in STUB_DIR and records what it was asked.
echo "$*" >> "${STUB_DIR}/commands.log"
case "$*" in
  "compute target-tcp-proxies list "*) answer=list ;;
  "compute backend-services describe "*) answer="service-$4" ;;
  *) echo "unexpected gcloud command: $*" >&2; exit 64 ;;
esac
if [[ -f "${STUB_DIR}/${answer}.hang" ]]; then
  exec sleep 30
fi
if [[ -f "${STUB_DIR}/${answer}.err" ]]; then
  cat "${STUB_DIR}/${answer}.err" >&2
  exit 1
fi
if [[ -f "${STUB_DIR}/${answer}.warn" ]]; then
  cat "${STUB_DIR}/${answer}.warn" >&2
fi
if [[ ! -f "${STUB_DIR}/${answer}.out" ]]; then
  echo "no canned answer for ${answer}" >&2
  exit 65
fi
cat "${STUB_DIR}/${answer}.out"
"""


class Fails:
    """A gcloud command that exits non-zero with this text on stderr."""

    def __init__(self, stderr):
        self.stderr = stderr


def proxy(header="NONE", name=GATEWAY, service=SERVICE, region=None, **changes):
    scope = f"regions/{region}" if region else "global"
    document = {"kind": "compute#targetTcpProxy", "name": name, "proxyHeader": header,
                "service": f"{COMPUTE}/{scope}/backendServices/{service}" if service else None}
    if region:
        document["region"] = f"{COMPUTE}/regions/{region}"
    document.update(changes)
    return {key: value for key, value in document.items() if value is not None}


def service(backends=None, name=SERVICE, **changes):
    document = {"kind": "compute#backendService", "name": name}
    if backends is not None:
        document["backends"] = backends
    document.update(changes)
    return document


class BalancerProxyHeaderPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.stub = Path(self.temp.name)
        self.bin = self.stub / "bin"
        self.bin.mkdir()
        fake = self.bin / "gcloud"
        fake.write_text(FAKE_GCLOUD)
        fake.chmod(0o755)
        # PATH is this directory alone, so that no real gcloud can ever run.
        for tool in ("cat", "sleep"):
            os.symlink(shutil.which(tool), self.bin / tool)

    def answer(self, listing, services=None):
        """Set what the fake gcloud returns: the listing, and backend services by name."""
        for stale in self.stub.glob("*.*"):
            if stale.suffix in (".out", ".err", ".warn", ".hang"):
                stale.unlink()
        (self.stub / "commands.log").unlink(missing_ok=True)
        for name, value in {"list": listing, **{f"service-{k}": v for k, v in (services or {}).items()}}.items():
            if isinstance(value, Fails):
                (self.stub / f"{name}.err").write_text(value.stderr)
            elif isinstance(value, str):
                (self.stub / f"{name}.out").write_text(value)
            else:
                (self.stub / f"{name}.out").write_text(json.dumps(value))

    def environment(self):
        return {"PATH": str(self.bin), "STUB_DIR": str(self.stub)}

    def run_check(self, listing, services=None):
        """Run the script as the deploy does. Return (exit code, stdout, stderr, commands)."""
        self.answer(listing, services)
        result = subprocess.run([sys.executable, str(SCRIPT)], env=self.environment(),
                                capture_output=True, text=True, check=False, timeout=90)
        log = self.stub / "commands.log"
        commands = log.read_text().splitlines() if log.exists() else []
        return result.returncode, result.stdout, result.stderr, commands

    def assert_passes(self, because, listing, services=None):
        code, out, err, commands = self.run_check(listing, services)
        self.assertEqual(code, 0, err)
        self.assertIn("preflight passed", out)
        self.assertIn(because, out)
        return commands

    def assert_refuses(self, because, listing, services=None):
        code, out, err, commands = self.run_check(listing, services)
        self.assertNotEqual(code, 0, out)
        self.assertNotIn("passed", out)
        self.assertIn("refused the rollout", err)
        self.assertIn(because, err)
        # Every refusal says where the fix is made.
        self.assertIn("quill-router infra/gateway_lb.tf", err)
        self.assertIn('proxy_header = "PROXY_V1"', err)
        return commands

    # --- passes ---------------------------------------------------------

    def test_passes_when_the_project_has_no_target_tcp_proxy(self):
        commands = self.assert_passes("the project has no target TCP proxy", [])
        self.assertEqual(len(commands), 1)

    def test_passes_when_every_proxy_writes_the_line(self):
        commands = self.assert_passes(f"target TCP proxy {GATEWAY} (global) writes the PROXY line", [proxy("PROXY_V1")])
        # A proxy that writes the line needs no second read.
        self.assertEqual(len(commands), 1)
        self.assert_passes("another (us-central1) writes the PROXY line",
                           [proxy("PROXY_V1"), proxy("PROXY_V1", name="another", service="other", region=REGION)])

    def test_passes_when_a_proxy_that_writes_no_line_has_no_backends(self):
        for header in ("NONE", None, "SOMETHING_ELSE"):
            for backends in (None, []):
                with self.subTest(header=header, backends=backends):
                    self.assert_passes("has no backends", [proxy(header)], {SERVICE: service(backends)})
        self.assert_passes("has no backends", [proxy("NONE", name="regional", service="idle", region=REGION)],
                           {"idle": service([], name="idle")})

    # --- refusals -------------------------------------------------------

    def test_refuses_a_proxy_with_backends_that_does_not_write_the_line(self):
        for header in ("NONE", None, "", "PROXY_V2", "proxy_v1", " PROXY_V1", ["PROXY_V1"], True):
            with self.subTest(header=header):
                self.assert_refuses(f"target TCP proxy {GATEWAY} (global) does not write the PROXY line",
                                    [proxy(header)], {SERVICE: service(GROUPS)})
        self.assert_refuses("has 1 backend(s)", [proxy("NONE")], {SERVICE: service(GROUPS[:1])})

    def test_refuses_a_proxy_by_any_other_name(self):
        # The gateway's proxy, renamed. It is not "absent".
        self.assert_refuses("target TCP proxy tr-gateway-tcp-proxy-2 (global) does not write the PROXY line",
                            [proxy("NONE", name="tr-gateway-tcp-proxy-2")], {SERVICE: service(GROUPS)})

    def test_refuses_a_second_proxy_in_front_of_the_same_backends(self):
        # The known proxy writes the line. Another one does not, and reaches the same gateways.
        for listing in ([proxy("PROXY_V1"), proxy("NONE", name="side-door")],
                        [proxy("NONE", name="side-door"), proxy("PROXY_V1")]):
            with self.subTest(order=[item["name"] for item in listing]):
                code, _, err, _ = self.run_check(listing, {SERVICE: service(GROUPS)})
                self.assertNotEqual(code, 0)
                self.assertIn("target TCP proxy side-door (global) does not write the PROXY line", err)
                self.assertNotIn(f"target TCP proxy {GATEWAY} (global) does not", err)

    def test_refuses_a_regional_proxy_and_reads_its_regional_backend_service(self):
        commands = self.assert_refuses("target TCP proxy regional (us-central1) does not write the PROXY line",
                                       [proxy("PROXY_V1"), proxy("NONE", name="regional", service="pool", region=REGION)],
                                       {"pool": service(GROUPS, name="pool")})
        self.assertEqual(commands[1], f"compute backend-services describe pool --region={REGION} "
                                      f"--project={gate.PROJECT} --format=json")

    def test_names_every_offending_proxy(self):
        code, _, err, _ = self.run_check(
            [proxy("NONE", name="first"), proxy("PROXY_V1"), proxy("NONE", name="second", service="pool", region=REGION)],
            {SERVICE: service(GROUPS), "pool": service(GROUPS[:2], name="pool")})
        self.assertNotEqual(code, 0)
        self.assertIn("target TCP proxy first (global)", err)
        self.assertIn("target TCP proxy second (us-central1)", err)

    def test_refuses_when_the_proxies_cannot_be_listed(self):
        for listing in (Fails(DENIED), Fails(""), "", "not json", "{}", "null", '"tr-gateway-tcp-proxy"',
                        '[{"proxyHeader": "PROXY_V1"}]', '[{"name": 7, "proxyHeader": "PROXY_V1"}]',
                        '[{"name": "", "proxyHeader": "PROXY_V1"}]', '["tr-gateway-tcp-proxy"]', "[[]]"):
            with self.subTest(listing=listing):
                code, out, err, _ = self.run_check(listing)
                self.assertNotEqual(code, 0, out)
                self.assertIn("refused the rollout", err)
                self.assertIn("quill-router infra/gateway_lb.tf", err)

    def test_output_that_is_not_json_is_unreadable_even_when_gcloud_exits_zero(self):
        self.assert_refuses("gcloud compute target-tcp-proxies list did not return JSON", "Listed 0 items.\n")
        self.assert_refuses(f"its backend service {SERVICE} could not be read", [proxy("NONE")],
                            {SERVICE: "Listed 0 items.\n"})

    def test_refuses_a_listing_gcloud_reports_as_incomplete(self):
        for warning in ("WARNING: Some requests did not succeed.\n", "WARNING: partial results; a scope was unreachable\n"):
            with self.subTest(warning=warning):
                self.answer([proxy("PROXY_V1")])
                (self.stub / "list.warn").write_text(warning)
                result = subprocess.run([sys.executable, str(SCRIPT)], env=self.environment(),
                                        capture_output=True, text=True, check=False, timeout=90)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("reported an incomplete answer", result.stderr)

    def test_gcloud_messages_reach_the_log_without_any_address(self):
        # The job log may be public, and this check does not know the
        # balancer's address: none is written, gcloud's words are.
        addresses = ("198.51.100.7", "203.0.113.9")
        said = f"ERROR: (gcloud.compute.target-tcp-proxies.list) {addresses[0]} refused; via {addresses[1]}:443\n"
        for case in ("failed", "warned"):
            with self.subTest(case=case):
                if case == "failed":
                    self.answer(Fails(said))
                else:
                    self.answer([proxy("PROXY_V1")])
                    (self.stub / "list.warn").write_text(said)
                result = subprocess.run([sys.executable, str(SCRIPT)], env=self.environment(),
                                        capture_output=True, text=True, check=False, timeout=90)
                for address in addresses:
                    self.assertNotIn(address, result.stderr + result.stdout)
                self.assertIn("(gcloud.compute.target-tcp-proxies.list) <address> refused; via <address>:443",
                              result.stderr)
                self.assertEqual(result.returncode != 0, case == "failed", result.stdout)

    def test_refuses_when_the_backend_service_cannot_be_established(self):
        for link in (None, "", SERVICE, f"https://www.googleapis.com/compute/v1/projects/another-project/global/backendServices/{SERVICE}",
                     f"{COMPUTE}/global/backendServices/{SERVICE}/extra", f"{COMPUTE}/global/backendBuckets/{SERVICE}",
                     f"{COMPUTE}/zones/us-central1-a/backendServices/{SERVICE}", [f"{COMPUTE}/global/backendServices/{SERVICE}"]):
            with self.subTest(link=link):
                document = proxy("NONE", service=None)
                if link is not None:
                    document["service"] = link
                self.assert_refuses("names no backend service", [document], {SERVICE: service([])})
        for answer in (Fails(DENIED), "not json", "[]", "null", service([], name="another-service")):
            with self.subTest(answer=answer):
                self.assert_refuses(f"target TCP proxy {GATEWAY} (global) does not write the PROXY line",
                                    [proxy("NONE")], {SERVICE: answer})
        for backends in ("", "none", {}, 0, False):
            with self.subTest(backends=backends):
                self.assert_refuses("could not be understood", [proxy("NONE")], {SERVICE: service(backends)})
        for region in (7, "", "regions/", ["us-central1"]):
            with self.subTest(region=region):
                document = proxy("NONE")
                document["region"] = region
                self.assert_refuses("has a region this check cannot read", [document], {SERVICE: service([])})

    def test_refuses_when_gcloud_is_missing(self):
        (self.bin / "gcloud").unlink()
        code, _, err, _ = self.run_check([])
        self.assertNotEqual(code, 0)
        self.assertIn("could not run gcloud", err)
        self.assertIn("quill-router infra/gateway_lb.tf", err)

    def test_a_read_that_hangs_is_a_refusal(self):
        self.answer([proxy("PROXY_V1")])
        (self.stub / "list.hang").write_text("")
        with patch.dict(os.environ, self.environment()), patch.object(gate, "CALL_TIMEOUT_SECONDS", 0.5):
            with self.assertRaisesRegex(gate.Refused, "TimeoutExpired"):
                gate.check()
        # A second read that hangs refuses too, and names its proxy.
        self.answer([proxy("NONE")])
        (self.stub / f"service-{SERVICE}.hang").write_text("")
        with patch.dict(os.environ, self.environment()), patch.object(gate, "CALL_TIMEOUT_SECONDS", 0.5):
            with self.assertRaisesRegex(gate.Refused, f"target TCP proxy {GATEWAY} .*could not be read"):
                gate.check()

    def test_the_whole_check_fits_the_minute_its_workflow_steps_allow(self):
        self.assertLessEqual(gate.CALL_TIMEOUT_SECONDS, 15)
        self.assertLess(gate.TOTAL_TIMEOUT_SECONDS, 60)
        # Once the total is spent, the next read is not attempted.
        self.answer([proxy("NONE"), proxy("NONE", name="second")], {SERVICE: service([])})
        with patch.dict(os.environ, self.environment()), patch.object(gate, "TOTAL_TIMEOUT_SECONDS", 0):
            with self.assertRaisesRegex(gate.Refused, "ran out of time"):
                gate.check()
        self.assertFalse((self.stub / "commands.log").exists())

    # --- what it reads, and where it runs ---------------------------------

    def test_only_reads(self):
        self.run_check([proxy("NONE"), proxy("PROXY_V1", name="other")], {SERVICE: service(GROUPS)})
        commands = (self.stub / "commands.log").read_text().splitlines()
        self.assertEqual(commands, [
            f"compute target-tcp-proxies list --project={gate.PROJECT} --format=json",
            f"compute backend-services describe {SERVICE} --global --project={gate.PROJECT} --format=json",
        ])
        self.assertEqual((gate.PROJECT, gate.WRITES_THE_LINE), ("quill-cloud-proxy", "PROXY_V1"))

    def step(self, job, name):
        """The lines of one workflow step, from its `- name:` to the next step."""
        start = job.index(f"      - name: {name}\n")
        end = job.find("\n      - ", start + 1)
        lines = job[start: end if end != -1 else len(job)].splitlines()
        # Comments and blank lines that precede the next step belong to it.
        while lines and (not lines[-1].strip() or lines[-1].lstrip().startswith("#")):
            lines.pop()
        return lines

    def test_both_workflow_steps_run_it_and_cannot_swallow_a_refusal(self):
        workflow = (ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text()
        self.assertEqual(workflow.count(COMMAND), 2)
        admit = workflow.split("\n  admit-cloud:\n", 1)[1].split("\n  rollout:\n", 1)[0]
        rollout = workflow.split("\n  rollout:\n", 1)[1].split("\n  finalize-trust-artifacts:\n", 1)[0]
        # Each step is exactly these lines: no `if:`, no `continue-on-error`,
        # no shell after the command that could turn a refusal into success.
        self.assertEqual(
            self.step(admit, "Check every balancer proxy writes the PROXY line before reserving or draining GCP"),
            ["      - name: Check every balancer proxy writes the PROXY line before reserving or draining GCP",
             f"        run: {COMMAND}"])
        self.assertEqual(
            self.step(rollout, "Check again that every balancer proxy writes the PROXY line before draining"),
            ["      - name: Check again that every balancer proxy writes the PROXY line before draining",
             "        timeout-minutes: 1",
             f"        run: {COMMAND}"])
        # Neither job is itself allowed to fail quietly.
        for job in (admit, rollout):
            self.assertNotIn("continue-on-error", job.split("\n    steps:\n", 1)[0])

    def test_runs_before_the_lease_and_again_before_the_first_drain(self):
        workflow = (ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text()
        admit = workflow.split("\n  admit-cloud:\n", 1)[1].split("\n  rollout:\n", 1)[0]
        self.assertLess(admit.index("gcp-auth@"), admit.index(COMMAND))
        self.assertLess(admit.index("setup-gcloud@"), admit.index(COMMAND))
        self.assertLess(admit.index(COMMAND), admit.index("cloud-rollout.py acquire"))
        rollout = workflow.split("\n  rollout:\n", 1)[1].split("\n  finalize-trust-artifacts:\n", 1)[0]
        self.assertIn("admit-cloud]", rollout.split("\n", 2)[0])
        again = rollout.index(COMMAND)
        # With the lease verified as held, and before anything is changed.
        for earlier in ("gcp-auth@", "setup-gcloud@", "tools/cloud-rollout.py assert --cloud gcp"):
            self.assertLess(rollout.index(earlier), again)
        for later in ("- name: Reconcile enclave DNS", "- name: Capture pre-rollout templates",
                      "- name: Drain us-central1 from canonical API DNS", "tools/deploy-gcp-mig.sh",
                      "tools/roll-secondary-wave.sh", "tools/roll-secondary-region.sh"):
            self.assertLess(again, rollout.index(later))

    def test_a_change_to_the_check_is_tested_and_redeployed(self):
        deploy = (ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text()
        paths = deploy.split("\n    paths:\n", 1)[1].split("\n  workflow_dispatch:", 1)[0]
        for path in ("tools/check_gcp_balancer_proxy_header.py", "tools/test_check_gcp_balancer_proxy_header.py"):
            self.assertIn(f'      - "{path}"\n', paths)
        offline = "python3 -m unittest tools.test_check_gcp_balancer_proxy_header"
        test_job = deploy.split("\n  test:\n", 1)[1].split("\n  train:\n", 1)[0]
        self.assertIn(offline, test_job)
        self.assertIn(offline, (ROOT / ".github/workflows/ci.yml").read_text())


if __name__ == "__main__":
    unittest.main()
