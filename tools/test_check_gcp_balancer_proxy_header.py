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
SERVICE = "tr-gateway-backend"
LINK = f"https://www.googleapis.com/compute/v1/projects/{gate.PROJECT}/global/backendServices/{SERVICE}"
GROUPS = [{"group": f"https://www.googleapis.com/compute/v1/projects/{gate.PROJECT}/regions/r{i}/instanceGroups/g{i}"}
          for i in range(4)]
NOT_FOUND = ("ERROR: (gcloud.compute.target-tcp-proxies.describe) Could not fetch resource:\n"
             f" - The resource 'projects/{gate.PROJECT}/global/targetTcpProxies/{gate.PROXY}' was not found\n")
DENIED = ("ERROR: (gcloud.compute.target-tcp-proxies.describe) Could not fetch resource:\n"
          f" - Required 'compute.targetTcpProxies.get' permission for 'projects/{gate.PROJECT}/global/"
          f"targetTcpProxies/{gate.PROXY}'\n")

FAKE_GCLOUD = r"""#!/bin/bash
# Answers from files in STUB_DIR and records what it was asked.
echo "$*" >> "${STUB_DIR}/commands.log"
case "$*" in
  "compute target-tcp-proxies describe "*) answer=proxy ;;
  "compute target-tcp-proxies list "*) answer=list ;;
  "compute backend-services describe "*) answer=service ;;
  *) echo "unexpected gcloud command: $*" >&2; exit 64 ;;
esac
if [[ -f "${STUB_DIR}/${answer}.hang" ]]; then
  exec sleep 30
fi
if [[ -f "${STUB_DIR}/${answer}.err" ]]; then
  cat "${STUB_DIR}/${answer}.err" >&2
  exit 1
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


def proxy(header="NONE", **changes):
    document = {"kind": "compute#targetTcpProxy", "name": gate.PROXY, "proxyHeader": header, "service": LINK}
    document.update(changes)
    return {key: value for key, value in document.items() if value is not None}


def service(backends=None, **changes):
    document = {"kind": "compute#backendService", "name": SERVICE}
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

    def answer(self, **answers):
        for name, value in answers.items():
            for suffix in ("out", "err"):
                (self.stub / f"{name}.{suffix}").unlink(missing_ok=True)
            if isinstance(value, Fails):
                (self.stub / f"{name}.err").write_text(value.stderr)
            elif isinstance(value, str):
                (self.stub / f"{name}.out").write_text(value)
            else:
                (self.stub / f"{name}.out").write_text(json.dumps(value))

    def environment(self):
        return {"PATH": str(self.bin), "STUB_DIR": str(self.stub)}

    def run_check(self, **answers):
        """Run the script as the deploy does. Return (exit code, stdout, stderr, commands)."""
        self.answer(**answers)
        result = subprocess.run([sys.executable, str(SCRIPT)], env=self.environment(),
                                capture_output=True, text=True, check=False, timeout=60)
        log = self.stub / "commands.log"
        commands = log.read_text().splitlines() if log.exists() else []
        return result.returncode, result.stdout, result.stderr, commands

    def assert_passes(self, because, **answers):
        code, out, err, commands = self.run_check(**answers)
        self.assertEqual(code, 0, err)
        self.assertIn("preflight passed", out)
        self.assertIn(because, out)
        return commands

    def assert_refuses(self, because, **answers):
        code, out, err, commands = self.run_check(**answers)
        self.assertNotEqual(code, 0, out)
        self.assertNotIn("passed", out)
        self.assertIn("refused the rollout", err)
        self.assertIn(because, err)
        # Every refusal says where the fix is made.
        self.assertIn("quill-router infra/gateway_lb.tf", err)
        self.assertIn('proxy_header = "PROXY_V1"', err)
        return commands

    # --- passes ---------------------------------------------------------

    def test_passes_when_the_balancer_writes_the_line(self):
        commands = self.assert_passes("writes the PROXY line", proxy=proxy("PROXY_V1"))
        # Nothing else is read once the header is known to be on.
        self.assertEqual(len(commands), 1)

    def test_passes_when_the_proxy_does_not_exist(self):
        for listing in ([], [{"name": "another-proxy"}, {"name": gate.PROXY + "-2"}]):
            with self.subTest(listing=listing):
                (self.stub / "commands.log").unlink(missing_ok=True)
                commands = self.assert_passes("no balancer reaches the gateways",
                                              proxy=Fails(NOT_FOUND), list=listing)
                self.assertEqual(len(commands), 2)

    def test_passes_when_the_balancer_has_no_backends(self):
        for header in ("NONE", None, "SOMETHING_ELSE"):
            for backends in (None, []):
                with self.subTest(header=header, backends=backends):
                    self.assert_passes("has no backends", proxy=proxy(header), service=service(backends))

    # --- refusals -------------------------------------------------------

    def test_refuses_a_balancer_with_backends_that_does_not_write_the_line(self):
        for header in ("NONE", None, "", "PROXY_V2", "proxy_v1", " PROXY_V1", ["PROXY_V1"], True):
            with self.subTest(header=header):
                self.assert_refuses("does not write the PROXY line", proxy=proxy(header), service=service(GROUPS))
        self.assert_refuses("has 1 backend(s)", proxy=proxy("NONE"), service=service(GROUPS[:1]))

    def test_refuses_when_the_proxy_cannot_be_read_and_is_not_known_absent(self):
        # A describe error is not an answer. Only a complete listing without
        # the name says the proxy does not exist.
        for error in (DENIED, NOT_FOUND, "ERROR: gcloud crashed (ConnectionError)\n", ""):
            with self.subTest(error=error, listing="fails"):
                self.assert_refuses("nor list", proxy=Fails(error), list=Fails(DENIED))
            with self.subTest(error=error, listing="names the proxy"):
                self.assert_refuses("exists but could not be read", proxy=Fails(error), list=[{"name": gate.PROXY}])
        for listing in ("", "not json", "{}", "null", '[{"name": 7}]', '["tr-gateway-tcp-proxy"]'):
            with self.subTest(listing=listing):
                code, _, err, _ = self.run_check(proxy=Fails(DENIED), list=listing)
                self.assertNotEqual(code, 0)
                self.assertIn("quill-router infra/gateway_lb.tf", err)

    def test_refuses_an_unexpected_description(self):
        for description in ("", "not json", "[]", "null", '"PROXY_V1"', json.dumps(proxy("PROXY_V1", name="another-proxy")),
                            json.dumps([proxy("PROXY_V1")])):
            with self.subTest(description=description):
                code, out, err, _ = self.run_check(proxy=description, service=service([]))
                self.assertNotEqual(code, 0, out)
                self.assertIn("quill-router infra/gateway_lb.tf", err)

    def test_refuses_when_the_backend_service_cannot_be_established(self):
        other_project = LINK.replace(gate.PROJECT, "another-project")
        for link in (None, "", SERVICE, other_project, LINK + "/extra", LINK.replace("/global/", "/regions/us-central1/"),
                     LINK.replace("backendServices", "backendBuckets"), [LINK]):
            with self.subTest(link=link):
                self.assert_refuses("names no backend service", proxy=proxy("NONE", service=link), service=service([]))
        for answer in (Fails(DENIED), Fails(NOT_FOUND), "not json", "[]", json.dumps(service([], name="another-service"))):
            with self.subTest(answer=answer):
                code, out, err, _ = self.run_check(proxy=proxy("NONE"), service=answer)
                self.assertNotEqual(code, 0, out)
                self.assertIn("quill-router infra/gateway_lb.tf", err)
        for backends in ("", "none", {}, 0, False):
            with self.subTest(backends=backends):
                self.assert_refuses("could not be understood", proxy=proxy("NONE"), service=service(backends))

    def test_refuses_when_gcloud_is_missing(self):
        (self.bin / "gcloud").unlink()
        code, _, err, _ = self.run_check()
        self.assertNotEqual(code, 0)
        self.assertIn("could not run gcloud", err)
        self.assertIn("quill-router infra/gateway_lb.tf", err)

    def test_a_read_that_hangs_is_a_refusal(self):
        self.answer(proxy=proxy("PROXY_V1"))
        (self.stub / "proxy.hang").write_text("")
        with patch.dict(os.environ, self.environment()), patch.object(gate, "TIMEOUT_SECONDS", 0.5):
            with self.assertRaisesRegex(gate.Refused, "TimeoutExpired"):
                gate.check()
        self.assertLessEqual(gate.TIMEOUT_SECONDS, 15)

    # --- what it reads, and where it runs ---------------------------------

    def test_only_reads_the_fixed_proxy_in_the_fixed_project(self):
        self.run_check(proxy=proxy("NONE"), service=service(GROUPS))
        self.run_check(proxy=Fails(NOT_FOUND), list=[])
        commands = (self.stub / "commands.log").read_text().splitlines()
        self.assertEqual(commands, [
            f"compute target-tcp-proxies describe {gate.PROXY} --global --project={gate.PROJECT} --format=json",
            f"compute backend-services describe {SERVICE} --global --project={gate.PROJECT} --format=json",
            f"compute target-tcp-proxies describe {gate.PROXY} --global --project={gate.PROJECT} --format=json",
            f"compute target-tcp-proxies list --global --project={gate.PROJECT} --format=json",
        ])
        self.assertEqual((gate.PROJECT, gate.PROXY, gate.WRITES_THE_LINE),
                         ("quill-cloud-proxy", "tr-gateway-tcp-proxy", "PROXY_V1"))

    def test_runs_before_the_lease_and_before_any_drain(self):
        workflow = (ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text()
        command = "python3 tools/check_gcp_balancer_proxy_header.py"
        self.assertEqual(workflow.count(command), 1)
        admit = workflow.split("\n  admit-cloud:\n", 1)[1].split("\n  rollout:\n", 1)[0]
        self.assertLess(admit.index("gcp-auth@"), admit.index(command))
        self.assertLess(admit.index("setup-gcloud@"), admit.index(command))
        self.assertLess(admit.index(command), admit.index("cloud-rollout.py acquire"))
        # The step is plain: it cannot be skipped, and its failure fails the job.
        step = admit[admit.rindex("      - name:", 0, admit.index(command)):admit.index(command) + len(command)]
        self.assertEqual([line.strip().split(":", 1)[0] for line in step.splitlines()], ["- name", "run"])
        self.assertNotIn("continue-on-error", admit)
        # The rollout job, which drains and rolls, needs this job.
        rollout = workflow.split("\n  rollout:\n", 1)[1]
        self.assertIn("admit-cloud]", rollout.split("\n", 2)[0])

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
