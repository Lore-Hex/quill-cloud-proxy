#!/usr/bin/env python3
"""Every verifier command the DNS reconciler builds is one the verifier accepts.

The reconciler's own tests fake attest(), so a command that the verifier
refuses before it connects passes them and fails on every pass. That
happened: the balancer check of the confidential and trusted names asked for
the policy probe with the exporter binding required, which the verifier
refuses, and those names kept instance addresses. Here the commands go
through the verifier's own main() up to its first connection.

This needs the verifier's locked dependencies (pyOpenSSL and the rest), which
ci.yml installs before it runs this file ("Install locked attestation
dependencies in isolation"). Without them it fails; it never skips. The pass
harness is tools/test_reconcile_balancer.py's, which needs nothing beyond
the standard library, so the deploy workflows' test jobs run that file with
the runner's own Python and leave this one to ci.yml.
"""

from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

import test_reconcile_balancer as suite
# The verifier itself, loaded as its own tests load it.
import test_verify_attestation as verifier_tests

reconciler = suite.reconciler
ADDRESS, CENTRAL, EAST, DIGEST = suite.ADDRESS, suite.CENTRAL, suite.EAST, suite.DIGEST


def setUpModule() -> None:
    suite.setUpModule()


def tearDownModule() -> None:
    suite.tearDownModule()


class Dialed(Exception):
    """The verifier got as far as opening its connection."""


_VERIFIER_RUNS = threading.Lock()


def through_the_verifier(argv: list[str]) -> tuple[tuple | None, dict, str | None]:
    """`argv`, a command the reconciler built, through the verifier's own
    main() up to its first connection, which is refused here.

    Returns what it dialed, the checks main() asked its live fetch for (the
    keyword arguments of fetch_attestation_same_tls_socket, and the host),
    and None; or, if the verifier refused the command before connecting,
    (None, {}, why). Nothing of the verifier is changed: its parser, its
    checks before the fetch and the fetch's own check before the socket all
    run. One run at a time, since the patches are process-wide.
    """
    verifier = verifier_tests.VERIFIER
    assert verifier is not None, f"the verifier could not be loaded: {verifier_tests.LOAD_ERROR}"
    assert verifier_tests.REAL_OPENSSL and verifier_tests.REAL_CRYPTOGRAPHY, (
        "the verifier's locked dependencies are not installed (ci.yml installs them)")
    assert argv[:3] == ["uv", "run", "--script"], argv
    assert Path(argv[3]).resolve() == Path(verifier.__file__).resolve(), argv[3]
    dialed: list[tuple] = []
    asked: dict = {}
    real_fetch = verifier.fetch_attestation_same_tls_socket

    def fetch(host, *args, **kwargs):
        asked.update(kwargs, host=host)
        return real_fetch(host, *args, **kwargs)

    def connect(address, *_args, **_kwargs):
        dialed.append(tuple(address))
        raise Dialed

    with _VERIFIER_RUNS, \
            mock.patch.object(sys, "argv", [argv[3], *argv[4:]]), \
            mock.patch.object(verifier, "fetch_attestation_same_tls_socket", side_effect=fetch), \
            mock.patch.object(verifier.socket, "create_connection", side_effect=connect), \
            contextlib.redirect_stdout(io.StringIO()):
        try:
            verifier.main()
        except Dialed:
            return dialed[0], asked, None
        except SystemExit as exc:
            return None, {}, f"exits {exc.code!r}"
        except ValueError as exc:
            return None, {}, f"raises ValueError({exc})"
    return None, {}, "finished without connecting"


def kind_of(host: str) -> str:
    return "trusted" if ".trusted." in host else "confidential" if ".confidential." in host else "plain"


class VerifierContractTests(unittest.TestCase):
    """A whole pass under `mixed`, every derived name included, records each
    attestation it asks for; each becomes its command (verifier_command,
    which attest() runs exactly) and goes through the verifier's main()."""

    REQUIRED = {
        # The instance probes, by address.
        ("instance", "liveness", "plain"), ("instance", "policy", "confidential"),
        ("instance", "policy", "trusted"),
        # Through the balancer: the plain names, with the exporter binding.
        ("balancer", "exporter", "plain"),
    }

    def test_every_command_a_pass_builds_is_accepted_by_the_verifier(self) -> None:
        result, calls = suite.policy_pass("mixed")
        self.assertEqual(result.code, 0, result.log)
        # attest() keeps a probe's `deadline` (when it must end) and `halted`
        # (whether it may still start) and hands every other argument to
        # verifier_command.
        kept = {"deadline", "halted"}
        commands = sorted({tuple(reconciler.verifier_command(
                               ip, digest, *args, **{key: value for key, value in kwargs.items() if key not in kept}))
                           for ip, digest, args, kwargs in calls})
        seen = set()
        for command in commands:
            with self.subTest(command=command[4:]):
                dialed, asked, refused = through_the_verifier(list(command))
                self.assertIsNone(refused, f"the verifier refuses {list(command[4:])} before it connects")
                self.assertEqual(dialed, (command[command.index("--connect-ip") + 1], 443))
                self.assertEqual(asked["host"], command[command.index("--api-host") + 1])
                check = ("policy" if asked["confidential_host"]
                         else "exporter" if asked["require_exporter"] else "liveness")
                seen.add(("balancer" if dialed[0] == ADDRESS else "instance", check, kind_of(asked["host"])))
        # Each way the reconciler builds a command was there to be checked,
        # and nothing of a policy name went through the balancer.
        self.assertEqual(seen - self.REQUIRED, set())
        self.assertEqual(self.REQUIRED - seen, set())
        # The balancer was published, under the canonical name and not under
        # the policy names.
        self.assertIn(ADDRESS, result.writes[suite.CANONICAL])
        for record in suite.POLICY_RECORDS:
            self.assertNotIn(ADDRESS, result.writes[record], record)

    def test_a_refused_command_is_seen_as_refused(self) -> None:
        # The check above would pass if nothing were ever refused. This is
        # the command the balancer check of a policy name used to build.
        host = "api.confidential.trustedrouter.com"
        command = reconciler.verifier_command(ADDRESS, DIGEST, api_host=host, confidential_host=host,
                                              require_exporter=True)
        dialed, _asked, refused = through_the_verifier(command)
        self.assertIsNone(dialed)
        self.assertIn("--require-confidential-host requires live --no-require-exporter-binding mode", refused)


class ThroughTheRealVerifierTests(unittest.TestCase):
    """The check through the balancer, from each tier's reconcile function to
    the verifier's main(); what answers the verifier's connection is
    modelled. Instances answer every check by address. The path through the
    balancer fails a run that asked for what it lacks: the binding, if the
    run required it; the policy, if the run probed it."""

    TARGETS = suite.PublisherTests.TARGETS

    def reconcile(self, tier: str, *, binding: bool, policy: bool) -> tuple[dict[str, list[str]], list[dict]]:
        writes: dict[str, list[str]] = {}
        through: list[dict] = []
        verdict = reconciler.BalancerVerdict(
            eligible=True, reasons=(), emergency=False, inconsistent=False,
            address=ADDRESS, targets=self.TARGETS, capable=DIGEST)
        publisher = reconciler.BalancerPublisher("mixed", verdict)

        def run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            dialed, asked, refused = through_the_verifier(argv)
            if dialed is not None and dialed[0] == ADDRESS:
                through.append(asked)
            ok = refused is None and (dialed[0] != ADDRESS or (
                (binding or not asked["require_exporter"]) and (policy or not asked["confidential_host"])))
            return subprocess.CompletedProcess(argv, 0 if ok else 1, "", "")

        healthy = [dict(inst) for inst in self.TARGETS]
        with mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"), \
                mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                mock.patch.object(reconciler, "reconcile_dns_record",
                                  side_effect=lambda zone, record, ips, **kw: writes.__setitem__(record, ips)), \
                mock.patch.object(reconciler, "current_dns_ips", return_value=[]), \
                contextlib.redirect_stderr(io.StringIO()):
            if tier == "canonical":
                publisher.require_canonical("api.trustedrouter.com")
                writes["api.trustedrouter.com."] = publisher.addresses(
                    "canonical", ["api.trustedrouter.com"], [CENTRAL, EAST])
            elif tier == "confidential":
                reconciler.reconcile_confidential(healthy, DIGEST, apply=True, publisher=publisher)
            elif tier == "trusted":
                suite.RECONCILE_TRUSTED(healthy, [DIGEST], apply=True, publisher=publisher)
            else:
                reconciler.reconcile_nyte(healthy, DIGEST, apply=True, publisher=publisher)
        return writes, through

    def test_a_policy_name_never_takes_the_balancer_whatever_its_path_would_pass(self) -> None:
        names = {
            "confidential": ["api.confidential.trustedrouter.com.", "api.confidential.quillrouter.com."],
            "trusted": [f"{name}." for _zone, name in reconciler.TRUSTED_GCP_ZONES],
            "nyte": [f"{reconciler.NYTE_API_HOSTS[1]}."],
        }
        for tier, records in names.items():
            for binding, policy in ((True, True), (False, True), (True, False), (False, False)):
                with self.subTest(tier=tier, binding=binding, policy=policy):
                    writes, through = self.reconcile(tier, binding=binding, policy=policy)
                    for record in records:
                        self.assertEqual(writes[record], [CENTRAL, EAST], record)
                    self.assertEqual([asked for asked in through
                                      if asked["host"] in suite.POLICY_HOSTS], [])

    def test_a_plain_name_needs_the_binding_and_no_probe(self) -> None:
        for tier, record in (("canonical", "api.trustedrouter.com."), ("nyte", "api.nytokenexchange.com.")):
            for binding, policy in ((True, False), (False, True)):
                with self.subTest(tier=tier, binding=binding, policy=policy):
                    writes, through = self.reconcile(tier, binding=binding, policy=policy)
                    self.assertEqual(writes[record],
                                     sorted([CENTRAL, EAST, ADDRESS]) if binding else [CENTRAL, EAST])
                    self.assertEqual([(asked["require_exporter"], asked["confidential_host"])
                                      for asked in through], [(True, None)])


if __name__ == "__main__":
    unittest.main()
