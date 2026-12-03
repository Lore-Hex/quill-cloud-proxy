#!/usr/bin/env python3
"""The Route 53 copy and the gateway load balancer's address.

The copy follows the canonical record. Two things must hold when the
reconciler's balancer setting publishes the balancer there: one address is
accepted only if it is the balancer's, and the balancer's address is never
printed. With the setting off the copy behaves, and prints, as it always did.
tools/test_sync_route53_api_aliases.py is unchanged and covers the rest.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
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


class Cloud:
    """What gcloud answers: the drain record, the balancer's address, a source record."""

    def __init__(self, state: object = None, address: object = BALANCER, source: list[str] | None = None) -> None:
        self.state, self.address, self.source = state, address, source or [VM_ONE, VM_TWO]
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

    def test_the_balancer_alone_is_enough_when_the_setting_publishes_it(self) -> None:
        for state in ('"v3;balancer=only"', '"v3;balancer=mixed;us-east4=operator"'):
            SYNC._VIEW.clear()
            cloud = Cloud(state, source=[BALANCER])
            self.assertEqual(self.source(cloud), [BALANCER])
            self.assertEqual(cloud.reads("addresses describe"), 1)
            self.assertEqual(cloud.commands[1], [
                "gcloud", "compute", "addresses", "describe", "tr-gateway-lb", "--global",
                "--project", "quill-cloud-proxy", "--format=json"])

    def test_any_other_single_address_is_one_instance_and_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
            self.source(Cloud('"v3;balancer=only"', source=[VM_ONE]))

    def test_mixed_copies_the_instances_and_the_balancer(self) -> None:
        cloud = Cloud('"v3;balancer=mixed"', source=[VM_TWO, BALANCER, VM_ONE])
        self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO, BALANCER])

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
        self.assertIn(f"api.allyrouter.com. ['{VM_ONE}', '<balancer>'] -> ['{VM_ONE}', '{VM_TWO}', '<balancer>']",
                      printed)
        # It is copied, of course.
        self.assertEqual(publish.call_args.args[1], [VM_ONE, VM_TWO, BALANCER])

    def test_a_setting_that_cannot_be_read_never_reads_as_off(self) -> None:
        cloud = Cloud(RuntimeError("gcloud dns record-sets failed with exit 1"), source=[BALANCER])
        self.assertEqual(self.source(cloud), [BALANCER])
        self.assertEqual(cloud.reads("TXT"), 3)  # tried three times before giving up on it
        for state in ('"v3;balancer=sideways"', '"v9"'):
            SYNC._VIEW.clear()
            self.assertEqual(self.source(Cloud(state, source=[BALANCER])), [BALANCER])

    def test_when_the_address_cannot_be_read_no_address_is_printed_or_trusted_alone(self) -> None:
        for address in (RuntimeError("gcloud compute addresses failed with exit 1"), None, "2001:db8::1"):
            SYNC._VIEW.clear()
            cloud = Cloud('"v3;balancer=mixed"', address=address, source=[VM_ONE, VM_TWO, BALANCER])
            with self.subTest(address=address):
                # Three addresses are still copied: the reconciler gated them.
                self.assertEqual(self.source(cloud), [VM_ONE, VM_TWO, BALANCER])
                self.assertEqual(SYNC.balancer_view(), SYNC.BalancerView(None, False))
                self.assertEqual(SYNC.shown([VM_ONE, VM_TWO, BALANCER]), "<3 address(es)>")
                SYNC._VIEW.clear()
                with self.assertRaisesRegex(ValueError, "only 1 healthy API addresses"):
                    self.source(Cloud('"v3;balancer=only"', address=address, source=[BALANCER]))

    def test_a_run_that_never_read_a_source_prints_as_before(self) -> None:
        self.assertEqual(SYNC.shown([VM_ONE]), str([VM_ONE]))


if __name__ == "__main__":
    unittest.main()
