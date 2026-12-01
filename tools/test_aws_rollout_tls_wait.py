"""The AWS rollout's KMS wait also waits for the TLS cache key."""

import argparse
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import aws_gateway_rollout as rollout  # noqa: E402
from tools import aws_kms_admission  # noqa: E402
from tools import aws_tls_cache_policy as tls  # noqa: E402

SERVING = "a3" * 48
CANDIDATE = "b4" * 48


def live_key(key_id, images):
    """A read() for verify_keys: both copies of key_id serving `images`."""
    members = [
        {"Region": r, "Arn": f"arn:aws:kms:{r}:330422590279:key/{key_id}"}
        for r in ("eu-west-1", "eu-west-3")
    ]

    def read(region, command, *args):
        idx = int(region == "eu-west-3")
        if command == "describe-key":
            return {"KeyMetadata": {
                "Arn": members[idx]["Arn"], "KeyId": key_id, "Enabled": True,
                "MultiRegion": True, "KeyState": "Enabled", "KeyManager": "CUSTOMER",
                "Origin": "AWS_KMS", "KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "ENCRYPT_DECRYPT",
                "MultiRegionConfiguration": {
                    "MultiRegionKeyType": ("PRIMARY", "REPLICA")[idx],
                    "PrimaryKey": members[0], "ReplicaKeys": members[1:],
                },
            }}
        if command == "get-key-policy":
            return {"Policy": json.dumps(tls.policy(region, "serve", images))}
        return {"Grants": [], "Truncated": False}

    return read


class WaitKmsTest(unittest.TestCase):
    def run_wait(self, accepted, tls_images, *, bootstrap_ok=True, timeout=0, tls_read=None):
        """Run cmd_wait_kms against faked keys; return (calls, error, sleeps)."""
        calls = {"bootstrap": 0, "tls": []}
        key_id = tls.recorded_key_id()
        real_verify = tls.verify_keys
        read = tls_read or live_key(key_id, tls_images)

        def check_keys(got):
            calls["bootstrap"] += 1
            self.assertEqual(got, accepted)
            if not bootstrap_ok:
                raise ValueError("recipient-only policy differs")

        def verify_keys(kid, phase, images):
            calls["tls"].append((kid, phase, images))
            return real_verify(kid, phase, images, read=read)

        args = argparse.Namespace(accepted=",".join(accepted), timeout=timeout)
        with mock.patch.object(aws_kms_admission, "check_keys", check_keys), \
                mock.patch.object(tls, "verify_keys", verify_keys), \
                mock.patch.object(rollout.time, "sleep") as sleep:
            try:
                rollout.cmd_wait_kms(args)
                return calls, None, sleep.call_count
            except SystemExit as exc:
                return calls, str(exc), sleep.call_count

    def test_returns_once_both_kinds_of_key_admit_the_set(self):
        for accepted, live in (([SERVING], SERVING), ([SERVING, CANDIDATE], [CANDIDATE, SERVING])):
            with self.subTest(accepted=accepted):
                calls, error, _ = self.run_wait(accepted, live)
                self.assertIsNone(error)
                self.assertEqual(calls["bootstrap"], 1)
                self.assertEqual(len(calls["tls"]), 1)
                kid, phase, images = calls["tls"][0]
                self.assertEqual((kid, phase), (tls.recorded_key_id(), "serve"))
                self.assertEqual(images, accepted[0] if len(accepted) == 1 else accepted)

    def test_a_single_image_tls_policy_keeps_a_two_image_release_waiting(self):
        # Today's failure: the bootstrap keys were widened, the TLS cache key
        # still admitted only the serving image.
        calls, error, _ = self.run_wait([SERVING, CANDIDATE], SERVING)
        self.assertIn("TLS cache key", error)
        self.assertEqual(calls["bootstrap"], 1)
        self.assertEqual(len(calls["tls"]), 1)

    def test_a_tls_policy_for_another_image_keeps_waiting(self):
        for accepted, live in (([CANDIDATE], SERVING), ([SERVING], [SERVING, CANDIDATE])):
            with self.subTest(accepted=accepted, live=live):
                _, error, _ = self.run_wait(accepted, live)
                self.assertIn("TLS cache key", error)

    def test_a_role_that_cannot_read_the_key_yet_keeps_waiting(self):
        # The AWS CLI exits nonzero on AccessDenied; aws_json runs it with
        # check=True, so the wait sees CalledProcessError.
        def denied(region, command, *args):
            raise subprocess.CalledProcessError(254, ["aws", "kms", command], stderr="AccessDeniedException")

        clock = iter([0, 0, 61])
        with mock.patch.object(rollout.time, "monotonic", lambda: next(clock)):
            calls, error, sleeps = self.run_wait([SERVING, CANDIDATE], SERVING, timeout=60, tls_read=denied)
        self.assertIn("TLS cache key", error)
        self.assertIn("CalledProcessError", error)
        self.assertEqual((len(calls["tls"]), sleeps), (2, 1))

    def test_bootstrap_keys_are_waited_for_first(self):
        calls, error, _ = self.run_wait([SERVING, CANDIDATE], [SERVING, CANDIDATE], bootstrap_ok=False)
        self.assertIn("KMS Terraform apply", error)
        self.assertEqual(calls["tls"], [])

    def test_waits_and_retries_until_the_deadline(self):
        clock = iter([0, 0, 30, 61, 200])
        with mock.patch.object(rollout.time, "monotonic", lambda: next(clock)):
            calls, error, sleeps = self.run_wait([SERVING, CANDIDATE], SERVING, timeout=60)
        self.assertIn("TLS cache key", error)
        self.assertEqual(len(calls["tls"]), 3)
        self.assertEqual(sleeps, 2)

    def test_sets_the_tls_key_cannot_hold_fail_at_once(self):
        for accepted in ([], [SERVING, CANDIDATE, "c5" * 48]):
            with self.subTest(n=len(accepted)):
                calls, error, sleeps = self.run_wait(accepted, SERVING)
                self.assertIn("one PCR0, or two during a rollout", error)
                self.assertEqual((calls["bootstrap"], calls["tls"], sleeps), (0, [], 0))


class KeyRecordTest(unittest.TestCase):
    def test_the_committed_record_names_one_multi_region_key(self):
        self.assertRegex(tls.recorded_key_id(), "^mrk-[0-9a-f]{32}$")

    def test_malformed_records_are_refused(self):
        good = {"schema_version": 1, "key_id": "mrk-" + "d4" * 16}
        cases = [
            json.dumps(good),
            json.dumps({**good, "extra": 1}),
            json.dumps({**good, "schema_version": 2}),
            json.dumps({**good, "schema_version": True}),
            json.dumps({**good, "key_id": "arn:aws:kms:eu-west-1:330422590279:key/mrk-" + "d4" * 16}),
            json.dumps({**good, "key_id": "mrk-" + "D4" * 16}),
            json.dumps([good]),
            '{"schema_version": 1, "key_id": "mrk-%s", "key_id": "mrk-%s"}' % ("d4" * 16, "e5" * 16),
            json.dumps({**good, "pad": " " * 1100}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "record.json"
            for i, text in enumerate(cases):
                path.write_text(text)
                with self.subTest(case=i):
                    if i == 0:
                        self.assertEqual(tls.recorded_key_id(path), good["key_id"])
                    else:
                        with self.assertRaises(ValueError):
                            tls.recorded_key_id(path)


class PolicyReaderTest(unittest.TestCase):
    def test_rollout_reads_only_the_serving_key_and_writes_nothing(self):
        for region in ("eu-west-1", "eu-west-3"):
            for images in (SERVING, [SERVING, CANDIDATE]):
                rows = tls.policy(region, "serve", images)["Statement"]
                named = [r for r in rows if tls.ROLLOUT in json.dumps(r.get("Principal"))]
                self.assertEqual(named, [{
                    "Sid": "RolloutReadsPolicy", "Effect": "Allow", "Principal": {"AWS": tls.ROLLOUT},
                    "Action": ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:ListGrants"], "Resource": "*",
                }])
        for region, phase in (("eu-west-1", "locked"), ("eu-west-3", "locked"), ("eu-west-1", "seed")):
            self.assertNotIn(tls.ROLLOUT, json.dumps(tls.policy(region, phase)))


class WorkflowTest(unittest.TestCase):
    def test_kms_widen_waits_through_wait_kms_and_names_the_recorded_key(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/rollout-aws-gateway.yml").read_text())
        steps = workflow["jobs"]["kms-widen"]["steps"]
        run = "\n".join(s.get("run", "") for s in steps)
        self.assertIn("python3 tools/aws_gateway_rollout.py wait-kms --accepted", run)
        self.assertIn("jq -r .key_id tools/aws-secrets/tls-cache-key.json", run)
        self.assertIn("--verify-key-id $key --phase serve $flags", run)
        narrow = "\n".join(s.get("run", "") for s in workflow["jobs"]["narrow"]["steps"])
        self.assertIn("both TLS cache key copies", narrow)


if __name__ == "__main__":
    unittest.main()
