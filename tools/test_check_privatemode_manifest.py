import copy
import hashlib
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import check_privatemode_manifest as checker

ROOT = Path(__file__).resolve().parents[1]
PINNED_BYTES = checker.PIN.read_bytes()
HIST_DIR = ROOT / "enclave-go/internal/privatemode/testdata/hist"


def edit_manifest(base: bytes, fn) -> bytes:
    doc = json.loads(base.decode("utf-8"))
    fn(doc)
    return json.dumps(doc).encode("utf-8")


class ManifestDriftTests(unittest.TestCase):
    def test_exact_bytes_required(self):
        pinned = b'{"Policies": {"synthetic": {}}}'
        self.assertTrue(checker.compare(pinned, pinned)["match"])
        self.assertFalse(checker.compare(pinned, pinned + b"\n")["match"])
        self.assertFalse(checker.compare(pinned, b'{"Policies": {"different": {}}}')["match"])

    def test_invalid_or_oversized_fails(self):
        for body in (b"", b"no json", b"[]", b"{}", b'{"Policies": []}', b"x" * (checker.MAX_BYTES + 1)):
            with self.subTest(body_size=len(body)), self.assertRaises(ValueError):
                checker.compare(b"", body)

    def test_network_failure_is_not_success(self):
        with patch.object(checker.urllib.request, "urlopen", side_effect=OSError("sensitive detail")), patch("builtins.print") as output:
            self.assertEqual(checker.main(), 1)
        self.assertNotIn("sensitive detail", str(output.call_args_list))

    def test_compiled_version_matches_client_go(self):
        self.assertEqual(checker.compiled_version(), "v1.69.0")

    def test_compiled_manifest_passes_without_gh(self):
        with patch.object(checker, "discover_release_tags") as disc, patch.object(checker, "verify_asset_with_gh") as ver:
            code, res = checker.check_manifest(PINNED_BYTES, PINNED_BYTES, "v1.69.0")
        self.assertEqual(code, 0)
        self.assertEqual(res["status"], "compiled")
        disc.assert_not_called()
        ver.assert_not_called()

    def test_verified_newer_release_requires_review(self):
        newer = edit_manifest(
            PINNED_BYTES,
            lambda d: [
                p.__setitem__(
                    "WorkloadSecretID",
                    p["WorkloadSecretID"].replace("continuum-689d49", "continuum-aaaaaa"),
                )
                for p in d["Policies"].values()
            ],
        )
        with (
            patch.object(checker, "discover_release_tags", return_value=["v1.70.0"]),
            patch.object(checker, "verify_asset_with_gh", return_value=True) as gh_mock,
        ):
            code, res = checker.check_manifest(PINNED_BYTES, newer, "v1.69.0")
        self.assertEqual(code, 1)
        self.assertEqual(res["status"], "review_required")
        self.assertEqual(res["reason"], "signed_manifest_differs_from_compiled_pin")
        self.assertEqual(res["tag"], "v1.70.0")
        gh_mock.assert_called_once_with(newer, "v1.70.0")

    def test_unverified_release_fails(self):
        newer = edit_manifest(
            PINNED_BYTES,
            lambda d: [
                p.__setitem__(
                    "WorkloadSecretID",
                    p["WorkloadSecretID"].replace("continuum-689d49", "continuum-bbbbbb"),
                )
                for p in d["Policies"].values()
            ],
        )
        with (
            patch.object(checker, "discover_release_tags", return_value=["v1.70.0"]),
            patch.object(checker, "verify_asset_with_gh", return_value=False),
        ):
            code, res = checker.check_manifest(PINNED_BYTES, newer, "v1.69.0")
        self.assertEqual(code, 1)
        self.assertEqual(res["status"], "unverified_release")

    def test_tag_below_compiled_version_fails(self):
        older = edit_manifest(
            PINNED_BYTES,
            lambda d: [
                p.__setitem__(
                    "WorkloadSecretID",
                    p["WorkloadSecretID"].replace("continuum-689d49", "continuum-cccccc"),
                )
                for p in d["Policies"].values()
            ],
        )
        with (
            patch.object(checker, "discover_release_tags", return_value=["v1.68.0"]),
            patch.object(checker, "verify_asset_with_gh") as gh_mock,
        ):
            code, res = checker.check_manifest(PINNED_BYTES, older, "v1.69.0")
        self.assertEqual(code, 1)
        self.assertEqual(res["reason"], "tag_below_compiled_version")
        gh_mock.assert_not_called()

    def test_limits_failure_blocks_even_if_release_signed(self):
        bad = edit_manifest(
            PINNED_BYTES,
            lambda d: d["ReferenceValues"]["snp"][0]["GuestPolicy"].__setitem__("Debug", True),
        )
        with (
            patch.object(checker, "discover_release_tags", return_value=["v1.70.0"]) as disc,
            patch.object(checker, "verify_asset_with_gh", return_value=True) as gh_mock,
        ):
            code, res = checker.check_manifest(PINNED_BYTES, bad, "v1.69.0")
        self.assertEqual(code, 1)
        self.assertEqual(res["status"], "limits_failed")
        self.assertEqual(res["reason"], "snp_guest_policy_mismatch")
        disc.assert_not_called()
        gh_mock.assert_not_called()

    def test_strict_json_duplicate_and_unknown_keys_refused(self):
        dup = PINNED_BYTES.replace(b'"Debug": false,', b'"Debug": false, "Debug": false,', 1)
        with self.assertRaises(checker.ManifestLimitError) as ctx:
            checker.validate_manifest_limits(PINNED_BYTES, "v1.69.0", dup, "v1.70.0")
        self.assertEqual(ctx.exception.reason, "duplicate_json_key")

        unknown = edit_manifest(PINNED_BYTES, lambda d: d.__setitem__("Unexpected", 1))
        with self.assertRaises(checker.ManifestLimitError) as ctx:
            checker.validate_manifest_limits(PINNED_BYTES, "v1.69.0", unknown, "v1.70.0")
        self.assertEqual(ctx.exception.reason, "unknown_json_key")

    def test_gh_verify_asset_invokes_expected_cli(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, Path(cmd[4]).name, Path(cmd[4]).read_bytes()))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with patch.object(checker.subprocess, "run", side_effect=fake_run):
            ok = checker.verify_asset_with_gh(b'{"a":1}', "v1.70.0")
        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)
        cmd, filename, content = calls[0]
        self.assertEqual(cmd[:4], ["gh", "release", "verify-asset", "v1.70.0"])
        self.assertEqual(cmd[5:], ["--repo", "edgelesssys/privatemode-public"])
        self.assertEqual(filename, "manifest.json")
        self.assertEqual(content, b'{"a":1}')

    def test_historical_manifest_replay_passes_python_limits(self):
        files = sorted(HIST_DIR.glob("*.json"))
        self.assertEqual(len(files), 13)
        for i in range(1, len(files)):
            prev = files[i - 1].read_bytes()
            cur = files[i].read_bytes()
            args = (prev, f"v1.{57 + i - 1}.0", cur, f"v1.{57 + i}.0")
            if files[i].name == "12.json":
                # The one release that added a machine: it needs a reviewed pin.
                with self.assertRaises(checker.ManifestLimitError) as ctx:
                    checker.validate_manifest_limits(*args)
                self.assertEqual(ctx.exception.reason, "tdx_mrseam_unreviewed")
            else:
                checker.validate_manifest_limits(*args)

    def test_discover_release_tags_parses_real_bundle(self):
        bundle_path = ROOT / "enclave-go/sidecar/testdata/privatemode-release/bundle-v1.69.0.json"
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        api_body = json.dumps({"attestations": [{"bundle": None}, {"bundle": bundle}]}).encode("utf-8")
        with patch.object(checker, "_fetch_bytes", return_value=api_body):
            tags = checker.discover_release_tags(hashlib.sha256(PINNED_BYTES).hexdigest())
        self.assertEqual(tags, ["v1.69.0"])

    def test_rsa_key_parser_rejects_malformed_and_small_keys(self):
        # 2048-bit synthetic PKCS#1 RSAPublicKey (256-byte modulus with leading 0x00 + e=65537).
        n_bytes = b"\x00\x80" + b"\x01" * 255
        e_bytes = b"\x01\x00\x01"
        n_tlv = b"\x02\x82" + len(n_bytes).to_bytes(2, "big") + n_bytes
        e_tlv = b"\x02" + bytes([len(e_bytes)]) + e_bytes
        seq = n_tlv + e_tlv
        der_2048 = b"\x30\x82" + len(seq).to_bytes(2, "big") + seq
        with self.assertRaises(checker.ManifestLimitError) as ctx:
            checker.validate_rsa_pubkey_hex(der_2048.hex())
        self.assertEqual(ctx.exception.reason, "seedshare_owner_pubkey_too_small")

        with self.assertRaises(checker.ManifestLimitError) as ctx:
            checker.validate_rsa_pubkey_hex("deadbeef")
        self.assertEqual(ctx.exception.reason, "seedshare_owner_pubkey_invalid")

    def test_shared_bad_manifests_table_matches_go(self):
        table_path = ROOT / "enclave-go/internal/privatemode/testdata/bad_manifests.json"
        cases = json.loads(table_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(cases), 30)
        for tc in cases:
            with self.subTest(case=tc["name"]):
                if "raw" in tc and tc["raw"] is not None:
                    candidate = tc["raw"].encode("utf-8")
                else:
                    candidate = PINNED_BYTES
                    if "replace" in tc and tc["replace"] is not None:
                        old = tc["replace"]["old"].encode("utf-8")
                        new = tc["replace"]["new"].encode("utf-8")
                        self.assertIn(old, candidate, f"replace.old missing for {tc['name']}")
                        candidate = candidate.replace(old, new, 1)
                    if tc.get("append"):
                        candidate = candidate + tc["append"].encode("utf-8")
                with self.assertRaises(checker.ManifestLimitError) as ctx:
                    checker.validate_manifest_limits(PINNED_BYTES, "v1.69.0", candidate, tc["tag"])
                self.assertEqual(ctx.exception.reason, tc["reason"], f"case={tc['name']}")

    def test_exact_integer_upper_bounds_accepted(self):
        at_max = PINNED_BYTES
        for old, new in [
            (b'"BootloaderVersion": 12', b'"BootloaderVersion": 255'),
            (b'"TEEVersion": 0', b'"TEEVersion": 255'),
            (b'"SNPVersion": 30', b'"SNPVersion": 255'),
            (b'"MicrocodeVersion": 91', b'"MicrocodeVersion": 255'),
            (b'"MinimumMitigationVector": 1023', b'"MinimumMitigationVector": 18446744073709551615'),
            (b'"MinTCBEvaluationDataNumber": 21', b'"MinTCBEvaluationDataNumber": 65535'),
        ]:
            at_max = at_max.replace(old, new)
        checker.validate_manifest_limits(PINNED_BYTES, "v1.69.0", at_max, "v18446744073709551615.0.0")

    def test_canonical_rsa_spki_with_null_accepted(self):
        spki_valid = PINNED_BYTES.replace(
            b'"3082020a0282020100',
            b'"30820222300d06092a864886f70d01010105000382020f003082020a0282020100',
            1,
        )
        checker.validate_manifest_limits(PINNED_BYTES, "v1.69.0", spki_valid, "v1.70.0")


if __name__ == "__main__":
    unittest.main()
