"""Every Azure bundle upload must carry an expiry.

Key Vault has no vault-level default expiry, and a new secret version inherits
nothing from the previous one. A bundle uploaded without --expires is therefore
non-expiring, and the compliance scanner fails the vault on it. This pins the
upload path so the flag cannot be dropped in a refactor.

Run: python3 tools/test_azure_seal_bundle_expiry.py
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

SEALER_PATH = Path(__file__).resolve().parent / "azure-seal-bundle.py"


def _load_sealer():
    spec = importlib.util.spec_from_file_location("azure_seal_bundle_expiry_under_test", SEALER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


sealer = _load_sealer()


class TestBundleUploadSetsExpiry(unittest.TestCase):
    def test_lifetime_matches_the_key_management_policy(self) -> None:
        self.assertEqual(sealer.SECRET_LIFETIME_DAYS, 180)

    def test_expiry_is_180_days_after_upload_in_utc(self) -> None:
        now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=UTC)
        self.assertEqual(sealer.secret_expiry(now), "2027-06-12T12:00:00Z")

    def test_expiry_is_normalised_to_utc(self) -> None:
        local = datetime(2026, 12, 14, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))
        self.assertEqual(sealer.secret_expiry(local), "2027-06-12T12:00:00Z")

    def test_upload_passes_expires_to_key_vault(self) -> None:
        calls: list[list[str]] = []

        def fake_az(args: list[str], *, what: str):
            calls.append(args)
            return {"id": "https://v.vault.azure.net/secrets/tr-bootstrap-bundle/abc123"}

        before = datetime.now(UTC)
        with mock.patch.object(sealer, "_az", fake_az), mock.patch("builtins.print"):
            version = sealer.upload_secret("v", "tr-bootstrap-bundle", "{}")
        after = datetime.now(UTC)

        self.assertEqual(version, "abc123")
        self.assertEqual(len(calls), 1)
        args = calls[0]
        self.assertEqual(args[:3], ["keyvault", "secret", "set"])
        self.assertEqual(args.count("--expires"), 1)
        expires = datetime.strptime(args[args.index("--expires") + 1], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=UTC
        )
        lifetime = timedelta(days=sealer.SECRET_LIFETIME_DAYS)
        self.assertGreaterEqual(expires, (before + lifetime).replace(microsecond=0))
        self.assertLessEqual(expires, after + lifetime)


if __name__ == "__main__":
    unittest.main()
