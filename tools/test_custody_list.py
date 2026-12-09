#!/usr/bin/env python3
"""Unit tests for tools/write-custody-list.py.

Calls Python functions directly wherever subprocess execution is not needed so
the suite stays fast and exercises every single rule and refusal condition
without network access or Git metadata of the enclosing repository.

Run: python3 tools/test_custody_list.py
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import zipfile


TOOL_PATH = Path(__file__).with_name("write-custody-list.py")
SPEC = importlib.util.spec_from_file_location("write_custody_list", TOOL_PATH)
assert SPEC is not None and SPEC.loader is not None
cl = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cl)

NOW = 1_800_000_000
D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64
D3 = "sha256:" + "3" * 64
D4 = "sha256:" + "4" * 64
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
CERT_DER_B64 = base64.b64encode(b"fake-der-certificate-bytes").decode("ascii")


def make_list(
    digests: list[str] | None = None,
    *,
    issued_at: int = NOW - 1000,
    validity: int = cl.VALIDITY_SECONDS,
) -> dict:
    return {
        "schema": cl.SCHEMA,
        "plane": cl.PLANE,
        "issued_at": issued_at,
        "expires_at": issued_at + validity,
        "image_digests": sorted(digests if digests is not None else [D1]),
    }


def make_policy(
    *,
    kind: str = "transitional",
    sequence: int = 200,
    digests: list[str] | None = None,
) -> dict:
    return {
        "schema": "tr.stage-d-accepted/1",
        "plane": "gcp",
        "sequence": sequence,
        "kind": kind,
        "issued_at": "2026-12-08T12:00:00Z",
        "image_digests": sorted(digests if digests is not None else [D1, D2]),
    }


def make_bundle(
    *,
    integrated_time: int | str = NOW - 1000,
    media_type: str = cl.BUNDLE_MEDIA_TYPE,
    use_chain: bool = False,
) -> bytes:
    vm: dict = {"tlogEntries": [{"integratedTime": str(integrated_time)}]}
    if use_chain:
        vm["x509CertificateChain"] = {"certificates": [{"rawBytes": CERT_DER_B64}]}
    else:
        vm["certificate"] = {"rawBytes": CERT_DER_B64}
    bundle = {
        "mediaType": media_type,
        "verificationMaterial": vm,
        "messageSignature": {"signature": base64.b64encode(b"sig").decode("ascii")},
    }
    return (json.dumps(bundle) + "\n").encode("utf-8")


def make_run(
    *,
    run_number: int = 100,
    run_id: int = 9001,
    path: str = cl.DEPLOY_WORKFLOW_PATH,
    head_branch: str = "main",
    event: str = "push",
    repo: str = cl.REPO_SLUG,
    head_repo: str = cl.REPO_SLUG,
    head_sha: str = COMMIT_A,
    status: str = "in_progress",
    conclusion: str | None = None,
    referenced_workflows: object = ...,
) -> dict:
    if referenced_workflows is ...:
        referenced_workflows = [
            {
                "path": f"{cl.QUALIFY_WORKFLOW_PATH_PREFIX}{head_sha}",
                "ref": cl.EXPECTED_MAIN_REF,
                "sha": head_sha,
            }
        ]
    run: dict = {
        "id": run_id,
        "run_number": run_number,
        "path": path,
        "head_branch": head_branch,
        "event": event,
        "repository": {"full_name": repo},
        "head_repository": {"full_name": head_repo},
        "head_sha": head_sha,
        "status": status,
        "conclusion": conclusion,
    }
    if referenced_workflows is not None:
        run["referenced_workflows"] = referenced_workflows
    return run


def make_record_zip(
    *,
    digest: str = D2,
    plane: str = "gcp",
    source: str = COMMIT_A,
    member_name: str = "record.json",
    extra_members: dict[str, bytes] | None = None,
    raw_content: bytes | None = None,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if raw_content is not None:
            zf.writestr(member_name, raw_content)
        else:
            payload = json.dumps(
                {"digest": digest, "plane": plane, "source": source}, sort_keys=True
            ).encode("utf-8")
            zf.writestr(member_name, payload)
        for name, data in (extra_members or {}).items():
            zf.writestr(name, data)
    return buf.getvalue()


def make_artifacts_payload(
    *,
    run_id: int = 9001,
    head_sha: str = COMMIT_A,
    entries: list[dict] | None = None,
) -> dict:
    if entries is None:
        entries = [
            {
                "id": 101,
                "name": "oci-record-gcp-1",
                "expired": False,
                "size_in_bytes": 256,
                "workflow_run": {"id": run_id, "head_sha": head_sha},
            },
            {
                "id": 102,
                "name": "oci-record-gcp-2",
                "expired": False,
                "size_in_bytes": 256,
                "workflow_run": {"id": run_id, "head_sha": head_sha},
            },
        ]
    return {"total_count": len(entries), "artifacts": entries}


class ListValidationTests(unittest.TestCase):
    def test_valid_list_and_round_trip(self) -> None:
        payload = cl.build_custody_list([D2, D1, D2], now=NOW, prior=make_list([D1], issued_at=NOW - 1))
        self.assertEqual(payload["image_digests"], [D1, D2])
        self.assertEqual(payload["issued_at"], NOW)
        self.assertEqual(payload["expires_at"], NOW + cl.VALIDITY_SECONDS)
        encoded = cl.encoded_list(payload)
        self.assertEqual(list(json.loads(encoded).keys()), list(cl.LIST_KEYS))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "custody-accepted.json"
            cl.write_list(path, payload)
            self.assertEqual(cl.read_list(path), payload)

    def test_expired_prior_is_accepted_for_renewal(self) -> None:
        expired_prior = make_list([D1], issued_at=NOW - cl.VALIDITY_SECONDS - 3600)
        renewed = cl.build_custody_list([D1], now=NOW, prior=expired_prior)
        self.assertEqual(renewed["issued_at"], NOW)

    def test_build_refuses_non_increasing_issue_time(self) -> None:
        prior = make_list([D1], issued_at=NOW)
        for bad_now in (NOW, NOW - 1):
            with self.subTest(now=bad_now):
                with self.assertRaises(ValueError):
                    cl.build_custody_list([D1], now=bad_now, prior=prior)

    def test_build_refuses_empty_and_over_64_digests(self) -> None:
        with self.assertRaises(ValueError):
            cl.build_custody_list([], now=NOW)
        too_many = [f"sha256:{i:064x}" for i in range(65)]
        with self.assertRaises(ValueError):
            cl.build_custody_list(too_many, now=NOW)
        exactly_64 = [f"sha256:{i:064x}" for i in range(64)]
        built = cl.build_custody_list(exactly_64, now=NOW)
        self.assertEqual(len(built["image_digests"]), 64)

    def test_validate_list_refuses_every_single_violation(self) -> None:
        base = make_list([D1, D2])
        cases = {
            "not dict": [base],
            "unknown key": {**base, "extra": 1},
            "missing key": {k: v for k, v in base.items() if k != "plane"},
            "bad schema": {**base, "schema": "tr.custody-accepted/2"},
            "bad plane": {**base, "plane": "aws"},
            "bool issued_at": {**base, "issued_at": True},
            "float issued_at": {**base, "issued_at": float(NOW)},
            "string expires_at": {**base, "expires_at": str(NOW + 10)},
            "zero validity": {**base, "expires_at": base["issued_at"]},
            "validity over 15 days": {**base, "expires_at": base["issued_at"] + cl.MAX_VALIDITY_SECONDS + 1},
            "empty digests": {**base, "image_digests": []},
            "over 64 digests": {**base, "image_digests": [f"sha256:{i:064x}" for i in range(65)]},
            "unsorted digests": {**base, "image_digests": [D2, D1]},
            "duplicate digests": {**base, "image_digests": [D1, D1]},
            "uppercase digest": {**base, "image_digests": ["sha256:" + "A" * 64]},
            "short digest": {**base, "image_digests": ["sha256:" + "a" * 63]},
        }
        for name, candidate in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    cl.validate_list(candidate)
        # 15 days exactly is accepted by validate_list (reader rule).
        fifteen = {**base, "expires_at": base["issued_at"] + cl.MAX_VALIDITY_SECONDS}
        self.assertEqual(cl.validate_list(fifteen), fifteen)

    def test_read_list_strict_json_size_and_symlink_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "good.json"
            cl.write_list(good, make_list([D1]))

            dup = root / "dup.json"
            dup.write_bytes(
                b'{"schema":"tr.custody-accepted/1","schema":"tr.custody-accepted/1",'
                b'"plane":"gcp","issued_at":10,"expires_at":20,"image_digests":["'
                + D1.encode()
                + b'"]}\n'
            )
            with self.assertRaises(ValueError):
                cl.read_list(dup)

            trailing = root / "trailing.json"
            trailing.write_bytes(good.read_bytes() + b"{}")
            with self.assertRaises(ValueError):
                cl.read_list(trailing)

            oversized = root / "big.json"
            oversized.write_bytes(good.read_bytes() + b" " * cl.MAX_LIST_BYTES)
            with self.assertRaises(ValueError):
                cl.read_list(oversized)

            link = root / "link.json"
            link.symlink_to(good)
            with self.assertRaises(ValueError):
                cl.read_list(link)


class StageDPolicyLoadingTests(unittest.TestCase):
    def test_uses_write_stage_d_policy_validator_and_enforces_size_and_strict_json(self) -> None:
        raw = (json.dumps(make_policy()) + "\n").encode("utf-8")
        parsed = cl.parse_stage_d_policy(raw)
        self.assertEqual(parsed["kind"], "transitional")
        # Oversize refused.
        with self.assertRaises(ValueError):
            cl.parse_stage_d_policy(raw + b" " * cl.MAX_POLICY_BYTES)
        # Duplicate key refused.
        dup = raw.replace(b'"plane": "gcp"', b'"plane": "gcp", "plane": "gcp"')
        with self.assertRaises(ValueError):
            cl.parse_stage_d_policy(dup)
        # Invalid kind refused by delegated validate_policy.
        bad_kind = make_policy()
        bad_kind["kind"] = "other"
        with self.assertRaises(ValueError):
            cl.parse_stage_d_policy(json.dumps(bad_kind).encode("utf-8"))


class BundleLogTimeCandidateAndClockTests(unittest.TestCase):
    def test_bundle_form_rules(self) -> None:
        self.assertEqual(cl.bundle_certificate_der(make_bundle()), b"fake-der-certificate-bytes")
        self.assertEqual(
            cl.bundle_certificate_der(make_bundle(use_chain=True)), b"fake-der-certificate-bytes"
        )

        # Oversized bundle.
        with self.assertRaises(ValueError):
            cl.bundle_certificate_der(make_bundle() + b" " * cl.MAX_BUNDLE_BYTES)

        # Wrong mediaType.
        with self.assertRaises(ValueError):
            cl.bundle_certificate_der(make_bundle(media_type="application/json"))

        # Missing messageSignature.
        b = json.loads(make_bundle())
        del b["messageSignature"]
        with self.assertRaises(ValueError):
            cl.bundle_certificate_der(json.dumps(b).encode())

        # Zero or two tlog entries.
        for entries in ([], [{"integratedTime": "100"}, {"integratedTime": "100"}]):
            b = json.loads(make_bundle())
            b["verificationMaterial"]["tlogEntries"] = entries
            with self.assertRaises(ValueError):
                cl.bundle_certificate_der(json.dumps(b).encode())

        # Bare publicKey refused.
        b = json.loads(make_bundle())
        b["verificationMaterial"]["publicKey"] = {"hint": "k"}
        with self.assertRaises(ValueError):
            cl.bundle_certificate_der(json.dumps(b).encode())

        # Both certificate and x509CertificateChain refused.
        b = json.loads(make_bundle())
        b["verificationMaterial"]["x509CertificateChain"] = {
            "certificates": [{"rawBytes": CERT_DER_B64}]
        }
        with self.assertRaises(ValueError):
            cl.bundle_certificate_der(json.dumps(b).encode())

        # Chain with 2 certificates refused.
        b = json.loads(make_bundle(use_chain=True))
        b["verificationMaterial"]["x509CertificateChain"]["certificates"].append(
            {"rawBytes": CERT_DER_B64}
        )
        with self.assertRaises(ValueError):
            cl.bundle_certificate_der(json.dumps(b).encode())

        # Empty certificate refused.
        b = json.loads(make_bundle())
        b["verificationMaterial"]["certificate"]["rawBytes"] = ""
        with self.assertRaises(ValueError):
            cl.bundle_certificate_der(json.dumps(b).encode())

    def test_log_time_and_candidate_rules(self) -> None:
        payload = make_list([D1], issued_at=NOW)
        # Exactly 300s ahead passes; 301s ahead is refused.
        self.assertEqual(cl.check_log_time(payload, make_bundle(integrated_time=NOW - 300)), NOW - 300)
        with self.assertRaises(ValueError):
            cl.check_log_time(payload, make_bundle(integrated_time=NOW - 301))

        # Candidate unexpired passes; expired fails.
        self.assertEqual(cl.check_candidate(payload, make_bundle(integrated_time=NOW), NOW + 100), NOW)
        with self.assertRaises(ValueError):
            cl.check_candidate(payload, make_bundle(integrated_time=NOW), payload["expires_at"])

        # Candidate selection (tie goes to branch).
        older = make_list([D1], issued_at=NOW - 200)
        newer = make_list([D1], issued_at=NOW - 100)
        self.assertIsNone(cl.choose_candidate(None, None))
        self.assertEqual(cl.choose_candidate(older, None), "branch")
        self.assertEqual(cl.choose_candidate(None, older), "live")
        self.assertEqual(cl.choose_candidate(newer, older), "branch")
        self.assertEqual(cl.choose_candidate(older, newer), "live")
        self.assertEqual(cl.choose_candidate(newer, newer), "branch")

    def test_freshness_and_clock_rules(self) -> None:
        good = make_list([D1], issued_at=NOW - 100)
        self.assertEqual(cl.freshness_problems(good, NOW), [])

        old = make_list([D1], issued_at=NOW - cl.MAX_AGE_SECONDS - 1)
        self.assertEqual(len(cl.freshness_problems(old, NOW)), 1)

        future = make_list([D1], issued_at=NOW + cl.MAX_ISSUE_LEAD_SECONDS + 1)
        self.assertEqual(len(cl.freshness_problems(future, NOW)), 1)

        expired = make_list([D1], issued_at=NOW - 100, validity=50)
        self.assertEqual(len(cl.freshness_problems(expired, NOW)), 1)

        long_list = make_list([f"sha256:{i:064x}" for i in range(17)], issued_at=NOW - 10)
        self.assertEqual(len(cl.freshness_problems(long_list, NOW)), 1)

        # Clock checks.
        headers = b"HTTP/2 200\r\nDate: Tue, 08 Dec 2026 12:00:00 GMT\r\n\r\n"
        outside = cl.outside_time(headers)
        self.assertEqual(cl.check_clock(outside + 60, outside), 60)
        self.assertEqual(cl.check_clock(outside - 60, outside), -60)
        with self.assertRaises(ValueError):
            cl.check_clock(outside + 61, outside)
        with self.assertRaises(ValueError):
            cl.check_clock(outside - 61, outside)
        with self.assertRaises(ValueError):
            cl.outside_time(b"HTTP/2 200\r\n\r\n")
        with self.assertRaises(ValueError):
            cl.outside_time(headers + b"Date: Tue, 08 Dec 2026 12:00:00 GMT\r\n")
        with self.assertRaises(ValueError):
            cl.parse_http_date("Mon, 08 Dec 2026 12:00:00 GMT")  # wrong weekday


class Section3RuleTableTests(unittest.TestCase):
    """Requirement 1 & 2: full rule table for Section 3 (Steps A and B)."""

    def _run_rule(
        self,
        policy: dict,
        prior: dict | None,
        *,
        runs_pages: dict[int, object] | None = None,
        ancestors: set[str] | None = None,
        artifacts: object | None = None,
        zips: dict[int, bytes] | None = None,
        api_error: Exception | None = None,
    ) -> tuple[list[str], bool, list[int]]:
        fetched_pages: list[int] = []
        default_run = make_run(run_number=policy["sequence"] // 2)
        pages = runs_pages if runs_pages is not None else {1: {"workflow_runs": [default_run]}}
        allowed_ancestors = ancestors if ancestors is not None else {COMMIT_A}
        art_payload = artifacts if artifacts is not None else make_artifacts_payload()
        zip_map = (
            zips
            if zips is not None
            else {101: make_record_zip(digest=D2), 102: make_record_zip(digest=D2)}
        )

        def fetch_runs_page(page: int) -> object:
            fetched_pages.append(page)
            if api_error is not None:
                raise api_error
            return pages.get(page, {"workflow_runs": []})

        def fetch_artifacts(_run_id: int) -> object:
            return art_payload

        def download_zip(aid: int) -> bytes:
            return zip_map[aid]

        digests, degraded, _reason = cl.decide_next_digests(
            policy,
            prior,
            fetch_runs_page=fetch_runs_page,
            is_ancestor=lambda sha: sha in allowed_ancestors,
            fetch_artifacts=fetch_artifacts,
            download_artifact_zip=download_zip,
        )
        return digests, degraded, fetched_pages

    def test_step_a_and_b_success_table(self) -> None:
        prior_d1 = make_list([D1])
        prior_d1_d2 = make_list([D1, D2])
        cases = [
            # (label, policy, prior, expected_digests, expect_api_called)
            (
                "transitional no change (S subset of P)",
                make_policy(kind="transitional", sequence=200, digests=[D1]),
                prior_d1_d2,
                [D1, D2],
                False,
            ),
            (
                "transitional no change (S equals P)",
                make_policy(kind="transitional", sequence=200, digests=[D1, D2]),
                prior_d1_d2,
                [D1, D2],
                False,
            ),
            (
                "final no change (S equals P)",
                make_policy(kind="final", sequence=201, digests=[D1]),
                prior_d1,
                [D1],
                False,
            ),
            (
                "transitional with P adds D",
                make_policy(kind="transitional", sequence=200, digests=[D1, D2]),
                prior_d1,
                [D1, D2],
                True,
            ),
            (
                "transitional without P yields D",
                make_policy(kind="transitional", sequence=200, digests=[D1, D2]),
                None,
                [D2],
                True,
            ),
            (
                "final with P collapses to D alone",
                make_policy(kind="final", sequence=201, digests=[D2]),
                prior_d1_d2,
                [D2],
                True,
            ),
            (
                "final without P yields D alone",
                make_policy(kind="final", sequence=201, digests=[D2]),
                None,
                [D2],
                True,
            ),
        ]
        for label, policy, prior, expected, expect_api in cases:
            with self.subTest(case=label):
                digests, degraded, pages = self._run_rule(policy, prior)
                self.assertEqual(digests, expected)
                self.assertFalse(degraded)
                self.assertEqual(bool(pages), expect_api)

    def test_cloud_observed_digest_in_stage_d_is_never_copied(self) -> None:
        # Requirement 2: S has three digests [D1 (in P), D2 (build record D), D3 (cloud-observed)].
        # The resulting custody list must be [D1, D2] — never D3.
        policy = make_policy(kind="transitional", sequence=200, digests=[D1, D2, D3])
        digests, degraded, pages = self._run_rule(policy, make_list([D1]))
        self.assertEqual(digests, [D1, D2])
        self.assertNotIn(D3, digests)
        self.assertFalse(degraded)
        self.assertEqual(pages, [1])

        # Also without P: only D2 enters, never D1 or D3.
        digests_first, degraded_first, _ = self._run_rule(policy, None)
        self.assertEqual(digests_first, [D2])
        self.assertFalse(degraded_first)

    def test_real_release_run_records_and_extra_referenced_workflow(self) -> None:
        # Real public records of Lore-Hex/quill-cloud-proxy (one push, one workflow_dispatch).
        real_push = {
            "id": 90817,
            "run_number": 817,
            "event": "push",
            "head_branch": "main",
            "head_sha": "bf050a4860a176e1b44e909fcaf3fbdb2f3d515a",
            "path": ".github/workflows/deploy-enclave-gcp.yml",
            "repository": {"full_name": cl.REPO_SLUG},
            "head_repository": {"full_name": cl.REPO_SLUG},
            "referenced_workflows": [
                {
                    "path": "Lore-Hex/quill-cloud-proxy/.github/workflows/qualify-release-oci.yml@bf050a4860a176e1b44e909fcaf3fbdb2f3d515a",
                    "ref": "refs/heads/main",
                    "sha": "bf050a4860a176e1b44e909fcaf3fbdb2f3d515a",
                }
            ],
        }
        real_dispatch = {
            "id": 90788,
            "run_number": 788,
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": "ca33459fb802d6350d2e06418d34d7761f608bca",
            "path": ".github/workflows/deploy-enclave-gcp.yml",
            "repository": {"full_name": cl.REPO_SLUG},
            "head_repository": {"full_name": cl.REPO_SLUG},
            "referenced_workflows": [
                {
                    "path": "Lore-Hex/quill-cloud-proxy/.github/workflows/qualify-release-oci.yml@ca33459fb802d6350d2e06418d34d7761f608bca",
                    "ref": "refs/heads/main",
                    "sha": "ca33459fb802d6350d2e06418d34d7761f608bca",
                },
                {
                    "path": "Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-page.yml@ca33459fb802d6350d2e06418d34d7761f608bca",
                    "ref": "refs/heads/main",
                    "sha": "ca33459fb802d6350d2e06418d34d7761f608bca",
                },
            ],
        }
        for label, rec in (("real push #817", real_push), ("real workflow_dispatch #788", real_dispatch)):
            with self.subTest(record=label):
                sha = rec["head_sha"]
                policy = make_policy(kind="transitional", sequence=rec["run_number"] * 2, digests=[D1, D2])
                digests, degraded, _ = self._run_rule(
                    policy,
                    make_list([D1]),
                    runs_pages={1: {"workflow_runs": [rec]}},
                    ancestors={sha},
                    artifacts=make_artifacts_payload(run_id=rec["id"], head_sha=sha),
                    zips={
                        101: make_record_zip(digest=D2, source=sha),
                        102: make_record_zip(digest=D2, source=sha),
                    },
                )
                self.assertEqual(digests, [D1, D2])
                self.assertFalse(degraded)

        # Synthetic tag-collision case: built from GitHub's documented referenced_workflows
        # field (not captured from a real run). Everything else matches real_dispatch #788.
        tag_dispatch = json.loads(json.dumps(real_dispatch))
        tag_dispatch["referenced_workflows"][0]["ref"] = "refs/tags/main"
        sha = tag_dispatch["head_sha"]
        policy = make_policy(kind="transitional", sequence=788 * 2, digests=[D1, D2])
        digests, degraded, _ = self._run_rule(
            policy,
            make_list([D1]),
            runs_pages={1: {"workflow_runs": [tag_dispatch]}},
            ancestors={sha},
            artifacts=make_artifacts_payload(run_id=tag_dispatch["id"], head_sha=sha),
            zips={
                101: make_record_zip(digest=D2, source=sha),
                102: make_record_zip(digest=D2, source=sha),
            },
        )
        self.assertEqual(digests, [D1])
        self.assertTrue(degraded)
        with self.assertRaises(ValueError):
            self._run_rule(
                policy,
                None,
                runs_pages={1: {"workflow_runs": [tag_dispatch]}},
                ancestors={sha},
                artifacts=make_artifacts_payload(run_id=tag_dispatch["id"], head_sha=sha),
                zips={
                    101: make_record_zip(digest=D2, source=sha),
                    102: make_record_zip(digest=D2, source=sha),
                },
            )

    def test_unusable_stage_d_policy_degrades_with_p_and_refuses_without_p(self) -> None:
        prior = make_list([D1])
        called = False

        def unexpected(*_args: object, **_kwargs: object) -> object:
            nonlocal called
            called = True
            raise AssertionError("build API must not be called when Stage D policy is unusable")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing_path = root / "missing.json"
            subdir = root / "as-dir"
            subdir.mkdir()
            valid_target = root / "target.json"
            valid_target.write_text(json.dumps(make_policy()), encoding="utf-8")
            symlink_path = root / "link.json"
            symlink_path.symlink_to(valid_target)
            oversized_path = root / "oversized.json"
            oversized_path.write_bytes(json.dumps(make_policy()).encode() + b" " * cl.MAX_POLICY_BYTES)
            bad_json_path = root / "bad-json.json"
            bad_json_path.write_text("{not json", encoding="utf-8")
            bad_schema_path = root / "bad-schema.json"
            bad_schema = make_policy()
            bad_schema["kind"] = "unknown"
            bad_schema_path.write_text(json.dumps(bad_schema), encoding="utf-8")

            cases: list[tuple[str, Path | None, str | None]] = [
                ("missing file", missing_path, None),
                ("directory instead of regular file", subdir, None),
                ("symlink instead of regular file", symlink_path, None),
                ("oversized policy", oversized_path, None),
                ("malformed JSON", bad_json_path, None),
                ("invalid Stage D schema", bad_schema_path, None),
                ("caller-supplied stage_d_error", None, "missing on origin main"),
            ]
            for label, path, err in cases:
                with self.subTest(case=label, has_prior=True):
                    digests, degraded, _reason = cl.decide_from_stage_d_file(
                        path,
                        prior,
                        stage_d_error=err,
                        fetch_runs_page=unexpected,
                        is_ancestor=unexpected,
                        fetch_artifacts=unexpected,
                        download_artifact_zip=unexpected,
                    )
                    self.assertEqual(digests, [D1])
                    self.assertTrue(degraded)
                    self.assertFalse(called)
                with self.subTest(case=label, has_prior=False):
                    with self.assertRaises(ValueError):
                        cl.decide_from_stage_d_file(
                            path,
                            None,
                            stage_d_error=err,
                            fetch_runs_page=unexpected,
                            is_ancestor=unexpected,
                            fetch_artifacts=unexpected,
                            download_artifact_zip=unexpected,
                        )

    def test_workflow_dispatch_status_ignored_multiple_replicas_and_pagination(self) -> None:
        # workflow_dispatch, failed/in_progress status, extra re-run artifact, found on page 3.
        policy = make_policy(kind="transitional", sequence=200, digests=[D1, D2])
        page1 = {"workflow_runs": [make_run(run_number=350 - i, run_id=3500 - i) for i in range(100)]}
        page2 = {"workflow_runs": [make_run(run_number=250 - i, run_id=2500 - i) for i in range(100)]}
        target_run = make_run(
            run_number=100,
            run_id=9001,
            event="workflow_dispatch",
            status="completed",
            conclusion="failure",
        )
        page3 = {"workflow_runs": [make_run(run_number=120, run_id=1200), target_run]}
        arts = make_artifacts_payload(
            entries=[
                {
                    "id": 101,
                    "name": "oci-record-gcp-1",
                    "expired": False,
                    "size_in_bytes": 256,
                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                },
                {
                    "id": 102,
                    "name": "oci-record-gcp-2",
                    "expired": False,
                    "size_in_bytes": 256,
                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                },
                {
                    "id": 103,
                    "name": "oci-record-gcp-1",
                    "expired": False,
                    "size_in_bytes": 256,
                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                },
                {
                    "id": 104,
                    "name": "unrelated-artifact",
                    "expired": True,
                    "size_in_bytes": 999999,
                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                },
            ]
        )
        zips = {
            101: make_record_zip(digest=D2),
            102: make_record_zip(digest=D2),
            103: make_record_zip(digest=D2),
        }
        digests, degraded, pages = self._run_rule(
            policy, make_list([D1]), runs_pages={1: page1, 2: page2, 3: page3}, artifacts=arts, zips=zips
        )
        self.assertEqual(digests, [D1, D2])
        self.assertFalse(degraded)
        self.assertEqual(pages, [1, 2, 3])

    def test_every_single_build_record_failure_degrades_with_p_and_refuses_without_p(self) -> None:
        base_policy = make_policy(kind="transitional", sequence=200, digests=[D1, D2])
        prior = make_list([D1])
        good_zip = make_record_zip(digest=D2)

        def failing_cases() -> list[tuple[str, dict, dict]]:
            # Each tuple: (name, policy, kwargs for _run_rule)
            cases: list[tuple[str, dict, dict]] = [
                # Parity mismatches
                (
                    "parity: transitional with odd sequence",
                    make_policy(kind="transitional", sequence=201, digests=[D1, D2]),
                    {},
                ),
                (
                    "parity: final with even sequence",
                    make_policy(kind="final", sequence=200, digests=[D2]),
                    {},
                ),
                (
                    "parity: final with sequence 1 (run_number 0)",
                    make_policy(kind="final", sequence=1, digests=[D2]),
                    {},
                ),
                # Run not found
                (
                    "run not found: empty list",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": []}}},
                ),
                (
                    "run not found: passed below N on page 1",
                    base_policy,
                    {
                        "runs_pages": {
                            1: {"workflow_runs": [make_run(run_number=105), make_run(run_number=99)]},
                            2: {"workflow_runs": [make_run(run_number=100)]},
                        }
                    },
                ),
                (
                    "run not found: beyond 3 pages",
                    base_policy,
                    {
                        "runs_pages": {
                            1: {"workflow_runs": [make_run(run_number=500 - i) for i in range(100)]},
                            2: {"workflow_runs": [make_run(run_number=400 - i) for i in range(100)]},
                            3: {"workflow_runs": [make_run(run_number=300 - i) for i in range(100)]},
                            4: {"workflow_runs": [make_run(run_number=100)]},
                        }
                    },
                ),
                # Each run field alone
                (
                    "run field: wrong path",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(path=".github/workflows/other.yml")]}}},
                ),
                (
                    "run field: wrong head_branch",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(head_branch="feature")]}}},
                ),
                (
                    "run field: disallowed event",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(event="pull_request")]}}},
                ),
                (
                    "run field: wrong repository",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(repo="Other/quill-cloud-proxy")]}}},
                ),
                (
                    "run field: wrong head_repository",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(head_repo="Fork/quill-cloud-proxy")]}}},
                ),
                (
                    "run field: invalid head_sha (uppercase)",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(head_sha="A" * 40)]}}},
                ),
                (
                    "run field: invalid head_sha (short)",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(head_sha="a" * 39)]}}},
                ),
                (
                    "run field: invalid id (zero)",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(run_id=0)]}}},
                ),
                # referenced_workflows full-ref checks (F4)
                (
                    "referenced_workflows: missing",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(referenced_workflows=None)]}}},
                ),
                (
                    "referenced_workflows: not a list",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(referenced_workflows={"path": "x"})]}}},
                ),
                (
                    "referenced_workflows: empty list",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(referenced_workflows=[])]}}},
                ),
                (
                    "referenced_workflows: non-object entry",
                    base_policy,
                    {"runs_pages": {1: {"workflow_runs": [make_run(referenced_workflows=["not-an-object"])]}}},
                ),
                (
                    "referenced_workflows: no qualification entry",
                    base_policy,
                    {
                        "runs_pages": {
                            1: {
                                "workflow_runs": [
                                    make_run(
                                        referenced_workflows=[
                                            {
                                                "path": f"{cl.REPO_SLUG}/.github/workflows/publish-trust-page.yml@{COMMIT_A}",
                                                "ref": cl.EXPECTED_MAIN_REF,
                                                "sha": COMMIT_A,
                                            }
                                        ]
                                    )
                                ]
                            }
                        }
                    },
                ),
                (
                    "referenced_workflows: two qualification entries",
                    base_policy,
                    {
                        "runs_pages": {
                            1: {
                                "workflow_runs": [
                                    make_run(
                                        referenced_workflows=[
                                            {
                                                "path": f"{cl.QUALIFY_WORKFLOW_PATH_PREFIX}{COMMIT_A}",
                                                "ref": cl.EXPECTED_MAIN_REF,
                                                "sha": COMMIT_A,
                                            },
                                            {
                                                "path": f"{cl.QUALIFY_WORKFLOW_PATH_PREFIX}{COMMIT_A}",
                                                "ref": cl.EXPECTED_MAIN_REF,
                                                "sha": COMMIT_A,
                                            },
                                        ]
                                    )
                                ]
                            }
                        }
                    },
                ),
                (
                    "referenced_workflows: wrong qualification path sha",
                    base_policy,
                    {
                        "runs_pages": {
                            1: {
                                "workflow_runs": [
                                    make_run(
                                        referenced_workflows=[
                                            {
                                                "path": f"{cl.QUALIFY_WORKFLOW_PATH_PREFIX}{COMMIT_B}",
                                                "ref": cl.EXPECTED_MAIN_REF,
                                                "sha": COMMIT_A,
                                            }
                                        ]
                                    )
                                ]
                            }
                        }
                    },
                ),
                (
                    "referenced_workflows: wrong qualification repo in path",
                    base_policy,
                    {
                        "runs_pages": {
                            1: {
                                "workflow_runs": [
                                    make_run(
                                        referenced_workflows=[
                                            {
                                                "path": f"Other/quill-cloud-proxy/.github/workflows/qualify-release-oci.yml@{COMMIT_A}",
                                                "ref": cl.EXPECTED_MAIN_REF,
                                                "sha": COMMIT_A,
                                            }
                                        ]
                                    )
                                ]
                            }
                        }
                    },
                ),
                (
                    "referenced_workflows: wrong qualification sha",
                    base_policy,
                    {
                        "runs_pages": {
                            1: {
                                "workflow_runs": [
                                    make_run(
                                        referenced_workflows=[
                                            {
                                                "path": f"{cl.QUALIFY_WORKFLOW_PATH_PREFIX}{COMMIT_A}",
                                                "ref": cl.EXPECTED_MAIN_REF,
                                                "sha": COMMIT_B,
                                            }
                                        ]
                                    )
                                ]
                            }
                        }
                    },
                ),
                (
                    "referenced_workflows: missing ref",
                    base_policy,
                    {
                        "runs_pages": {
                            1: {
                                "workflow_runs": [
                                    make_run(
                                        referenced_workflows=[
                                            {
                                                "path": f"{cl.QUALIFY_WORKFLOW_PATH_PREFIX}{COMMIT_A}",
                                                "sha": COMMIT_A,
                                            }
                                        ]
                                    )
                                ]
                            }
                        }
                    },
                ),
                # Synthetic tag-ref case built from GitHub's documented field, not captured from a real run.
                (
                    "referenced_workflows: tag ref refs/tags/main",
                    base_policy,
                    {
                        "runs_pages": {
                            1: {
                                "workflow_runs": [
                                    make_run(
                                        event="workflow_dispatch",
                                        referenced_workflows=[
                                            {
                                                "path": f"{cl.QUALIFY_WORKFLOW_PATH_PREFIX}{COMMIT_A}",
                                                "ref": "refs/tags/main",
                                                "sha": COMMIT_A,
                                            }
                                        ],
                                    )
                                ]
                            }
                        }
                    },
                ),
                (
                    "referenced_workflows: short ref main",
                    base_policy,
                    {
                        "runs_pages": {
                            1: {
                                "workflow_runs": [
                                    make_run(
                                        referenced_workflows=[
                                            {
                                                "path": f"{cl.QUALIFY_WORKFLOW_PATH_PREFIX}{COMMIT_A}",
                                                "ref": "main",
                                                "sha": COMMIT_A,
                                            }
                                        ]
                                    )
                                ]
                            }
                        }
                    },
                ),
                # Ancestor check
                (
                    "ancestor check false",
                    base_policy,
                    {"ancestors": set()},
                ),
                # Artifact listing completeness (total_count)
                (
                    "artifact: missing total_count",
                    base_policy,
                    {"artifacts": {"artifacts": make_artifacts_payload()["artifacts"]}},
                ),
                (
                    "artifact: total_count bool",
                    base_policy,
                    {"artifacts": {"total_count": True, "artifacts": make_artifacts_payload()["artifacts"]}},
                ),
                (
                    "artifact: total_count string",
                    base_policy,
                    {"artifacts": {"total_count": "2", "artifacts": make_artifacts_payload()["artifacts"]}},
                ),
                (
                    "artifact: total_count exceeds returned list",
                    base_policy,
                    {"artifacts": {"total_count": 3, "artifacts": make_artifacts_payload()["artifacts"]}},
                ),
                (
                    "artifact: total_count less than returned list",
                    base_policy,
                    {"artifacts": {"total_count": 1, "artifacts": make_artifacts_payload()["artifacts"]}},
                ),
                # Each artifact metadata rule alone
                (
                    "artifact: missing oci-record-gcp-1",
                    base_policy,
                    {
                        "artifacts": make_artifacts_payload(
                            entries=[
                                {
                                    "id": 102,
                                    "name": "oci-record-gcp-2",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                }
                            ]
                        )
                    },
                ),
                (
                    "artifact: missing oci-record-gcp-2",
                    base_policy,
                    {
                        "artifacts": make_artifacts_payload(
                            entries=[
                                {
                                    "id": 101,
                                    "name": "oci-record-gcp-1",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                }
                            ]
                        )
                    },
                ),
                (
                    "artifact: expired true",
                    base_policy,
                    {
                        "artifacts": make_artifacts_payload(
                            entries=[
                                {
                                    "id": 101,
                                    "name": "oci-record-gcp-1",
                                    "expired": True,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                                {
                                    "id": 102,
                                    "name": "oci-record-gcp-2",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                            ]
                        )
                    },
                ),
                (
                    "artifact: size_in_bytes over 16 KiB",
                    base_policy,
                    {
                        "artifacts": make_artifacts_payload(
                            entries=[
                                {
                                    "id": 101,
                                    "name": "oci-record-gcp-1",
                                    "expired": False,
                                    "size_in_bytes": cl.MAX_ARTIFACT_ZIP_BYTES + 1,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                                {
                                    "id": 102,
                                    "name": "oci-record-gcp-2",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                            ]
                        )
                    },
                ),
                (
                    "artifact: size_in_bytes zero",
                    base_policy,
                    {
                        "artifacts": make_artifacts_payload(
                            entries=[
                                {
                                    "id": 101,
                                    "name": "oci-record-gcp-1",
                                    "expired": False,
                                    "size_in_bytes": 0,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                                {
                                    "id": 102,
                                    "name": "oci-record-gcp-2",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                            ]
                        )
                    },
                ),
                (
                    "artifact: second oci-record-gcp-1 marked expired",
                    base_policy,
                    {
                        "artifacts": make_artifacts_payload(
                            entries=[
                                {
                                    "id": 101,
                                    "name": "oci-record-gcp-1",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                                {
                                    "id": 102,
                                    "name": "oci-record-gcp-2",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                                {
                                    "id": 103,
                                    "name": "oci-record-gcp-1",
                                    "expired": True,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                            ]
                        )
                    },
                ),
                (
                    "artifact: workflow_run.id mismatch",
                    base_policy,
                    {
                        "artifacts": make_artifacts_payload(
                            entries=[
                                {
                                    "id": 101,
                                    "name": "oci-record-gcp-1",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9999, "head_sha": COMMIT_A},
                                },
                                {
                                    "id": 102,
                                    "name": "oci-record-gcp-2",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                            ]
                        )
                    },
                ),
                (
                    "artifact: workflow_run.head_sha mismatch",
                    base_policy,
                    {
                        "artifacts": make_artifacts_payload(
                            entries=[
                                {
                                    "id": 101,
                                    "name": "oci-record-gcp-1",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_B},
                                },
                                {
                                    "id": 102,
                                    "name": "oci-record-gcp-2",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                            ]
                        )
                    },
                ),
                # Each zip rule alone
                (
                    "zip: downloaded file over 16 KiB",
                    base_policy,
                    {"zips": {101: good_zip + b"0" * cl.MAX_ARTIFACT_ZIP_BYTES, 102: good_zip}},
                ),
                (
                    "zip: not a zip archive",
                    base_policy,
                    {"zips": {101: b"not-a-zip", 102: good_zip}},
                ),
                (
                    "zip: zero members",
                    base_policy,
                    {
                        "zips": {
                            101: (lambda b: (zipfile.ZipFile(b, "w").close(), b.getvalue())[1])(io.BytesIO()),
                            102: good_zip,
                        }
                    },
                ),
                (
                    "zip: directory member named record.json/",
                    base_policy,
                    {
                        "zips": {
                            101: make_record_zip(member_name="record.json/", raw_content=b""),
                            102: good_zip,
                        }
                    },
                ),
                (
                    "zip: empty record.json",
                    base_policy,
                    {
                        "zips": {
                            101: make_record_zip(raw_content=b""),
                            102: good_zip,
                        }
                    },
                ),
                (
                    "zip: two members",
                    base_policy,
                    {
                        "zips": {
                            101: make_record_zip(digest=D2, extra_members={"extra.txt": b"x"}),
                            102: good_zip,
                        }
                    },
                ),
                (
                    "zip: wrong member path (subdir/record.json)",
                    base_policy,
                    {"zips": {101: make_record_zip(digest=D2, member_name="subdir/record.json"), 102: good_zip}},
                ),
                (
                    "zip: traversal member name (../record.json)",
                    base_policy,
                    {"zips": {101: make_record_zip(digest=D2, member_name="../record.json"), 102: good_zip}},
                ),
                (
                    "zip: record.json over 1 KiB",
                    base_policy,
                    {
                        "zips": {
                            101: make_record_zip(
                                raw_content=(
                                    json.dumps({"digest": D2, "plane": "gcp", "source": COMMIT_A}).encode()
                                    + b" " * cl.MAX_RECORD_JSON_BYTES
                                )
                            ),
                            102: good_zip,
                        }
                    },
                ),
                # Each record JSON rule alone
                (
                    "record: duplicate JSON key",
                    base_policy,
                    {
                        "zips": {
                            101: make_record_zip(
                                raw_content=(
                                    f'{{"digest":"{D2}","digest":"{D2}","plane":"gcp","source":"{COMMIT_A}"}}'
                                ).encode()
                            ),
                            102: good_zip,
                        }
                    },
                ),
                (
                    "record: trailing data",
                    base_policy,
                    {
                        "zips": {
                            101: make_record_zip(
                                raw_content=(
                                    json.dumps({"digest": D2, "plane": "gcp", "source": COMMIT_A}).encode()
                                    + b" extra"
                                )
                            ),
                            102: good_zip,
                        }
                    },
                ),
                (
                    "record: extra key",
                    base_policy,
                    {
                        "zips": {
                            101: make_record_zip(
                                raw_content=json.dumps(
                                    {"digest": D2, "plane": "gcp", "source": COMMIT_A, "extra": 1}
                                ).encode()
                            ),
                            102: good_zip,
                        }
                    },
                ),
                (
                    "record: missing key",
                    base_policy,
                    {
                        "zips": {
                            101: make_record_zip(
                                raw_content=json.dumps({"digest": D2, "plane": "gcp"}).encode()
                            ),
                            102: good_zip,
                        }
                    },
                ),
                (
                    "record: wrong plane",
                    base_policy,
                    {"zips": {101: make_record_zip(digest=D2, plane="azure"), 102: good_zip}},
                ),
                (
                    "record: wrong source commit",
                    base_policy,
                    {"zips": {101: make_record_zip(digest=D2, source=COMMIT_B), 102: good_zip}},
                ),
                (
                    "record: invalid digest",
                    base_policy,
                    {"zips": {101: make_record_zip(digest="sha256:bad"), 102: good_zip}},
                ),
                # Replicas differ
                (
                    "replicas disagree on digest",
                    base_policy,
                    {"zips": {101: make_record_zip(digest=D1), 102: make_record_zip(digest=D2)}},
                ),
                (
                    "third replica artifact disagrees on digest",
                    base_policy,
                    {
                        "artifacts": make_artifacts_payload(
                            entries=[
                                {
                                    "id": 101,
                                    "name": "oci-record-gcp-1",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                                {
                                    "id": 102,
                                    "name": "oci-record-gcp-2",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                                {
                                    "id": 103,
                                    "name": "oci-record-gcp-1",
                                    "expired": False,
                                    "size_in_bytes": 256,
                                    "workflow_run": {"id": 9001, "head_sha": COMMIT_A},
                                },
                            ]
                        ),
                        "zips": {
                            101: make_record_zip(digest=D2),
                            102: make_record_zip(digest=D2),
                            103: make_record_zip(digest=D1),
                        },
                    },
                ),
                # Final policy failure also degrades with P and refuses without P
                (
                    "final policy: build record not found",
                    make_policy(kind="final", sequence=201, digests=[D2]),
                    {"runs_pages": {1: {"workflow_runs": []}}},
                ),
                # D not among S's digests
                (
                    "D not among S digests",
                    base_policy,
                    {"zips": {101: make_record_zip(digest=D4), 102: make_record_zip(digest=D4)}},
                ),
                # API failure
                (
                    "API call failure",
                    base_policy,
                    {"api_error": RuntimeError("gh api failed")},
                ),
            ]
            return cases

        for name, policy, kwargs in failing_cases():
            with self.subTest(case=name, has_prior=True):
                digests, degraded, pages = self._run_rule(policy, prior, **kwargs)
                self.assertEqual(digests, prior["image_digests"])
                self.assertTrue(degraded)
                if name == "run not found: passed below N on page 1":
                    self.assertEqual(pages, [1])
                if name == "run not found: beyond 3 pages":
                    self.assertEqual(pages, [1, 2, 3])
            with self.subTest(case=name, has_prior=False):
                with self.assertRaises(ValueError):
                    self._run_rule(policy, None, **kwargs)

    def test_plan_reason_is_bounded_ascii_and_64_digest_overflow_degrades(self) -> None:
        # Bounded printable ASCII helper.
        raw_reason = "prefix\n\t" + "\x80" * 500 + "suffix"
        cleaned = cl.sanitize_plan_reason(raw_reason)
        self.assertEqual(len(cleaned), cl.MAX_PLAN_REASON_CHARS)
        self.assertTrue(all(0x20 <= ord(ch) <= 0x7E for ch in cleaned))

        # 64 accepted digests + transitional policy adding a 65th verified digest ->
        # re-issue prior 64 digests unchanged and mark degraded instead of stopping.
        sixty_four = [f"sha256:{i:064x}" for i in range(64)]
        extra_digest = f"sha256:{64:064x}"
        prior64 = make_list(sixty_four, issued_at=NOW - 100)
        trans_policy = make_policy(kind="transitional", sequence=200, digests=[sixty_four[0], extra_digest])
        digests, degraded, reason = cl.decide_next_digests(
            trans_policy,
            prior64,
            fetch_runs_page=lambda _p: {"workflow_runs": [make_run(run_number=100)]},
            is_ancestor=lambda sha: sha == COMMIT_A,
            fetch_artifacts=lambda _rid: make_artifacts_payload(),
            download_artifact_zip=lambda _aid: make_record_zip(digest=extra_digest),
        )
        self.assertEqual(digests, sixty_four)
        self.assertTrue(degraded)
        self.assertLessEqual(len(reason), cl.MAX_PLAN_REASON_CHARS)
        self.assertTrue(all(0x20 <= ord(ch) <= 0x7E for ch in reason))
        built = cl.build_custody_list(digests, now=NOW, prior=prior64)
        self.assertEqual(built["image_digests"], sixty_four)

        # Max-size escape-heavy invalid Stage D policy with 64 accepted digests ->
        # degraded plan fits well under the 32 KiB plan limit.
        with tempfile.TemporaryDirectory() as tmp:
            bad_policy = Path(tmp) / "stage-d-accepted.json"
            raw = json.dumps({"\x80" * 8000: 0}, ensure_ascii=False).encode("utf-8")
            self.assertLess(len(raw), cl.MAX_POLICY_BYTES)
            bad_policy.write_bytes(raw)
            digests2, degraded2, reason2 = cl.decide_from_stage_d_file(
                bad_policy,
                prior64,
                fetch_runs_page=lambda _p: self.fail("API must not be called"),
                is_ancestor=lambda _s: self.fail("git must not be called"),
                fetch_artifacts=lambda _r: self.fail("API must not be called"),
                download_artifact_zip=lambda _a: self.fail("API must not be called"),
            )
            self.assertEqual(digests2, sixty_four)
            self.assertTrue(degraded2)
            self.assertLessEqual(len(reason2), cl.MAX_PLAN_REASON_CHARS)
            self.assertTrue(all(0x20 <= ord(ch) <= 0x7E for ch in reason2))
            plan_bytes = (
                json.dumps({"digests": digests2, "degraded": degraded2, "reason": reason2}, sort_keys=True, indent=2)
                + "\n"
            ).encode("utf-8")
            self.assertLessEqual(len(plan_bytes), cl.MAX_LIST_BYTES * 2)


class CliSmokeTests(unittest.TestCase):
    def test_cli_validate_bundle_log_time_candidate_fresh_clock_and_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lst = root / "list.json"
            bnd = root / "list.json.bundle"
            der = root / "cert.der"
            hdr = root / "headers.txt"
            cl.write_list(lst, make_list([D1], issued_at=NOW))
            bnd.write_bytes(make_bundle(integrated_time=NOW))
            hdr.write_bytes(b"HTTP/2 200\r\nDate: Tue, 08 Dec 2026 12:00:00 GMT\r\n\r\n")
            outside = cl.outside_time(hdr.read_bytes())

            for argv in (
                ["validate", str(lst)],
                ["check-bundle", "--bundle", str(bnd), "--cert-out", str(der)],
                ["check-log-time", "--bundle", str(bnd), str(lst)],
                ["check-candidate", "--bundle", str(bnd), "--now", str(NOW + 10), str(lst)],
                ["check-fresh", "--now", str(NOW + 10), str(lst)],
                ["check-clock", "--now", str(outside), "--headers", str(hdr)],
            ):
                with self.subTest(argv=argv):
                    self.assertEqual(cl.main(argv), 0)
            self.assertEqual(der.read_bytes(), b"fake-der-certificate-bytes")

            # check-pair always checks log-time even without --log-time or --now.
            bad_log_bnd = root / "bad-log.bundle"
            bad_log_bnd.write_bytes(make_bundle(integrated_time=NOW - 301))
            self.assertEqual(
                cl.main(["check-pair", "--bundle", str(bad_log_bnd), "--cert-out", str(der), str(lst)]),
                1,
            )

            # stage marker write + check + refusal cases.
            stage_dir = root / "stage-out"
            stage_dir.mkdir()
            (stage_dir / "custody-accepted.json").write_bytes(lst.read_bytes())
            (stage_dir / "custody-accepted.json.bundle").write_bytes(bnd.read_bytes())
            marker = cl.write_stage_marker(stage_dir, winner="branch", issued_at=NOW)
            self.assertEqual(cl.check_stage_marker(stage_dir), marker)
            # check-stage-marker also hashes explicit copied files beside destinations.
            copy_dir = root / "copy-dest"
            copy_dir.mkdir()
            copy_l = copy_dir / ".custody-accepted.json.stage.1"
            copy_b = copy_dir / ".custody-accepted.json.bundle.stage.1"
            copy_l.write_bytes(lst.read_bytes())
            copy_b.write_bytes(bnd.read_bytes())
            self.assertEqual(
                cl.main(
                    [
                        "check-stage-marker",
                        "--list-file",
                        str(copy_l),
                        "--bundle-file",
                        str(copy_b),
                        str(stage_dir),
                    ]
                ),
                0,
            )
            copy_l.write_bytes(lst.read_bytes() + b"\n")
            self.assertEqual(
                cl.main(
                    [
                        "check-stage-marker",
                        "--list-file",
                        str(copy_l),
                        "--bundle-file",
                        str(copy_b),
                        str(stage_dir),
                    ]
                ),
                1,
            )
            # Mismatched file content fails check_stage_marker.
            (stage_dir / "custody-accepted.json").write_bytes(lst.read_bytes() + b"\n")
            with self.assertRaises(ValueError):
                cl.check_stage_marker(stage_dir)
            (stage_dir / "custody-accepted.json").write_bytes(lst.read_bytes())
            (stage_dir / "custody-accepted.json.bundle").write_bytes(bnd.read_bytes() + b"\n")
            with self.assertRaises(ValueError):
                cl.check_stage_marker(stage_dir)
            (stage_dir / "custody-accepted.json.bundle").write_bytes(bnd.read_bytes())
            # Truncated marker fails check_stage_marker.
            marker_path = stage_dir / cl.STAGE_MARKER_NAME
            full_marker = marker_path.read_bytes()
            marker_path.write_bytes(full_marker[: len(full_marker) // 2])
            with self.assertRaises(ValueError):
                cl.check_stage_marker(stage_dir)

            # run-bounded enforces wall-clock timeout and stops TERM-ignoring child + process group.
            # Wait for the child's startup marker with a generous bound before checking elapsed time.
            pgid_file = root / "child.pgid"
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-S",
                    str(TOOL_PATH),
                    "run-bounded",
                    "--timeout",
                    "2.5",
                    "--",
                    sys.executable,
                    "-S",
                    "-c",
                    (
                        "import os, signal, subprocess, sys, time\n"
                        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                        f"p = {str(pgid_file)!r}\n"
                        "tmp_p = p + '.tmp'\n"
                        "open(tmp_p, 'w', encoding='utf-8').write(str(os.getpgrp()))\n"
                        "os.replace(tmp_p, p)\n"
                        "subprocess.Popen([sys.executable, '-S', '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
                        "time.sleep(60)\n"
                    ),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            start_wait = time.monotonic() + 15.0
            while proc.poll() is None and not pgid_file.exists() and time.monotonic() < start_wait:
                time.sleep(0.02)
            self.assertTrue(pgid_file.exists(), "bounded child never wrote its pgid marker before exiting")
            t0 = time.monotonic()
            proc.communicate(timeout=15)
            elapsed = time.monotonic() - t0
            self.assertEqual(proc.returncode, 124)
            self.assertLess(elapsed, 8.0)
            pgid = int(pgid_file.read_text(encoding="utf-8").strip())
            self.assertFalse(cl._group_alive(pgid), f"process group {pgid} survived run-bounded")

            # A child that spawns a background descendant and exits (status 0 or non-zero)
            # must have its process group stopped before run-bounded returns.
            for exit_code, ignore_term in ((0, False), (22, False), (0, True)):
                with self.subTest(exit_code=exit_code, ignore_term=ignore_term):
                    grandchild_pid_file = root / f"grandchild-{exit_code}-{int(ignore_term)}.pid"
                    child_code = (
                        "import os, signal, time\n"
                        + ("signal.signal(signal.SIGTERM, signal.SIG_IGN)\n" if ignore_term else "")
                        + f"p = {str(grandchild_pid_file)!r}\n"
                        + "tmp_p = p + '.tmp'\n"
                        + "open(tmp_p, 'w', encoding='utf-8').write(str(os.getpid()))\n"
                        + "os.replace(tmp_p, p)\n"
                        + "time.sleep(60)\n"
                    )
                    parent_code = (
                        "import pathlib, subprocess, sys, time\n"
                        f"subprocess.Popen([sys.executable, '-S', '-c', {child_code!r}])\n"
                        f"p = pathlib.Path({str(grandchild_pid_file)!r})\n"
                        "while not p.exists(): time.sleep(0.01)\n"
                        "print('done')\n"
                        f"sys.exit({exit_code})\n"
                    )
                    t0 = time.monotonic()
                    proc2 = subprocess.run(
                        [
                            sys.executable,
                            "-S",
                            str(TOOL_PATH),
                            "run-bounded",
                            "--timeout",
                            "10",
                            "--",
                            sys.executable,
                            "-S",
                            "-c",
                            parent_code,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(proc2.returncode, exit_code)
                    self.assertEqual(proc2.stdout.strip(), "done")
                    self.assertLess(time.monotonic() - t0, 12.0)
                    child_pid = int(grandchild_pid_file.read_text(encoding="utf-8").strip())
                    survivor_alive = False
                    try:
                        os.kill(child_pid, 0)
                        survivor_alive = True
                    except ProcessLookupError:
                        survivor_alive = False
                    if survivor_alive:
                        try:
                            os.kill(child_pid, 9)
                        except OSError:
                            pass
                    self.assertFalse(
                        survivor_alive,
                        f"background descendant {child_pid} survived run-bounded exit {exit_code}",
                    )

    def test_check_pair_shares_single_monotonic_deadline_across_openssl_and_cosign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            lst = root / "list.json"
            bnd = root / "list.json.bundle"
            der = root / "cert.der"
            cosign_done = root / "cosign-done.txt"
            cl.write_list(lst, make_list([D1], issued_at=NOW))
            bnd.write_bytes(make_bundle(integrated_time=NOW))
            openssl_bin = bin_dir / "openssl"
            openssl_bin.write_text(f"#!{sys.executable} -S\nimport time\ntime.sleep(1.3)\n", encoding="utf-8")
            openssl_bin.chmod(0o755)
            cosign_bin = bin_dir / "cosign"
            cosign_bin.write_text(
                f"#!{sys.executable} -S\nimport pathlib, time\ntime.sleep(1.3)\n"
                f"pathlib.Path({str(cosign_done)!r}).write_text('done')\n",
                encoding="utf-8",
            )
            cosign_bin.chmod(0o755)
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
            t0 = time.monotonic()
            proc = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(TOOL_PATH),
                    "check-pair",
                    "--verify",
                    "--timeout",
                    "2",
                    "--bundle",
                    str(bnd),
                    "--cert-out",
                    str(der),
                    str(lst),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            elapsed = time.monotonic() - t0
            self.assertNotEqual(proc.returncode, 0, f"expected refusal, got 0 in {elapsed:.2f}s")
            self.assertFalse(cosign_done.exists(), "cosign should have been stopped by the shared 2s deadline")
            self.assertLess(elapsed, 8.0)

    # The three signals a supervised call holds.
    HELD = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)

    def _own_handlers(self, log: list[object]) -> list[tuple[signal.Signals, object]]:
        # The program's own handlers for the length of a test: each returns and
        # notes that the signal reached it. Put back by addCleanup.
        previous: list[tuple[signal.Signals, object]] = []

        def put_back() -> None:
            for sig, old in previous:
                signal.signal(sig, old)

        self.addCleanup(put_back)
        for sig in self.HELD:
            previous.append((sig, signal.signal(sig, lambda signum, _frame: log.append(("handler", int(signum))))))
        return previous

    @staticmethod
    def _end_group(proc: subprocess.Popen[bytes]) -> None:
        # Test cleanup: whatever a failed case left running.
        try:
            os.killpg(proc.pid, 9)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait(timeout=10)

    @staticmethod
    def _mask() -> set[int]:
        return {int(sig) for sig in signal.pthread_sigmask(signal.SIG_BLOCK, ())}

    @staticmethod
    def _pending() -> set[int]:
        return {int(sig) for sig in signal.sigpending()}

    def test_run_bounded_stops_observable_group_once_on_timeout_signal_and_normal_return(self) -> None:
        # When the process group remains observable after settling, the group is
        # ended exactly once (one TERM, one signal 9, at most STOP_OVERHEAD_SECONDS):
        # on a limit, on a signal during the wait, on a signal while the group is
        # being ended, and on a normal return. The three signals are held while the
        # group is ended. A signal that came reaches the program's own handler
        # once, after the group was ended, and the mask is then as it was.
        held = {int(sig) for sig in self.HELD}
        sent_by = {"signal": signal.SIGTERM, "signal-while-ending": signal.SIGHUP}
        for path_kind in ("timeout", "signal", "signal-while-ending", "normal-zero", "normal-nonzero"):
            with self.subTest(path=path_kind):
                times = [0.0]
                log: list[object] = []
                masks_during_stop: list[set[int]] = []
                sent: list[int] = []

                class StubProc:
                    pid = 123456789

                    def poll(self) -> int:
                        return 0

                    def wait(self, timeout: float | None = None) -> int:
                        if path_kind in ("timeout", "signal"):
                            assert timeout is not None
                            if path_kind == "signal" and not sent:
                                sent.append(1)
                                os.kill(os.getpid(), signal.SIGTERM)
                            times[0] += timeout
                            raise subprocess.TimeoutExpired("child", timeout)
                        return 22 if path_kind == "normal-nonzero" else 0

                def fake_signal_group(pid: int, sig: int) -> None:
                    self.assertEqual(pid, 123456789)
                    log.append(("group", int(sig)))
                    masks_during_stop.append(self._mask())
                    if path_kind == "signal-while-ending" and not sent:
                        sent.append(1)
                        os.kill(os.getpid(), signal.SIGHUP)

                self._own_handlers(log)
                mask_before = self._mask()
                with (
                    mock.patch.object(cl.subprocess, "Popen", return_value=StubProc()),
                    mock.patch.object(cl, "_group_alive", return_value=True),
                    mock.patch.object(cl.os, "killpg", side_effect=fake_signal_group),
                    mock.patch.object(cl.time, "monotonic", side_effect=lambda: times[0]),
                    mock.patch.object(cl.time, "sleep", side_effect=lambda d: times.__setitem__(0, times[0] + d)),
                ):
                    rc = cl._run_bounded(1.0, ["test-child"], suppress_output=True)

                expected_rc = {
                    "timeout": 124,
                    "signal": 128 + int(signal.SIGTERM),
                    "signal-while-ending": 128 + int(signal.SIGHUP),
                    "normal-zero": 0,
                    "normal-nonzero": 22,
                }[path_kind]
                waited = {"timeout": 1.0, "signal": cl._POLL_SECONDS}.get(path_kind, 0.0)
                self.assertEqual(rc, expected_rc)
                expected_log: list[object] = [("group", int(signal.SIGTERM)), ("group", 9)]
                if path_kind in sent_by:
                    expected_log.append(("handler", int(sent_by[path_kind])))
                self.assertEqual(log, expected_log)
                self.assertAlmostEqual(times[0], waited + cl.STOP_OVERHEAD_SECONDS, places=6)
                self.assertEqual(len(masks_during_stop), 2)
                for mask in masks_during_stop:
                    self.assertTrue(held <= mask, mask)
                self.assertEqual(self._mask(), mask_before)
                self.assertEqual(self._pending() & held, set())

    def test_signal_while_a_command_is_being_started_still_ends_its_group(self) -> None:
        # A signal that arrives when the child already exists and the caller has
        # not yet recorded it is held. The real child's group is then ended, once,
        # the status is the one for that signal, and only then does the signal
        # reach the program's own handler, once. For each held signal and for
        # both callers of the one supervising function.
        real_popen = subprocess.Popen
        for signum in self.HELD:
            for caller in ("run_bounded", "gh_api_bytes"):
                with self.subTest(signal=int(signum), caller=caller):
                    started: list[subprocess.Popen[bytes]] = []
                    log: list[object] = []
                    real_stop = cl._stop_process_group

                    def popen_then_signal(_command: list[str], **kwargs: object) -> object:
                        proc = real_popen(["sleep", "60"], **kwargs)  # type: ignore[call-overload]
                        started.append(proc)
                        self.addCleanup(self._end_group, proc)
                        os.kill(os.getpid(), signum)
                        if log:
                            # The program's handler has run already: the signal was
                            # not held. Stop here, not after every limit has passed.
                            raise AssertionError("the signal was not held while the command was being started")
                        return proc

                    def counting_stop(proc: object, pgid: int, **kwargs: object) -> None:
                        real_stop(proc, pgid, **kwargs)  # type: ignore[arg-type]
                        log.append(("ended", pgid))

                    self._own_handlers(log)
                    mask_before = self._mask()
                    with (
                        mock.patch.object(cl.subprocess, "Popen", side_effect=popen_then_signal),
                        mock.patch.object(cl, "_stop_process_group", side_effect=counting_stop),
                    ):
                        if caller == "run_bounded":
                            rc = cl._run_bounded(30.0, ["stand-in"], suppress_output=True)
                            self.assertEqual(rc, 128 + int(signum))
                        else:
                            with self.assertRaises(SystemExit) as raised:
                                cl._gh_api_bytes("repos/test/x", max_bytes=1024, retries=3, cmd_timeout=30.0)
                            self.assertEqual(raised.exception.code, 128 + int(signum))

                    self.assertEqual(len(started), 1)
                    child = started[0]
                    self.assertEqual(log, [("ended", child.pid), ("handler", int(signum))])
                    self.assertEqual(self._mask(), mask_before)
                    self.assertIsNotNone(child.poll())
                    with self.assertRaises(ProcessLookupError):
                        os.killpg(child.pid, 0)

    def test_signal_during_a_start_that_fails_is_reported_and_not_lost(self) -> None:
        # The command cannot be started and a signal arrives meanwhile: the signal
        # wins over the failed start, for both callers, no further try is made,
        # and the signal reaches the program's own handler once per call.
        starts: list[int] = []

        def fail_after_signal(_command: list[str], **_kwargs: object) -> object:
            starts.append(1)
            os.kill(os.getpid(), signal.SIGTERM)
            raise FileNotFoundError("no such program")

        log: list[object] = []
        self._own_handlers(log)
        with mock.patch.object(cl.subprocess, "Popen", side_effect=fail_after_signal):
            self.assertEqual(
                cl._run_bounded(5.0, ["missing"], suppress_output=True),
                128 + int(signal.SIGTERM),
            )
            self.assertEqual((starts, log), ([1], [("handler", int(signal.SIGTERM))]))
            with self.assertRaises(SystemExit) as raised:
                cl._gh_api_bytes("repos/test/x", max_bytes=1024, retries=3, cmd_timeout=5.0)
            self.assertEqual(raised.exception.code, 128 + int(signal.SIGTERM))
            self.assertEqual((starts, log), ([1, 1], [("handler", int(signal.SIGTERM))] * 2))
        # Without a signal a failed start is still 127 and a retried API error.
        with mock.patch.object(cl.subprocess, "Popen", side_effect=FileNotFoundError("no such program")):
            self.assertEqual(cl._run_bounded(5.0, ["missing"], suppress_output=True), 127)
        self.assertEqual(len(log), 2)

    def test_real_signal_during_the_wait_ends_the_real_group_promptly(self) -> None:
        # A real signal while a real command is being waited for, sent by the
        # command itself to this process: the command's group is gone, the
        # status is the signal's, it does not wait for the limit, and the
        # program's own handler is reached once.
        real_popen = subprocess.Popen
        started: list[subprocess.Popen[bytes]] = []

        def recording_popen(command: list[str], **kwargs: object) -> object:
            proc = real_popen(command, **kwargs)  # type: ignore[call-overload]
            started.append(proc)
            return proc

        log: list[object] = []
        self._own_handlers(log)
        with mock.patch.object(cl.subprocess, "Popen", side_effect=recording_popen):
            begun = time.monotonic()
            rc = cl._run_bounded(
                30.0,
                [
                    sys.executable,
                    "-S",
                    "-c",
                    "import os, signal, time\n"
                    "time.sleep(0.3)\n"
                    "os.kill(os.getppid(), signal.SIGTERM)\n"
                    "time.sleep(60)\n",
                ],
                suppress_output=True,
            )
            elapsed = time.monotonic() - begun
        self.assertEqual(rc, 128 + int(signal.SIGTERM))
        self.assertLess(elapsed, 10.0)
        self.assertEqual(log, [("handler", int(signal.SIGTERM))])
        self.assertEqual(len(started), 1)
        self.assertIsNotNone(started[0].poll())
        with self.assertRaises(ProcessLookupError):
            os.killpg(started[0].pid, 0)

    def test_signal_during_the_last_size_check_is_in_the_outcome(self) -> None:
        # The seventh review's first case. A signal that comes while the output's
        # size is looked at for the last time, after the group was ended, is
        # still in the outcome: the last look for a held signal comes after it.
        # Through the API helper that means no bytes are returned and no further
        # try is made.
        real_popen = subprocess.Popen
        real_stop = cl._stop_process_group
        real_fstat = os.fstat
        for caller in ("supervise", "gh_api_bytes"):
            with self.subTest(caller=caller):
                ended: list[int] = []
                starts: list[int] = []
                sent: list[int] = []
                log: list[object] = []

                def popen_true(_command: list[str], **kwargs: object) -> object:
                    starts.append(1)
                    return real_popen(["true"], **kwargs)  # type: ignore[call-overload]

                def stop_and_note(proc: object, pgid: int, **kwargs: object) -> None:
                    real_stop(proc, pgid, **kwargs)  # type: ignore[arg-type]
                    ended.append(pgid)

                def signal_once_ended() -> None:
                    if ended and not sent:
                        sent.append(1)
                        os.kill(os.getpid(), signal.SIGTERM)

                def fstat_then_signal(fd: int) -> os.stat_result:
                    signal_once_ended()
                    return real_fstat(fd)

                self._own_handlers(log)
                with (
                    mock.patch.object(cl.subprocess, "Popen", side_effect=popen_true),
                    mock.patch.object(cl, "_stop_process_group", side_effect=stop_and_note),
                ):
                    if caller == "supervise":

                        def too_big() -> bool:
                            signal_once_ended()
                            return False

                        with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
                            outcome = cl._supervise(["stand-in"], stdout=out_f, stderr=err_f, limit=10.0, too_big=too_big)
                        self.assertEqual(outcome, ("signal", int(signal.SIGTERM)))
                    else:
                        with mock.patch.object(cl.os, "fstat", side_effect=fstat_then_signal):
                            with self.assertRaises(SystemExit) as raised:
                                cl._gh_api_bytes("repos/test/x", max_bytes=1024, retries=3, cmd_timeout=10.0)
                        self.assertEqual(raised.exception.code, 128 + int(signal.SIGTERM))
                self.assertEqual((starts, len(ended), sent), ([1], 1, [1]))
                self.assertEqual(log, [("handler", int(signal.SIGTERM))])

    def test_signal_after_the_last_look_takes_effect_at_the_release(self) -> None:
        # A signal that comes after the call has looked for the last time is not
        # in the outcome and is not lost: it reaches the program's own handler
        # when the call releases the signals, once, and nothing stays held or
        # pending afterwards.
        real_look = cl._held_signal_that_came
        real_stop = cl._stop_process_group
        ended: list[int] = []
        sent: list[int] = []
        log: list[object] = []

        def stop_and_note(proc: object, pgid: int, **kwargs: object) -> None:
            real_stop(proc, pgid, **kwargs)  # type: ignore[arg-type]
            ended.append(pgid)

        def look_then_signal(held: frozenset[int]) -> int | None:
            came = real_look(held)
            if ended and not sent:
                # This is the last look: the signal comes right after it.
                sent.append(1)
                os.kill(os.getpid(), signal.SIGTERM)
            return came

        self._own_handlers(log)
        mask_before = self._mask()
        with (
            mock.patch.object(cl, "_stop_process_group", side_effect=stop_and_note),
            mock.patch.object(cl, "_held_signal_that_came", side_effect=look_then_signal),
        ):
            rc = cl._run_bounded(10.0, ["true"], suppress_output=True)
        self.assertEqual(rc, 0)
        self.assertEqual((len(ended), sent), (1, [1]))
        self.assertEqual(log, [("handler", int(signal.SIGTERM))])
        self.assertEqual(self._mask(), mask_before)
        self.assertEqual(self._pending() & {int(sig) for sig in self.HELD}, set())

    def test_signal_the_program_had_blocked_is_reported_and_stays_blocked_and_pending(self) -> None:
        # The ninth review's first case. A signal that the program itself had
        # blocked before the call is found by the call's looks like any held
        # signal: the wait ends, the command's group is ended and the signal is
        # the outcome. The release puts back the mask of before the call, so the
        # signal stays blocked and pending and no handler is called. A look does
        # not tell when the signal came: one that was pending before the call
        # began is reported in the same way, and so is the same pending signal
        # by the next call and by the API helper, each after starting and ending
        # a command of its own. The signal reaches the program's handler once,
        # when the program itself unblocks it.
        real_popen = subprocess.Popen
        term = int(signal.SIGTERM)
        sleeper = [sys.executable, "-S", "-c", "import time\ntime.sleep(60)\n"]
        sender = [
            sys.executable,
            "-S",
            "-c",
            "import os, signal, time\nos.kill(os.getppid(), signal.SIGTERM)\ntime.sleep(60)\n",
        ]
        for came in ("before the call", "during the wait"):
            with self.subTest(came=came):
                started: list[subprocess.Popen[bytes]] = []
                log: list[object] = []

                def recording_popen(command: list[str], **kwargs: object) -> object:
                    # The API helper's `gh` is replaced by a command that waits.
                    proc = real_popen(sleeper if command[0] == "gh" else command, **kwargs)  # type: ignore[call-overload]
                    started.append(proc)
                    return proc

                self._own_handlers(log)
                mask_before = self._mask()
                self.assertNotIn(term, mask_before)
                signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
                try:
                    blocked = self._mask()
                    if came == "before the call":
                        os.kill(os.getpid(), signal.SIGTERM)
                        self.assertIn(term, self._pending())
                    with mock.patch.object(cl.subprocess, "Popen", side_effect=recording_popen):
                        begun = time.monotonic()
                        first = cl._run_bounded(
                            15.0, sleeper if came == "before the call" else sender, suppress_output=True
                        )
                        again = cl._run_bounded(15.0, sleeper, suppress_output=True)
                        with self.assertRaises(SystemExit) as raised:
                            cl._gh_api_bytes("repos/test/x", max_bytes=1024, retries=3, cmd_timeout=15.0)
                        elapsed = time.monotonic() - begun
                    self.assertEqual((first, again, raised.exception.code), (128 + term,) * 3)
                    self.assertLess(elapsed, 14.0)
                    self.assertEqual(log, [])
                    self.assertEqual(self._mask(), blocked)
                    self.assertIn(term, self._pending())
                    self.assertEqual(len(started), 3)
                    for proc in started:
                        self.assertIsNotNone(proc.poll())
                        with self.assertRaises(ProcessLookupError):
                            os.killpg(proc.pid, 0)
                finally:
                    for proc in started:
                        self._end_group(proc)
                    # The program unblocks the signal.
                    signal.pthread_sigmask(signal.SIG_SETMASK, mask_before)
                self.assertEqual(log, [("handler", term)])
                self.assertEqual(self._mask(), mask_before)
                self.assertEqual(self._pending() & {int(sig) for sig in self.HELD}, set())

    def test_signal_wins_over_an_error_of_the_size_check_or_of_the_ending(self) -> None:
        # The seventh review's second case. When a signal has come and the size
        # check or the ending of the group then fails, the outcome is the
        # signal and not the error. Without a signal the same failure is raised
        # as before. Either way the real command's group is gone.
        real_popen = subprocess.Popen
        real_stop = cl._stop_process_group
        for failing in ("size check", "ending"):
            for with_signal in (True, False):
                with self.subTest(failing=failing, with_signal=with_signal):
                    started: list[subprocess.Popen[bytes]] = []
                    sent: list[int] = []
                    log: list[object] = []

                    def recording_popen(command: list[str], **kwargs: object) -> object:
                        proc = real_popen(command, **kwargs)  # type: ignore[call-overload]
                        started.append(proc)
                        return proc

                    def signal_once() -> None:
                        if with_signal and not sent:
                            sent.append(1)
                            os.kill(os.getpid(), signal.SIGTERM)

                    def failing_size_check() -> bool:
                        signal_once()
                        raise OSError("size check failed")

                    def failing_stop(proc: object, pgid: int, **kwargs: object) -> None:
                        real_stop(proc, pgid, **kwargs)  # type: ignore[arg-type]
                        signal_once()
                        raise OSError("ending failed")

                    self._own_handlers(log)
                    stop = failing_stop if failing == "ending" else real_stop
                    too_big = failing_size_check if failing == "size check" else None
                    with (
                        mock.patch.object(cl.subprocess, "Popen", side_effect=recording_popen),
                        mock.patch.object(cl, "_stop_process_group", side_effect=stop),
                        tempfile.TemporaryFile() as out_f,
                        tempfile.TemporaryFile() as err_f,
                    ):
                        if with_signal:
                            outcome = cl._supervise(
                                ["sleep", "60"], stdout=out_f, stderr=err_f, limit=0.3, too_big=too_big
                            )
                            self.assertEqual(outcome, ("signal", int(signal.SIGTERM)))
                        else:
                            with self.assertRaises(OSError):
                                cl._supervise(["sleep", "60"], stdout=out_f, stderr=err_f, limit=0.3, too_big=too_big)
                    self.assertEqual(log, [("handler", int(signal.SIGTERM))] if with_signal else [])
                    self.assertEqual(len(started), 1)
                    self.assertIsNotNone(started[0].poll())
                    with self.assertRaises(ProcessLookupError):
                        os.killpg(started[0].pid, 0)

    def test_api_helper_makes_no_second_try_after_a_signal_with_an_error(self) -> None:
        # The same case through the API helper: an error inside the supervised
        # call is retried when no signal came, and ends the program with the
        # signal's status, after one try, when one did.
        for with_signal in (True, False):
            with self.subTest(with_signal=with_signal):
                tries: list[int] = []
                log: list[object] = []

                def failing_call(*_args: object, **_kwargs: object) -> object:
                    tries.append(1)
                    if with_signal:
                        os.kill(os.getpid(), signal.SIGTERM)
                    raise OSError("failed inside the supervised call")

                self._own_handlers(log)
                with (
                    mock.patch.object(cl, "_start_wait_end", side_effect=failing_call),
                    mock.patch.object(cl, "API_RETRY_SLEEP_SECONDS", 0),
                ):
                    if with_signal:
                        with self.assertRaises(SystemExit) as raised:
                            cl._gh_api_bytes("repos/test/x", max_bytes=1024, retries=3, cmd_timeout=5.0)
                        self.assertEqual(raised.exception.code, 128 + int(signal.SIGTERM))
                        self.assertEqual((tries, log), ([1], [("handler", int(signal.SIGTERM))]))
                    else:
                        with self.assertRaises(RuntimeError):
                            cl._gh_api_bytes("repos/test/x", max_bytes=1024, retries=3, cmd_timeout=5.0)
                        self.assertEqual((tries, log), ([1, 1, 1], []))

    def test_interrupt_with_the_default_handler_is_raised_after_the_group_is_ended(self) -> None:
        # The seventh review's third case, in the form it has now. With Python's
        # own handler for INT in place, an INT that comes while a command is
        # being started is held until the command's group has been ended, and
        # is then raised as KeyboardInterrupt. No handler was replaced, so none
        # is left behind, and nothing stays held.
        real_popen = subprocess.Popen
        real_stop = cl._stop_process_group
        started: list[subprocess.Popen[bytes]] = []
        ended: list[int] = []

        def popen_then_interrupt(_command: list[str], **kwargs: object) -> object:
            proc = real_popen(["sleep", "60"], **kwargs)  # type: ignore[call-overload]
            started.append(proc)
            os.kill(os.getpid(), signal.SIGINT)
            return proc

        def stop_and_note(proc: object, pgid: int, **kwargs: object) -> None:
            real_stop(proc, pgid, **kwargs)  # type: ignore[arg-type]
            ended.append(pgid)

        log: list[object] = []
        self._own_handlers(log)
        signal.signal(signal.SIGINT, signal.default_int_handler)
        handlers_before = [signal.getsignal(sig) for sig in self.HELD]
        mask_before = self._mask()
        with (
            mock.patch.object(cl.subprocess, "Popen", side_effect=popen_then_interrupt),
            mock.patch.object(cl, "_stop_process_group", side_effect=stop_and_note),
        ):
            with self.assertRaises(KeyboardInterrupt):
                cl._run_bounded(30.0, ["stand-in"], suppress_output=True)
        self.assertEqual(len(started), 1)
        self.assertEqual(ended, [started[0].pid])
        self.assertIsNotNone(started[0].poll())
        with self.assertRaises(ProcessLookupError):
            os.killpg(started[0].pid, 0)
        self.assertEqual([signal.getsignal(sig) for sig in self.HELD], handlers_before)
        self.assertEqual(self._mask(), mask_before)
        self.assertEqual(log, [])

    def test_command_is_started_without_the_hold_and_ends_on_term(self) -> None:
        # The command does not inherit the hold. Its signal mask is the one this
        # program had before the call, and a command at its limit is ended by
        # TERM, not by the signal 9 that follows two seconds later.
        mask_before = sorted(self._mask())
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "out"
            with out_path.open("wb") as out_f, tempfile.TemporaryFile() as err_f:
                outcome = cl._supervise(
                    [
                        sys.executable,
                        "-S",
                        "-c",
                        "import signal; print(sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK, ())))",
                    ],
                    stdout=out_f,
                    stderr=err_f,
                    limit=30.0,
                )
            self.assertEqual(outcome, ("exit", 0))
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), mask_before)
        real_popen = subprocess.Popen
        started: list[subprocess.Popen[bytes]] = []

        def recording_popen(command: list[str], **kwargs: object) -> object:
            proc = real_popen(command, **kwargs)  # type: ignore[call-overload]
            started.append(proc)
            return proc

        with mock.patch.object(cl.subprocess, "Popen", side_effect=recording_popen):
            self.assertEqual(cl._run_bounded(0.5, ["sleep", "60"], suppress_output=True), 124)
        self.assertEqual([proc.returncode for proc in started], [-int(signal.SIGTERM)])

    def test_command_whose_signal_mask_cannot_be_set_counts_as_not_started(self) -> None:
        # If the child cannot release its signals before the command is executed,
        # no command runs: that is a failed start (127), and nothing stays held.
        parent = os.getpid()
        real_sigmask = signal.pthread_sigmask

        def failing_in_child(how: int, mask: object) -> object:
            if os.getpid() != parent:
                raise OSError("no mask in the child")
            return real_sigmask(how, mask)  # type: ignore[arg-type]

        mask_before = self._mask()
        with mock.patch.object(cl.signal, "pthread_sigmask", side_effect=failing_in_child):
            rc = cl._run_bounded(5.0, ["true"], suppress_output=True)
        self.assertEqual(rc, 127)
        self.assertEqual(self._mask(), mask_before)

    def test_ignored_signal_stays_ignored_and_is_not_held(self) -> None:
        # A signal this program ignores is not held and does not end a command.
        log: list[object] = []
        self._own_handlers(log)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        self.assertEqual(
            cl._signals_to_hold(),
            frozenset({int(signal.SIGTERM), int(signal.SIGINT)}),
        )
        rc = cl._run_bounded(
            30.0,
            [
                sys.executable,
                "-S",
                "-c",
                "import os, signal, sys, time\n"
                "os.kill(os.getppid(), signal.SIGHUP)\n"
                "time.sleep(0.3)\n"
                "sys.exit(7)\n",
            ],
            suppress_output=True,
        )
        self.assertEqual(rc, 7)
        self.assertEqual(log, [])
        self.assertIs(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)
        self.assertEqual(self._pending() & {int(signal.SIGHUP)}, set())

    def test_outside_the_main_thread_nothing_is_held_and_the_command_still_runs(self) -> None:
        # Holding a signal with the calling thread's mask means nothing in another
        # thread, so there the call holds nothing: it runs the command, applies
        # the limit and ends the group as everywhere.
        results: list[object] = []

        def in_thread() -> None:
            results.append(cl._signals_to_hold())
            results.append(cl._run_bounded(5.0, ["sh", "-c", "exit 9"], suppress_output=True))
            results.append(cl._run_bounded(0.3, ["sleep", "60"], suppress_output=True))

        mask_before = self._mask()
        worker = threading.Thread(target=in_thread)
        worker.start()
        worker.join(timeout=30)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results, [frozenset(), 9, 124])
        self.assertEqual(self._mask(), mask_before)

    def test_tool_ends_by_the_signal_itself_after_ending_its_command(self) -> None:
        # The tool as a program, with the handlers a program starts with. TERM,
        # INT or HUP while it waits for a command: the command's group is ended
        # first, and then the tool ends by that signal, as any program does.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for signum in self.HELD:
                with self.subTest(signal=int(signum)):
                    pgid_file = root / f"child-{int(signum)}.pgid"
                    child_code = (
                        "import os, time\n"
                        f"p = {str(pgid_file)!r}\n"
                        "open(p + '.tmp', 'w', encoding='utf-8').write(str(os.getpgrp()))\n"
                        "os.replace(p + '.tmp', p)\n"
                        "time.sleep(60)\n"
                    )
                    tool = subprocess.Popen(
                        [
                            sys.executable,
                            "-S",
                            str(TOOL_PATH),
                            "run-bounded",
                            "--timeout",
                            "30",
                            "--",
                            sys.executable,
                            "-S",
                            "-c",
                            child_code,
                        ],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    try:
                        start_wait = time.monotonic() + 15.0
                        while tool.poll() is None and not pgid_file.exists() and time.monotonic() < start_wait:
                            time.sleep(0.02)
                        self.assertTrue(pgid_file.exists(), "the command never started")
                        pgid = int(pgid_file.read_text(encoding="utf-8").strip())
                        self.assertNotEqual(pgid, os.getpgrp())
                        begun = time.monotonic()
                        tool.send_signal(signum)
                        returncode = tool.wait(timeout=15)
                        elapsed = time.monotonic() - begun
                    finally:
                        if tool.poll() is None:
                            tool.kill()
                            tool.wait(timeout=15)
                    self.assertEqual(returncode, -int(signum))
                    self.assertLess(elapsed, 6.0)
                    self.assertFalse(cl._group_alive(pgid), f"process group {pgid} survived the tool")

    def test_gh_api_bytes_stops_observable_group_once_on_timeout_oversized_and_normal_return(self) -> None:
        # F2: _gh_api_bytes also ends a still-observable process group exactly once
        # (one TERM, one signal 9, at most STOP_OVERHEAD_SECONDS) on timeout, oversized, and normal exit.
        for path_kind in ("timeout", "oversized", "normal"):
            with self.subTest(path=path_kind):
                times = [0.0]
                sig_calls: list[int] = []

                def make_proc(_cmd: list[str], *, stdout: io.BufferedWriter, **_kw: object) -> object:
                    if path_kind == "oversized":
                        stdout.write(b"x" * 20)
                        stdout.flush()
                    elif path_kind == "normal":
                        stdout.write(b'{"ok":true}')
                        stdout.flush()

                    class StubGhProc:
                        pid = 987654321

                        def poll(self) -> int | None:
                            if path_kind == "normal" or sig_calls:
                                return 0
                            return None

                        def wait(self, timeout: float | None = None) -> int:
                            if path_kind == "timeout" and not sig_calls:
                                step = 0.05 if timeout is None else timeout
                                times[0] += step
                                raise subprocess.TimeoutExpired("gh", step)
                            return 0

                    return StubGhProc()

                with (
                    mock.patch.object(cl.subprocess, "Popen", side_effect=make_proc),
                    mock.patch.object(cl, "_group_alive", return_value=True),
                    mock.patch.object(cl.os, "killpg", side_effect=lambda _pid, sig: sig_calls.append(int(sig))),
                    mock.patch.object(cl.time, "monotonic", side_effect=lambda: times[0]),
                    mock.patch.object(cl.time, "sleep", side_effect=lambda d: times.__setitem__(0, times[0] + d)),
                ):
                    if path_kind == "timeout":
                        with self.assertRaises(RuntimeError):
                            cl._gh_api_bytes("repos/test/x", max_bytes=16, retries=1, cmd_timeout=1.0)
                        self.assertAlmostEqual(times[0], 1.0 + cl.STOP_OVERHEAD_SECONDS, places=6)
                    elif path_kind == "oversized":
                        with self.assertRaises(ValueError):
                            cl._gh_api_bytes("repos/test/x", max_bytes=16, retries=1, cmd_timeout=1.0)
                        self.assertAlmostEqual(times[0], cl.STOP_OVERHEAD_SECONDS, places=6)
                    else:
                        out = cl._gh_api_bytes("repos/test/x", max_bytes=16, retries=1, cmd_timeout=1.0)
                        self.assertEqual(out, b'{"ok":true}')
                        self.assertAlmostEqual(times[0], cl.STOP_OVERHEAD_SECONDS, places=6)
                self.assertEqual(sig_calls, [int(signal.SIGTERM), 9])

    def test_gh_api_bytes_enforces_wall_clock_timeout_on_term_ignoring_hang(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            pgid_file = root / "gh.pgid"
            gh = bin_dir / "gh"
            gh.write_text(
                f"#!{sys.executable} -S\n"
                "import os, signal, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                f"p = {str(pgid_file)!r}\n"
                "tmp_p = p + '.tmp'\n"
                "open(tmp_p, 'w', encoding='utf-8').write(str(os.getpgrp()))\n"
                "os.replace(tmp_p, p)\n"
                "time.sleep(60)\n",
                encoding="utf-8",
            )
            gh.chmod(0o755)
            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{bin_dir}:{old_path}"
            try:
                t0 = time.monotonic()
                with self.assertRaises(RuntimeError):
                    cl._gh_api_bytes(
                        "repos/test/hang",
                        max_bytes=1024,
                        retries=1,
                        cmd_timeout=3.0,
                    )
                self.assertLess(time.monotonic() - t0, 10.0)
                pgid = int(pgid_file.read_text(encoding="utf-8").strip())
                self.assertFalse(cl._group_alive(pgid), f"gh process group {pgid} survived")
            finally:
                os.environ["PATH"] = old_path

    def test_gh_api_bytes_pauses_five_seconds_via_sleep_program_between_tries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fail_count = root / "fail-count"
            sleep_log = root / "sleep.jsonl"

            gh = bin_dir / "gh"
            gh.write_text(
                f"#!{sys.executable}\n"
                "import os, pathlib, sys\n"
                "p = pathlib.Path(os.environ['TEST_FAIL_COUNT'])\n"
                "rem = int(p.read_text().strip())\n"
                "if rem > 0:\n"
                "    p.write_text(str(rem - 1))\n"
                "    print('transient error', file=sys.stderr)\n"
                "    sys.exit(1)\n"
                "sys.stdout.write('{\"ok\": true}')\n",
                encoding="utf-8",
            )
            gh.chmod(0o755)

            sleep_double = bin_dir / "sleep"
            sleep_double.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "with open(os.environ['TEST_SLEEP_LOG'], 'a', encoding='utf-8') as fh:\n"
                "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n",
                encoding="utf-8",
            )
            sleep_double.chmod(0o755)

            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{bin_dir}:{old_path}"
            os.environ["TEST_FAIL_COUNT"] = str(fail_count)
            os.environ["TEST_SLEEP_LOG"] = str(sleep_log)
            try:
                # Two transient failures then success on third try: two 5s pauses via sleep.
                fail_count.write_text("2", encoding="utf-8")
                sleep_log.write_text("", encoding="utf-8")
                out = cl._gh_api_bytes("repos/test/retry", max_bytes=1024)
                self.assertEqual(out, b'{"ok": true}')
                sleeps = [json.loads(line) for line in sleep_log.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(sleeps, [["5"], ["5"]])

                # Three consecutive failures: two 5s pauses then RuntimeError.
                fail_count.write_text("3", encoding="utf-8")
                sleep_log.write_text("", encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    cl._gh_api_bytes("repos/test/retry", max_bytes=1024)
                sleeps = [json.loads(line) for line in sleep_log.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(sleeps, [["5"], ["5"]])
            finally:
                os.environ["PATH"] = old_path
                os.environ.pop("TEST_FAIL_COUNT", None)
                os.environ.pop("TEST_SLEEP_LOG", None)

    def test_decide_cli_rejects_retry_sleep_option(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            cl._parser().parse_args(
                ["decide", "--stage-d", "s.json", "--main-repo", "repo", "--out", "plan.json", "--retry-sleep", "0"]
            )
        self.assertEqual(ctx.exception.code, 2)


class ConfirmTimingTests(unittest.TestCase):
    """R2 & R3: monotonic phase bounds, per-child deadlines, and wall-clock independence."""

    def _pair_bytes(self, *, issued_at: int = NOW - 100) -> tuple[bytes, bytes, str]:
        list_raw = cl.encoded_list(make_list([D1], issued_at=issued_at))
        bundle_raw = make_bundle(integrated_time=issued_at)
        return list_raw, bundle_raw, hashlib.sha256(list_raw).hexdigest()

    def _write_curl_target(self, cmd: list[str], served: dict[str, tuple[bytes | None, bytes | None]]) -> int:
        out_path = Path(cmd[cmd.index("-o") + 1])
        url = cmd[-1]
        no_scheme = url.split("://", 1)[1]
        host = no_scheme.split("/", 1)[0]
        is_bundle = ".bundle?" in url or url.endswith(".bundle")
        pair = served.get(host, (None, None))
        data = pair[1] if is_bundle else pair[0]
        if data is None:
            return 22
        out_path.write_bytes(data)
        return 0

    def test_first_look_success_phase2_success_exhaustion_and_dispatch_timing(self) -> None:
        list_raw, bundle_raw, expected = self._pair_bytes()

        # 1. Good on first look: no sleep, no dispatch.
        now_m = [1000.0]
        sleeps: list[float] = []
        dispatches: list[float] = []
        served = {
            "trust.trustedrouter.com": (list_raw, bundle_raw),
            "trust.quill.lorehex.co": (list_raw, bundle_raw),
        }

        def runner_fast(limit: float, cmd: list[str]) -> int:
            if cmd[0] == "curl":
                return self._write_curl_target(cmd, served)
            if cmd[0] in ("openssl", "cosign"):
                return 0
            if cmd[0] == "gh":
                dispatches.append(now_m[0])
                return 0
            raise AssertionError(cmd)

        phase, look = cl.confirm_publication(
            expected,
            mono_clock=lambda: now_m[0],
            wall_clock=lambda: NOW,
            sleep_fn=lambda d: (sleeps.append(d), now_m.__setitem__(0, now_m[0] + d)) and None,
            run_cmd=runner_fast,
        )
        self.assertEqual((phase, look), (1, 1))
        self.assertEqual(sleeps, [])
        self.assertEqual(dispatches, [])

        # 2. Not served in phase 1 -> single dispatch at t=180 -> dispatch takes 25s ->
        #    phase 2 starts at t=205 and succeeds on look 1.
        now_m = [0.0]
        sleeps = []
        dispatches = []
        served2: dict[str, tuple[bytes | None, bytes | None]] = {}

        def runner_p2(limit: float, cmd: list[str]) -> int:
            if cmd[0] == "curl":
                return self._write_curl_target(cmd, served2)
            if cmd[0] in ("openssl", "cosign"):
                return 0
            if cmd[0] == "gh":
                self.assertEqual(limit, cl.CONFIRM_DISPATCH_MAX_SECONDS)
                self.assertEqual(cmd, ["gh", "workflow", "run", "publish-trust-page.yml", "--ref", "main"])
                dispatches.append(now_m[0])
                now_m[0] += 25.0
                served2["trust.trustedrouter.com"] = (list_raw, bundle_raw)
                served2["trust.quill.lorehex.co"] = (list_raw, bundle_raw)
                return 0
            raise AssertionError(cmd)

        phase, look = cl.confirm_publication(
            expected,
            mono_clock=lambda: now_m[0],
            wall_clock=lambda: NOW,
            sleep_fn=lambda d: (sleeps.append(d), now_m.__setitem__(0, now_m[0] + d)) and None,
            run_cmd=runner_p2,
        )
        self.assertEqual((phase, look), (2, 1))
        self.assertEqual(dispatches, [180.0])
        self.assertEqual(now_m[0], 205.0)

        # 3. Never served in phase 1 or phase 2, dispatch takes 25s -> phase 2 ends at 180 + 25 + 2700 = 2905,
        #    never a second dispatch.
        now_m = [0.0]
        dispatches = []
        p2_times: list[float] = []

        def runner_never(limit: float, cmd: list[str]) -> int:
            if cmd[0] == "curl":
                if "-p2-" in cmd[-1]:
                    p2_times.append(now_m[0])
                return 22
            if cmd[0] == "gh":
                dispatches.append(now_m[0])
                now_m[0] += 25.0
                return 0
            raise AssertionError(cmd)

        with self.assertRaises(ValueError):
            cl.confirm_publication(
                expected,
                mono_clock=lambda: now_m[0],
                wall_clock=lambda: NOW,
                sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
                run_cmd=runner_never,
            )
        self.assertEqual(dispatches, [180.0])
        self.assertEqual(min(p2_times), 205.0)
        self.assertLess(max(p2_times), 205.0 + 2700.0)
        self.assertEqual(now_m[0], 180.0 + 25.0 + 2700.0)

        # 4. Dispatch failure fails confirm immediately without phase 2 or retry.
        now_m = [0.0]
        dispatches = []
        p2_called = False

        def runner_dispatch_fail(limit: float, cmd: list[str]) -> int:
            nonlocal p2_called
            if cmd[0] == "curl":
                if "-p2-" in cmd[-1]:
                    p2_called = True
                return 22
            if cmd[0] == "gh":
                dispatches.append(now_m[0])
                now_m[0] += 30.0
                return 1
            raise AssertionError(cmd)

        with self.assertRaises(ValueError):
            cl.confirm_publication(
                expected,
                mono_clock=lambda: now_m[0],
                wall_clock=lambda: NOW,
                sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
                run_cmd=runner_dispatch_fail,
            )
        self.assertEqual(dispatches, [180.0])
        self.assertFalse(p2_called)

    def test_looks_of_every_length_respect_per_child_budget_and_minimum_one_second(self) -> None:
        list_raw, bundle_raw, expected = self._pair_bytes()
        stale_raw = cl.encoded_list(make_list([D2], issued_at=NOW - 200))
        served = {
            "trust.trustedrouter.com": (stale_raw, bundle_raw),
            "trust.quill.lorehex.co": (stale_raw, bundle_raw),
        }

        for curl_dur in (0.0, 2.5, 7.5, 11.75, 15.0):
            with self.subTest(curl_duration=curl_dur):
                now_m = [0.0]
                dispatches: list[float] = []
                child_records: list[tuple[str, float, float, list[str]]] = []
                p2_start = [0.0]

                def runner(limit: float, cmd: list[str]) -> int:
                    t_start = now_m[0]
                    if cmd[0] == "gh":
                        dispatches.append(t_start)
                        p2_start[0] = now_m[0]
                        return 0
                    phase_end = 180.0 if "-p1-" in cmd[-1] else p2_start[0] + 2700.0
                    remaining = phase_end - t_start
                    expected_limit = min(cl.CONFIRM_CURL_MAX_SECONDS, remaining - cl.STOP_OVERHEAD_SECONDS)
                    self.assertGreaterEqual(limit, 1.0)
                    self.assertAlmostEqual(limit, expected_limit, places=6)
                    max_t = int(cmd[cmd.index("--max-time") + 1])
                    conn_t = int(cmd[cmd.index("--connect-timeout") + 1])
                    self.assertEqual(max_t, int(limit))
                    self.assertEqual(conn_t, min(cl.CONFIRM_CURL_CONNECT_SECONDS, max_t))
                    child_records.append((cmd[0], t_start, limit, cmd))
                    if curl_dur > limit:
                        now_m[0] += limit + cl.STOP_OVERHEAD_SECONDS
                        return 124
                    now_m[0] += curl_dur
                    return self._write_curl_target(cmd, served)

                with self.assertRaises(ValueError):
                    cl.confirm_publication(
                        expected,
                        mono_clock=lambda: now_m[0],
                        wall_clock=lambda: NOW,
                        sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
                        run_cmd=runner,
                    )
                self.assertEqual(len(dispatches), 1)
                self.assertGreaterEqual(dispatches[0], 180.0)
                self.assertLessEqual(dispatches[0], 180.0)
                self.assertTrue(child_records)
                self.assertLessEqual(now_m[0], 180.0 + 2700.0)

    def test_openssl_and_cosign_share_one_phase_deadline(self) -> None:
        list_raw, bundle_raw, expected = self._pair_bytes()
        served = {
            "trust.trustedrouter.com": (list_raw, bundle_raw),
            "trust.quill.lorehex.co": (list_raw, bundle_raw),
        }

        # Case A: with 15s left in phase 1 (11s after 4s stop overhead), openssl takes 10.5s ->
        # only 4.5s remains (0.5s after stop overhead < 1s) -> cosign is NOT started.
        now_m = [0.0]
        started_cosign_p1 = False
        dispatches: list[float] = []

        def runner_skip_cosign(limit: float, cmd: list[str]) -> int:
            nonlocal started_cosign_p1
            if cmd[0] == "curl":
                if now_m[0] < 165.0 and "-p1-" in cmd[-1]:
                    now_m[0] = 165.0  # jump close to phase 1 end (15s remaining)
                return self._write_curl_target(cmd, served)
            if cmd[0] == "openssl":
                if now_m[0] < 180.0:
                    self.assertAlmostEqual(limit, 11.0, places=6)
                    now_m[0] += 10.5  # now 175.5 (4.5s left -> 0.5s after overhead)
                return 0
            if cmd[0] == "cosign":
                if now_m[0] < 180.0:
                    started_cosign_p1 = True
                return 0
            if cmd[0] == "gh":
                dispatches.append(now_m[0])
                return 0
            raise AssertionError(cmd)

        phase, look = cl.confirm_publication(
            expected,
            mono_clock=lambda: now_m[0],
            wall_clock=lambda: NOW,
            sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
            run_cmd=runner_skip_cosign,
        )
        self.assertFalse(started_cosign_p1, "cosign must not start with < 1s left after stop overhead")
        self.assertEqual(dispatches, [180.0])
        self.assertEqual((phase, look), (2, 1))

        # Case B: with 15s left in phase 1, openssl takes 8.0s (leaving 7.0s -> 3.0s budget) ->
        # cosign receives 3.0s (not 20s and not 15s), times out after 3s + 4s ending at t=180.0.
        now_m = [0.0]
        cosign_p1_limits: list[float] = []
        dispatches = []

        def runner_capped_cosign(limit: float, cmd: list[str]) -> int:
            if cmd[0] == "curl":
                if now_m[0] < 165.0 and "-p1-" in cmd[-1]:
                    now_m[0] = 165.0
                return self._write_curl_target(cmd, served)
            if cmd[0] == "openssl":
                if now_m[0] < 180.0:
                    self.assertAlmostEqual(limit, 11.0, places=6)
                    now_m[0] += 8.0  # now 173.0 (7.0s left -> 3.0s budget)
                return 0
            if cmd[0] == "cosign":
                if now_m[0] < 180.0:
                    cosign_p1_limits.append(limit)
                    now_m[0] += limit + cl.STOP_OVERHEAD_SECONDS  # times out at 180.0
                    return 124
                return 0
            if cmd[0] == "gh":
                dispatches.append(now_m[0])
                return 0
            raise AssertionError(cmd)

        phase, look = cl.confirm_publication(
            expected,
            mono_clock=lambda: now_m[0],
            wall_clock=lambda: NOW,
            sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
            run_cmd=runner_capped_cosign,
        )
        self.assertEqual(cosign_p1_limits, [3.0])
        self.assertEqual(dispatches, [180.0])
        self.assertEqual((phase, look), (2, 1))

    def test_look_finishing_just_after_phase_end_is_not_counted(self) -> None:
        list_raw, bundle_raw, expected = self._pair_bytes()
        served = {
            "trust.trustedrouter.com": (list_raw, bundle_raw),
            "trust.quill.lorehex.co": (list_raw, bundle_raw),
        }

        # Phase 1: look succeeds on both hosts, but finishes at t=180.05 (just past 180.0) ->
        # NOT counted as good; publisher IS started once; phase 2 succeeds.
        now_m = [0.0]
        dispatches: list[float] = []
        p1_cosign_calls = 0

        def runner_late_p1(limit: float, cmd: list[str]) -> int:
            nonlocal p1_cosign_calls
            if cmd[0] == "curl":
                return self._write_curl_target(cmd, served)
            if cmd[0] == "openssl":
                return 0
            if cmd[0] == "cosign":
                if not dispatches:
                    p1_cosign_calls += 1
                    if p1_cosign_calls == 2:
                        now_m[0] = 180.05  # completes 50ms after phase 1 end
                return 0
            if cmd[0] == "gh":
                dispatches.append(now_m[0])
                return 0
            raise AssertionError(cmd)

        phase, look = cl.confirm_publication(
            expected,
            mono_clock=lambda: now_m[0],
            wall_clock=lambda: NOW,
            sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
            run_cmd=runner_late_p1,
        )
        self.assertEqual(len(dispatches), 1)
        self.assertAlmostEqual(dispatches[0], 180.05, places=6)
        self.assertEqual((phase, look), (2, 1))

        # Phase 2: look finishes at phase2_end + 0.05 -> NOT counted, confirm fails.
        now_m = [0.0]
        dispatches = []
        p2_cosign_calls = 0

        def runner_late_p2(limit: float, cmd: list[str]) -> int:
            nonlocal p2_cosign_calls
            if cmd[0] == "curl":
                if not dispatches:
                    return 22
                return self._write_curl_target(cmd, served)
            if cmd[0] == "openssl":
                return 0
            if cmd[0] == "cosign":
                p2_cosign_calls += 1
                if p2_cosign_calls == 2:
                    now_m[0] = dispatches[0] + 2700.05
                return 0
            if cmd[0] == "gh":
                dispatches.append(now_m[0])
                return 0
            raise AssertionError(cmd)

        with self.assertRaises(ValueError):
            cl.confirm_publication(
                expected,
                mono_clock=lambda: now_m[0],
                wall_clock=lambda: NOW,
                sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
                run_cmd=runner_late_p2,
            )
        self.assertEqual(dispatches, [180.0])

    def test_wall_clock_jumps_forward_and_backward_have_no_effect_on_phase_timing(self) -> None:
        list_raw, bundle_raw, expected = self._pair_bytes()
        for label, jump in (("forward +10m", 600), ("backward -10m", -600)):
            with self.subTest(wall_jump=label):
                now_m = [0.0]
                dispatches: list[float] = []

                def wall() -> int:
                    # Persistent 10-minute wall-clock jump after monotonic t=60.
                    return NOW + int(now_m[0]) + (jump if now_m[0] >= 60.0 else 0)

                def runner(limit: float, cmd: list[str]) -> int:
                    if cmd[0] == "curl":
                        now_m[0] += 10.0
                        return 22
                    if cmd[0] == "gh":
                        dispatches.append(now_m[0])
                        return 0
                    raise AssertionError(cmd)

                with self.assertRaises(ValueError):
                    cl.confirm_publication(
                        expected,
                        mono_clock=lambda: now_m[0],
                        wall_clock=wall,
                        sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
                        run_cmd=runner,
                    )
                self.assertEqual(dispatches, [180.0])
                self.assertEqual(now_m[0], 180.0 + 2700.0)

        # Wall clock IS used for list expiry: an expired list is rejected.
        expired_list, expired_bundle, exp_sha = self._pair_bytes(issued_at=NOW - cl.VALIDITY_SECONDS - 10)
        served_exp = {
            "trust.trustedrouter.com": (expired_list, expired_bundle),
            "trust.quill.lorehex.co": (expired_list, expired_bundle),
        }
        now_m = [0.0]
        dispatches = []
        with self.assertRaises(ValueError) as ctx:
            cl.confirm_publication(
                exp_sha,
                mono_clock=lambda: now_m[0],
                wall_clock=lambda: NOW + int(now_m[0]),
                sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
                run_cmd=lambda _lim, cmd: (
                    dispatches.append(now_m[0]) or 0
                    if cmd[0] == "gh"
                    else self._write_curl_target(cmd, served_exp)
                ),
            )
        self.assertIn("expired", str(ctx.exception))
        self.assertEqual(dispatches, [180.0])

    def test_mirror_publisher_is_started_once_when_the_first_host_has_the_list(self) -> None:
        # The first real run's case (2026-12-09): the trust page publisher that
        # confirm had started published the first host, no mirror run was seen
        # to follow, and the second host never had the list. In phase two, at the
        # first look that finds the list on the first host and not on the second,
        # confirm starts the mirror publisher itself: once, however many looks
        # follow before the mirror serves the list.
        list_raw, bundle_raw, expected = self._pair_bytes()
        first, second = "trust.trustedrouter.com", "trust.quill.lorehex.co"
        page = ["gh", "workflow", "run", "publish-trust-page.yml", "--ref", "main"]
        mirror = ["gh", "workflow", "run", "publish-trust-s3.yml", "--ref", "main"]

        def scenario(
            *,
            first_after_page: float | None,
            second_after_mirror: float | None,
            second_from_start: bool = False,
            mirror_rc: int = 0,
            second_curl_seconds: float = 0.0,
            phase2_seconds: float = cl.CONFIRM_PHASE2_SECONDS,
        ) -> tuple[object, list[tuple[float, float, list[str]]], float, list[float]]:
            now_m = [0.0]
            started: list[tuple[float, float, list[str]]] = []
            looks_after_mirror: list[float] = []
            served: dict[str, tuple[bytes | None, bytes | None]] = {}
            if second_from_start:
                served[second] = (list_raw, bundle_raw)

            def at(cmd: list[str]) -> float | None:
                for when, _limit, begun in started:
                    if begun == cmd:
                        return when
                return None

            def runner(limit: float, cmd: list[str]) -> int:
                if cmd[0] == "curl":
                    page_at, mirror_at = at(page), at(mirror)
                    if first_after_page is not None and page_at is not None and now_m[0] >= page_at + first_after_page:
                        served[first] = (list_raw, bundle_raw)
                    if second_after_mirror is not None and mirror_at is not None and now_m[0] >= mirror_at + second_after_mirror:
                        served[second] = (list_raw, bundle_raw)
                    if mirror_at is not None and "-list" in cmd[-1] and first in cmd[-1]:
                        looks_after_mirror.append(now_m[0])
                    if second in cmd[-1] and served.get(second) is None:
                        now_m[0] += min(second_curl_seconds, limit)
                    return self._write_curl_target(cmd, served)
                if cmd[0] in ("openssl", "cosign"):
                    return 0
                if cmd[0] == "gh":
                    started.append((now_m[0], limit, cmd))
                    now_m[0] += 5.0
                    return mirror_rc if cmd == mirror else 0
                raise AssertionError(cmd)

            try:
                result: object = cl.confirm_publication(
                    expected,
                    mono_clock=lambda: now_m[0],
                    wall_clock=lambda: NOW,
                    sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
                    run_cmd=runner,
                    phase2_seconds=phase2_seconds,
                )
            except ValueError as exc:
                result = exc
            return result, started, now_m[0], looks_after_mirror

        # The page is published 200 seconds after its start, the mirror 70
        # seconds after its own: one start of each, in that order, and the
        # mirror's only once the first host has the list. Several looks pass
        # between the mirror's start and its publication.
        result, started, _, looks = scenario(first_after_page=200.0, second_after_mirror=70.0)
        self.assertEqual([cmd for _, _, cmd in started], [page, mirror])
        self.assertEqual(started[0][0], 180.0)
        self.assertGreaterEqual(started[1][0], 180.0 + 200.0)
        self.assertLess(started[1][0], 180.0 + 200.0 + cl.CONFIRM_PHASE2_SLEEP_SECONDS + 5.0)
        self.assertEqual(started[1][1], cl.CONFIRM_DISPATCH_MAX_SECONDS)
        self.assertGreaterEqual(len(looks), 3)
        self.assertIsInstance(result, tuple)
        self.assertEqual(result[0], 2)  # type: ignore[index]

        # The start waits for the list on the first host and for nothing else:
        # here the first host serves it from the moment the trust page
        # publisher was started (another run had deployed it), and the mirror
        # publisher is started at the first look of phase two, whatever the
        # run that confirm started is doing.
        result, started, _, _ = scenario(first_after_page=0.0, second_after_mirror=40.0)
        self.assertEqual([cmd for _, _, cmd in started], [page, mirror])
        self.assertEqual(started[1][0], 180.0 + 5.0)
        self.assertIsInstance(result, tuple)

        # The first host never has the list: the mirror publisher is not
        # started, and confirm fails at the end of phase two.
        result, started, ended, _ = scenario(first_after_page=None, second_after_mirror=1.0)
        self.assertEqual([cmd for _, _, cmd in started], [page])
        self.assertIsInstance(result, ValueError)
        self.assertEqual(ended, 180.0 + 5.0 + cl.CONFIRM_PHASE2_SECONDS)

        # Only the second host has the list: the hosts are to change in their
        # order, so the mirror publisher is not started for that either.
        result, started, _, _ = scenario(first_after_page=None, second_after_mirror=None, second_from_start=True)
        self.assertEqual([cmd for _, _, cmd in started], [page])
        self.assertIsInstance(result, ValueError)

        # The mirror never has the list although its publisher was started:
        # never a second start, and confirm fails at the end of phase two.
        result, started, ended, looks = scenario(first_after_page=200.0, second_after_mirror=None)
        self.assertEqual([cmd for _, _, cmd in started], [page, mirror])
        self.assertIsInstance(result, ValueError)
        self.assertGreaterEqual(len(looks), 5)
        self.assertEqual(ended, 180.0 + 5.0 + cl.CONFIRM_PHASE2_SECONDS)

        # The mirror publisher cannot be started: confirm fails at once, and
        # says which publisher.
        result, started, ended, looks = scenario(first_after_page=200.0, second_after_mirror=None, mirror_rc=1)
        self.assertEqual([cmd for _, _, cmd in started], [page, mirror])
        self.assertIsInstance(result, ValueError)
        self.assertIn("publish-trust-s3.yml", str(result))
        self.assertEqual(looks, [])
        self.assertEqual(ended, started[1][0] + 5.0)

        # The start is a child like any other: it gets no more time than the
        # phase has left less the ending it can take, and with less than a
        # second of that it is not started. Here the first host has the list
        # from the beginning of phase two and the second host's download runs
        # into its 15 seconds.
        result, started, _, _ = scenario(
            first_after_page=0.0, second_after_mirror=None, second_curl_seconds=15.0, phase2_seconds=40.0
        )
        self.assertEqual([cmd for _, _, cmd in started], [page, mirror])
        self.assertEqual(started[1][0], 185.0 + 15.0)
        self.assertEqual(started[1][1], 40.0 - 15.0 - cl.STOP_OVERHEAD_SECONDS)
        result, started, _, _ = scenario(
            first_after_page=0.0, second_after_mirror=None, second_curl_seconds=15.0, phase2_seconds=19.0
        )
        self.assertEqual([cmd for _, _, cmd in started], [page])
        self.assertIsInstance(result, ValueError)

    def test_worst_case_total_duration_matches_stated_bound(self) -> None:
        list_raw, bundle_raw, expected = self._pair_bytes()
        served = {
            "trust.trustedrouter.com": (list_raw, bundle_raw),
            "trust.quill.lorehex.co": (list_raw, bundle_raw),
        }
        # Stated worst-case wait with per-child clipping and one ending pass:
        # 180 (phase 1) + 30 + STOP_OVERHEAD_SECONDS (dispatch) + 2700 (phase 2) = 2914s.
        stated_worst = (
            cl.CONFIRM_PHASE1_SECONDS
            + cl.CONFIRM_DISPATCH_MAX_SECONDS
            + cl.STOP_OVERHEAD_SECONDS
            + cl.CONFIRM_PHASE2_SECONDS
        )
        self.assertEqual(stated_worst, 2914.0)

        now_m = [0.0]
        dispatches: list[float] = []

        def runner_slowest(limit: float, cmd: list[str]) -> int:
            if cmd[0] == "curl":
                # Fast downloads so we reach cosign near the end of each phase.
                return self._write_curl_target(cmd, served)
            if cmd[0] == "openssl":
                return 0
            if cmd[0] == "cosign":
                # Every cosign hits its limit and takes the code's ending allowance.
                now_m[0] += limit + cl.STOP_OVERHEAD_SECONDS
                return 124
            if cmd[0] == "gh":
                dispatches.append(now_m[0])
                now_m[0] += cl.CONFIRM_DISPATCH_MAX_SECONDS + cl.STOP_OVERHEAD_SECONDS
                return 0
            raise AssertionError(cmd)

        with self.assertRaises(ValueError):
            cl.confirm_publication(
                expected,
                mono_clock=lambda: now_m[0],
                wall_clock=lambda: NOW,
                sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
                run_cmd=runner_slowest,
            )
        self.assertEqual(dispatches, [cl.CONFIRM_PHASE1_SECONDS])
        self.assertAlmostEqual(now_m[0], stated_worst, places=6)
        self.assertLess(now_m[0], 51 * 60)  # strictly inside the 51-minute job limit

        # Dispatch timeout/failure finishes by 180 + 30 + STOP_OVERHEAD_SECONDS = 214s.
        now_m = [0.0]
        dispatches = []

        def runner_dispatch_timeout(limit: float, cmd: list[str]) -> int:
            if cmd[0] == "curl":
                return self._write_curl_target(cmd, served)
            if cmd[0] == "openssl":
                return 0
            if cmd[0] == "cosign":
                now_m[0] += limit + cl.STOP_OVERHEAD_SECONDS
                return 124
            if cmd[0] == "gh":
                dispatches.append(now_m[0])
                now_m[0] += limit + cl.STOP_OVERHEAD_SECONDS
                return 124
            raise AssertionError(cmd)

        with self.assertRaises(ValueError):
            cl.confirm_publication(
                expected,
                mono_clock=lambda: now_m[0],
                wall_clock=lambda: NOW,
                sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
                run_cmd=runner_dispatch_timeout,
            )
        self.assertEqual(dispatches, [cl.CONFIRM_PHASE1_SECONDS])
        self.assertAlmostEqual(
            now_m[0],
            cl.CONFIRM_PHASE1_SECONDS + cl.CONFIRM_DISPATCH_MAX_SECONDS + cl.STOP_OVERHEAD_SECONDS,
            places=6,
        )

    def test_child_started_with_five_seconds_left_uses_real_run_bounded_and_finishes_by_phase_end(self) -> None:
        # F2: drive real _run_bounded ending through a stand-in group when 5s remain
        # in phase 1 (so _child_limit grants 1s after reserving STOP_OVERHEAD_SECONDS).
        list_raw, bundle_raw, expected = self._pair_bytes()
        served = {
            "trust.trustedrouter.com": (list_raw, bundle_raw),
            "trust.quill.lorehex.co": (list_raw, bundle_raw),
        }

        for settle_exit_at in (None, 1.0):
            with self.subTest(group_exits_after_settle=settle_exit_at):
                now_m = [0.0]
                sig_calls: list[int] = []
                child_return_time: list[float] = []
                dispatches: list[float] = []
                settle_start: list[float | None] = [None]

                class HangingStubProc:
                    pid = 555111

                    def poll(self) -> int:
                        return 0

                    def wait(self, timeout: float | None = None) -> int:
                        assert timeout is not None
                        now_m[0] += timeout
                        raise subprocess.TimeoutExpired("cosign", timeout)

                def fake_group_alive(_pgid: int) -> bool:
                    if settle_exit_at is None:
                        return True
                    if settle_start[0] is None:
                        return True
                    return (now_m[0] - settle_start[0]) < settle_exit_at

                def fake_signal_group(_pid: int, sig: int) -> None:
                    sig_calls.append(int(sig))
                    if int(sig) == 9 and settle_start[0] is None:
                        settle_start[0] = now_m[0]

                def runner(limit: float, cmd: list[str]) -> int:
                    if cmd[0] == "curl":
                        if now_m[0] < 175.0 and "-p1-" in cmd[-1]:
                            now_m[0] = 175.0  # exactly 5.0 seconds left in phase 1
                        return self._write_curl_target(cmd, served)
                    if cmd[0] == "openssl":
                        return 0
                    if cmd[0] == "cosign":
                        if not dispatches:
                            self.assertAlmostEqual(limit, 1.0, places=6)
                            with (
                                mock.patch.object(cl.subprocess, "Popen", return_value=HangingStubProc()),
                                mock.patch.object(cl, "_group_alive", side_effect=fake_group_alive),
                                mock.patch.object(cl.os, "killpg", side_effect=fake_signal_group),
                                mock.patch.object(cl.time, "monotonic", side_effect=lambda: now_m[0]),
                                mock.patch.object(cl.time, "sleep", side_effect=lambda d: now_m.__setitem__(0, now_m[0] + d)),
                            ):
                                rc = cl._run_bounded(limit, cmd, suppress_output=True)
                            child_return_time.append(now_m[0])
                            return rc
                        return 0
                    if cmd[0] == "gh":
                        dispatches.append(now_m[0])
                        return 0
                    raise AssertionError(cmd)

                phase, look = cl.confirm_publication(
                    expected,
                    mono_clock=lambda: now_m[0],
                    wall_clock=lambda: NOW,
                    sleep_fn=lambda d: now_m.__setitem__(0, now_m[0] + d),
                    run_cmd=runner,
                )
                self.assertEqual((phase, look), (2, 1))
                self.assertEqual(sig_calls, [int(signal.SIGTERM), 9])
                self.assertEqual(len(child_return_time), 1)
                if settle_exit_at is None:
                    self.assertLessEqual(child_return_time[0], cl.CONFIRM_PHASE1_SECONDS)
                else:
                    self.assertLess(child_return_time[0], cl.CONFIRM_PHASE1_SECONDS)
                self.assertEqual(dispatches, [cl.CONFIRM_PHASE1_SECONDS])


if __name__ == "__main__":
    unittest.main()
