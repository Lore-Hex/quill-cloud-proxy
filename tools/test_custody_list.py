#!/usr/bin/env python3
"""Unit tests for tools/write-custody-list.py.

Calls Python functions directly wherever subprocess execution is not needed so
the suite stays fast and exercises every single rule and refusal condition
without network access or Git metadata of the enclosing repository.

Run: python3 tools/test_custody_list.py
"""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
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
            pgid_file = root / "child.pgid"
            t0 = time.monotonic()
            proc = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(TOOL_PATH),
                    "run-bounded",
                    "--timeout",
                    "0.6",
                    "--",
                    sys.executable,
                    "-S",
                    "-c",
                    (
                        "import os, pathlib, signal, subprocess, sys, time\n"
                        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                        f"pathlib.Path({str(pgid_file)!r}).write_text(str(os.getpgrp()))\n"
                        "subprocess.Popen([sys.executable, '-S', '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
                        "time.sleep(60)\n"
                    ),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(proc.returncode, 124)
            self.assertLess(elapsed, 6.0)
            pgid = int(pgid_file.read_text(encoding="utf-8").strip())
            self.assertFalse(cl._group_alive(pgid), f"process group {pgid} survived run-bounded")

            # A grandchild that keeps stdout open after child exits must not hold run-bounded.
            grandchild_pid_file = root / "grandchild.pid"
            t0 = time.monotonic()
            proc2 = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "run-bounded",
                    "--timeout",
                    "5",
                    "--",
                    sys.executable,
                    "-c",
                    (
                        "import pathlib, subprocess, sys\n"
                        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                        f"pathlib.Path({str(grandchild_pid_file)!r}).write_text(str(p.pid))\n"
                        "print('done')\n"
                    ),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            try:
                self.assertEqual(proc2.returncode, 0)
                self.assertEqual(proc2.stdout.strip(), "done")
                self.assertLess(time.monotonic() - t0, 3.0)
            finally:
                if grandchild_pid_file.is_file():
                    try:
                        os.kill(int(grandchild_pid_file.read_text().strip()), 9)
                    except OSError:
                        pass

    def test_gh_api_bytes_enforces_wall_clock_timeout_on_term_ignoring_hang(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            pgid_file = root / "gh.pgid"
            gh = bin_dir / "gh"
            gh.write_text(
                f"#!{sys.executable} -S\n"
                "import os, pathlib, signal, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                f"pathlib.Path({str(pgid_file)!r}).write_text(str(os.getpgrp()))\n"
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
                        cmd_timeout=0.6,
                    )
                self.assertLess(time.monotonic() - t0, 6.0)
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


if __name__ == "__main__":
    unittest.main()
