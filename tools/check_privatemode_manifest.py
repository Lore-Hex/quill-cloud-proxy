#!/usr/bin/env python3
"""Check the live Privatemode manifest against the compiled pin or a verified
immutable GitHub release that satisfies our compiled limits.

Fails (exit 1) only when:
- the check cannot run (fetch/tooling error), OR
- the live manifest is neither the compiled manifest nor a verified immutable
  release of edgelesssys/privatemode-public (verified via `gh release
  verify-asset`) with tag >= the compiled version, OR
- the live manifest breaks any compiled limit.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.request

URL = "https://cdn.confidential.cloud/privatemode/v2/manifest.json"
REPO = "edgelesssys/privatemode-public"
ATTESTATIONS_URL_PREFIX = f"https://api.github.com/repos/{REPO}/attestations/sha256:"
ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / "enclave-go/internal/privatemode/manifest.json"
CLIENT_GO = ROOT / "enclave-go/internal/privatemode/client.go"

MAX_BYTES = 64 * 1024
MAX_ATTESTATIONS_BYTES = 1024 * 1024
USER_AGENT = "trustedrouter-privatemode-manifest-check"

STRICT_VERSION_RE = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
NAMESPACE_RE = re.compile(r"^continuum-[0-9a-f]{6}$")
COMPILED_VERSION_RE = re.compile(r'CompiledManifestVersion\s*=\s*"(v[0-9]+\.[0-9]+\.[0-9]+)"')

TOP_REQUIRED_KEYS = {"Policies", "ReferenceValues", "SeedshareOwnerPubKeys"}
TOP_ALLOWED_KEYS = TOP_REQUIRED_KEYS | {"WorkloadOwnerKeyDigests"}
POLICY_REQUIRED_KEYS = {"SANs", "WorkloadSecretID"}
POLICY_ALLOWED_KEYS = POLICY_REQUIRED_KEYS | {"Role"}
RV_KEYS = {"snp", "tdx"}
SNP_KEYS = {
    "Platform",
    "ProductName",
    "TrustedMeasurement",
    "APEIP",
    "MinimumTCB",
    "GuestPolicy",
    "PlatformInfo",
    "MinimumMitigationVector",
    "AllowedChipIDs",
}
SNP_TCB_KEYS = {"BootloaderVersion", "TEEVersion", "SNPVersion", "MicrocodeVersion"}
SNP_GUEST_POLICY_BOOL_KEYS = {
    "SMT",
    "MigrateMA",
    "Debug",
    "SingleSocket",
    "CXLAllowed",
    "MemAES256XTS",
    "RAPLDis",
    "CipherTextHidingDRAM",
    "PageSwapDisable",
}
SNP_GUEST_POLICY_INT_KEYS = {"ABIMinor", "ABIMajor"}
SNP_GUEST_POLICY_KEYS = SNP_GUEST_POLICY_BOOL_KEYS | SNP_GUEST_POLICY_INT_KEYS
SNP_PLATFORM_INFO_KEYS = {"SMTEnabled", "ECCEnabled", "AliasCheckComplete"}
TDX_KEYS = {
    "Platform",
    "MinTCBEvaluationDataNumber",
    "MrTd",
    "MrSeam",
    "Rtmrs",
    "Xfam",
    "AllowedPIIDs",
    "MemoryIntegrity",
    "SMTDisabled",
    "StaticPlatform",
}
TDX_BOOL_KEYS = {"MemoryIntegrity", "SMTDisabled", "StaticPlatform"}

RSA_OID_DER = bytes.fromhex("06092a864886f70d010101")


class ManifestLimitError(ValueError):
    """Fixed-reason refusal when a manifest violates compiled limits."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def compiled_version(client_go: Path = CLIENT_GO) -> str:
    text = client_go.read_text(encoding="utf-8")
    match = COMPILED_VERSION_RE.search(text)
    if not match:
        raise ValueError("compiled manifest version constant not found")
    return match.group(1)


def parse_strict_version(tag: str) -> tuple[int, int, int]:
    if type(tag) is not str:
        raise ManifestLimitError("invalid_tag")
    match = STRICT_VERSION_RE.fullmatch(tag)
    if not match:
        raise ManifestLimitError("invalid_tag")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ManifestLimitError("duplicate_json_key")
        out[key] = value
    return out


def _is_uint(value: object) -> bool:
    return type(value) is int and value >= 0


def _is_hex(value: object, exact_len: int, lower_only: bool = False) -> bool:
    if type(value) is not str or len(value) != exact_len:
        return False
    alphabet = "0123456789abcdef" if lower_only else "0123456789abcdefABCDEF"
    return all(ch in alphabet for ch in value)


def _is_nonzero_hex(value: object, exact_len: int) -> bool:
    return _is_hex(value, exact_len) and any(ch != "0" for ch in value)  # type: ignore[union-attr]


def _is_allzero_hex(value: object, exact_len: int) -> bool:
    return type(value) is str and len(value) == exact_len and all(ch == "0" for ch in value)


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        num_bytes = first & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        if length < 0x80 or data[offset] == 0:
            raise ValueError("non-canonical DER length")
        offset += num_bytes
    end = offset + length
    if end > len(data):
        raise ValueError("DER value exceeds input")
    return tag, data[offset:end], end


def _parse_der_positive_int(data: bytes) -> int:
    if not data or (data[0] & 0x80) != 0:
        raise ValueError("negative or empty DER integer")
    if len(data) > 1 and data[0] == 0 and (data[1] & 0x80) == 0:
        raise ValueError("non-canonical DER integer")
    val = int.from_bytes(data, "big")
    if val <= 0:
        raise ValueError("non-positive DER integer")
    return val


def _parse_pkcs1_rsa_bits(der: bytes) -> int:
    tag, seq, end = _read_der_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("not a DER SEQUENCE")
    tag_n, val_n, pos = _read_der_tlv(seq, 0)
    tag_e, val_e, pos2 = _read_der_tlv(seq, pos)
    if tag_n != 0x02 or tag_e != 0x02 or pos2 != len(seq):
        raise ValueError("not a PKCS#1 RSAPublicKey")
    n = _parse_der_positive_int(val_n)
    e = _parse_der_positive_int(val_e)
    if e < 3 or (e & 1) == 0:
        raise ValueError("invalid RSA public exponent")
    return n.bit_length()


def _parse_spki_rsa_bits(der: bytes) -> int:
    tag, seq, end = _read_der_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("not a DER SEQUENCE")
    alg_tag, alg_val, pos = _read_der_tlv(seq, 0)
    bs_tag, bs_val, pos2 = _read_der_tlv(seq, pos)
    if alg_tag != 0x30 or bs_tag != 0x03 or pos2 != len(seq):
        raise ValueError("not SPKI")
    oid_tag, oid_val, apos = _read_der_tlv(alg_val, 0)
    if oid_tag != 0x06 or bytes([0x06, len(oid_val)]) + oid_val != RSA_OID_DER:
        raise ValueError("not RSA OID")
    if apos < len(alg_val):
        null_tag, null_val, apos2 = _read_der_tlv(alg_val, apos)
        if null_tag != 0x05 or len(null_val) != 0 or apos2 != len(alg_val):
            raise ValueError("unexpected RSA algorithm parameters")
    if not bs_val or bs_val[0] != 0:
        raise ValueError("invalid BIT STRING padding")
    return _parse_pkcs1_rsa_bits(bs_val[1:])


def validate_rsa_pubkey_hex(encoded: object) -> None:
    if type(encoded) is not str or not encoded or len(encoded) % 2 != 0:
        raise ManifestLimitError("seedshare_owner_pubkey_invalid")
    try:
        der = bytes.fromhex(encoded)
    except ValueError as exc:
        raise ManifestLimitError("seedshare_owner_pubkey_invalid") from exc
    bits: int | None = None
    for parser in (_parse_pkcs1_rsa_bits, _parse_spki_rsa_bits):
        try:
            bits = parser(der)
            break
        except ValueError:
            continue
    if bits is None:
        raise ManifestLimitError("seedshare_owner_pubkey_invalid")
    if bits < 4096:
        raise ManifestLimitError("seedshare_owner_pubkey_too_small")


def parse_manifest_strict(raw: bytes) -> dict:
    if not raw or len(raw) > MAX_BYTES:
        raise ManifestLimitError("manifest_size")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except ManifestLimitError:
        raise
    except Exception as exc:
        raise ManifestLimitError("invalid_json") from exc
    if type(doc) is not dict:
        raise ManifestLimitError("invalid_json")
    keys = set(doc.keys())
    if not keys.issubset(TOP_ALLOWED_KEYS):
        raise ManifestLimitError("unknown_json_key")
    if not TOP_REQUIRED_KEYS.issubset(keys):
        raise ManifestLimitError("invalid_json")

    wkd = doc.get("WorkloadOwnerKeyDigests")
    if wkd is not None:
        if type(wkd) is not list or any(type(x) is not str for x in wkd):
            raise ManifestLimitError("invalid_json")

    seed_keys = doc["SeedshareOwnerPubKeys"]
    if type(seed_keys) is not list or any(type(x) is not str for x in seed_keys):
        raise ManifestLimitError("invalid_json")

    policies = doc["Policies"]
    if type(policies) is not dict:
        raise ManifestLimitError("invalid_json")
    for pol in policies.values():
        if type(pol) is not dict:
            raise ManifestLimitError("invalid_json")
        pkeys = set(pol.keys())
        if not pkeys.issubset(POLICY_ALLOWED_KEYS):
            raise ManifestLimitError("unknown_json_key")
        if not POLICY_REQUIRED_KEYS.issubset(pkeys):
            raise ManifestLimitError("invalid_json")
        if type(pol["SANs"]) is not list or any(type(s) is not str for s in pol["SANs"]):
            raise ManifestLimitError("invalid_json")
        if type(pol["WorkloadSecretID"]) is not str:
            raise ManifestLimitError("invalid_json")
        if "Role" in pol and type(pol["Role"]) is not str:
            raise ManifestLimitError("invalid_json")

    rv = doc["ReferenceValues"]
    if type(rv) is not dict:
        raise ManifestLimitError("invalid_json")
    rv_keys = set(rv.keys())
    if not rv_keys.issubset(RV_KEYS):
        raise ManifestLimitError("unknown_json_key")
    if rv_keys != RV_KEYS:
        raise ManifestLimitError("invalid_json")

    snps = rv["snp"]
    if type(snps) is not list:
        raise ManifestLimitError("invalid_json")
    for s in snps:
        if type(s) is not dict:
            raise ManifestLimitError("invalid_json")
        skeys = set(s.keys())
        if not skeys.issubset(SNP_KEYS):
            raise ManifestLimitError("unknown_json_key")
        if skeys != SNP_KEYS:
            raise ManifestLimitError("invalid_json")
        for sf in ("Platform", "ProductName", "TrustedMeasurement", "APEIP"):
            if type(s[sf]) is not str:
                raise ManifestLimitError("invalid_json")
        if not _is_uint(s["MinimumMitigationVector"]):
            raise ManifestLimitError("invalid_json")
        if type(s["AllowedChipIDs"]) is not list or any(type(x) is not str for x in s["AllowedChipIDs"]):
            raise ManifestLimitError("invalid_json")
        tcb = s["MinimumTCB"]
        if type(tcb) is not dict:
            raise ManifestLimitError("invalid_json")
        if not set(tcb.keys()).issubset(SNP_TCB_KEYS):
            raise ManifestLimitError("unknown_json_key")
        if set(tcb.keys()) != SNP_TCB_KEYS or any(not _is_uint(tcb[k]) for k in SNP_TCB_KEYS):
            raise ManifestLimitError("invalid_json")
        gp = s["GuestPolicy"]
        if type(gp) is not dict:
            raise ManifestLimitError("invalid_json")
        if not set(gp.keys()).issubset(SNP_GUEST_POLICY_KEYS):
            raise ManifestLimitError("unknown_json_key")
        if set(gp.keys()) != SNP_GUEST_POLICY_KEYS:
            raise ManifestLimitError("invalid_json")
        if any(not _is_uint(gp[k]) for k in SNP_GUEST_POLICY_INT_KEYS):
            raise ManifestLimitError("invalid_json")
        if any(type(gp[k]) is not bool for k in SNP_GUEST_POLICY_BOOL_KEYS):
            raise ManifestLimitError("invalid_json")
        pi = s["PlatformInfo"]
        if type(pi) is not dict:
            raise ManifestLimitError("invalid_json")
        if not set(pi.keys()).issubset(SNP_PLATFORM_INFO_KEYS):
            raise ManifestLimitError("unknown_json_key")
        if set(pi.keys()) != SNP_PLATFORM_INFO_KEYS or any(type(pi[k]) is not bool for k in SNP_PLATFORM_INFO_KEYS):
            raise ManifestLimitError("invalid_json")

    tdxs = rv["tdx"]
    if type(tdxs) is not list:
        raise ManifestLimitError("invalid_json")
    for t in tdxs:
        if type(t) is not dict:
            raise ManifestLimitError("invalid_json")
        tkeys = set(t.keys())
        if not tkeys.issubset(TDX_KEYS):
            raise ManifestLimitError("unknown_json_key")
        if tkeys != TDX_KEYS:
            raise ManifestLimitError("invalid_json")
        for tf in ("Platform", "MrTd", "MrSeam", "Xfam"):
            if type(t[tf]) is not str:
                raise ManifestLimitError("invalid_json")
        if not _is_uint(t["MinTCBEvaluationDataNumber"]):
            raise ManifestLimitError("invalid_json")
        if any(type(t[k]) is not bool for k in TDX_BOOL_KEYS):
            raise ManifestLimitError("invalid_json")
        if type(t["Rtmrs"]) is not list or any(type(x) is not str for x in t["Rtmrs"]):
            raise ManifestLimitError("invalid_json")
        if type(t["AllowedPIIDs"]) is not list or any(type(x) is not str for x in t["AllowedPIIDs"]):
            raise ManifestLimitError("invalid_json")

    return doc


def validate_manifest_limits(pinned: bytes, min_version: str, candidate: bytes, tag: str | None = None) -> None:
    min_ver = parse_strict_version(min_version)
    if tag is not None:
        cand_ver = parse_strict_version(tag)
        if cand_ver < min_ver:
            raise ManifestLimitError("tag_below_compiled_version")

    ref_doc = parse_manifest_strict(pinned)
    doc = parse_manifest_strict(candidate)

    ref_snps = ref_doc["ReferenceValues"]["snp"]
    ref_tdxs = ref_doc["ReferenceValues"]["tdx"]
    if not ref_snps or not ref_tdxs:
        raise ManifestLimitError("embedded_reference_invalid")
    ref_snp = ref_snps[0]
    ref_tdx = ref_tdxs[0]

    wkd = doc.get("WorkloadOwnerKeyDigests")
    if wkd:
        raise ManifestLimitError("workload_owner_key_digests_nonempty")

    seed_keys = doc["SeedshareOwnerPubKeys"]
    if len(seed_keys) != 1:
        raise ManifestLimitError("seedshare_owner_pubkeys_count")
    validate_rsa_pubkey_hex(seed_keys[0])

    snps = doc["ReferenceValues"]["snp"]
    if not (1 <= len(snps) <= 4):
        raise ManifestLimitError("snp_count")
    for s in snps:
        if s["Platform"] != ref_snp["Platform"]:
            raise ManifestLimitError("snp_platform_mismatch")
        if s["ProductName"] != ref_snp["ProductName"]:
            raise ManifestLimitError("snp_product_name_mismatch")
        if s["GuestPolicy"] != ref_snp["GuestPolicy"]:
            raise ManifestLimitError("snp_guest_policy_mismatch")
        if s["PlatformInfo"] != ref_snp["PlatformInfo"]:
            raise ManifestLimitError("snp_platform_info_mismatch")
        if s["APEIP"] != ref_snp["APEIP"]:
            raise ManifestLimitError("snp_apeip_mismatch")
        for field in SNP_TCB_KEYS:
            if s["MinimumTCB"][field] < ref_snp["MinimumTCB"][field]:
                raise ManifestLimitError("snp_minimum_tcb_regression")
        if (s["MinimumMitigationVector"] & ref_snp["MinimumMitigationVector"]) != ref_snp["MinimumMitigationVector"]:
            raise ManifestLimitError("snp_mitigation_vector_regression")
        chips = s["AllowedChipIDs"]
        if not (1 <= len(chips) <= 64):
            raise ManifestLimitError("snp_allowed_chip_ids_count")
        for cid in chips:
            if not _is_nonzero_hex(cid, 128):
                raise ManifestLimitError("snp_allowed_chip_id_invalid")
        if not _is_nonzero_hex(s["TrustedMeasurement"], 96):
            raise ManifestLimitError("snp_trusted_measurement_invalid")

    tdxs = doc["ReferenceValues"]["tdx"]
    if not (1 <= len(tdxs) <= 4):
        raise ManifestLimitError("tdx_count")
    for t in tdxs:
        if t["Platform"] != ref_tdx["Platform"]:
            raise ManifestLimitError("tdx_platform_mismatch")
        if t["Xfam"] != ref_tdx["Xfam"]:
            raise ManifestLimitError("tdx_xfam_mismatch")
        for bfield in TDX_BOOL_KEYS:
            if t[bfield] != ref_tdx[bfield]:
                raise ManifestLimitError("tdx_booleans_mismatch")
        if t["MinTCBEvaluationDataNumber"] < ref_tdx["MinTCBEvaluationDataNumber"]:
            raise ManifestLimitError("tdx_minimum_tcb_regression")
        if not _is_nonzero_hex(t["MrTd"], 96):
            raise ManifestLimitError("tdx_mrtd_invalid")
        if not _is_nonzero_hex(t["MrSeam"], 96):
            raise ManifestLimitError("tdx_mrseam_invalid")
        rtmrs = t["Rtmrs"]
        if len(rtmrs) != 4:
            raise ManifestLimitError("tdx_rtmrs_invalid")
        for r in rtmrs[:3]:
            if not _is_nonzero_hex(r, 96):
                raise ManifestLimitError("tdx_rtmrs_invalid")
        if not _is_allzero_hex(rtmrs[3], 96):
            raise ManifestLimitError("tdx_rtmr3_nonzero")
        piids = t["AllowedPIIDs"]
        if not (1 <= len(piids) <= 64):
            raise ManifestLimitError("tdx_allowed_piids_count")
        for piid in piids:
            if not _is_nonzero_hex(piid, 32):
                raise ManifestLimitError("tdx_allowed_piid_invalid")

    policies = doc["Policies"]
    if not (3 <= len(policies) <= 64):
        raise ManifestLimitError("policies_count")
    coordinators = 0
    secret_services = 0
    namespace: str | None = None
    for key, pol in policies.items():
        if not _is_hex(key, 64, lower_only=True):
            raise ManifestLimitError("policy_key_invalid")
        sans = pol["SANs"]
        if not sans or any(s.strip() == "" for s in sans):
            raise ManifestLimitError("policy_sans_empty")
        role = pol.get("Role", "")
        if role == "coordinator":
            coordinators += 1
        elif role != "":
            raise ManifestLimitError("policy_unknown_role")
        parts = pol["WorkloadSecretID"].split("/")
        if len(parts) != 5 or any(p == "" or p.strip() != p for p in parts):
            raise ManifestLimitError("policy_workload_secret_id_invalid")
        ns, workload_name = parts[3], parts[4]
        if not NAMESPACE_RE.fullmatch(ns):
            raise ManifestLimitError("policy_workload_secret_id_invalid")
        if namespace is None:
            namespace = ns
        elif ns != namespace:
            raise ManifestLimitError("policy_multiple_namespaces")
        has_name = workload_name == "secret-service"
        has_san = "secret-service" in sans
        if has_name or has_san:
            if not has_name or not has_san or role != "":
                raise ManifestLimitError("policy_secret_service_count")
            secret_services += 1
    if coordinators != 1:
        raise ManifestLimitError("policy_coordinator_count")
    if secret_services != 1:
        raise ManifestLimitError("policy_secret_service_count")


def compare(pinned: bytes, live: bytes) -> dict:
    if not live or len(live) > MAX_BYTES:
        raise ValueError("invalid manifest size")
    document = json.loads(live)
    if not isinstance(document, dict) or not isinstance(document.get("Policies"), dict):
        raise ValueError("invalid manifest shape")
    return {
        "match": live == pinned,
        "pinned_sha256": hashlib.sha256(pinned).hexdigest(),
        "upstream_sha256": hashlib.sha256(live).hexdigest(),
    }


def _fetch_bytes(url: str, max_bytes: int, headers: dict[str, str]) -> bytes:
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        if getattr(response, "status", 200) != 200:
            raise ValueError("unexpected HTTP status")
        data = response.read(max_bytes + 1)
    if not data or len(data) > max_bytes:
        raise ValueError("response size out of bounds")
    return data


def discover_release_tags(sha256_hex: str) -> list[str]:
    """Query GitHub's attestations API to find candidate release tags for
    sha256_hex. Tags discovered here are untrusted until verified by
    `gh release verify-asset`."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    token = os.environ.get("GH_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw = _fetch_bytes(
        ATTESTATIONS_URL_PREFIX + sha256_hex,
        MAX_ATTESTATIONS_BYTES,
        headers,
    )
    payload = json.loads(raw.decode("utf-8"))
    attestations = payload.get("attestations")
    if not isinstance(attestations, list):
        return []
    tags: list[str] = []
    seen: set[str] = set()
    for entry in attestations:
        if not isinstance(entry, dict):
            continue
        bundle = entry.get("bundle")
        if not isinstance(bundle, dict):
            continue
        env = bundle.get("dsseEnvelope")
        if not isinstance(env, dict):
            continue
        encoded_payload = env.get("payload")
        if not isinstance(encoded_payload, str):
            continue
        try:
            stmt = json.loads(base64.b64decode(encoded_payload).decode("utf-8"))
        except Exception:
            continue
        if not isinstance(stmt, dict):
            continue
        if stmt.get("predicateType") != "https://in-toto.io/attestation/release/v0.2":
            continue
        pred = stmt.get("predicate")
        if not isinstance(pred, dict) or pred.get("repository") != REPO:
            continue
        tag = pred.get("tag")
        if isinstance(tag, str) and STRICT_VERSION_RE.fullmatch(tag) and tag not in seen:
            seen.add(tag)
            tags.append(tag)
    return tags


def verify_asset_with_gh(live: bytes, tag: str) -> bool:
    """Verify live manifest bytes against an immutable GitHub release tag using
    `gh release verify-asset`."""
    with tempfile.TemporaryDirectory(prefix="privatemode-verify-") as tmpdir:
        asset_path = Path(tmpdir) / "manifest.json"
        asset_path.write_bytes(live)
        proc = subprocess.run(
            ["gh", "release", "verify-asset", tag, str(asset_path), "--repo", REPO],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return proc.returncode == 0


def check_manifest(pinned: bytes, live: bytes, min_version: str) -> tuple[int, dict]:
    result = compare(pinned, live)
    result["compiled_version"] = min_version

    if result["match"]:
        try:
            validate_manifest_limits(pinned, min_version, live, min_version)
        except ManifestLimitError as exc:
            result["status"] = "limits_failed"
            result["reason"] = exc.reason
            return 1, result
        result["status"] = "compiled"
        return 0, result

    # Live manifest differs from compiled pin: check compiled limits first, then
    # require a verified immutable GitHub release with tag >= min_version.
    try:
        validate_manifest_limits(pinned, min_version, live, None)
    except ManifestLimitError as exc:
        result["status"] = "limits_failed"
        result["reason"] = exc.reason
        return 1, result

    min_ver = parse_strict_version(min_version)
    tags = discover_release_tags(result["upstream_sha256"])
    eligible_tags = [t for t in tags if parse_strict_version(t) >= min_ver]
    for tag in eligible_tags:
        if verify_asset_with_gh(live, tag):
            result["status"] = "verified_release"
            result["tag"] = tag
            return 0, result

    result["status"] = "unverified_release"
    result["reason"] = "no_verified_release" if not tags or eligible_tags else "tag_below_compiled_version"
    return 1, result


def main() -> int:
    try:
        pinned = PIN.read_bytes()
        min_ver = compiled_version()
        live = _fetch_bytes(URL, MAX_BYTES, {"Cache-Control": "no-cache", "User-Agent": USER_AGENT})
        code, result = check_manifest(pinned, live, min_ver)
    except Exception:
        print("::error::Privatemode manifest check unavailable; pins unchanged")
        return 1
    print(json.dumps(result, sort_keys=True))
    if code != 0:
        reason = result.get("reason", "unknown")
        print(
            f"::error::Privatemode live manifest is neither the compiled pin nor a "
            f"verified release within compiled limits (reason={reason})."
        )
    return code


if __name__ == "__main__":
    sys.exit(main())
