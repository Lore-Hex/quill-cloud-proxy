#!/usr/bin/env python3
"""Check Maple's Sigstore release statement for the live Maple front.

Maple signs each production OpenSecret EIF it approves as an in-toto release
statement (predicate ``https://maple.ai/attestations/enclave-release/v1``)
with its Production AWS KMS key through Cosign. The statement binds the EIF
digest to the environment, source commit and PCR0/PCR1/PCR2. It is recorded in
Sigstore's public Rekor v2 transparency log, timestamped by Sigstore's
timestamp authority and published as a Sigstore bundle at
``https://attestations.maple.ai/<PCR0>.json`` (Maple's
``services/opensecret/docs/release-statements.md``). Maple's SDK clients read
it without enforcing it yet; serving trust stays the signed production history
(docs/providers/maple.md).

``check`` reads it for the front our gateways talk to, without credentials
and without executing vendor code:

1. fetch fresh Nitro attestations from enclave.trymaple.ai with our own nonces
   and verify each COSE signature, certificate chain and validity window to the
   pinned AWS Nitro root;
2. fetch the bundle for every live PCR0 (no redirects, bounded size);
3. require Maple's evidence profile: bundle v0.3 with a public-key hint for
   the pinned key, one DSSE signature, exactly one Rekor v2 hashedrekord 0.0.2
   entry with an inclusion proof and checkpoint and no Rekor v1 fields, and
   exactly one RFC 3161 timestamp;
4. independently verify the DSSE signature with the pinned production key,
   that the log entry binds that signature, key and payload digest, and that
   its Merkle inclusion proof reaches the checkpoint's root;
5. verify the signature, transparency log checkpoint, inclusion proof and
   timestamp with pinned Cosign against the pinned key and Sigstore's trusted
   root, then require Cosign to reject copies with a tampered payload, no
   timestamp, a corrupted timestamp signature, a broken inclusion proof or a
   broken checkpoint signature, and to accept the re-serialized original
   (controls). Cosign runs with a minimal environment, so no COSIGN_* setting
   can change what it checks;
6. require the statement to name production, Maple's repository and exactly
   the live PCR0, PCR1 and PCR2.

``report`` keeps the tracking issue in step with the outcome: it opens it (or
comments when the reason changes) on failure and closes it on a pass. A
failure that is evidence of tampering (an ``Alarm``) opens a separate security
issue that never closes itself.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
BACKEND = "https://enclave.trymaple.ai"
BUNDLE_HOST = "https://attestations.maple.ai"
ENVIRONMENT = "production"
MAPLE_REPOSITORY = "https://github.com/MaplePrivacyLabs/Maple"
MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://maple.ai/attestations/enclave-release/v1"
REKOR_KIND_VERSION = {"kind": "hashedrekord", "version": "0.0.2"}
KEY_DETAILS = "PKIX_ECDSA_P384_SHA_384"
# Maple's reviewed Production approval key (its
# scripts/ci/opensecret-release/prod-signing-key.pem, which its SDK embeds as
# sdk/rust/assets/release/production/approval-key.pem). A rotation fails this
# check closed until the new key is reviewed and pinned here.
PRODUCTION_KEY = REPO / "tools/maple-release-production.pem"
PRODUCTION_PEM_SHA256 = "f633c83b331482c4862450928958730d532c8e7b21d6431750648a2fd74b7f05"
NITRO_ROOT = REPO / "tools/aws-nitro-root.pem"
NITRO_ROOT_SHA256 = "6eb9688305e4bbca67f44b59c29a0661ae930f09b5945b5d1d9ae01125c8d6c0"
MAX_BUNDLE_BYTES = 256 * 1024  # Maple's SDK limit
# Cosign 3.1.3+ is the first 3.x that verifies these P-384 statements and is
# patched for GHSA-fx35-mq7g-6g98. Checksums from the release's
# cosign_checksums.txt; they match Maple's pinned producer.
COSIGN_RELEASE = "v3.1.4"
COSIGN_SHA256 = {
    "amd64": "424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa",
    "arm64": "ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2",
}
MAX_COSIGN_BYTES = 256 * 1024 * 1024
MAX_ATTESTATION_BYTES = 64 * 1024
SAMPLES = 3
ATTEMPTS = 3
ISSUE_REPOSITORY = "Lore-Hex/quill-cloud-proxy"
ISSUE_TITLE = "Maple release statement check failing"
ALARM_TITLE = "Maple release statement security alarm"
LOG_ENTRY_MEMBERS = {"logIndex", "logId", "kindVersion", "inclusionProof", "canonicalizedBody"}
# Cosign reads COSIGN_* (and Sigstore/TUF) settings from the environment as
# defaults for unset flags; COSIGN_TRUSTED_ROOT would silently replace the TUF
# root. It runs with only these.
COSIGN_ENV_PASSTHROUGH = ("PATH", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
                          "https_proxy", "http_proxy", "no_proxy")
HEX96 = re.compile(r"[0-9a-f]{96}")
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX40 = re.compile(r"[0-9a-f]{40}")


class Refused(ValueError):
    pass


class Alarm(Refused):
    """A failure that is evidence of tampering or a wrong approval, not an
    outage or a rotation: a forged or replayed attestation, a signature or log
    entry that does not verify, a statement for other measurements, or a
    Cosign that accepts broken evidence."""


def require(value: object, reason: str) -> None:
    if not value:
        raise Refused(reason)


def alarm_unless(value: object, reason: str) -> None:
    if not value:
        raise Alarm(reason)


def strict_json(raw: bytes | str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in items:
            require(key not in value, "duplicate JSON key")
            value[key] = item
        return value

    def constant(_: str) -> Any:
        raise Refused("non-finite JSON number")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def b64(value: object, what: str) -> bytes:
    require(isinstance(value, str) and value, f"{what} is not base64 text")
    try:
        return base64.b64decode(str(value), validate=True)
    except ValueError as error:
        raise Refused(f"{what} is not base64") from error


def pinned(path: Path, sha256: str) -> bytes:
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == sha256, f"{path.name} does not match its pinned digest")
    return data


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # noqa: ARG002
        raise Refused("unexpected redirect")


def fetch(url: str, limit: int) -> bytes:
    """GET with no redirects and a size bound; retries transport failures."""
    opener = urllib.request.build_opener(NoRedirect)
    last: Exception | None = None
    for attempt in range(ATTEMPTS):
        try:
            require(url.startswith("https://"), "refusing a non-HTTPS URL")
            request = urllib.request.Request(url, headers={"User-Agent": "quill-cloud-proxy-maple-check"})  # noqa: S310
            with opener.open(request, timeout=20) as response:
                body = response.read(limit + 1)
            require(len(body) <= limit, f"{url} is larger than {limit} bytes")
            return body
        except urllib.error.HTTPError as error:
            error.close()
            if error.code == 404:
                raise Refused(f"{url} returned 404") from error
            last = error
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            last = error
        time.sleep(2 * (attempt + 1))
    raise Refused(f"cannot fetch {url}: {last}")


def install_cosign(destination: Path) -> Path:
    """Download the pinned Cosign release and accept only its exact bytes."""
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    require(arch is not None and sys.platform.startswith("linux"), "no pinned Cosign for this platform")
    url = f"https://github.com/sigstore/cosign/releases/download/{COSIGN_RELEASE}/cosign-linux-{arch}"
    last: object = None
    for attempt in range(ATTEMPTS):
        try:
            # The release asset redirects to GitHub's object store; the pinned
            # digest, not the transport, decides what runs.
            with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310
                require(response.geturl().startswith("https://"), "Cosign download left HTTPS")
                data = response.read(MAX_COSIGN_BYTES + 1)
            require(len(data) <= MAX_COSIGN_BYTES, "Cosign download is too large")
            if hashlib.sha256(data).hexdigest() == COSIGN_SHA256[arch]:
                break
            last = "the download does not match its pin"  # a truncated transfer retries
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as error:
            last = error
        time.sleep(5 * (attempt + 1))
    else:
        raise Refused(f"Cosign download does not match its pin or failed: {last}")
    destination.mkdir(parents=True, exist_ok=True)
    binary = destination / "cosign"
    binary.write_bytes(data)
    binary.chmod(0o755)
    version = subprocess.run([str(binary), "version"], capture_output=True, text=True, timeout=60, check=False)
    require(re.search(rf"GitVersion:\s+{re.escape(COSIGN_RELEASE)}\s*$", version.stdout + version.stderr, re.M),
            "installed Cosign does not report the pinned release")
    return binary


# Nitro attestation ---------------------------------------------------------


def verify_attestation(document: bytes, nonce: str, now: dt.datetime) -> dict[str, str]:
    """Verify a Nitro attestation document and return its PCR0-2 as hex."""
    import cbor2
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    try:
        cose = cbor2.loads(document)
    except (cbor2.CBORDecodeError, ValueError) as error:
        raise Refused("attestation is not CBOR") from error
    if isinstance(cose, cbor2.CBORTag) and cose.tag == 18:
        cose = cose.value
    require(isinstance(cose, list) and len(cose) == 4, "attestation is not COSE_Sign1")
    protected, _unprotected, payload_bytes, signature = cose
    require(isinstance(protected, bytes) and isinstance(payload_bytes, bytes), "malformed COSE_Sign1")
    require(isinstance(signature, bytes) and len(signature) == 96, "attestation signature is not ES384")
    header = cbor2.loads(protected)
    require(isinstance(header, dict) and header.get(1) == -35, "attestation is not signed with ES384")
    payload = cbor2.loads(payload_bytes)
    require(isinstance(payload, dict), "attestation payload is not a map")
    require(payload.get("digest") == "SHA384", "attestation digest is not SHA384")
    alarm_unless(payload.get("nonce") == nonce.encode(), "attestation nonce mismatch")

    leaf = x509.load_der_x509_certificate(payload["certificate"])
    bundle = payload.get("cabundle") or []
    require(isinstance(bundle, list) and bundle, "attestation has no CA bundle")
    chain = [x509.load_der_x509_certificate(item) for item in bundle]
    root = x509.load_pem_x509_certificate(pinned(NITRO_ROOT, NITRO_ROOT_SHA256))
    # cabundle runs root first; it must start with the pinned root itself.
    alarm_unless(chain[0].fingerprint(hashes.SHA256()) == root.fingerprint(hashes.SHA256()),
                 "attestation CA bundle does not start at the AWS Nitro root")
    issuers = chain
    children = chain[1:] + [leaf]
    for parent, child in zip(issuers, children, strict=True):
        key = parent.public_key()
        require(isinstance(key, ec.EllipticCurvePublicKey), "Nitro chain key is not EC")
        alarm_unless(child.issuer == parent.subject, "Nitro certificate chain is out of order")
        try:
            constraints = parent.extensions.get_extension_for_class(x509.BasicConstraints).value
            usage = parent.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound as error:
            raise Alarm("Nitro issuer certificate lacks CA constraints") from error
        alarm_unless(constraints.ca and usage.key_cert_sign, "Nitro issuer certificate is not a CA")
        try:
            key.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        except InvalidSignature as error:
            raise Alarm("Nitro certificate chain does not verify") from error
    for cert in [root, *chain[1:], leaf]:
        require(cert.not_valid_before_utc <= now <= cert.not_valid_after_utc,
                "Nitro certificate outside its validity window")
    leaf_key = leaf.public_key()
    require(isinstance(leaf_key, ec.EllipticCurvePublicKey), "Nitro leaf key is not EC")
    structure = cbor2.dumps(["Signature1", protected, b"", payload_bytes])
    r = int.from_bytes(signature[:48], "big")
    s = int.from_bytes(signature[48:], "big")
    try:
        leaf_key.verify(encode_dss_signature(r, s), structure, ec.ECDSA(hashes.SHA384()))
    except InvalidSignature as error:
        raise Alarm("attestation signature does not verify") from error

    pcrs = payload.get("pcrs")
    require(isinstance(pcrs, dict), "attestation has no PCRs")
    out = {}
    for index in (0, 1, 2):
        value = pcrs.get(index)
        require(isinstance(value, bytes) and len(value) == 48 and any(value), f"PCR{index} is missing or zero")
        out[f"PCR{index}"] = value.hex()
    return out


def live_measurements(samples: int = SAMPLES) -> list[dict[str, str]]:
    """Distinct PCR sets the front presents across a few fresh attestations."""
    require(samples >= 1, "at least one attestation sample is required")
    seen: dict[str, dict[str, str]] = {}
    for _ in range(samples):
        nonce = str(uuid.uuid4())
        try:
            body = fetch(f"{BACKEND}/attestation/{nonce}", MAX_ATTESTATION_BYTES)
        except Refused as error:
            # Keep the reason stable across runs so an outage comments once.
            raise Refused(str(error).replace(nonce, "<nonce>")) from error
        response = strict_json(body)
        require(isinstance(response, dict), "attestation response is not an object")
        document = b64(response.get("attestation_document"), "attestation document")
        pcrs = verify_attestation(document, nonce, dt.datetime.now(dt.UTC))
        seen.setdefault(pcrs["PCR0"], pcrs)
    return list(seen.values())


# Release statement bundle --------------------------------------------------


def pae(payload_type: str, payload: bytes) -> bytes:
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def merkle_root(index: int, size: int, leaf: bytes, proof: list[bytes]) -> bytes:
    """RFC 9162 section 2.1.3.2: the root an inclusion proof implies."""
    require(0 <= index < size, "log index outside the tree")
    fn, sn = index, size - 1
    node = hashlib.sha256(b"\x00" + leaf).digest()
    for sibling in proof:
        require(len(sibling) == 32, "inclusion proof hash is not SHA-256")
        require(sn != 0, "inclusion proof is too long")
        if fn & 1 or fn == sn:
            node = hashlib.sha256(b"\x01" + sibling + node).digest()
            if not fn & 1:
                while fn & 1 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            node = hashlib.sha256(b"\x01" + node + sibling).digest()
        fn >>= 1
        sn >>= 1
    require(sn == 0, "inclusion proof is too short")
    return node


def production_key() -> tuple[Any, bytes]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = serialization.load_pem_public_key(pinned(PRODUCTION_KEY, PRODUCTION_PEM_SHA256))
    require(isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp384r1",
            "pinned production key is not P-384")
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return key, der


def check_bundle(raw: bytes) -> dict[str, Any]:
    """Maple's evidence profile plus an independent signature and inclusion
    check. Returns the statement and log facts; Cosign re-verifies all of it
    (and the checkpoint signature and timestamp) separately."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    bundle = strict_json(raw)
    require(isinstance(bundle, dict), "bundle is not an object")
    require(set(bundle) == {"mediaType", "verificationMaterial", "dsseEnvelope"}, "unexpected bundle members")
    require(bundle["mediaType"] == MEDIA_TYPE, "bundle is not v0.3")
    material = bundle["verificationMaterial"]
    require(isinstance(material, dict)
            and set(material) == {"publicKey", "tlogEntries", "timestampVerificationData"},
            "bundle must carry a public-key hint, log entries and timestamps only")
    key, der = production_key()
    require(material["publicKey"] == {"hint": base64.b64encode(hashlib.sha256(der).digest()).decode()},
            "bundle is not for the pinned production key")
    timestamps = material["timestampVerificationData"]
    require(isinstance(timestamps, dict) and set(timestamps) == {"rfc3161Timestamps"}
            and isinstance(timestamps["rfc3161Timestamps"], list) and len(timestamps["rfc3161Timestamps"]) == 1,
            "bundle must carry exactly one RFC 3161 timestamp")
    entries = material["tlogEntries"]
    require(isinstance(entries, list) and len(entries) == 1, "bundle must carry exactly one log entry")
    entry = entries[0]
    require(isinstance(entry, dict), "log entry is not an object")
    require(entry.get("kindVersion") == REKOR_KIND_VERSION, "log entry is not Rekor v2 hashedrekord 0.0.2")
    # Exactly the Rekor v2 members: no integrated time or inclusion promise in
    # either JSON spelling Cosign accepts.
    require(set(entry) == LOG_ENTRY_MEMBERS, "log entry carries members other than Rekor v2's")

    envelope = bundle["dsseEnvelope"]
    require(isinstance(envelope, dict) and set(envelope) == {"payload", "payloadType", "signatures"},
            "unexpected DSSE members")
    require(envelope["payloadType"] == PAYLOAD_TYPE, "DSSE payload is not in-toto")
    signatures = envelope["signatures"]
    require(isinstance(signatures, list) and len(signatures) == 1 and isinstance(signatures[0], dict),
            "DSSE must carry exactly one signature")
    payload = b64(envelope["payload"], "DSSE payload")
    signature = b64(signatures[0].get("sig"), "DSSE signature")
    signed = pae(PAYLOAD_TYPE, payload)
    try:
        key.verify(signature, signed, ec.ECDSA(hashes.SHA384()))
    except InvalidSignature as error:
        raise Alarm("DSSE signature does not verify with the pinned production key") from error

    body_bytes = b64(entry.get("canonicalizedBody"), "log entry body")
    body = strict_json(body_bytes)
    require(isinstance(body, dict) and body.get("apiVersion") == "0.0.2" and body.get("kind") == "hashedrekord",
            "log entry body is not hashedrekord 0.0.2")
    spec = (body.get("spec") or {}).get("hashedRekordV002") or {}
    data = spec.get("data") or {}
    verifier = (spec.get("signature") or {}).get("verifier") or {}
    alarm_unless(data.get("algorithm") == "SHA2_384"
                 and b64(data.get("digest"), "logged digest") == hashlib.sha384(signed).digest(),
                 "log entry does not bind this DSSE payload")
    alarm_unless(b64((spec.get("signature") or {}).get("content"), "logged signature") == signature,
                 "log entry does not bind this signature")
    alarm_unless(verifier.get("keyDetails") == KEY_DETAILS
                 and b64((verifier.get("publicKey") or {}).get("rawBytes"), "logged key") == der,
                 "log entry does not bind the pinned production key")

    proof = entry.get("inclusionProof")
    require(isinstance(proof, dict), "log entry has no inclusion proof")
    log_index = int(entry.get("logIndex", -1))
    require(int(proof.get("logIndex", -2)) == log_index, "inclusion proof is for another entry")
    tree_size = int(proof.get("treeSize", 0))
    root = b64(proof.get("rootHash"), "inclusion root")
    hashes_ = [b64(item, "inclusion proof hash") for item in proof.get("hashes") or []]
    alarm_unless(merkle_root(log_index, tree_size, body_bytes, hashes_) == root,
                 "inclusion proof does not reach its root")
    checkpoint = ((proof.get("checkpoint") or {}).get("envelope") or "").split("\n")
    alarm_unless(len(checkpoint) >= 5 and checkpoint[1] == str(tree_size)
                 and checkpoint[2] == base64.b64encode(root).decode() and checkpoint[3] == "",
                 "checkpoint does not commit to the proven root")
    origin = checkpoint[0]

    statement = strict_json(payload)
    return {"statement": statement, "log_index": log_index, "log": origin, "tree_size": tree_size}


def check_statement(statement: Any, live: dict[str, str]) -> dict[str, Any]:
    """The statement must approve exactly the live measurements for production."""
    require(isinstance(statement, dict), "statement is not an object")
    require(statement.get("_type") == STATEMENT_TYPE, "statement is not in-toto v1")
    require(statement.get("predicateType") == PREDICATE_TYPE, "unexpected predicate type")
    subjects = statement.get("subject")
    require(isinstance(subjects, list) and len(subjects) == 1 and isinstance(subjects[0], dict),
            "statement must name exactly one subject")
    subject = subjects[0]
    digest = (subject.get("digest") or {}).get("sha256")
    require(subject.get("name") == "image.eif" and isinstance(digest, str) and HEX64.fullmatch(digest)
            and set(subject["digest"]) == {"sha256"}, "statement subject is not one image.eif digest")
    predicate = statement.get("predicate")
    require(isinstance(predicate, dict), "statement has no predicate")
    alarm_unless(predicate.get("environment") == ENVIRONMENT, "statement does not approve production")
    source = predicate.get("source") or {}
    # Signed audit data (Maple's SDK does not authorize on it): a rename or
    # transfer is a review, not a security event.
    require(source.get("repository") == MAPLE_REPOSITORY, "statement source is not Maple's repository")
    require(isinstance(source.get("commit"), str) and HEX40.fullmatch(source["commit"]),
            "statement source commit is malformed")
    measurements = predicate.get("measurements")
    require(isinstance(measurements, dict) and set(measurements) == {"PCR0", "PCR1", "PCR2"},
            "statement must carry exactly PCR0, PCR1 and PCR2")
    for name in ("PCR0", "PCR1", "PCR2"):
        require(isinstance(measurements[name], str) and HEX96.fullmatch(measurements[name]),
                f"statement {name} is malformed")
        alarm_unless(measurements[name] == live[name], f"statement {name} does not match the live front")
    build = predicate.get("build") or {}
    return {
        "pcr0": live["PCR0"],
        "eif_sha256": digest,
        "source_commit": source["commit"],
        "build_run_id": str(build.get("runId", "")),
        "build_run_attempt": build.get("runAttempt"),
    }


def tampered(raw: bytes) -> bytes:
    """A copy whose signed payload differs by one PCR digit."""
    bundle = json.loads(raw)
    payload = base64.b64decode(bundle["dsseEnvelope"]["payload"])
    statement = json.loads(payload)
    pcr = statement["predicate"]["measurements"]["PCR1"]
    statement["predicate"]["measurements"]["PCR1"] = ("0" if pcr[0] != "0" else "1") + pcr[1:]
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    return json.dumps(bundle).encode()


def _flip(text: str, position: int) -> str:
    """Change one base64 character (to another valid one) at position."""
    char = text[position]
    return text[:position] + ("B" if char != "B" else "C") + text[position + 1:]


def timestamp_signature_span(token: bytes) -> tuple[int, int]:
    """Where the TSA's ECDSA signature sits in an RFC 3161 token: the signer
    info's final OCTET STRING, a DER ECDSA-Sig-Value running to the token's
    end (no unsigned attributes follow it). Returns (start, end) of the
    signature value. Refuses (as an outage, not an alarm) a token shaped
    otherwise, since the control could not be sure it broke the signature."""
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    for length in range(8, 128):  # short-form DER lengths only
        start = len(token) - length - 2
        if start >= 0 and token[start] == 0x04 and token[start + 1] == length:
            value = token[start + 2:]
            if value[0] == 0x30 and value[1] == length - 2:
                try:
                    decode_dss_signature(value)
                except ValueError:
                    continue
                return start + 2, len(token)
    raise Refused("cannot locate the timestamp authority's signature; the timestamp control needs review")


def controls(raw: bytes) -> dict[str, bytes]:
    """Copies Cosign must reject, each breaking one property it is trusted to
    check: the signed payload, the presence and the signature of the
    timestamp, the inclusion proof and the log's checkpoint signature. A
    Cosign that accepts any of them is not verifying that property, so the
    check fails rather than pass vacuously."""
    out = {"payload": tampered(raw)}
    bundle = json.loads(raw)
    bundle["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"] = []
    out["timestamp"] = json.dumps(bundle).encode()
    bundle = json.loads(raw)
    token = bundle["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"][0]
    data = bytearray(base64.b64decode(token["signedTimestamp"]))
    _, end = timestamp_signature_span(bytes(data))
    data[end - 3] ^= 0x01  # inside s, the signature's last INTEGER; still valid DER
    token["signedTimestamp"] = base64.b64encode(bytes(data)).decode()
    out["timestamp signature"] = json.dumps(bundle).encode()
    bundle = json.loads(raw)
    proof = bundle["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
    proof["hashes"][0] = _flip(proof["hashes"][0], 10)
    out["inclusion proof"] = json.dumps(bundle).encode()
    bundle = json.loads(raw)
    checkpoint = bundle["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]
    lines = checkpoint["envelope"].split("\n")
    origin = lines[0]
    signer = next(i for i, line in enumerate(lines) if line.startswith(f"\u2014 {origin} "))
    head, _, signature = lines[signer].rpartition(" ")
    lines[signer] = f"{head} {_flip(signature, len(signature) // 2)}"
    checkpoint["envelope"] = "\n".join(lines)
    out["checkpoint signature"] = json.dumps(bundle).encode()
    return out


def round_trip(raw: bytes) -> bytes:
    """The bundle re-serialized as the controls are, which Cosign must accept:
    proof that the controls fail for what they break, not for the encoding."""
    return json.dumps(json.loads(raw)).encode()


def cosign_env(home: Path) -> dict[str, str]:
    env = {name: os.environ[name] for name in COSIGN_ENV_PASSTHROUGH if name in os.environ}
    env.setdefault("PATH", "/usr/bin:/bin")
    env["HOME"] = str(home)  # a fresh TUF cache under the check's own directory
    return env


def cosign_verify(cosign: str, bundle: Path, digest: str, home: Path) -> subprocess.CompletedProcess[str]:
    # Sigstore's trusted root comes from Cosign's TUF client, anchored in the
    # pinned binary, so a new Rekor v2 shard or timestamp authority does not
    # need a change here. The EIF is not public, so the subject is checked by
    # digest; check_statement ties the statement to the live PCRs instead.
    return subprocess.run(
        [
            cosign, "verify-blob-attestation",
            "--bundle", str(bundle),
            "--key", str(PRODUCTION_KEY),
            "--type", PREDICATE_TYPE,
            "--use-signed-timestamps",
            "--digest", digest,
            "--digestAlg", "sha256",
        ],
        capture_output=True, text=True, timeout=120, check=False, env=cosign_env(home),
    )


def check(cosign: str, samples: int = SAMPLES) -> dict[str, Any]:
    pinned(PRODUCTION_KEY, PRODUCTION_PEM_SHA256)
    fronts = live_measurements(samples)
    results = []
    for live in fronts:
        url = f"{BUNDLE_HOST}/{live['PCR0']}.json"
        raw = fetch(url, MAX_BUNDLE_BYTES)
        facts = check_bundle(raw)
        statement = check_statement(facts["statement"], live)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()

            def accepts(copy: bytes, what: str, digest: str = statement["eif_sha256"], home: Path = home) -> None:
                path = home.parent / "bundle.json"
                path.write_bytes(copy)
                verified = cosign_verify(cosign, path, digest, home)
                require(verified.returncode == 0,
                        f"cosign rejected {what}: " + (verified.stderr or verified.stdout).strip()[-800:])

            accepts(raw, "the bundle")
            for name, copy in controls(raw).items():
                bad = Path(tmp) / "control.json"
                bad.write_bytes(copy)
                rejected = cosign_verify(cosign, bad, statement["eif_sha256"], home)
                alarm_unless(rejected.returncode != 0,
                             f"cosign accepted a bundle with a broken {name}; the check proves nothing")
            # Last, so a Cosign or network failure partway through cannot pass
            # for the rejections above.
            accepts(round_trip(raw), "the re-serialized bundle")
        results.append({**statement, "bundle": url, "log": facts["log"], "log_index": facts["log_index"]})
    require(results, "no live front was checked")
    return {"status": "verified", "checked_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
            "fronts": results}


# Tracking issue ------------------------------------------------------------


def gh(*args: str) -> bytes:
    return subprocess.run(["gh", *args], capture_output=True, check=True, timeout=120).stdout


def open_issue(title: str) -> dict[str, Any] | None:
    rows = strict_json(gh("issue", "list", "--repo", ISSUE_REPOSITORY, "--state", "open",
                          "--search", f"{title} in:title", "--json", "number,title"))
    return next((row for row in rows if row["title"] == title), None)


def last_reason(number: int) -> str:
    issue = strict_json(gh("issue", "view", str(number), "--repo", ISSUE_REPOSITORY, "--json", "body,comments"))
    comments = issue.get("comments") or []
    return str(comments[-1].get("body", "") if comments else issue.get("body", ""))


def fenced(reason: str) -> str:
    fence = "`" * 3
    return f"{fence}text\n" + reason.replace(fence, "'" * 3) + f"\n{fence}"


ISSUE_BODY = (
    "The scheduled check of Maple's Sigstore release statement for the live Maple front failed "
    "(tools/maple_release_statement.py, docs/providers/maple.md). Serving trust is unchanged: "
    "gateways still accept only measurements in Maple's signed production history or our reproduced "
    "pin. This issue closes itself when the check passes again.\n\n"
    "Likely causes, in order: Maple deployed a front before publishing its statement; Maple rotated its "
    "Production approval key (review and re-pin tools/maple-release-production.pem); Sigstore or Maple's "
    "attestation host is unreachable.\n"
)
ALARM_BODY = (
    "The scheduled check of Maple's Sigstore release statement found evidence that does not verify, or "
    "a statement for other measurements than the live Maple front (tools/maple_release_statement.py, "
    "docs/providers/maple.md). This is a security event: investigate before anything else. It does not "
    "close itself; close it by hand once explained. Serving trust is unchanged.\n"
)


def report(result: dict[str, Any], run_url: str) -> str:
    if result.get("status") == "verified":
        # A security alarm stays open for a human; only the outage issue closes.
        issue = open_issue(ISSUE_TITLE)
        if issue is None:
            return "passing; no open issue"
        fronts = ", ".join(f"{row['pcr0'][:16]}… (log index {row['log_index']})" for row in result["fronts"])
        gh("issue", "close", str(issue["number"]), "--repo", ISSUE_REPOSITORY,
           "--comment", f"Passing again: {fronts}. {run_url}")
        return f"closed #{issue['number']}"
    reason = str(result.get("reason") or "unknown failure")[:2000]
    title, body = (ALARM_TITLE, ALARM_BODY) if result.get("alarm") else (ISSUE_TITLE, ISSUE_BODY)
    issue = open_issue(title)
    if issue is not None:
        # Comment when the reason changes, not on every run of a long outage.
        if fenced(reason) in last_reason(issue["number"]):
            return f"#{issue['number']} already records this reason"
        gh("issue", "comment", str(issue["number"]), "--repo", ISSUE_REPOSITORY,
           "--body", f"Now failing with:\n\n{fenced(reason)}\n\n{run_url}")
        return f"commented on #{issue['number']}"
    return gh("issue", "create", "--repo", ISSUE_REPOSITORY, "--title", title,
              "--body", f"{body}\nReason:\n\n{fenced(reason)}\n\nRun: {run_url}\n").decode().strip()


def workflow_escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def run_check(cosign: str, samples: int) -> dict[str, Any]:
    now = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    try:
        return check(cosign, samples)
    except Refused as error:
        return {"status": "failed", "alarm": isinstance(error, Alarm), "reason": str(error), "checked_at": now}
    except Exception as error:  # noqa: BLE001
        # Anything unexpected still fails the run with its reason, rather than
        # without a result file.
        return {"status": "failed", "alarm": False, "reason": f"{type(error).__name__}: {error}",
                "checked_at": now}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("check")
    run.add_argument("--cosign", required=True)
    run.add_argument("--output", required=True, type=Path)
    run.add_argument("--samples", type=int, default=SAMPLES)
    inst = sub.add_parser("install-cosign")
    inst.add_argument("destination", type=Path)
    rep = sub.add_parser("report")
    rep.add_argument("--result", required=True, type=Path)
    rep.add_argument("--run-url", required=True)
    args = parser.parse_args()
    if args.command == "check":
        result = run_check(args.cosign, args.samples)
        args.output.write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2))
        if result["status"] != "verified":
            print(f"::error title=Maple release statement::{workflow_escape(result['reason'])}")
            sys.exit(1)
        return
    if args.command == "install-cosign":
        print(install_cosign(args.destination))
        return
    if args.result.exists():
        result = strict_json(args.result.read_bytes())
    else:
        result = {"status": "failed", "reason": "the check produced no result"}
    print(report(result, args.run_url))


if __name__ == "__main__":
    main()
