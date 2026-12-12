# /// script
# requires-python = ">=3.12"
# dependencies = ["sigstore==4.5.1"]
# ///
"""Offline authentication of a restricted collector index commitment.

Use the locked distribution in isolation. A reviewer supplies the complete
workflow expectation and pins the shipped root independently of the archive.
Keep the index, its random salt, the bundle and the exact root in restricted
storage. Only the fixed commitment goes to blob signing. A signature alone
says nothing about clock accuracy, complete delivery or the run decision.
"""
from __future__ import annotations

from base64 import b64encode
from dataclasses import dataclass
from hashlib import sha256
from importlib.resources import files
import json
import re

from sigstore.models import Bundle, TrustedRoot
from sigstore.verify import Verifier, policy as p
from sigstore_models.trustroot import v1 as trustroot

_REPO = "https://github.com/Lore-Hex/quill-cloud-proxy"
_MAIN = "refs/heads/main"
_WORKFLOW = _REPO + "/.github/workflows/collect-shadow-facts-gcp.yml@" + _MAIN
_ISSUER = "https://token.actions.githubusercontent.com"
_DOMAIN = b"TrustedRouter shadow index v1\x00"
_MAX_BUNDLE = 128 * 1024


@dataclass(frozen=True, repr=False)
class Expected:
    source: str
    run: int
    attempt: int
    event: str
    repository_id: int
    owner_id: int
    root_hash: bytes


class Refused(ValueError):
    def __init__(self):
        super().__init__("archive_signature")


def _require(condition):
    if not condition:
        raise Refused()


def validate(expected: Expected) -> None:
    _require(type(expected) is Expected)
    _require(type(expected.source) is str and re.fullmatch("[0-9a-f]{40}", expected.source))
    _require(type(expected.event) is str and expected.event in ("schedule", "workflow_dispatch"))
    for n in expected.run, expected.attempt, expected.repository_id, expected.owner_id:
        _require(type(n) is int and 0 < n < 1 << 64)
    _require(type(expected.root_hash) is bytes and len(expected.root_hash) == 32)


def _policy(e):
    # Pin both caller and signer. A different workflow in the same project
    # and a different execution of the same source must both be refused.
    return p.AllOf([
        p.Identity(identity=_WORKFLOW, issuer=_ISSUER),
        p.OIDCIssuerV2(_ISSUER),
        p.OIDCBuildSignerURI(_WORKFLOW),
        p.OIDCBuildSignerDigest(e.source),
        p.OIDCBuildConfigURI(_WORKFLOW),
        p.OIDCBuildConfigDigest(e.source),
        p.OIDCSourceRepositoryURI(_REPO),
        p.OIDCSourceRepositoryIdentifier(str(e.repository_id)),
        p.OIDCSourceRepositoryOwnerIdentifier(str(e.owner_id)),
        p.OIDCSourceRepositoryRef(_MAIN),
        p.OIDCSourceRepositoryDigest(e.source),
        p.OIDCBuildTrigger(e.event),
        p.OIDCRunInvocationURI(f"{_REPO}/actions/runs/{e.run}/attempts/{e.attempt}"),
    ])


def _object(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs))
    return obj


def _invalid(_):
    raise Refused()


def _inspect(raw, commitment):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_invalid)
    _require(type(obj) is dict and set(obj) == {"mediaType", "verificationMaterial", "messageSignature"})
    _require(obj["mediaType"] == "application/vnd.dev.sigstore.bundle.v0.3+json")
    material = obj["verificationMaterial"]
    _require(type(material) is dict and
             {"certificate", "tlogEntries"} <= set(material) <=
             {"certificate", "tlogEntries", "timestampVerificationData"})
    entries = material["tlogEntries"]
    _require(type(entries) is list and len(entries) == 1 and entries[0]["inclusionProof"])
    message = obj["messageSignature"]
    _require(type(message) is dict and set(message) == {"messageDigest", "signature"})
    _require(message["messageDigest"] == {
        "algorithm": "SHA2_256", "digest": b64encode(sha256(commitment).digest()).decode("ascii")})


def _root() -> bytes:
    return (files("sigstore._store").joinpath("https%3A%2F%2Ftuf-repo-cdn.sigstore.dev")
            .joinpath("trusted_root.json").read_bytes())


def verify(commitment: bytes, bundle: bytes, expected: Expected) -> None:
    """Verify immutable bytes against one independently authorized execution."""
    validate(expected)
    _require(type(commitment) is bytes and commitment.startswith(_DOMAIN)
             and len(commitment) == len(_DOMAIN) + 32)
    _require(type(bundle) is bytes and 0 < len(bundle) <= _MAX_BUNDLE)
    try:
        _inspect(bundle, commitment)
        parsed = Bundle.from_json(bundle)
        _inspect(parsed.to_json().encode(), commitment)
        root = _root()
        _require(sha256(root).digest() == expected.root_hash)
        # Parse the exact bytes checked above. Never resolve a root from
        # the evidence itself or from the local update cache.
        verifier = Verifier(trusted_root=TrustedRoot(trustroot.TrustedRoot.from_json(root)))
        verifier.verify_artifact(input_=commitment, bundle=parsed, policy=_policy(expected))
        return
    except Exception:
        pass
    # Drop the original exception and any embedded provider text.
    raise Refused()
