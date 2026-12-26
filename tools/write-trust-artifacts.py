#!/usr/bin/env python3
from __future__ import annotations

import argparse
from collections.abc import Sequence
import html
import json
from pathlib import Path
import re
from typing import Any

CONTROL_PLANE_REPO = "https://github.com/Lore-Hex/quill-router"
ATTESTED_GATEWAY_REPO = "https://github.com/Lore-Hex/quill-cloud-proxy"
CLOUD_INFRA_REPO = "https://github.com/Lore-Hex/quill-cloud-infra"
QUILL_REPO = "https://github.com/Lore-Hex/quill"
PYTHON_SDK_REPO = "https://github.com/Lore-Hex/trusted-router-py"
JAVASCRIPT_SDK_REPO = "https://github.com/Lore-Hex/trusted-router-js"
LEGAL_PACKET_URL = "https://trustedrouter.com/legal"
PROCUREMENT_JSON_URL = "https://trustedrouter.com/legal/procurement.json"
SOC2_READINESS_URL = "https://trustedrouter.com/legal/soc2-readiness"
HIPAA_READINESS_URL = "https://trustedrouter.com/legal/hipaa-readiness"
SUBPROCESSORS_URL = "https://trustedrouter.com/legal/subprocessors"
CLIENT_TELEMETRY_DISCLOSURE_URL = "https://trustedrouter.com/docs/telemetry"
CANONICAL_TRUST_URL = "https://trustedrouter.com/trust"
API_REFERENCE_URL = "https://trustedrouter.com/api/reference"
# The lockup trustedrouter.com uses (quill-router _brand.html): the route mark,
# the name, and the parent brand. Inline SVG, so the page still fetches nothing.
BRAND_LOCKUP = (
    '<a class="brand" href="https://trustedrouter.com">'
    '<svg class="mark" viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
    '<g fill="none" stroke-linecap="round" stroke-linejoin="round">'
    '<path class="mark-route" d="M1.4 7.5 H6.5 L11 12 M1.4 16.5 H4 L8.5 12 M1.4 12 H15.5"></path>'
    '<circle class="mark-node" cx="15.5" cy="12" r="1.9"></circle>'
    '<path class="mark-exit" d="M17.4 12 H22.6"></path></g></svg>'
    "<span>TrustedRouter</span></a>"
    '<span class="parent">from NY Token Exchange</span>'
)
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def normalize_image_digests(
    image_digest: str,
    accepted_image_digests: Sequence[str] | None = None,
) -> list[str]:
    candidates = [*(accepted_image_digests or ()), image_digest]
    normalized: list[str] = []
    for candidate in candidates:
        for value in candidate.split(","):
            digest = value.strip().lower()
            if not digest:
                continue
            if not _IMAGE_DIGEST_RE.fullmatch(digest):
                raise ValueError(f"invalid OCI image digest: {value!r}")
            if digest not in normalized:
                normalized.append(digest)
    if not normalized:
        raise ValueError("at least one accepted image digest is required")
    return normalized


def normalize_image_references(
    image_reference: str,
    accepted_image_references: Sequence[str] | None = None,
) -> list[str]:
    candidates = [*(accepted_image_references or ()), image_reference]
    normalized: list[str] = []
    for candidate in candidates:
        for value in candidate.split(","):
            reference = value.strip()
            if reference and reference not in normalized:
                normalized.append(reference)
    if not normalized:
        raise ValueError("at least one accepted image reference is required")
    return normalized


def release_payload(
    commit: str,
    image_reference: str,
    image_digest: str,
    accepted_image_digests: Sequence[str] | None = None,
    accepted_image_references: Sequence[str] | None = None,
) -> dict[str, Any]:
    target = normalize_image_digests(image_digest)[0]
    accepted = normalize_image_digests(target, accepted_image_digests)
    target_reference = normalize_image_references(image_reference)[0]
    accepted_references = normalize_image_references(
        target_reference, accepted_image_references
    )
    return {
        "platform": "gcp-confidential-space",
        "source_repo": ATTESTED_GATEWAY_REPO,
        "source_repositories": {
            "control_plane": CONTROL_PLANE_REPO,
            "attested_gateway": ATTESTED_GATEWAY_REPO,
            "cloud_infra": CLOUD_INFRA_REPO,
            "quill": QUILL_REPO,
            "python_sdk": PYTHON_SDK_REPO,
            "javascript_sdk": JAVASCRIPT_SDK_REPO,
        },
        "commit": commit,
        "source_commit": commit,
        "image_reference": target_reference,
        "accepted_image_references": accepted_references,
        "image_digest": target,
        "accepted_image_digests": accepted,
        "release_state": (
            "current"
            if accepted == [target] and accepted_references == [target_reference]
            else "rolling"
        ),
        "attestation_issuer": "https://confidentialcomputing.googleapis.com",
        "attestation_audience": "quill-cloud",
        "api_base_url": "https://api.trustedrouter.com/v1",
        "tls": {
            "mode": "acme-inside-confidential-space",
            "hostname": "api.trustedrouter.com",
        },
        "data_policy": {
            "prompt_output_storage": False,
            "control_plane_prompt_access": False,
            # SDK reliability telemetry (client-observed uptime) is content-free
            # by construction: closed enums and bounded patterns only, no
            # prompt/completion/message text, no user/session ids, no IPs.
            # Contract: https://trustedrouter.com/docs/telemetry
            "client_telemetry_content_free": True,
            "client_telemetry_disclosure": CLIENT_TELEMETRY_DISCLOSURE_URL,
        },
        # Signed inference receipts are a property of this gateway build:
        # the same release that ships the signing binary generates this
        # block, so "advertises receipts" cannot drift from "runs a signing
        # build". A release that removes emission must remove this block in
        # the same diff.
        "receipts": {
            "spec": "inference-receipt/1",
            "accepted_specs": ["inference-receipt/1"],
            "algorithms": ["EdDSA"],
            "delivery": {
                "non_streaming": "x-inference-receipt response header (compact JWS)",
                "streaming": "final chat.completion.chunk inference_receipt (flattened JWS)",
            },
            "key_commitment": "attestation",
            "key_log": "https://trustedrouter.com/.well-known/inference-receipt-keys",
            "documentation": "https://trustedrouter.com/docs/receipts",
        },
        "compliance": {
            "legal_packet": LEGAL_PACKET_URL,
            "procurement_json": PROCUREMENT_JSON_URL,
            "soc2_readiness": SOC2_READINESS_URL,
            "hipaa_readiness": HIPAA_READINESS_URL,
            "subprocessors": SUBPROCESSORS_URL,
            "soc2_status": "readiness_documentation_prepared_report_pending",
            "hipaa_status": "readiness_documentation_prepared_baa_required_for_phi",
        },
        "released_by": "github-actions:deploy-enclave-gcp",
    }


def write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")


def trust_html(release: dict[str, Any]) -> str:
    release_json = html.escape(json.dumps(release, indent=2, sort_keys=True) + "\n")
    digest = html.escape(str(release["image_digest"]))
    accepted_digests = [str(value) for value in release["accepted_image_digests"]]
    accepted = html.escape(", ".join(accepted_digests))
    accepted_references = [
        str(value) for value in release["accepted_image_references"]
    ]
    accepted_refs = html.escape(", ".join(accepted_references))
    release_state = html.escape(str(release["release_state"]))
    image = html.escape(str(release["image_reference"]))
    source = html.escape(str(release["source_commit"]))
    api = html.escape(str(release["api_base_url"]))
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TrustedRouter Trust</title>
  <meta name="description" content="Check the running TrustedRouter gateway against its published source and measured launch policy.">
  <link rel="canonical" href="{CANONICAL_TRUST_URL}">
  <style>
    /* NY Token Exchange light theme and the TrustedRouter lockup, as on
       trustedrouter.com: cream ground, ink text, an ink header bar and
       footer, lime as a fill only. Inline and web-font-free on purpose: this page
       loads nothing from another host. */
    :root {{
      color-scheme: light;
      --bg:#FAF8F4; --ink:#151311; --muted:#57514A; --line:#DEDAD0;
      --panel:#FFFFFF; --sunken:#F1EEE7;
      --lime:#C9E265; --green:#2E3313; --link:#4B3FA8;
      --yellow:#FFC800; --yellow-tint:#FCE79F;
      --bar:#151311; --bar-ink:#FAF8F4; --bar-muted:#B9B2A8; --bar-line:#3A3631;
    }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font-family:"ABC Pelikan", "Helvetica Neue", Arial, sans-serif; color:var(--ink); background:var(--bg); }}
    header {{ background:var(--bar); position:sticky; top:0; z-index:3; }}
    nav {{ max-width:1120px; margin:0 auto; padding:18px 22px; display:flex; align-items:center; justify-content:space-between; gap:16px; }}
    a {{ color:var(--link); text-decoration:underline; text-decoration-color:currentColor; text-decoration-thickness:1px; text-underline-offset:3px; }}
    a:hover {{ text-decoration-thickness:2px; }}
    a:focus-visible {{ outline:2px solid var(--ink); outline-offset:2px; }}
    .lockup {{ display:flex; align-items:center; gap:14px; flex-wrap:wrap; }}
    .brand {{ font-size:20px; font-weight:600; letter-spacing:-0.04em; color:var(--bar-ink); display:inline-flex; align-items:center; gap:12px; white-space:nowrap; text-decoration:none; }}
    .mark {{ display:block; width:27px; height:27px; }}
    .mark-route {{ stroke:var(--bar-ink); stroke-width:2; }}
    .mark-node {{ fill:var(--lime); }}
    .mark-exit {{ stroke:var(--lime); stroke-width:2; }}
    .parent {{ padding-left:14px; border-left:1px solid var(--bar-muted); color:var(--bar-muted); font-size:14px; line-height:24px; white-space:nowrap; }}
    .links {{ display:flex; gap:16px; flex-wrap:wrap; font-size:14px; }}
    .links a {{ color:var(--bar-ink); text-decoration:none; }}
    .links a:hover {{ color:var(--lime); }}
    header a:focus-visible, footer a:focus-visible {{ outline-color:var(--lime); }}
    .wrap {{ max-width:1120px; margin:0 auto; padding:34px 22px 56px; display:grid; gap:18px; }}
    .agent-verify {{ padding:22px 24px; background:var(--lime); color:var(--ink); min-width:0; }}
    .agent-verify h2 {{ font-size:22px; line-height:1.3; margin:0 0 12px; text-wrap:balance; }}
    .agent-verify a {{ color:var(--ink); }}
    .agent-prompt {{ margin:0; border-left:3px solid var(--ink); padding:4px 0 4px 18px; }}
    .agent-prompt p {{ color:var(--ink); margin:0; font-size:17px; line-height:1.65; overflow-wrap:anywhere; }}
    .hero {{ display:grid; grid-template-columns:minmax(0,1.15fr) minmax(300px,.85fr); gap:20px; align-items:start; }}
    h1 {{ font-size:44px; line-height:1.08; margin:0 0 14px; font-weight:300; letter-spacing:-0.02em; }}
    h2 {{ font-size:17px; margin:0 0 12px; font-weight:600; letter-spacing:0; }}
    h3 {{ font-size:16px; margin:22px 0 10px; font-weight:600; }}
    p {{ color:var(--muted); line-height:1.55; margin:0 0 14px; }}
    strong {{ color:var(--ink); }}
    code {{ font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background:var(--sunken); border:1px solid var(--line); border-radius:2px; padding:2px 6px; font-size:.92em; overflow-wrap:anywhere; color:var(--ink); }}
    .panel {{ background:var(--panel); border:1px solid var(--line); border-radius:2px; padding:18px; min-width:0; }}
    .grid {{ display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:16px; }}
    .status {{ display:inline-flex; align-items:center; gap:8px; font-weight:600; color:var(--green); }}
    .dot {{ width:9px; height:9px; border-radius:50%; background:var(--lime); border:1px solid var(--green); }}
    .kv {{ display:grid; gap:12px; margin-top:8px; }}
    .label {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0; margin-bottom:3px; }}
    .value {{ font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:13px; overflow-wrap:anywhere; }}
    .repo-list {{ display:grid; gap:12px; margin:0; }}
    .repo-list p {{ margin:3px 0 0; }}
    .checks {{ list-style:none; padding:0; margin:0; display:grid; gap:10px; }}
    .checks li {{ display:flex; gap:10px; color:var(--ink); line-height:1.4; }}
    .check {{ color:var(--green); font-weight:700; font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    pre {{ white-space:pre-wrap; overflow-wrap:anywhere; background:var(--sunken); color:var(--ink); border:1px solid var(--line); border-radius:2px; padding:16px; margin:0 0 14px; font-size:13px; line-height:1.45; }}
    .panel > pre:last-child {{ margin-bottom:0; }}
    .warn {{ border-color:var(--yellow); background:var(--yellow-tint); }}
    .warn p {{ color:var(--ink); }}
    .warn code {{ background:var(--panel); border-color:var(--yellow); }}
    footer {{ background:var(--bar); }}
    .foot p {{ color:var(--bar-muted); }}
    .foot a {{ color:var(--lime); }}
    .foot {{ max-width:1120px; margin:0 auto; padding:24px 22px 40px; display:flex; align-items:center; justify-content:space-between; gap:16px; flex-wrap:wrap; }}
    .foot p {{ margin:0; font-size:14px; }}
    @media (max-width:850px) {{
      .hero, .grid {{ grid-template-columns:1fr; }}
      header {{ position:static; }}
      nav {{ align-items:flex-start; flex-direction:column; }}
      h1 {{ font-size:32px; }}
    }}
    @media (max-width:420px) {{
      .parent {{ flex-basis:100%; padding-left:0; border-left:0; }}
    }}
  </style>
</head>
<body>
  <header>
    <nav>
      <div class="lockup">{BRAND_LOCKUP}</div>
      <div class="links"><a href="{CONTROL_PLANE_REPO}">Control repo</a><a href="{ATTESTED_GATEWAY_REPO}">Gateway repo</a><a href="{CLOUD_INFRA_REPO}">Infra repo</a><a href="{LEGAL_PACKET_URL}">Legal</a><a href="/trust/gcp-release.json">gcp-release.json</a><a href="{API_REFERENCE_URL}">API docs</a><a href="https://trustedrouter.com">Console</a></div>
    </nav>
  </header>
  <main class="wrap">
    <section class="agent-verify" aria-labelledby="agent-verify-title">
      <h2 id="agent-verify-title">Ask your agent to verify TrustedRouter</h2>
      <blockquote class="agent-prompt"><p id="trust-agent-prompt">Use https://trust.trustedrouter.com to verify https://trustedrouter.com with fresh, TLS-bound attestation. Trace the running build to published source and build provenance. Separate router protections from model-provider privacy claims. Report verified evidence, failures, and anything you cannot verify.</p></blockquote>
    </section>
    <section class="hero">
      <div class="panel">
        <p class="status"><span class="dot"></span>Trust boundary</p>
        <h1>Verify which gateway is handling your requests.</h1>
        <p><code>api.trustedrouter.com</code> is the prompt path (<code>api.quillrouter.com</code> is a permanent alias to the same attested endpoint). Public TLS terminates inside the measured GCP Confidential Space workload. The TrustedRouter control plane does not serve production inference routes and does not receive prompt or output bodies.</p>
        <p>Clients can fetch live attestation, verify issuer/audience/digest, and compare the measured image digest with the release data published here.</p>
      </div>
      <aside class="panel">
        <h2>GCP workload release</h2>
        <div class="kv">
          <div><div class="label">Source commit</div><div class="value">{source}</div></div>
          <div><div class="label">Image</div><div class="value">{image}</div></div>
          <div><div class="label">Accepted image references</div><div class="value">{accepted_refs}</div></div>
          <div><div class="label">Target digest</div><div class="value">{digest}</div></div>
          <div><div class="label">Release state</div><div class="value">{release_state}</div></div>
          <div><div class="label">Accepted measured digests</div><div class="value">{accepted}</div></div>
          <div><div class="label">Attested gateway repo</div><div class="value"><a href="{ATTESTED_GATEWAY_REPO}">Lore-Hex/quill-cloud-proxy</a></div></div>
          <div><div class="label">API base</div><div class="value">{api}</div></div>
        </div>
      </aside>
    </section>
    <section class="grid" aria-label="Verification checklist">
      <div class="panel">
        <h2>Client Verification</h2>
        <ul class="checks">
          <li><span class="check">OK</span><span>Fetch <code>https://api.trustedrouter.com/attestation</code> over TLS 1.3. The gateway also accepts TLS 1.2 (forward-secret, authenticated ciphers only) from programs that cannot use 1.3. Those connections are encrypted and still end inside the enclave, but they cannot be tied to an attestation, so <code>/attestation</code> refuses them. Use TLS 1.3 to verify your own connection.</span></li>
          <li><span class="check">OK</span><span>Verify the JWT issuer is <code>https://confidentialcomputing.googleapis.com</code>.</span></li>
          <li><span class="check">OK</span><span>Verify the audience is <code>quill-cloud</code>.</span></li>
          <li><span class="check">OK</span><span>Compare the attested image digest with the accepted measured digests on this page.</span></li>
          <li><span class="check">OK</span><span>Check the TLS certificate fingerprint is bound into the attestation nonce.</span></li>
        </ul>
      </div>
      <div class="panel">
        <h2>Published Files</h2>
        <p><a href="/trust/image-digest-gcp.txt">image-digest-gcp.txt</a></p>
        <p><a href="/trust/accepted-image-digests-gcp.txt">accepted-image-digests-gcp.txt</a></p>
        <p><a href="/trust/image-reference-gcp.txt">image-reference-gcp.txt</a></p>
        <p><a href="/trust/accepted-image-references-gcp.txt">accepted-image-references-gcp.txt</a></p>
        <p><a href="/trust/gcp-release.json">gcp-release.json</a></p>
        <p><a href="/trust/aws-release.json">aws-release.json</a> &middot; <a href="/trust/pcr0-aws.txt">pcr0-aws.txt</a></p>
        <p><a href="/trust/azure-release.json">azure-release.json</a> &middot; <a href="/trust/hostdata-azure.txt">hostdata-azure.txt</a></p>
        <p>Every file above is published with a matching <code>.bundle</code>.</p>
        <p><a href="/trust/retractions/2026-08-15-aws-pcr0.json">Retractions</a> &mdash; measurements we published that were wrong.</p>
      </div>
      <div class="panel warn">
        <h2>DNS Requirement</h2>
        <p><code>api.trustedrouter.com</code> (and its <code>api.quillrouter.com</code> alias) must remain DNS-only or reach the gateway through a TCP relay that holds no key. TLS termination by a CDN would break the hosted-code trust claim because the prompt path certificate key must remain inside the measured workload.</p>
        <p>An API name may resolve to Google Cloud&rsquo;s TCP proxy load balancer. It relays the TCP connection to a gateway instance, which a client verifies by attestation on each connection and the DNS reconciler checks on every pass. It holds no TLS key: TLS still terminates inside the measured workload, and the attestation still binds the certificate and the TLS exporter of the connection you are on. It prepends a PROXY protocol line, which the gateway accepts only from Google&rsquo;s proxy ranges, so the gateway sees the caller&rsquo;s address for its sign-in limiter.</p>
      </div>
    </section>
    <section class="grid" aria-label="Attested serving planes">
      <div class="panel">
        <h2>GCP &middot; Confidential Space</h2>
        <p>Measures the container image. Compare <code>image_digest</code> in <a href="/trust/gcp-release.json">gcp-release.json</a> against a live attestation JWT from <code>confidentialcomputing.googleapis.com</code> with audience <code>quill-cloud</code>.</p>
        <p><code>https://api.trustedrouter.com/attestation</code></p>
      </div>
      <div class="panel">
        <h2>AWS &middot; Nitro Enclaves</h2>
        <p>Measures the enclave image file into PCR0 (SHA-384). Compare <code>pcr0</code> in <a href="/trust/aws-release.json">aws-release.json</a> against PCR0 in a live attestation document. Rebuild it yourself with <code>tools/verify-pcr0.sh</code>.</p>
        <p>This plane obtains a Let's Encrypt certificate via ACME dns01 inside the enclave, so WebPKI chain validation works normally. The certificate's SHA-256 and the TLS exporter value are also bound into the attestation's <code>user_data</code>, so the connection you are on is the connection that was attested.</p>
        <p><code>https://api-aws.trustedrouter.com/attestation</code></p>
      </div>
      <div class="panel">
        <h2>Azure &middot; Confidential Containers</h2>
        <p>Measures the SEV-SNP <code>hostdata</code>, which is sha256 over the decoded CCE policy. Compare it against <code>x-ms-sevsnpvm-hostdata</code> in a live MAA token. Each serving region runs its own MAA instance, so accept any issuer listed in <a href="/trust/azure-release.json">azure-release.json</a>.</p>
        <p><code>https://api-azure.trustedrouter.com/attestation</code></p>
      </div>
    </section>
    <section class="panel">
      <h2>Checking this page rather than believing it</h2>
      <p>During upgrades, both the outgoing and incoming gateway measurements may be approved to maintain uninterrupted service. The signed release record lists all accepted measurements.</p>
      <p>These files are static so that reading them costs the serving enclaves nothing. The attestation endpoints above are the authority, and they are there for when you want to check a plane deliberately &mdash; not on every page view.</p>
      <p>Every published file carries a <code>.bundle</code> signed with cosign keyless. The signature binds the file to the GitHub Actions identity that produced it and records it in the Sigstore transparency log, so the timing and the immutability come from a third party rather than from us. Verify one without trusting this page:</p>
      <pre>cosign verify-blob \\
  --bundle aws-release.json.bundle \\
  --certificate-identity https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-aws.yml@refs/heads/main \\
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \\
  aws-release.json</pre>
      <p><strong>Use cosign 2.6.5 or later on 2.x, or 3.1.3 or later on 3.x.</strong> These bundles are in cosign&rsquo;s legacy format, and earlier versions accept a legacy bundle whose certificate field holds a bare public key without checking <code>--certificate-identity</code> or <code>--certificate-oidc-issuer</code> (<a href="https://github.com/sigstore/cosign/security/advisories/GHSA-fx35-mq7g-6g98">GHSA-fx35-mq7g-6g98</a>).</p>
      <p><strong>Pin the exact identity, not a pattern.</strong> Each plane is signed by its own workflow file, and the workflow path is embedded in the certificate, so those are three cryptographically distinct signers. A regex over the repository would accept any workflow here and hand every plane the same authority &mdash; which is precisely the property this arrangement exists to avoid. Each record names its own identity in its <code>transparency</code> block, so the record tells you what to pin even if you are reading it from an email months from now.</p>
      <p>A signature proves authorship, not recency. To confirm you have the <em>newest</em> record rather than an older one replayed at you, search the transparency log for that identity; the log is append-only, so a newer entry cannot be hidden from you. The bundle carries a Signed Entry Timestamp but no inclusion proof, so confirming log membership means querying Rekor rather than trusting the bundle alone.</p>
      <h3 id="gcp-launch-policy">What the GCP launch policy fixes</h3>
      <p>The production gateway image fixes the control-plane URL and TLS mode. An operator cannot change either at launch. The image sets <code>tee.launch_policy.log_redirect=never</code>: the Confidential Space launcher cannot forward the workload's stdout or stderr. This does not disable infrastructure audit logs or content-free usage metrics.</p>
      <p>The image permits four environment overrides: <code>QUILL_GCP_REGION</code>, <code>QUILL_USAGE_HEARTBEAT</code>, <code>QUILL_API_HOST</code> and <code>QUILL_GCP_ACME_TASK</code>. The serving profile uses the region and usage heartbeat. The hostname and certificate-task overrides are for a separate certificate job that does not serve inference. The digest pins the policy, not the values supplied at launch. Inspect the <a href="{ATTESTED_GATEWAY_REPO}/blob/{source}/enclave-go/Dockerfile.enclave.gcp.multi">image policy for the target release</a>; during a rollout, check the source for the digest your connection actually attests.</p>
      <p>And the log cannot tell you whether a measurement is still what is <em>running</em>. A deployment unchanged for months should carry a months-old signature, so age is not drift. Only comparing a published record against a live attestation distinguishes the two &mdash; which is what our own twice-daily check does, and what you can do yourself with the endpoints above.</p>
      <p>The whole verifier runs from a URL, with no clone and no install:</p>
      <pre>uv run https://raw.githubusercontent.com/Lore-Hex/quill-cloud-proxy/main/tools/verify-attestation.py --help</pre>
    </section>
    <section class="grid">
      <div class="panel warn">
        <h2>Retired model routes</h2>
        <p>User-provided models are no longer served. Requests to <code>trustedrouter/user-*</code> are rejected rather than forwarded to a model owner's endpoint.</p>
      </div>
      <div class="panel"><h2>No Prompt Logs</h2><p>Prompt/output storage is disabled. Generation content endpoint returns a compatible <code>content_not_stored</code> response.</p></div>
      <div class="panel">
        <h2>Source repositories</h2>
        <div class="repo-list">
          <div><a href="{CONTROL_PLANE_REPO}">Lore-Hex/quill-router</a><p>Control plane, billing, keys, compatibility routes, dashboard, and trust page.</p></div>
          <div><a href="{ATTESTED_GATEWAY_REPO}">Lore-Hex/quill-cloud-proxy</a><p>The gateway repository uses the <a href="{ATTESTED_GATEWAY_REPO}/blob/main/LICENSE">Apache License 2.0</a>. See the <a href="{ATTESTED_GATEWAY_REPO}/blob/{source}/LICENSE">license for the attested revision</a>.</p></div>
          <div><a href="{CLOUD_INFRA_REPO}">Lore-Hex/quill-cloud-infra</a><p>Cloud deployment scripts, measured workload bringup, and trust publication flow.</p></div>
          <div><a href="{PYTHON_SDK_REPO}">Lore-Hex/trusted-router-py</a><p>Python SDK repository for attestation-aware client helpers.</p></div>
          <div><a href="{JAVASCRIPT_SDK_REPO}">Lore-Hex/trusted-router-js</a><p>JavaScript SDK repository for browser and Node integrations.</p></div>
        </div>
      </div>
      <div class="panel"><h2>Fail Closed</h2><p>If attestation fails, the request is rejected. There is no fallback to an unverified gateway.</p></div>
    </section>
    <section class="grid">
      <div class="panel"><h2>Legal Packet</h2><p>Procurement teams can review the named entity, draft DPA/BAA terms, subprocessors, and machine-readable checkpoint at <a href="{LEGAL_PACKET_URL}">trustedrouter.com/legal</a>.</p></div>
      <div class="panel"><h2>SOC 2 Readiness</h2><p>Readiness documentation is prepared, but no SOC 2 report has been obtained yet. Review the current packet at <a href="{SOC2_READINESS_URL}">SOC 2 readiness</a>.</p></div>
      <div class="panel"><h2>HIPAA Readiness</h2><p>PHI workloads require a signed BAA and approved route policy. Review the current packet at <a href="{HIPAA_READINESS_URL}">HIPAA readiness</a>.</p></div>
    </section>
    <section class="panel">
      <h2>Machine-readable release</h2>
      <pre>{release_json}</pre>
    </section>
  </main>
  <footer>
    <div class="foot">
      <div class="lockup">{BRAND_LOCKUP}</div>
      <p>This page is published from the <a href="{ATTESTED_GATEWAY_REPO}">gateway repository</a>, separately from <a href="https://trustedrouter.com">trustedrouter.com</a>.</p>
    </div>
  </footer>
</body>
</html>"""


def write_artifacts(out_dir: Path, release: dict[str, Any]) -> None:
    release_json = json.dumps(release, indent=2, sort_keys=True) + "\n"
    digest = str(release["image_digest"]) + "\n"
    reference = str(release["image_reference"]) + "\n"
    accepted_digests = (
        ",".join(str(value) for value in release["accepted_image_digests"]) + "\n"
    )
    accepted_references = ",".join(
        str(value) for value in release["accepted_image_references"]
    ) + "\n"
    write_text(out_dir / "gcp-release.json", release_json)
    write_text(out_dir / "image-digest-gcp.txt", digest)
    write_text(out_dir / "image-reference-gcp.txt", reference)
    write_text(out_dir / "accepted-image-digests-gcp.txt", accepted_digests)
    write_text(out_dir / "accepted-image-references-gcp.txt", accepted_references)
    write_text(out_dir / "trust" / "gcp-release.json", release_json)
    write_text(out_dir / "trust" / "image-digest-gcp.txt", digest)
    write_text(out_dir / "trust" / "image-reference-gcp.txt", reference)
    write_text(
        out_dir / "trust" / "accepted-image-digests-gcp.txt", accepted_digests
    )
    write_text(
        out_dir / "trust" / "accepted-image-references-gcp.txt",
        accepted_references,
    )
    write_text(out_dir / "index.html", trust_html(release))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default="trust-page")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--image-reference", required=True)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument(
        "--accepted-image-digests",
        default="",
        help="comma-separated measured digests accepted during a rolling release",
    )
    parser.add_argument(
        "--accepted-image-references",
        default="",
        help="comma-separated image references accepted during a rolling release",
    )
    args = parser.parse_args()
    write_artifacts(
        Path(args.out_dir),
        release_payload(
            args.commit,
            args.image_reference,
            args.image_digest,
            [args.accepted_image_digests] if args.accepted_image_digests else None,
            [args.accepted_image_references]
            if args.accepted_image_references
            else None,
        ),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
