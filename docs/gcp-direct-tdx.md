# GCP raw hardware evidence (Intel TDX)

`GET /attestation?format=intel-tdx-v1&nonce=<64 hex digits>` requests the
gateway's raw Intel TDX quote and the two event logs needed to interpret it.
It is opt-in; `/attestation` without `format` continues to serve the
Confidential Space token. Unsupported formats and clouds return an error.
There is no token fallback, and nothing on this path asks Google's attestation
service for a verdict. The evidence is never cached or attached to customer
requests. Evidence requests share the launcher queue with token requests: one
launcher call at a time and four waiters per instance, then 503.

## Response

`200`, `Content-Type: application/vnd.trustedrouter.intel-tdx-evidence+json`:

    {
      "format": "intel-tdx-v1",
      "td_quote": "<base64: TD quote, as the quote provider returned it>",
      "ccel_boot_event_log": "<base64: CCEL (firmware and boot events)>",
      "cel_launch_event_log": "<base64: launcher's Canonical Event Log>",
      "report_data": {
        "derivation": "sha512(launcher_label || sha512(session_label || 0x00 || leaf_sha256 || nonce || tls_exporter))",
        "launcher_label": "WORKLOAD_ATTESTATION",
        "session_label": "trustedrouter/gcp-tdx/session/v1",
        "leaf_sha256": "<hex>", "nonce": "<hex>", "tls_exporter": "<hex>"
      }
    }

The three evidence fields are the bytes the Confidential Space launcher
returned from `POST /v1/evidence` (google/go-tpm-tools#628), unmodified. The
launcher trims trailing `0xFF` padding from the CCEL and does not return the
CCEL ACPI table.

Errors are JSON with `error.code`:

| Status | `error.code` | Meaning |
| --- | --- | --- |
| 400 | `invalid_request` | `nonce` is not exactly 32 bytes of hex, or equals the exporter |
| 406 | `request_failed` | unknown or repeated `format`, or not a GCP gateway |
| 406 | `raw_evidence_not_enabled` | this instance cannot produce it: the launcher has no `/v1/evidence`, Google's `EnableAttestationEvidence` experiment is off, or the VM is not TDX. Not retryable |
| 503 | `service_unavailable` | busy or a launcher failure; retry with a new nonce |

## REPORTDATA

For each TLS 1.3 session, choose a new random 32-byte `nonce` (the `nonce` query parameter). Let `leaf`
be the DER of the peer leaf certificate and `exporter` the 32-byte TLS
exporter with label `EXPORTER-Channel-Binding` and no context. The gateway
gives the launcher this 129-byte launcher challenge:

    ASCII("trustedrouter/gcp-tdx/session/v1") || 0x00 ||
    SHA256(leaf) || nonce || exporter

The launcher does not place a caller's bytes in REPORTDATA directly. It sets
all 64 bytes to

    SHA512(ASCII("WORKLOAD_ATTESTATION") || SHA512(launcher challenge above))

Test vector: leaf = ASCII `test DER`, nonce = 32 bytes of `03`, exporter =
32 bytes of `04` gives REPORTDATA
`df4c6c19c07451ea84771068049055468578b2523b87dacb09a7c9b9962b40d43eecb27c225e13f66717cca2aaa4dd85d7bd8aa4f5445366bf707de5614649e7`.

## What the verifier must do

The `report_data` object repeats the inputs for diagnosis only. Recompute
REPORTDATA from the certificate and exporter of the same live TLS connection
that will carry inference and from your own nonce. Do not follow
redirects, accept a token here, trust a measurement supplied by the endpoint
being checked, or send a prompt or credential before verification succeeds.

1. Verify the quote signature and the PCK certificate chain to Intel's pinned
   SGX root, with current Intel PCS collateral (TCB info, QE identity, CRLs),
   and apply your own TCB-status policy.
2. Require TD attributes without DEBUG, and check MRTD, MRSEAM and
   MRSIGNERSEAM against independently obtained reference values (Google
   publishes firmware endorsements for MRTD).
3. Replay `ccel_boot_event_log` into RTMR0-2 and `cel_launch_event_log` into
   the RTMR the launcher extends, and require the results to equal the RTMRs
   in the quote. Unreplayed logs prove nothing.
4. From the replayed logs, check the boot chain (Confidential Space image,
   kernel command line, hardened not debug) and require the container image
   digest in the launch log to be one published in
   `trust.trustedrouter.com/gcp-release.json`, with its launch policy
   (arguments, environment overrides, restart policy) as expected.

Parsing the quote is not verification. Failure to obtain Intel collateral or
any mismatch is a verification failure. This concerns the CPU gateway, not an
upstream model or GPU.

Whether `/v1/evidence` is enabled is decided by Google per launcher image, so
treat the endpoint as live only after it has been probed on the production
fleet (expect `raw_evidence_not_enabled` until then).
