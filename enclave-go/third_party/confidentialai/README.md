# Confidential.ai gateway verification

The GCP, Azure and AWS multi-provider builds admit one exact managed text
route for Confidential dispatch. The catalog is separate: keep it at ZDR
until serving verification, then restrict the route to qualified fleets.
No user request can configure a trust anchor, target or verifier.
Not eligible for the Trusted tier or BYOK.

## Review inputs

- [TEErminator v0.0.8](https://github.com/confidential-dot-ai/TEErminator/releases/tag/v0.0.8),
  pinned source archive and MIT license. build.sh compiles a separate command
  in that module. The upstream HTTP server, CLI configuration, and automatic
  forwarding retries are not used.
- [v0.23.7](https://github.com/confidential-dot-ai/confidential-inference/releases/tag/v0.23.7),
  release-bundle.json SHA-256
  `f74e44d196aae930309f1fb55afdcdc0752710c310a802478dc4aba161135fae`.
  Verify the Sigstore bundle against GitHub Actions OIDC and the exact
  release-bundle.yml workflow at that tag before deriving TA measurements.
  ta-manifest.json SHA-256
  `5922c3eb8a45c322f3b8962116d5be38d3c3defa76d0996ee39f9aec436a226f`.
  The operator P-256 public key must be confirmed separately from the chain.
- The signed v0.23.7 release (commit `138eba81ec8564dc1c71222b7bb18c96acc5fbe7`)
  replaces `gateway-b` with `gateway`, image SHA-256
  `e9a0117235519d55cd2376aed166db98704e3725f6277a1c098d7f09e5d5d82c`.
  C8s log entries 21-24 add the replacement, move both routes and retire
  the previous gateway. Keep the dual-gateway policy in the verified history
  only. Require the final policy and route revision 1797272282 or later.
  The TA, mesh and worker pins are unchanged.
- [Router integration guide](https://confidential.ai/docs/inference-api/integrating-into-routers).
  The published-chain verifier requires Intel UpToDate and specific-cluster
  evidence. We additionally restrict the exact worker reference document
  (including the launch-file digest), mesh CA, workload, measured policy
  sequence, current policy and routing table. Hash the exact decoded bytes,
  not reformatted JSON. The only routine renewal accepted without review is
  a fresh revision with the same raw hosts object, schema and 24-hour poll limit.
  A process retains the last accepted route revision across refusal; a fresh
  process starts at the compiled floor. The exact attested manifest digest
  and allowlist digest accompany every request.
- In the [reviewed C8s router](https://github.com/confidential-dot-ai/confidential-kubernetes/blob/360bf3f130f9f55ef7260e7c9e488f7e9dba8ad2/internal/routing/state.go#L104),
  `notBefore` gates activation. `maxAgeSeconds` runs from the last successful
  Trust Authority poll, which may return an unchanged manifest. The
  [handshake gate](https://github.com/confidential-dot-ai/confidential-kubernetes/blob/360bf3f130f9f55ef7260e7c9e488f7e9dba8ad2/internal/cmds/taattest/server.go#L722)
  refuses stale routing state. Reading the public manifest alone cannot renew
  a verdict. A fresh nonce-bound attest-lb proof must bind the approved digest.
- The gateway caches successful bindings for at most one minute from the
  start of verification, bounded by certificate expiry. A failed
  handshake or 503 invalidates the verdict. Recheck both the original send
  permission and proof after TLS, before writing credentials or a body.
  No request is replayed. Only the exact serving leaf DER over WebPKI TLS 1.3
  is accepted. The stream must name the approved model before emitting any
  choices and may not switch models. A missing
  helper or stale pin interrupts service; never restore plain HTTPS as a
  fallback. Withdraw the route before rolling back to a non-attested build.

## Before merge and promotion

1. Follow [the release checklist](https://github.com/confidential-dot-ai/confidential-inference/blob/v0.23.7/docs/verification.md).
   Review the deployed worker.yaml and embedded cds-config.yaml, including
   all TA measurements, operator keys and node ranges. Reproduce the launch
   seed, check each measured policy against its signed source, and review
   the GPU admission/runtime boundary. Digest agreement alone is not a
   semantic review. The front-door stamp is CA-vouched, not a per-GPU receipt.
2. Recheck the selected deployment before shipping. Update pins through
   review, never by copying untrusted live measurements. Only managed text
   DeepSeek V4.1 Flash 1017 is in scope. Confirm no other model depends on
   the direct Confidential.ai client. Keep the catalog at ZDR during rollout.
3. Verify the packaged helper, user isolation, connectivity, live attestation
   and bounded JSON and streaming responses on every targeted fleet. In Nitro,
   both the verifier and inference client originate TLS in the enclave via
   the existing parent vsock tunnels. The verifier may fetch Intel collateral
   only through ports 8051 and 8102; the provider tunnel is 8085. No prompt
   or API key enters the verifier. GCP and Azure connect directly.
   Do not grant Confidential dispatch globally before all serving paths are covered.
4. After guarded release and fleet qualification, verify the gateway's
   managed-route admission and control-plane eligibility together. Verify
   provider-pinned Credits requests with no fallback, usage, model and actual
   region through production; check wrong pins, BYOK and images fail closed.

## Local checks

Build the helper with `bash third_party/confidentialai/build.sh ARCHIVE ABSOLUTE_OUTPUT`
from enclave-go, using the pinned source tarball in Dockerfile.enclave.gcp.multi.
Append `nitro` to build for the AWS parent tunnels instead of direct TCP.
Policy tests run against the upstream verifier types. The adjacent .ta.json
is required and checked by hash. The stock gateway test suite is offline.
Set TR_TEST_CONFAI_VERIFIER to the absolute path to the local reviewed binary
and select TestConfAILiveHandshake for a credential-free public check.
For a Linux image test, instead leave TR_TEST_CONFAI_VERIFIER unset and set
TR_TEST_CONFAI_PACKAGED=1. Run the test as the launcher with /confai-attest,
/confai-attest.ta.json and system trust roots in place. This exercises the
real UID/GID change and sanitized environment, and expects an authenticated
TLS peer to refuse a credential-free, empty JSON request with 401. Only
with explicit paid smoke authorization, select TestConfAILiveInference with
TR_LIVE_CONFAI=1 and CONFIDENTIAL_AI_API_KEY in the test environment. It makes
one JSON and one streaming request, at most 128 output tokens each, and never
prints the key or completion. These local checks are not fleet evidence.
