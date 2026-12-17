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
- [v0.23.8](https://github.com/confidential-dot-ai/confidential-inference/releases/tag/v0.23.8),
  release-bundle.json SHA-256
  `92dbce215953a10e3f46cd0cd0a811524c34779741f2544592e8ac13b2c40fc0`.
  Verify the Sigstore bundle against GitHub Actions OIDC and the exact
  release-bundle.yml workflow at that tag before deriving TA measurements.
  ta-manifest.json SHA-256
  `5922c3eb8a45c322f3b8962116d5be38d3c3defa76d0996ee39f9aec436a226f`.
  The operator P-256 public key must be confirmed separately from the chain.
- The signed v0.23.8 release (commit `6bc5f7ecc8a5f68812fdc634156d8f6aa3c33fb9`)
  replaces `gateway` with `gateway-b`, image SHA-256
  `0561bc06b5e2d3cec62d2976e7630b4c297ef3621665982838ee2217f1e17942`.
  C8s log entries 25-27 add the replacement, move both routes and retire
  the previous gateway. Keep the dual-gateway policy in the verified history
  only. Require the final policy and route revision 1797447116 or later.
  The TA, mesh and worker pins are unchanged.
- Compared to entry 24, the gateway adds only `GATEWAY_PRICING_URL` beyond
  its four release fields. It polls `/api/gateway/pricing` on the existing
  admin origin. The entire URL stays inside the gateway shape. The log agent
  and telemetry collector admit two fixed pricing failure messages; the
  collector also changes release labels. The base shape pins these changes
  exactly. Neither the logging rules nor the pricing URL is a rotation field.
- [Router integration guide](https://confidential.ai/docs/inference-api/integrating-into-routers).
  The published-chain verifier requires Intel UpToDate and specific-cluster
  evidence. We additionally restrict the exact worker reference document
  (including the launch-file digest), mesh CA, workload and policy history.
  The compiled floor is C8s sequence 27, hash
  `9c9731107685ec641348edff1763b8454b722eaf3f9d7e2b86a2fd17f4dcf220`.
  The signed policy list includes a genesis seed before this router's
  measured journal. Require the reviewed prefix and a journal matching
  every applied policy, including the allowlist in the fresh mesh stamp.
  After a refresh or refusal, require the last accepted chain head as an
  ancestor and keep the revision floor. A new process starts at the compiled
  floor; this is not a persistent cross-host transparency monitor.
- Routine rotation trusts the cluster operator's signed C8s transitions,
  not an unsigned current measurement or an independent reproduction of
  each new image. Check every suffix entry. Only policy and increasing
  route revisions are allowed. The two approved gateway slots can overlap
  or switch in either order. Keep both hosts, root prefix, namespace,
  workload/address pairing, port 9443 and 24-hour TA poll limit fixed.
  No operator, TA, node, model or access changes are auto-approved.
- To reproduce the shape pins from the reviewed entry 27, parse its
  allowlist with JSON numbers preserved. Remove the gateway workload
  from the workloads map. In the telemetry collector's sole configuration
  argument, normalize just the three matching production deployment labels
  (`production-` plus 12 lowercase hex digits) to `production-c6ea2a56ecd4`
  and the framework release label to `v0.23.8`. The latter must match a
  gateway tag in this same signed policy, including during slot overlap.
  Compare every other byte of the argument, including its filter expressions,
  as part of the original shape. Hash the remaining policy with Go's compact
  `json.Marshal` (sorted map keys). In the removed workload, omit only
  `containers[0].digest`, `image` and the two `env.values` keys
  `CI_FRAMEWORK_RELEASE` and `CI_FRAMEWORK_RELEASE_BUNDLE_SHA256`, then
  hash the same way. Both slots must match that template. The image
  repository is fixed and its reference must contain its exact digest.
  The original release requires its original bundle and image. A later
  stable release is authorized by the signed chain, not a new Sigstore
  check by the serving process. The exact, **unmodified** route and policy
  digests still accompany every request; shape hashes never go on the wire.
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

1. Follow [the release checklist](https://github.com/confidential-dot-ai/confidential-inference/blob/v0.23.8/docs/verification.md).
   Review the deployed worker.yaml and embedded cds-config.yaml, including
   all TA measurements, operator keys and node ranges. Reproduce the launch
   seed, check each measured policy against its signed source, and review
   the GPU admission/runtime boundary. Digest agreement alone is not a
   semantic review. The front-door stamp is CA-vouched, not a per-GPU receipt.
2. Recheck the selected deployment before shipping. Update the floor and
   trust anchors through review, never by copying untrusted live measurements.
   Do not relax a refused policy to recover availability. Only managed text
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
