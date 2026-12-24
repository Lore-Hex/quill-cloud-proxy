# Confidential.ai gateway verification

The GCP, Azure and AWS multi-provider builds support the exact managed text
identities for DeepSeek V4.1 Flash 1017 and 1214 separately. Never substitute
one for the other. Keep new routes out of the catalog until serving verification,
then restrict the route to qualified fleets.
No user request can configure a trust anchor, target or verifier.
Not eligible for the Trusted tier or BYOK.

## Review inputs

- [TEErminator v0.0.8](https://github.com/confidential-dot-ai/TEErminator/releases/tag/v0.0.8),
  pinned source archive and MIT license. build.sh compiles a separate command
  in that module. The upstream HTTP server, CLI configuration, and automatic
  forwarding retries are not used.
- [v0.26.2](https://github.com/confidential-dot-ai/confidential-inference/releases/tag/v0.26.2),
  release-bundle.json SHA-256
  `43e681480268d4d668de24462debde5ae8d8c7fe2da0d5e0b23931353541d4a1`
  (Sigstore-verified against `release-bundle.yml@refs/tags/v0.26.2`,
  workflow SHA `d27f445f3d9683117e48cf2365ca724e9537716e`).
  ta-manifest.json SHA-256
  `1162d05d7fc4a34bf29aca92324cb32d0159eccec26f4c98b9d09d18bb3b641e`
  (`taImage.manifestSha256` in the signed bundle).
  The `gateway-a` image
  (`sha256:4b4911e164ecf9207f5dc74ce79e3ed755153cb6aafe011da2534cca5251eac4`),
  bundle digest, and node RTMR1/2 match the signed bundle.
- C8s v0.144.0 release statement (Sigstore-verified against `semver-tag.yml`,
  commit `680421d6940462fe391724cac4aefda20b2ee7e4`): allowlist seed
  `f0d749d9...` equals policy 0 and `component-set-tdx` `11c91df4...` equals
  each policy's components. Every image in every measured policy is in the
  signed v0.26.2, v0.26.4 or v0.26.5 bundles or the C8s v0.144.0 statement.
- [v0.26.4](https://github.com/confidential-dot-ai/confidential-inference/releases/tag/v0.26.4)
  and [v0.26.5](https://github.com/confidential-dot-ai/confidential-inference/releases/tag/v0.26.5):
  verify each bundle with the same workflow and its exact tag. The hashes are
  `6be17c62a96547e9ba3c6970502632dc01161326f45f5233633e7f9c1c508112`
  and `a0d6afa72c304850661b025a013a0425673bca15a4d1d6f69e6f10a532f290c1`.
  Their shared gateway image is
  `sha256:9e9693428b1b64bf63b6894ef1ecc5304855f80d1c0e28249902d3b69feb6186`.
  TA manifest, node image, C8s, engine and router images match v0.26.2.
  Verify recipes.json against the signed bundle. The 1214 B300 recipe and
  new worker agree on revision `8108c1f477ea07125394e8be834696f6f9b13cfe`
  and manifest `d22f93c75eaf3ad06f03dbd669f80661d3cc5df4b72bee3e7170ed5623b1d75e`.
  Policy changes add the 1214 pool, a model-routes data mount, catalog-based
  routing and three fixed catalog/health error messages to the log filters.
  The gateway usage bindings, router and model gate bind each exact dated
  ID to itself. The catalog controls availability, not verification.
  The sealed catalog and volume entries at 15 and 23 are part of the fixed
  chain prefix; new secret entries are still refused.
- Policy entries 27 to 30 change only the telemetry collector and gateway-b.
  Entry 27 updates the collector's release label to `v0.26.5`. Entry 28
  changes its deployment labels from `candidate` to `production`. Entry 29
  moves its log and metric uploads and its OAuth token request, which carries
  the collector's own client credential, from `ci-candidate-relay` to
  `ci-admin-next-loki` (same HTTPS path templates, a new data collection rule and
  client ID) and its only egress address to `172.173.67.102/32`, the host and
  address already approved for the gateway's usage events. The log
  filters are unchanged. Entry 30 removes gateway-b, the old single-model
  slot. Images, components, mounts, secrets and model arguments do not change.
- Cluster `cl-f13f6c08be865df5` genesis is signed by the pinned operator
  P-256 key and names a backup operator key (DER SPKI SHA-256
  `7b25a39db64d588a2373b01ca4db9edfc734e7229748c69b621d2c8c0d92ef92`, as
  the provider announced). Only the signing key is pinned for the genesis;
  the genesis itself authorizes the backup for later transitions, which
  the rotation rules below still restrict. Router workload is `c8s-router-e11f919091ad`,
  namespace is `confidential-inference-candidate`, hosts are
  `api.confidential.ai` and `api.candidate.confidential.ai`, and active slot
  is `gateway-a` (approved slots: `gateway-a`, `gateway-b`). Require the
  seq 30 policy and route revision `1798016380` or later. Every policy from
  the floor on must match the reviewed shapes; there is no exact exception.
- [Router integration guide](https://confidential.ai/docs/inference-api/integrating-into-routers).
  The published-chain verifier requires Intel UpToDate and specific-cluster
  evidence. We additionally restrict the exact worker reference document
  (including the launch-file digest), mesh CA, workload and policy history.
  The compiled floor is C8s sequence 30, hash
  `494c82934e7544ba42202fa1f6380f56c2b08da6ac2ac3aeaf584b434b71debe`.
  The signed policy list includes a genesis seed before this router's
  measured journal. Require the reviewed prefix and a journal matching
  every applied policy, including the allowlist in the fresh mesh stamp.
  After a refresh or refusal, require the last accepted chain head as an
  ancestor and keep the revision floor. A new process starts at the compiled
  floor; this is not a persistent cross-host transparency monitor.
- Known limit: the policy fixes the mount path of the router's model-routes
  file, not its contents. At v0.26.5 the router replaces the requested model
  with the one in that file, and the gateway then writes the requested name
  into the response. While the policy admits both the 1017 and the 1214 pool,
  whoever controls that ConfigMap could have one answer as the other, and the
  strict model check in our stream reader would not see it. Prompts still
  reach only admitted workloads. A policy that admits only the 1214 pool
  closes this routing ambiguity. It does not by itself prove the weights:
  the worker checks a pinned verity root that the signed recipe does not
  list. Do not describe the dated model as attested.
- Permission to run is not presence. Stopping the 1017 pods or removing 1017
  from the live catalog does not affect verification. A new policy that drops
  the 1017 workloads, or its entries in the gateway or router configuration,
  is refused until reviewed and pinned.
- Routine rotation trusts the cluster operator's signed C8s transitions,
  not an unsigned current measurement or an independent reproduction of
  each new image. Check every suffix entry. Only policy and increasing
  route revisions are allowed. The two approved gateway slots can overlap
  or switch in either order. Keep both hosts, root prefix, namespace,
  workload/address pairing, port 9443 and 24-hour TA poll limit fixed.
  No operator, TA, node, model or access changes are auto-approved.
- To reproduce the shape pins from the reviewed policy entry 30, parse its
  allowlist with JSON numbers preserved. Remove gateway-a, its only gateway,
  from the workloads map. In the telemetry collector's sole configuration
  argument, the single framework release label
  (`[\"framework_release\"], \"<release>\")`) is already `v0.26.5`.
  In subsequent policies this label must match an admitted slot and is
  normalized to `v0.26.5` before hashing.
  The fixed `"production"` deployment label and every other byte of the
  argument, including its filter expressions, are pinned as part of the
  base shape. Hash the remaining policy with Go's compact
  `json.Marshal` (sorted map keys). In the removed gateway-a, omit only
  `containers[0].digest`, `image` and the two `env.values` keys
  `CI_FRAMEWORK_RELEASE` and `CI_FRAMEWORK_RELEASE_BUNDLE_SHA256`, then
  hash the same way. Both slots (`gateway-a` and `gateway-b`) must match
  that template. The image repository is fixed and its reference must
  contain its exact digest. The minimum release (`v0.26.5`) requires its
  original bundle and image. A later stable release is authorized by the
  signed chain, not a new Sigstore check by the serving process. The exact,
  **unmodified** route and policy digests still accompany every request;
  shape hashes never go on the wire.
- In the [reviewed C8s v0.144.0 router](https://github.com/confidential-dot-ai/confidential-kubernetes/blob/680421d6940462fe391724cac4aefda20b2ee7e4/internal/routing/state.go#L104),
  `notBefore` gates activation. `maxAgeSeconds` runs from the last successful
  Trust Authority poll, which may return an unchanged manifest. The
  [handshake gate](https://github.com/confidential-dot-ai/confidential-kubernetes/blob/680421d6940462fe391724cac4aefda20b2ee7e4/internal/cmds/taattest/server.go#L850)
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

1. Follow [the release checklist](https://github.com/confidential-dot-ai/confidential-inference/blob/v0.26.5/docs/verification.md).
   Where it reads a fixed `gateway` workload, inspect the gateway slots
   each policy actually contains, including the non-serving slot.
   The deployment's `worker.yaml`, `cds-config.yaml` and `mesh-ca.pem` have
   NOT yet been received from the provider: the nodes document (including
   `launch_file_digest`
   `c9a9df02181bd716477dbcf511109b0431fe064036987e8ed3f09df7308625a883893612b7c2e35d5d39e593861717cf`)
   are pinned from the operator-signed chain. The mesh CA certificate comes
   from the Trust Authority's attested evidence, checked against the CA key
   in the signed genesis; its DER hash is pinned. Neither is independently
   reproduced. Obtain and review those artifacts (including all TA
   measurements, operator keys and node ranges), reproduce the launch seed,
   check each measured policy against its signed source, and review the GPU
   admission/runtime boundary. Digest agreement alone is not a semantic
   review. The front-door stamp is CA-vouched, not a per-GPU receipt.
2. Recheck the selected deployment before shipping. Update the floor and
   trust anchors through review, never by copying untrusted live measurements.
   Do not relax a refused policy to recover availability. Only managed text
   DeepSeek V4.1 Flash 1017 and 1214 are in scope. Do not activate a new
   route on policy membership alone. Check /v1/provider/models readiness
   and price and the managed /v1/models listing for the same exact ID.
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
TR_LIVE_CONFAI=1 (1017) or TR_LIVE_CONFAI=1214 and CONFIDENTIAL_AI_API_KEY. It makes
one JSON and one streaming request, at most 128 output tokens each, and never
prints the key or completion. These local checks are not fleet evidence.
