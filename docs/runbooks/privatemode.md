# Privatemode encrypted inference

## Boundary

The vendor proxy runs inside the measured enclave image, as UID/GID 65532,
without effective capabilities and with `no_new_privs`. The enclave talks to it
over ephemeral, certificate-pinned loopback TLS. The proxy verifies the remote
Contrast deployment and encrypts inference before bytes leave the enclave.
The pinned remote attestation agent verifies its GPUs; its inference proxy
enforces our MAC-authenticated policy accepting only good NVIDIA OCSP status.
Those NVIDIA OCSP/RIM fetches occur at the remote workload, not in our proxy,
so the client does not need NVIDIA egress tunnels. This is deployment-level
attestation, not a per-response cryptographic assertion of model identity.
Ordinary provider HTTPS is used only for metadata discovery, never inference.

Encryption does not hide all routing metadata. Privatemode's API edge sees
model/account information, estimated input length, and cache-sharding headers.
Scoped caching creates a stable workspace pseudonym (a truncated hash, not the
workspace ID) and shared-prefix structure for long inputs. Request contents
remain encrypted; do not claim traffic unlinkability or hidden token lengths.

The gateway accepts either the compiled manifest embedded in the measured image
(`v1.69.0`, immutable with `WorkloadOwnerKeyDigests=[]`), or a newer (or
rolled-back, still `>= v1.69.0`) manifest that GitHub signed as an immutable
release of `edgelesssys/privatemode-public` and that passes our compiled limits.
Invalid attestation, changed unverified measurements, certificate revocation, an
absent proxy, a manifest violating any compiled limit, or an unreviewed native
model fails closed. There is no plaintext or BYOK fallback. Reviewed chat, OCR,
embeddings and recorded audio transcription use the same verified connection.
Decision and realtime APIs remain unsupported.

### Automatic Signed Release Acceptance: Trust Boundary And Off Switch

**What is trusted now:**

- **Boot baseline:** At boot the gateway always starts with the compiled
  manifest (`enclave-go/internal/privatemode/manifest.json`, pinned at
  `v1.69.0`) until the in-enclave `attest-sidecar` verifies a release.
- **GitHub immutable release attestation:** Every 2 minutes (+ 0–25% additive
  jitter, never shortening) the sidecar fetches
  `https://cdn.confidential.cloud/privatemode/v2/manifest.json` (no redirects,
  max 64 KiB, 15 s). The CDN poll stays at 2 minutes so a new release is noticed
  quickly even while GitHub lookups wait. When its SHA-256 changes—and every 6
  hours for the cached digest to discover newer tags signed for identical
  manifest bytes—the sidecar fetches unauthenticated attestations from
  `https://api.github.com/repos/edgelesssys/privatemode-public/attestations/sha256:<hash>`
  (max 1 MiB) and verifies all inline DSSE in-toto v0.3 bundles against
  GitHub's trusted root (`github-trusted-root.json`, refreshed from
  `https://tuf-repo.github.com` with monotonic TUF state every 12 h and on
  demand with a 10-minute pause; never the public Sigstore root), selecting the
  highest verified semver tag. For one unchanged unverified digest, GitHub
  lookups back off at 2, 4, 8, 16, 30 minutes and then 30 minutes thereafter
  with 0–25% additive jitter (never shortening)—at most 5 GitHub API requests
  per gateway in the first hour `[0, 60m)` (at most 6 including the exact
  60-minute boundary at zero jitter) and at most 2 per hour thereafter. A
  changed digest restarts at 2 minutes on failure, but never before one shared
  GitHub "not before" deadline set by every HTTP 403/429 across all paths
  (including the 6-hour recheck), honouring `Retry-After` and
  `X-RateLimit-Reset` (defaulting to 15 minutes when absent, capped at 60
  minutes, with 0–25% additive jitter). Verification requires at least
  one signed RFC 3161 timestamp, exact SAN
  `https://dotcom.releases.github.com` with no OIDC issuer, `predicateType`
  `https://in-toto.io/attestation/release/v0.2`, `repository`
  `edgelesssys/privatemode-public`, `repositoryId` `934881228`, `ownerId`
  `58512657`, strict `vMAJOR.MINOR.PATCH` `tag == purl` tag, and exactly one
  subject named `manifest.json` matching the manifest SHA-256.
- **Gateway compiled limits:** Every 30 s the gateway polls `/privatemode-release`
  over the PID-pinned sidecar socket, recomputes the SHA-256 locally, parses the
  manifest with strict JSON (refusing unknown or duplicate keys), and enforces
  limits compiled from the embedded manifest: `tag >= v1.69.0` (vendor rollbacks
  to releases still `>= v1.69.0` are allowed), `WorkloadOwnerKeyDigests` absent
  or empty, exactly one `SeedshareOwnerPubKeys` RSA key `>= 4096` bits, SNP
  (1-4 entries, exact `Platform`/`ProductName`/`GuestPolicy`/`PlatformInfo`/`APEIP`,
  non-regressing `MinimumTCB` components each `<= 255`, superset
  `MinimumMitigationVector`, 1-64 valid `AllowedChipIDs`, non-zero
  `TrustedMeasurement`), TDX (1-4 entries, exact
  `Platform`/`Xfam`/`MemoryIntegrity`/`SMTDisabled`/`StaticPlatform`,
  non-regressing `MinTCBEvaluationDataNumber <= 65535`, non-zero
  `MrTd`/`MrSeam`/`RTMR0-2`, all-zero `RTMR3`, 1-64 valid `AllowedPIIDs`), and
  Policies (3-64 entries, exactly one `Role: coordinator`, exactly one
  `secret-service`, one namespace matching `continuum-[0-9a-f]{6}`, non-empty
  `SANs`, no unknown `Role`).
  Every `AllowedChipIDs`, `AllowedPIIDs` and `MrSeam` value must already be in
  the compiled manifest, so a release may drop a reviewed machine but never add
  one. A release that adds hardware (1 of the 13 so far) is refused until a
  reviewed pin ships.
- **Zero-downtime switching and observability:** Accepted releases start a
  second local proxy on the other fixed loopback port (`18489` / `18490`) while
  `BaseURL` stays unchanged; once ready, the gateway publishes the new client
  with no gap, re-runs the encrypted chat probes, atomically updates `/health`'s
  `privatemode_release` (`tag`, `sha256`, `source: compiled|signed-release`,
  `last_check`, `last_check_at`) and clears stale probes, and drains the old
  proxy until it has zero in-flight requests for 6 minutes (above the 300-second first-byte budget and the 15-second
  pre-send image fetch limit; canceled request contexts release their in-flight
  count immediately while still observing the 6-minute idle window, capped at
  65 minutes to cover answers that take an hour). Rollback to a live draining
  release swaps roles immediately without starting a third proxy; superseded or
  dead replacements never displace an active proxy; failed starts keep the old
  proxy running; a third distinct release during a drain waits; crashes restart
  with the newest accepted manifest (and sidecar checks during backoff keep
  republishing the last published release rather than reverting to the compiled
  baseline); during gateway shutdown, running proxies outlive the signal context
  until the request drain grace period ends and then stop (`cmd.WaitDelay` is
  5 seconds and the final supervisor wait is bounded to 5 seconds from grace
  end, keeping total shutdown within the 120-second GCP Confidential Space and
  30-second non-GCP stop budgets).

**What is NOT trusted:**

- **GitHub's signature proves who published the file, not that it was built
  from the public source.** An immutable GitHub release attestation binds the
  manifest to `edgelesssys/privatemode-public` on GitHub and prevents
  unauthenticated CDN tampering, but it is not independent reproducible-build
  verification of vendor workload images or Contrast policy hashes.
- A compromised maintainer account or GitHub release signing service could still
  publish a signed manifest with different measurements or recovery keys that
  fit inside the compiled limits. It could not add hardware: the workload would
  still have to run on a machine whose identity we already reviewed. Independent source review and Contrast policy
  reproduction remain required for full build-to-deployment assurance and before
  updating the compiled pin or enabling newly added models in `AllowedModel`.
- Unverified CDN changes, manifests breaking any compiled limit, or unpinned
  models are never accepted, and there is never a plaintext fallback.

**Off switch:**

- Set `QUILL_PRIVATEMODE_AUTO_RELEASE=off` in the measured deployment
  environment to disable gateway sidecar polling, automatic release switching,
  and sidecar manifest polling / GitHub trust-root refreshes (this variable can
  only disable). With the off switch set, the gateway runs strictly on the
  compiled manifest (`source: compiled`) until a new measured image is shipped.

Pins reviewed and approved on 2026-10-16:

- Public source: `edgelesssys/privatemode-public` tag `v1.59.0`, commit
  `17ad265a79a39f30596ae2f12ec64ccbd9127275`.
- Proxy OCI index:
  `sha256:3cd4da0ee6ceee91ca84dde4e3e3f0e94e8b354d7c1d46987e4331a5c2f8bcff`.
- Embedded manifest SHA-256:
  `9f5ac6bf38431fb073c2185bd9b344140e776b4f7c32eee595716e9456bdec2a`.
- Contrast verifier: `v1.24.1`; Linux CLI SHA-256
  `257601578d45622889eabf8963dc5983e607671ce22b5fc7749a81dcd66c96dd`.
- Native models: `gpt-oss-120b`, `glm-5.3`, `glm-5.3-flash`,
  `deepseek-ocr-2`, `qwen3-embedding-4b`, `voxtral-mini-3b`,
  `whisper-large-v3`.

Pins are not themselves proof that a deployment passed: preserve independent
policy reproduction results and regional inference results with the release.

Historical v1.57 reproduction passed for all nine policy hashes in Cloud Build
`f291e343-c4a0-4580-b90c-6ea549ba5046` (2026-09-25, us-central1). The public
generated manifest is retained at
`gs://44325983244.cloudbuild-logs.googleusercontent.com/privatemode-policy-audit/f291e343-c4a0-4580-b90c-6ea549ba5046/generated-manifest.json`.

## Isolation, Usage, And Operations

The child receives no inherited API keys or cloud credentials. Its request key
arrives only in Authorization over pinned loopback TLS. Cert/key/manifest use
sealed memfds. The temporary directory holds only public attestation collateral.
Vendor stdout/stderr are discarded. Lifecycle events contain version, manifest
hash, exit code, and restart delay, not prompt, response, thinking, or keys.
Do not forward raw vendor errors: they may incorporate untrusted upstream
response bodies. Request-stage HTTP failures preserve the status for fallback
and retry but replace the body with a fixed provider error.

The vendor proxy maps secret-setup failures to HTTP 401 even when credentials
are valid. The adapter preserves that status but distinguishes fixed reasons
`attestation_manifest_mismatch` and `attestation_verification` in boot probes
and redacted request errors. Unrecognized, malformed, oversized, or unreadable
errors remain generic. These labels are diagnostics, never authorization to
accept measurements. No raw error text is logged or returned.

`Verify Privatemode manifest` checks the public manifest hourly. It passes when
the live manifest matches the compiled pin or is a verified immutable release of
`edgelesssys/privatemode-public` (checked with `gh release verify-asset`, tag
`>=` the compiled version) that satisfies all compiled limits, and fails
otherwise. It never modifies repository pins or the catalog. A passing check
does not prove independent policy reproduction or that all serving clouds have
completed switching; fresh encrypted regional probes and `/health`
`privatemode_release` inspection remain required.

`privatemode.proxy_listening` is local readiness, not an attestation-success
claim. Upstream attestation happens lazily when a request supplies credentials;
the local readiness check does not wait for a collateral fetch. The supervisor
allows 60 seconds for the listener, removes dead clients on crash, and restarts
with 1-60 second backoff using the newest accepted manifest. Other providers do
not wait for it. Alert on repeated proxy exits, refused manifests
(`privatemode.release_refused`), sidecar check failures (logged once per reason
or digest change and exposed on `/health` as `privatemode_release.last_check`
and `last_check_at`), and existing provider synthetic failures; never
bypass signature or limit checks to recover a failed probe.

Once per enclave boot, and again after each accepted release switch, three fixed
synthetic requests verify the encrypted
path for the three probed chat models (`gpt-oss-120b`, `glm-5.3`,
`glm-5.3-flash`), including real usage and PONG output (allowing
case, quotes and trailing punctuation). OCR (`deepseek-ocr-2`), embeddings
(`qwen3-embedding-4b`), and transcription (`voxtral-mini-3b`,
`whisper-large-v3`) do not receive boot or release-switch probes.
Each is capped at 1,024 output tokens and 180 seconds, with no retries; these
are operator costs, never customer settlements. They run asynchronously and
do not block other providers. Only `privatemode.encrypted_probe` metadata
(model, success, fixed-vocabulary reason, HTTP status, input/output counts)
is logged, never content. The same bounded results are available as
`privatemode_probes` on `/health`, alongside `privatemode_release` (`tag`,
`sha256`, `source`, `last_check`, `last_check_at`), including on non-debug Nitro. Health reads
only this in-memory snapshot; it never triggers a provider call. Its `status`
remains enclave liveness, not provider readiness. Check each new instance and
its attestation/image identity, not an arbitrary load-balanced health response.
This is intentionally public operational metadata about public vendor model IDs,
not a secrecy boundary. "Dark" means not selectable/billable in the catalog;
it does not hide the open-source integration or its synthetic health evidence.
Require fresh success events for the new image in each serving region while
the public routes remain dark. A crash restart on the same manifest does not
repeat paid probes; a release switch to a new manifest clears stale probe
snapshots and runs a fresh set.
These costs apply per instance, not per region. Once regional evidence is
captured, `QUILL_PRIVATEMODE_BOOT_PROBE=off` in the measured deployment disables
future boot probes; this does not change request-time encryption or verification.

Prompt-cache salt is derived from the authorized workspace scope. Different
workspaces never deliberately share a salt; missing scope uses an explicit
cryptographically random per-request salt. Usage, cached input and reasoning follow the shared
streaming and settlement pipeline. Missing usage or a truncated stream cannot
produce a successful terminal event. GLM accepts low/high/max effort; GPT OSS
accepts low/medium/high. Unsupported explicit settings return an error rather
than silently using maximum effort.

## Rollout Gate

1. Reproduce the release workload policies with the pinned Contrast CLI and
   public `deployment.yaml`; compare every generated policy hash to the pinned
   manifest. Review source changes, model-volume verity roots, TCB reference
   values, and secret-release policy. Do not enable E2EE with unproven results.
2. Run full tests for `cloud_gcp,llm_multi`, `cloud_aws,llm_multi`, and
   `cloud_azure,llm_multi`, plus parent/tool tests and local Claude CLI Opus review.
3. Build the real scratch image. Run Linux tests tagged `live_provider_wave`:
   `TestLivePrivatemodePackagedStreaming` and
   `TestLiveManifestMismatchFailsClosed`. The latter must reject the changed
   manifest before inference. Use synthetic inputs and metadata-only evidence.
4. Provision `trustedrouter-privatemode-api-key` independently from the local
   operator source into each cloud. AWS uses `sync-secrets-to-aws.sh` with its
   regional replica; Azure uses `azure-sync-secrets.sh` and its sealed bundle.
   Azure's `QUILL_PRIVATEMODE_SECRET` stays empty until that bundle is sealed.
   The staged Azure bundle is `44f442fa31e84e2b853a7c84a3b1a546` (67 entries,
   all previous names preserved). Set `QUILL_AZURE_BUNDLE_VERSION` to that
   immutable version and `QUILL_PRIVATEMODE_SECRET=trustedrouter-privatemode-api-key`
   for its measured deployment; retain existing provider bindings including
   `QUILL_TELLUVIAN_SECRET=trustedrouter-telluvian-api-key`. Rebind the SKR policy
   through the deploy tool after rendering the new measured environment.
5. Deploy measured images through the reviewed regional drain/health/attestation
   workflows. AWS also needs its four allowlisted inference and collateral TLS
   tunnels (ports 8100, 8101, 8051, 8102) plus three additional sidecar TLS
   tunnels on ports 8148–8150 (`cdn.confidential.cloud`, `api.github.com`,
   `tuf-repo.github.com`) for automatic release refresh. Verify real encrypted
   requests in every serving region; a successful local Docker probe is not a
   Nitro/Confidential Space/ACI deployment test.
6. Only then remove quill-router's `ROLLOUT_HOLD`, set its Privatemode
   `provider_e2ee=True`, regenerate the priced manifest and provider OG, deploy
   the catalog, and smoke the public confidential filter with pinned providers.

The catalog is deliberately dark until step 6. Do not make it an ordinary
plaintext provider to work around a failed verification or unavailable cloud.

## Pin Updates

### 2026-12-20 v1.69 Deployment Drift

See the [v1.69 review](privatemode-v169-review-2026-12-20.md). It picks up the
Contrast 1.28.2 policy security fixes and a vLLM upgrade.

### 2026-12-16 v1.68 Deployment Drift

See the [v1.68 review](privatemode-v168-review-2026-12-16.md). It adds a TDX
host on a different Intel TDX module and a DeepSeek workload we do not route.

### 2026-12-11 v1.67 Deployment Drift

See the [v1.67 review](privatemode-v167-review-2026-12-11.md) for the
immutable inputs, recorded recovery-owner approval, and regional baseline.
An earlier success on a boot probe is not evidence after a deployment switch.
Never promote an unreviewed identity or refresh a serving pin from the CDN.

### 2026-12-02 v1.66 Deployment Drift

[The v1.66 review](privatemode-v166-review-2026-12-02.md) pins the new remote
manifest and keeps the reviewed v1.64 client. Contrast moves to v1.27.0, so
the guest firmware and kernel measurements (SNP launch digest, TDX MRTD,
RTMR1 and RTMR2) change, while every TCB floor and guest policy stays the
same. The recovery identity rotated again. The announced rejection of
logprob and beam-search fields did not ship in v1.66. Vendor-image
reproduction (v1.65 gate 5) remains open. The GitHub `schedule` trigger for
`Verify Privatemode manifest` ran only every few hours instead of hourly, so
this drift went undetected for about ten hours.

### 2026-11-30 v1.65 Deployment Drift

[The v1.65 review](privatemode-v165-review-2026-11-30.md) pins the new remote
manifest only and keeps the reviewed v1.64 client, because the v1.65 client
requires a startup API key and drops per-request credentials. The recovery
identity rotated again and the deployment adds output watermarking with
sampling clamps. The operator accepted both on 2026-11-30, together with the
vendor-built vLLM and unstructured-api images, which replace the upstream
projects' images and still need independent reproduction. The operator
waived Rollout Gate step 3 for this release: the packaged-image tests never
ran. Every serving region's boot probes passed on 2026-12-01 UTC (review gate
4), which with that waiver clears the quill-router route holds for lifting. A
green `pull_request` run of `Verify Privatemode manifest` skips the drift step
and is not drift evidence.

### 2026-11-15 v1.64 Candidate Review

[The v1.64 review](privatemode-v164-review-2026-11-15.md) records the newly
reproduced deployment and the operator's conditional recovery-identity approval.
Production promotion still requires packaged encrypted positive/negative tests,
current-head CI, and guarded regional qualification. Runtime manifest refresh
remains forbidden. Confidential aliases may retry only authorized verified
alternatives; an explicit model with no eligible alternative must fail closed.

### 2026-11-08 v1.63 Candidate Review

[The v1.63 candidate review](privatemode-v163-review-2026-11-08.md) tracks the
new deployment, changed recovery identity, reproduction and qualification
gates. It is not authorization to accept the new remote measurement. Keep
production fail-closed until the exact update is approved and deployed.

### 2026-11-04 v1.62 Deployment Drift

[The v1.62 review](privatemode-v162-review-2026-11-04.md) records independently
reproduced policy and image hashes, unchanged hardware requirements, the changed
recovery identity, and encrypted positive/negative qualification. This new
remote pin requires separate operator approval; a Chutes approval is not enough.
Keep production fail-closed until reviewed deployment is complete.

### 2026-11-01 v1.61 Deployment Drift

[The v1.61 review](privatemode-v161-review-2026-11-01.md) records the new
immutable deployment, independent policy/image reproduction, privacy review,
and encrypted positive/negative tests. Strict GPU OCSP and exact manifest
matching remain enabled. Regional rollout evidence must be verified separately.

### 2026-10-22 v1.60 Deployment Drift

The repair and its release evidence are tracked in
[the v1.60 review](privatemode-v160-review-2026-10-22.md). The provider changed
its immutable deployment, causing secret initialization to return 401 despite
valid credentials. The candidate replaces the old pin only after independent
policy reproduction. It also source-builds the MIT client using Go 1.26.10,
with bounded control-plane reads and secret-refresh deadlines. The review
distinguishes local qualification from completed regional production rollout.

### 2026-10-16 v1.59 Media Integration

Independent policy reproduction produced manifest SHA-256
`7366656041c20fa043dca6f4b44657bd1051e173fc60f9a4052c34859249f379`.
All eight workload policies and the reference values match the published
manifest. Seed-share ownership is deployment-specific, so those public keys
are not expected to match a locally generated deployment. The operator
explicitly approved the new published manifest, including its changed
measurements and recovery-owner key, before it was embedded. Immutable update
restrictions, strict GPU OCSP checks, sealed configuration, pinned loopback
TLS and unprivileged proxy isolation are unchanged.

Packaged Linux canaries using synthetic content passed OCR, embeddings at
1,024 and 2,560 dimensions, Whisper JSON and segment timestamps, and Voxtral
Mini JSON. The negative manifest test returned 401 before inference. Voxtral
Mini rejects verbose JSON upstream, so the public parser rejects timestamps
and verbose JSON before billing authorization. These are local release
qualification results, not evidence that production has deployed the pins.

Embeddings now carry provider restrictions into metadata-only authorization;
the confidential hostname enforces the same privacy floor as chat. Audio and
transcript contents stay in enclave memory. Privatemode transcription uses
reviewed per-minute prices converted from EUR, with the existing FX reserve.
Realtime, audio translation and audio question answering are not enabled.

### 2026-10-03 v1.58 Deployment Drift

The upstream v1.58 rollout changed the immutable manifest from namespace
`continuum-d7fecb` to `continuum-0a7a47`, rotated the seed-share owner key,
and removed the retired Kimi K2.6 workload. All eight remaining workload
policy hashes, roles, and workload secret IDs were independently reproduced
from public source `753fa3fe1f2321c71743dda54f2ebbb160f89e14` using the pinned
Contrast 1.24.1 CLI in Cloud Build
`618331bb-9777-4a48-a964-1fc1479d7cc5`. Evidence:
`gs://44325983244.cloudbuild-logs.googleusercontent.com/privatemode-policy-audit/618331bb-9777-4a48-a964-1fc1479d7cc5/generated-manifest.json`.

The SNP/TDX reference values and immutable-update restrictions are unchanged.
Model verity roots remain pinned. The reviewed workload patch adds Python
stack traces on engine RPC timeouts, not local variable or prompt dumps; its
new source hash remains checked before execution. GPU attestation and strict
OCSP settings remain required. The client and all three cloud Dockerfiles
now pin the matching v1.58 proxy by OCI digest.

A fresh v1.57 local encrypted request reproduced a manifest mismatch despite
successful catalog authentication. The vendor maps this secret-initialization
error to HTTP 401; it was not evidence that the API key had expired. The new
manifest and proxy passed local encrypted PONG/usage probes for all three
allowed models. Removing the coordinator policy still rejected inference.
These local results do not assert production rollout or replace per-region
smoke verification.

### 2026-09-25 AWS And Azure Rollout Evidence

Enclave source `3c0cb55932768a4ee78ad512e6da71c380465f3e` was deployed
before catalog activation. Each replacement host returned successful encrypted
boot probes for all three pinned models with nonzero input/output usage.

- AWS Paris: instance refresh `bf72fe33-9831-4da5-805b-bc9440445ed6`
  completed; hosts `i-0ca2894db26b3ee70` and `i-013f86cbdd7007491` passed.
- AWS Dublin: instance refresh `f0f4c291-bbf4-4d65-8dff-bfaa8f0202de`
  completed; hosts `i-0e836fc468f1e11a7` and `i-0d659cbcee0a5a82f` passed.
  Six fresh, nonce/channel-bound Nitro attestation samples through each
  regional load balancer accepted only the new PCR0. Both active ECS monitor
  pins were narrowed to that PCR0 after the rolls completed.
- Azure Dubai and Sydney: stable container groups passed encrypted probes and
  nonce/channel-bound MAA attestation. Traffic Manager targets are the stable
  groups; Sydney's direct regional DNS is restored to its stable group. The
  bootstrap key-release policy now accepts only the two new regional hostdata
  values, preserving each region's issuer binding.

The AWS and Azure trust records hold the exact resulting measurements.
This evidence does not assert catalog activation or completion of the separate
GCP workflow, and does not bypass the control-plane cross-cloud bake gate.

### 2026-09-26 Public API Verification

GCP enclave workflow `36176398643` and catalog deployment `36195743126`
completed successfully. The catalog change is quill-router PR #1336.
All three pinned models passed real streaming and non-streaming requests to
`api.trustedrouter.com`, with `provider.only=["privatemode"]`,
`allow_fallbacks=false`, and `min_privacy="confidential"`. All three
non-streaming generation records matched the returned token counts and settled
cost exactly. Streaming responses included usage, selected-provider metadata,
and `[DONE]`.

Three repeated synthetic GPT OSS requests used 7,102 input tokens. The second
and third reported 7,088 cached tokens; their total charges were 411 and 409
microdollars, versus 3,863 microdollars on the first request. These are bounded
smoke results, not throughput or uptime guarantees.

### 2026-09-26 Azure Secret Rotation Window

The Confidential AI credential rotation resealed the Azure bundle as
`44f442fa31e84e2b853a7c84a3b1a546`, replacing
`6749e31753114f5c9960094790fe233c`,
without changing its 67 secret names or the enclave image. The only change to
the 85 environment values rendered by `deploy-azure-aci.sh print-env` is
`QUILL_AZURE_BUNDLE_VERSION`. Isolated
Dubai and Sydney replacements passed pinned MAA signature, non-debuggable
workload, nonce, and TLS-channel checks before publication of their transition
measurements. Both also passed real Confidential AI inference, including a
streaming Sydney request. This key rotation does not change Confidential AI's
provider E2EE eligibility.

During the transition, the signed record retains the stable serving origins
and outgoing Dubai scalar pin. Only `accepted_hostdata` widens. Temporary
origins `quill-enclave-uaenorth-key0926.uaenorth.azurecontainer.io` and
`quill-enclave-australiaeast-key0926.australiaeast.azurecontainer.io` are
verified cutover targets, not permanent replacements for the producer's
configured stable origin names. The accepted set is:

- Outgoing Dubai: `3f5c6974ee303812f88378c83f142eb51c7ec0947509aa84bd2b5e59a0260c71`.
- Outgoing Sydney: `a93e56514aa1b33459d1259c85f8e5cde4ba16f2018eb7cd3b090a75dbe4fc5b`.
- Incoming Dubai: `1b6d04c7b8bed4ccbf372c0803aa07710a529be9b9c815e20d88dcb9c51089be`.
- Incoming Sydney: `f21ac89db6c13c78fc66e56f75ecfa37778714e9521150d57e1eb08325baa314`.

The SKR release policy also accepts all four, with each region's issuer
binding preserved. Both old and new Confidential AI keys authenticated during
preflight; do not revoke the old key before the running fleet finishes its
reload. Traffic Manager and Sydney's regional DNS initially remain on the
stable groups. After the signed accepted set is published, switch to verified
temporary origins, drain old connections, recreate and verify the stable
origins, return DNS, and only then narrow the policy and published records.
During temporary-origin routing, the per-region fields describe the named
stable origins; clients must validate live measurements against
`accepted_hostdata`, not the outgoing scalar. Re-capture with `--keep-accepted`
after verifying recreated stable origins if any outgoing workload still serves.
An unreachable stable origin makes capture fail closed even with that flag;
restore and verify both origins before publishing, rather than manufacturing a
partial record. Omit `--keep-accepted` only after both outgoing workloads are
gone, both stable replacements are verified, and DNS has returned to them.

### 2026-09-26 Azure Rotation Completion

The first DNS cutover completed by 03:05:10 UTC. The outgoing stable groups
remained available for the full 30-minute drain before recreation, starting at
03:36 UTC in Dubai and 03:41 UTC in Sydney. Both replacements used the same
image and policy as their verified temporary counterparts. Exact-origin MAA
verification passed signature, issuer, hostdata, non-debug, fresh nonce, and
same-TLS-channel binding checks. All three encrypted Privatemode boot probes
passed in each replacement. Confidential AI non-streaming inference in Dubai
and streaming inference in Sydney returned nonempty synthetic output, integer
usage, and a positive settled charge through the intended provider.

Traffic Manager returned to the stable origins and Sydney's regional DNS was
updated by 03:46:51 UTC; both stable targets were Online. Regional `narrow-live`
completed at 03:47:51 UTC with exactly the incoming Dubai and Sydney
measurements above, preserving each issuer binding. The final public record
was generated from both stable origins without `--keep-accepted`, retaining
the actual image source `3c0cb55932768a4ee78ad512e6da71c380465f3e`.
Temporary origins must remain available until at least 04:16:51 UTC for the
return-DNS drain; narrowing is safe before their deletion because they carry
the same two incoming measurements. This record does not assert their cleanup
or completion of the separate GCP rollout.

New discovery results do not extend the encrypted model allowlist. Repeat the
review/reproduction/probe gates for every vendor release, update Docker pins,
the embedded manifest and its tests together, and roll the enclave before
publishing newly eligible models. Existing pins failing against a vendor update
are an availability incident, not authorization to bypass attestation.

Primary references: [source and releases](https://github.com/edgelesssys/privatemode-public),
[verification](https://docs.privatemode.ai/security/attestation/overview/),
[encryption](https://docs.privatemode.ai/security/encryption/),
[model controls](https://docs.privatemode.ai/models/overview/).

## Rate limits (HTTP 429)

Privatemode counts requests, input tokens and output tokens for our whole
organization in fixed UTC minutes ([published limits](https://docs.privatemode.ai/rate-limits/)).
It does not count connections: each gateway already sends everything through one
attested proxy with kept-alive connections, so reusing more of them does not
raise the limit.

After a 429 the gateway goes to the next allowed provider at once. If Privatemode
is the last one, it waits for the next UTC minute (plus 1 to 16 seconds, to
spread the waiting requests) and asks again, at most twice. If that fails too,
the caller gets the 429 with a `Retry-After` for the next minute (not if the
provider of the route is hidden). It does not wait for a client that has left, in
a circuit breaker's probe, or for batch items and Pool grants, whose schedulers
decide on the next try. See
`enclave-go/cmd/enclave/provider_quota_wait.go`. More traffic than the quota
allows for several minutes needs a higher limit from Privatemode.
