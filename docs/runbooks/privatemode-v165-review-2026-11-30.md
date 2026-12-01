# PrivateMode v1.65 deployment drift review

Status: pinned on main on 2026-11-30 and serving in every region since
2026-12-01 00:42Z, when the AWS rollout finished (GCP and Azure since
2026-11-30). The operator accepted the
rotated recovery identity, the watermark and sampling change, and running the
vendor-built serving images before anyone has reproduced them (see Gates).
Gate 4 passed, so the quill-router PrivateMode route holds can be lifted. The
operator waived gate 3: its packaged-image tests never ran, and only its
positive case was shown, after deployment, by the gate 4 boot probes. Still
open: reproducing the vendor-built images (gate 5). The serving client stays
on the reviewed v1.64.0 source build.

## Cause

PrivateMode published v1.65.0 on 2026-11-28 at 20:41Z (public source
`edgelesssys/privatemode-public` tag `v1.65.0`, commit
`b3f71a19af2a9fc19bd147e28edb84cce4ee2c34`) and replaced deployment
`continuum-13d78c` with `continuum-c26fa4`. Our embedded v1.64 manifest
correctly rejects the new policies, so every encrypted request and boot probe
fails closed with HTTP 401 `attestation_manifest_mismatch`. This is deployment
drift, not an API-key failure.

The scheduled drift check first failed at 2026-11-28 22:46Z and failed on every
scheduled run afterwards. The green `Verify Privatemode manifest` run at
2026-11-30 06:44Z was a Dependabot `pull_request` run, which only runs the
unit tests and skips the upstream drift step by design. It was not evidence
that the drift had cleared. The `Reproduce Privatemode v1.63/v1.64` runs at the
same time re-verified their own retained evidence manifests, not the live one.

## Immutable inputs

- Live manifest: `https://cdn.confidential.cloud/privatemode/v2/manifest.json`,
  SHA-256 `abb3e07962fa2fe26d9c0dab72e1dfef95a1dc7cf42c206588255456e447f02a`
  (fetched 2026-11-30; identical bytes are in
  `docs/evidence/privatemode-v165-candidate-manifest.json`).
- Previous pin (v1.64): `d63eb5cf91cb3079fe25a848573a4d0e9d869f462dab4f71fd02bdb372f8e833`.
- Source archive SHA-256 (codeload tarball of the commit above):
  `2f289b0c28e73c8864e9a1e1550e92ecd4ef35a7246e33b517bb276df39443a5`.
- Contrast: unchanged, v1.26.2 (`scripts/contrast-version`, coordinator image
  digest `af42f490...2f81` unchanged). `generate-manifest.sh`,
  `adjust-manifest.sh` and `snp-guestpolicy-patch.json` are byte-identical to v1.64.

## Manifest diff

- All eight policy hashes change; the same eight workloads remain (coordinator,
  secret-service, unstructured-api, gpt-oss-120b, glm-5.3, glm-5.3-flash,
  deepseek-ocr-2, whisper-qwen3-voxtral). Only the namespace in SANs and
  workload secret IDs changes besides the hashes.
- `ReferenceValues` (SNP and TDX) are byte-for-byte unchanged: no hardware,
  firmware, TCB or mitigation-vector change, so no policy downgrade.
- `WorkloadOwnerKeyDigests` stays absent (immutable deployment).
- Recovery-owner (`SeedshareOwnerPubKeys`) key SHA-256 changes from
  `e734bea0d88af2fae66bbab9466552f98eff746d3ae2080094f8629cc654f53f` to
  `7b10020778d0f111b83413d773494ea43dfd5480a9d5632b66d3ecb41afb6b50`.
  As in every previous release, this identity cannot be reproduced from source
  and needs explicit operator approval.

## Source and deployment changes reviewed

- Serving image: the seven vLLM workloads move from the upstream
  `docker.io/vllm/vllm-openai:v0.32.0` image plus hash-checked runtime patches
  to `ghcr.io/edgelesssys/vllm:nix@sha256:27184770...36ff`, built from the
  vendored `vllm/` tree in the public source. The former runtime patches are
  now in that tree. Network restriction (`restrict-vllm-network.py`, now inside
  the image), per-model UIDs, `setpriv` dropping all capabilities with
  `no_new_privs` are kept in `vllm/nix/privatemode/entrypoint.sh` and enabled
  in every workload (`PRIVATEMODE_RESTRICT_NETWORK=1`, no `PRIVATEMODE_DEV`).
  `readOnlyRootFilesystem` now applies to 12 containers (was 5).
  The vLLM image needs far more build resources than a GitHub runner has, so it
  is not rebuilt here. This is not the same limitation as before. v1.64 ran the
  vLLM project's own image, built by a party independent of the vendor, and the
  vendor's changes were confined to public patches and add-on files whose
  hashes the measured deployment checked. v1.65 runs an image the vendor built. No one outside the
  vendor has reproduced it, and GitHub holds no build provenance attestation
  for this digest (checked 2026-11-30). Code in the plaintext prompt path could
  therefore differ from the published `vllm/` tree without showing in
  `deployment.yaml`. The digest is pinned and the Nix build is public, so a
  difference would be detectable afterwards.
- unstructured-api moves from the upstream
  `quay.io/unstructured-io/unstructured-api:0.1.16` image to the vendor Nix
  build `ghcr.io/edgelesssys/privatemode/unstructured-api:v1.65.0@sha256:fb8555b8...`.
  It also handles plaintext documents, and it is not rebuilt here either.
- Output watermarking: the glm-5.3, glm-5.3-flash and gpt-oss-120b workloads
  now run vLLM with a `dual_key_gumbel`
  watermark, and the inference proxy runs `--enforce-watermarking`. That proxy
  clamps sampling parameters (temperature at least 0.2, top_p at least 0.95,
  min_p at most 0.15, capped positive logit_bias) and logs, but still forwards,
  `top_logprobs`, `prompt_logprobs`, `bad_words`, `allowed_token_ids` and beam
  search until v1.66, when they will be rejected. The watermark key comes
  from a Kubernetes Secret file, which is not measured by the Contrast policy.
  The measured inline loader accepts only a decimal integer below 2^64 from
  that file; every other watermark parameter comes from the measured
  configuration. It seeds sampling only and is not a confidentiality input:
  it reveals neither prompts nor outputs. Whoever holds the key (the vendor and
  its cluster administrators) can detect from output tokens alone that a text
  came from one of these three models on PrivateMode. Because the key is not
  measured, the vendor could in principle give one pod its own key and route a
  single API customer to it, which would make that customer's outputs
  distinguishable. Customers asking these models for temperature 0 now get
  0.2. This is a product change, not an attestation change.
- New inference-proxy request validators cap logit_bias, allowed_token_ids,
  stop_token_ids and bad_words sizes (engine-crash hardening).
- No change to `attest`, `secretclient` or the Contrast SDK version, so the
  client-to-coordinator secret exchange protocol is unchanged.

## Why the client is not bumped to v1.65

The v1.65 `privatemode-proxy` makes `--api-key` required, attests at startup
with that configured key, and no longer offers the per-request bearer token to
the secret manager. It also returns attestation failures as HTTP 500 instead of
401. Our launcher deliberately starts the child with no API key and passes the
key only per request over pinned loopback TLS, and our adapter classifies the
401. Adopting v1.65 would mean either putting the key into the child process
or redesigning that boundary, which needs its own review. The removed camelCase
flags do not affect us; we already use the kebab-case flags.

This pin therefore covers only the new remote manifest and keeps the
reviewed v1.64.0 client build (source archive `d7712bfb...`, Dockerfiles,
`build.sh` and the `version=v1.64.0` lifecycle log unchanged). Encrypted
qualification must confirm that the v1.64 client works against the v1.65
deployment and that the API edge still accepts the v1.64 client. The gate 4
boot probes showed both for the three chat models.

## Gates

1. Independent reproduction: `reproduce-privatemode-v165.yml` regenerates all
   eight policies and the reference values with the pinned Contrast v1.26.2 CLI
   and compares them to the evidence manifest (excluding only the recovery
   identity). It also rebuilds the five security-component images from source
   with Nix and checks them against `deployment.yaml`. See the PR for the run.
2. Operator approval: given on 2026-11-30 for recovery-key fingerprint
   `7b100207...6b50`, for the watermark and sampling change, and for running
   the vendor-built vLLM and unstructured-api images before they are
   reproduced, on the condition in gate 5.
3. Encrypted positive/negative qualification of the packaged image (PONG and
   usage for gpt-oss-120b, glm-5.3, glm-5.3-flash; altered manifest rejected
   with 401 before inference). No CI workflow runs encrypted inference with
   the provider key, and it was not run locally, so the runbook's Rollout Gate
   step 3 was not met before deployment. The operator chose on 2026-11-30 to
   merge and roll out without it. The positive case will be each new
   instance's encrypted boot probe in gate 4. For the negative case, the GCP
   gateways that booted after the provider switched report the v1.64 pin
   rejecting this deployment with 401 `attestation_manifest_mismatch` before
   inference (their `/health`, 2026-11-30). Waived, not met. The packaged-image
   tests (`TestLivePrivatemodePackagedStreaming`,
   `TestLiveManifestMismatchFailsClosed`) never ran. The positive case was
   shown only after deployment, by the gate 4 boot probes. The negative case
   was seen only on those pre-rollout gateways, still pinned to v1.64 and
   running the same client build; the boot probes cannot show it.
4. Regional rollout through the reviewed GCP, AWS and Azure release workflows,
   then fresh `privatemode_probes` success on each new instance. Met on
   2026-12-01 (UTC). Checked at about 00:55Z, every serving gateway's
   `/health` reported success, with input and output token counts, for
   gpt-oss-120b, glm-5.3 and glm-5.3-flash:
   - GCP: all eight gateways (us-central1, us-west1, us-east4 and
     europe-west4, two each), each probed by its own address. All run
     `gcp-release-96002b31` (digest `4d3779ab...`).
   - Azure: both serving regions (UAE North and Australia East), on the
     `96002b31` measurement.
   - AWS: both instances in eu-west-1 and in eu-west-3, on EIF `2ca21e2b`
     (PCR0 `cff172f2...`). They were probed through each region's load
     balancer. Cross-zone balancing is off, so each zonal address reaches
     exactly one instance.

   The boot probes exercise only those three chat models. `deepseek-ocr-2`,
   `qwen3-embedding-4b`, `voxtral-mini-3b`, `whisper-large-v3` and the
   unstructured-api document path are not probed. Of these, `deepseek-ocr-2`
   is the only one among the routes quill-router held on 2026-11-30.

   The AWS release passed its candidate checks before the fleet refresh. Its
   TLS cache key and both attested bootstrap keys then narrowed to the new
   image's PCR0, with the old image refused.
5. Reproduce the vendor-built vLLM and unstructured-api images from the public
   source without the vendor's binary cache. If either digest does not match
   `deployment.yaml`, hold the PrivateMode routes again (quill-router
   `OPERATOR_HELD_PROVIDER_MODELS`) until the difference is explained. Open.

Runtime manifest refresh remains forbidden; no plaintext fallback exists.
