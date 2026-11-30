# PrivateMode v1.65 deployment drift review

Status: manifest-only candidate pin, awaiting operator approval of the rotated
recovery identity and of the deployment changes listed below. The serving
client stays on the reviewed v1.64.0 source build.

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
  is not rebuilt here; same scope limitation as the previous upstream image.
- unstructured-api moves from `quay.io/unstructured-io` to a vendor Nix build.
  Not rebuilt here.
- Output watermarking: the glm-5.3, glm-5.3-flash and gpt-oss-120b workloads
  now run vLLM with a `dual_key_gumbel`
  watermark, and the inference proxy runs `--enforce-watermarking`. That proxy
  clamps sampling parameters (temperature at least 0.2, top_p at least 0.95,
  min_p at most 0.15, capped positive logit_bias) and logs, but still forwards,
  `top_logprobs`, `prompt_logprobs`, `bad_words`, `allowed_token_ids` and beam
  search until v1.66, when they will be rejected. The watermark key comes
  from a Kubernetes Secret file, which is not measured by the Contrast policy.
  It seeds sampling only and is not a confidentiality input, but customers
  asking these models for temperature 0 will now get 0.2 instead. This is a product
  change, not an attestation change.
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

This candidate therefore pins only the new remote manifest and keeps the
reviewed v1.64.0 client build (source archive `d7712bfb...`, Dockerfiles,
`build.sh` and the `version=v1.64.0` lifecycle log unchanged). Encrypted
qualification must confirm that the v1.64 client works against the v1.65
deployment and that the API edge still accepts the v1.64 client.

## Gates

1. Independent reproduction: `reproduce-privatemode-v165.yml` regenerates all
   eight policies and the reference values with the pinned Contrast v1.26.2 CLI
   and compares them to the evidence manifest (excluding only the recovery
   identity). It also rebuilds the five security-component images from source
   with Nix and checks them against `deployment.yaml`. See the PR for the run.
2. Operator approval of recovery-key fingerprint `7b100207...6b50` and of the
   watermark/sampling behavior change. Pending.
3. Encrypted positive/negative qualification of the packaged image (PONG and
   usage for gpt-oss-120b, glm-5.3, glm-5.3-flash; altered manifest rejected
   with 401 before inference). No CI workflow runs encrypted inference with
   the provider key today, so this gate is still open; it was not run locally.
4. Regional rollout through the reviewed GCP, AWS and Azure release workflows,
   then fresh `privatemode_probes` success on each new instance.

Runtime manifest refresh remains forbidden; no plaintext fallback exists.
