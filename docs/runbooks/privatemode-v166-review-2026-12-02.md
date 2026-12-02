# PrivateMode v1.66 deployment drift review

Status: candidate. Not yet merged and not yet serving. Every serving
gateway that boots with the v1.65 pin fails closed against the new
deployment. The serving client stays on the reviewed v1.64.0 source build.

## Cause

PrivateMode published v1.66.0 on 2026-12-01 at 18:08Z (public source
`edgelesssys/privatemode-public` tag `v1.66.0`, commit
`ca992e8870de713c4640d7509e03539a4638b6dd`). It replaced deployment
`continuum-c26fa4` with `continuum-18eefe`. The CDN manifest was last modified
at 2026-12-01 17:52Z. Our embedded v1.65 manifest correctly rejects the new
policies, so encrypted requests and boot probes fail closed with HTTP 401
`attestation_manifest_mismatch`. This is deployment drift. It is not an
API-key failure and not a QCP regression.

The GCP enclave release of `cb610fbb` exposed the drift but did not cause it.
`git diff 4cae5bf1 cb610fbb -- enclave-go/internal/privatemode` is empty, and
the embedded manifest in both commits hashes to the v1.65 pin
`abb3e079...f02a`. Boot probes run once per enclave boot, so the gateways that
booted before 17:52Z kept reporting their earlier v1.65 successes on `/health`
until the `cb610fbb` rollout replaced them. Gateways on other clouds that have
not rebooted since then still show stale successes, but their live requests
fail the same way.

The scheduled drift check did not alert. Its last scheduled run, at
2026-12-01 06:50Z, came before the upstream change, and no scheduled run has
been recorded since then. The later green runs were `pull_request` runs, which
skip the drift step by design.

## Immutable inputs

- Live manifest: `https://cdn.confidential.cloud/privatemode/v2/manifest.json`,
  SHA-256 `28bf838e62995e6296828ef78ae82c4f7aa25a189d177ded1c362d943a815c6c`
  (fetched 2026-12-02 03:45Z, S3 version `vcszwWxcaZHcRmpeI1qNOAZshUH4HskX`).
  The same bytes are in `docs/evidence/privatemode-v166-candidate-manifest.json`.
- Previous pin (v1.65): `abb3e07962fa2fe26d9c0dab72e1dfef95a1dc7cf42c206588255456e447f02a`.
- Source archive SHA-256 (codeload tarball of the commit above):
  `15bbe2cab4a8a5f727886bb73bec1d8fd5057ce510149125edca85dc27db2795`.
- Contrast: **v1.26.2 to v1.27.0** (released 2026-11-29). Linux CLI SHA-256
  `c0e711df8a31455c28aa7f74b3d3886451673a8dfb6a4175d87b85bec97220d3` (it
  matches the digest GitHub publishes for the release asset). Coordinator image
  `ghcr.io/edgelesssys/contrast/coordinator:v1.27.0@sha256:790c4fb0...91e8`.
- `generate-manifest.sh`, `adjust-manifest.sh` and
  `snp-guestpolicy-patch.json` are byte-identical to v1.65.

## Manifest diff

- All eight policy hashes change. The same eight workloads remain:
  coordinator, secret-service, unstructured-api, gpt-oss-120b, glm-5.3,
  glm-5.3-flash, deepseek-ocr-2 and whisper-qwen3-voxtral. Apart from the
  hashes, only the namespace in the SANs and workload secret IDs changes.
- **`ReferenceValues` change, unlike v1.65.** The changed fields are the SNP
  `TrustedMeasurement` (launch digest), TDX `MrTd`, and TDX `Rtmrs[1]` and
  `Rtmrs[2]`. Every floor and requirement is byte-identical: SNP `MinimumTCB`
  (bootloader 12, TEE 0, SNP 30, microcode 88), `MinimumMitigationVector`
  1023, `GuestPolicy` (debug off, SMT off, single socket),
  `PlatformInfo`, `AllowedChipIDs`, TDX `MinTCBEvaluationDataNumber` 21,
  `MrSeam`, `Rtmrs[0]`, `Xfam` and `AllowedPIIDs`. These are the guest
  firmware, kernel and command-line measurements of the Contrast pod VM. The
  values change because Contrast v1.27.0 ships a new guest image (Kata 4.3.1,
  kernel 6.18.35 to 6.18.60 for CVE-2026-98432). There is no hardware, TCB or
  policy downgrade. Gate 1 reproduces these values from the pinned Contrast
  CLI instead of taking them on trust.
- `WorkloadOwnerKeyDigests` stays absent (immutable deployment).
  `MinimumAPIVersion` is absent (see the client section).
- Recovery-owner (`SeedshareOwnerPubKeys`) key SHA-256 changes from
  `7b10020778d0f111b83413d773494ea43dfd5480a9d5632b66d3ecb41afb6b50` to
  `628f58c2d5a1b03553397bcd7b57e6e35e02742dca8ba4270cfa57b1a165bf16`. This is
  the same kind of rotation as every release since v1.62. This identity cannot
  be reproduced from source.

## Source and deployment changes reviewed

The v1.65 to v1.66 source diff touches 34 files.

- Contrast SDK and CLI move to v1.27.0. The SDK is now its own Go module
  (`contrast/sdk v0.27.0`), and `contrastsdk.New` takes a new argument, which
  PrivateMode passes as `""`. The go-sev-guest and go-tdx-guest forks are now
  direct dependencies, not `replace` directives.
- The secret-service user API and the inference proxy now require the mTLS
  client certificate to carry DNS SAN `apigateway`
  (`internal/mtls/authz.go`). This hardens the vendor's API edge: only its
  gateway may call these services. It narrows the server side and does not
  affect what our client attests.
- The inference proxy now forwards only `Accept`, `Content-Type` and the
  request ID header to vLLM, and drops all other headers. This stops a header
  set outside the TEE (such as a future `X-Cache-Salt`) from moving a request
  into another tenant's prefix cache. It is a privacy improvement.
- The attestation agent parses the newer NVIDIA `NVDAOD` opaque-data format
  (needed for driver 620.70.06, up from 610.57.04) and adds bounds checks.
  Strict GPU OCSP is unchanged.
- vLLM image digest `27184770...36ff` changes to `7583b241...e545` under the
  same vendor Nix build scheme. The change adds a WebAssembly-sandboxed FFmpeg
  audio decoder for transcription uploads (`vllm/nix/privatemode/audio-decoder.*`,
  built from source, with no prebuilt binaries in the tree) and new audio
  decode limits (`VLLM_MAX_AUDIO_DECODE_*`, measured in the policy).
  unstructured-api digest `fb8555b8...` changes to `d47c9a54...`. Neither
  image is rebuilt here. Both stay under the open v1.65 gate 5 condition.
- Workload CPU requests change from 3 to 4, and `replicas: 1` is now explicit.
  Neither has a security effect.
- The watermark and its sampling clamps are unchanged.
  `inference-proxy/internal/adapter/inference/watermark.go` and `adapter.go`
  are byte-identical to v1.65. **The rejection of `top_logprobs`,
  `prompt_logprobs`, `bad_words`, `allowed_token_ids` and beam search that the
  v1.65 code announced "from v1.66" did not ship in v1.66.** Those fields are
  still logged and forwarded. Nothing about them changes for our callers in
  this release. The announcement still stands, so a later release may reject
  them.

## Client compatibility (v1.64 client against the v1.66 deployment)

The serving client stays on the reviewed v1.64.0 source build. The reasons
in the v1.65 review still apply: the newer client needs a startup API key and
drops per-request credentials. The v1.64 client still talks to Contrast
through its older SDK. Contrast v1.27.0 adds
`coordinator: enforce MinimumAPIVersion on gRPC API` (contrast#2771). The
coordinator rejects older API versions only when the manifest sets
`MinimumAPIVersion` (`coordinator/internal/httpapi/versiongate.go`: an empty
pin passes). The v1.66 manifest does not set it, so the coordinator does not
version-gate the v1.64 client. The manifest JSON keeps the same top-level and
reference-value fields that the older SDK parses. The secret exchange goes
through PrivateMode's API edge, which is the new `apigateway` SAN holder. Our
client does not present that client certificate itself, and it did not before.

None of this is proof. Only an encrypted request shows that the v1.64 client
works against v1.66. As with v1.65, no CI job runs encrypted inference with
the provider key, so gate 3 below is the check. If a fresh boot probe fails
with anything other than success after rollout, re-hold the routes. Do not
loosen verification.

## Gates

1. Independent reproduction: `reproduce-privatemode-v166.yml` regenerates all
   eight policies and the reference values with the pinned Contrast v1.27.0
   CLI. It compares them with the evidence manifest, excluding only the
   recovery identity. It also rebuilds the five security-component images from
   source with Nix, without vendor caches, and checks them against
   `deployment.yaml`. See the PR for the run.
2. Operator approval: needed for recovery-key fingerprint `628f58c2...bf16`.
   Standing approval covers the vLLM and unstructured-api digest bumps under the
   existing gate 5 condition. The Contrast guest-image measurement change is
   within the re-pin procedure if gate 1 reproduces it.
3. Encrypted positive/negative qualification: PONG and usage for gpt-oss-120b,
   glm-5.3 and glm-5.3-flash with the v1.64 client, and the old manifest
   rejected with 401 before inference. The negative case is already shown in
   production: the `cb610fbb` GCP gateways report the v1.65 pin rejecting
   v1.66 with 401 `attestation_manifest_mismatch` before inference. The
   positive case can be shown only after deployment, by gate 4.
4. Regional rollout through the reviewed GCP, AWS and Azure release workflows,
   then fresh `privatemode_probes` success on each new instance, probed by its
   own address.
5. Carried over from v1.65: reproduce the vendor-built vLLM image
   (`7583b241...e545`) and unstructured-api image (`d47c9a54...`) from public
   source without the vendor's binary cache. Open.

Runtime manifest refresh remains forbidden, and no plaintext fallback exists.
