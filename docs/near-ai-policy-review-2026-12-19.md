# NEAR GLM Gateway review, December 19, 2026 (UTC)

NEAR [retired Direct on Dec 18](https://docs.near.ai/cloud/guides/direct-to-gateway).
Do not restore the old direct domain by adding more retries or approving the
shared pool. This change is for the GCP multi-provider managed
`z-ai/glm-5.3-flash` route only. It does not release the router hold.

## Admission

Use NEAR's [Go SDK](https://github.com/nearai/inference-sdk/tree/52e75022cfc66a70d8d52fc235316a25cbcd7ed5/go)
in a single-use process in the measured image. Require TLS-bound gateway
attestation, a fresh ephemeral worker key, NVIDIA evidence, UpToDate CPU
status including the compose manager, pinned deployment history and the SDK's
production Golden Measurements signature, time and revocation checks.
The gateway receives an E2EE v4 payload. The earlier single TLS connection
to Direct is not this protocol: the SDK pins the verified gateway SPKI and
only the selected attested model key can decrypt the inner request.
The API key, model name and routing metadata are not hidden from NEAR's gateway.

- Gateway compose: `38f2b5bb0a6d02b3639073dd833913122dc43fc30afcb874c23ad60db7c895c1`.
  The first rollout's `f8d01d5b5d8ba4b1f594a7bb92a9283f339435fd1da044860febaa9dc4a95e5d`
  no longer matched at the pre-listing check. No routing hold was lifted.
- Dedicated compose: `d7871cce53c04f1ceae14ec277e2c33b83d275ce0ee8158bac3362113d67f19b`.
  The full 108-action history is pinned in policy.go. The active GLM
  [deployment](https://github.com/nearai/cvm-compose-files/blob/4995487837a54772d915aa66263f9c49c5773a8f/prod/glm-5.3-flash-vllm-pd2x2.yaml)
  hashes to `41e6a743c1632eedd51f509f64cd35d84079bf77468f5662bb7fff5d80548869`.
  Reviewed signed provider builds, not independently rebuilt inference images.
- Worker boot: dstack-nvidia 0.5.15, SHA256 of sha256sum.txt
  `3bb7d262416f47db06855d7b7cf7d380538747206014b3c0adcddfef9b7c4ef2`.
  Recomputed MRTD, RTMR1 and RTMR2; RTMR0 from the previously reviewed shape.
- Shared compose `e4b83d92...` is not approved. It passed hardware verification,
  but its active `prod/pack-small-models.yaml` hash `b36684bd0642...` was
  absent from the [signed snapshot](https://github.com/nearai/golden-measurements/releases/tag/prod-2026-12-18).
  Refuse it even if a future snapshot adds it. Never derive new pins from a
  responding host alone.

## Gateway rotation check

The signed [production catalog](https://github.com/nearai/golden-measurements/releases/tag/prod-2026-12-18)
includes both Cloud API images. Four separate TLS-bound attestations on
December 19 returned the new deployment with UpToDate TCB and passed the
catalog. The catalog checks individual images, not the exact compose.
To check the full deployment independently, replace exactly three occurrences
of the new `nearaidev/cloud-api@sha256:` digest in the authenticated raw
`AppCompose` with the previous one, without reserializing. The SHA-256 of the
result must equal the original reviewed gateway pin. It did.

- Old image: `60e0abbc7d01d200341277fc6198280cf3d419f7a4e0a1422472be346e0cbf22`.
- New image: `1742389d668462b3f11a01958b766934625734459cf20ff29d8c78a21147c1c9`.
  The [source change](https://github.com/nearai/cloud-api/compare/0b9a3756b1f2247f729f3ccc6fab275067422b22...9b16f5ffc82e481a6e1480be8920cf486f9fad0d)
  includes v4 ephemeral routing. Verified the image signature and SLSA
  provenance for `nearai/cloud-api/.github/workflows/build.yml@refs/heads/main`
  against commit `9b16f5ffc82e481a6e1480be8920cf486f9fad0d`.
- Unchanged ingress `9e9aacb7866a06aa6959fe1c6064f4c3ed62609af35e955df1b95e7325578435`
  verified against `nearai/cvm-ingress/.github/workflows/build-push.yml@refs/heads/main`
  commit `5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9`. Both checks used the
  GitHub Actions OIDC issuer. These are provider builds, not local rebuilds.

Only the new gateway is accepted. The dedicated worker, its deployment
history and boot measurements, encryption and receipt requirements are
unchanged. A subsequent rotation requires review before unholding.

## Cache isolation

NEAR's [verification guide](https://near.ai/blog/assume-were-lying-how-to-verify-private-ai)
describes shared prefixes. Do not rely on the upstream Cloud account to
partition TrustedRouter customers. The measured gateway derives the inner
cache salt from the authorized workspace, with a fresh random value when
there is no scope. The helper requires it before sending the encrypted v4 body.
The signed proxy image `976f147a...` maps to
[the v4 partitioning logic](https://github.com/nearai/inference-proxy/blob/0143b9ed93f6848b21b897d14bd94d8505758e15/src/cache_salt.rs)
applied after decryption. Recheck that path when changing releases.

Three synthetic helper requests with the same 1,176-token input in scopes
A, A, B returned verified worker receipts and 0, 1,088, 0 cached tokens.
This tests separation for these requests, not the lifetime of cached data,
the entire logging path or deployment of this change on TrustedRouter.

## Limitations and checks

No retries, redirects, ordinary HTTP or Direct fallback. Checked operations
that cannot delegate to an external helper must be refused. The transport
buffers up to 32 MiB of decrypted events until the encrypted wire stream's
provider_tee signature verifies. This increases time to first visible token.
No inference bytes, credentials, or provider error bodies in diagnostics.
Synthetic provider checks passed for JSON and SSE, including usage and the
worker receipt. A wrong worker pin failed before inference. These checks are
not evidence that a TrustedRouter fleet is serving the change.

Before unholding, verify the actual GCP release, attestation and credentials,
review the provider retention scope and active deployment, then check a
managed NEAR-only request with no fallback and its billing receipt. Do not
extend eligibility to other clouds, models or BYOK based on this evidence.
