# NEAR Cloud API gateway review, December 25, 2026 (UTC)

The managed `z-ai/glm-5.3-flash` route failed verification again from 03:14Z on
December 25. NEAR's attested Cloud API gateway reported a new compose hash. This
review covers that gateway only. The
[December 24 review](near-ai-policy-review-2026-12-24.md) still covers the
dedicated worker, and its end date (`reviewedUntil`, 2026-12-31 19:00Z) is
unchanged.

## Gateway

Compose `38d1e260b4dde4952181d87634cda510ea5fffe0e682a1aa5f005373f9f59692`
replaces `a01a501d51f8f4873c6498fe1bf895d545af7146d4dbff3c4d8ef10b4920b790`.

The only difference is that the setting `CLOUD_API_PQ_ORGANIZATIONS` is gone: its
line in the `cloud-api` environment
(`CLOUD_API_PQ_ORGANIZATIONS=${CLOUD_API_PQ_ORGANIZATIONS:-}`) and its name in
`allowed_envs`. Putting both back into the new `app_compose` text gives exactly
the SHA-256 `a01a501d...`. So the images, including
`nearaidev/cloud-api@sha256:1742389d...` reviewed on December 19, are the same.

In that image's source
([`PqAccess`](https://github.com/nearai/cloud-api/blob/9b16f5ffc8/crates/config/src/types.rs)),
the setting lists the organizations that may make post-quantum requests. An empty
list permits none. Without the setting, all may, if `CLOUD_API_PQ_ENABLED` is
true. The compose file's default for that is false; the value NEAR uses is not in
the measured text. Our requests use v4 with an Ed25519 key, and this change does
not touch how they are encrypted or verified.

## Dedicated worker

Unchanged in the reports read at 03:39Z to 03:43Z: compose hash `d7871cce...`, the
reviewed instance ID, and the 115 actions of the December 24 fixture.

## Checks

A credential-free SDK verification of the live service at 03:43Z with this policy
passed: the new gateway, both dedicated workers, NVIDIA evidence and the signed
catalog. The three shared workers were refused. After release, make one managed
request and check its receipt.
