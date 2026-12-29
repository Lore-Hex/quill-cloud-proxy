# NEAR Cloud API gateway review, December 29, 2026 (UTC)

Managed `z-ai/glm-5.3-flash` requests failed from between 08:46Z and 09:13Z on
December 29. NEAR's attested Cloud API gateway reported a new compose hash, which
the policy refuses. This review covers that gateway only. The
[December 28 review](near-ai-policy-review-2026-12-28.md) still covers the
dedicated worker, and its end date (`reviewedUntil`, 2027-01-04 10:15Z) is
unchanged.

## Gateway

Compose `efe336dd37af641ca30fadf454560db472f7a9befa3c069d04bcd57f406f74e3`
replaces `38d1e260b4dde4952181d87634cda510ea5fffe0e682a1aa5f005373f9f59692`.

The only difference is the `nearaidev/cloud-api` image, named three times: once
for the API and once for each of the two usage signing helpers. Putting the old
digest back in those three places in the new `app_compose` text gives exactly the
SHA-256 `38d1e260...`. Two gateway instances were read; both report this compose.
The MRTD, RTMR0, RTMR1, RTMR2 and OS image hash equal those of December 28.

- Old image: `1742389d668462b3f11a01958b766934625734459cf20ff29d8c78a21147c1c9`,
  commit `9b16f5ffc82e481a6e1480be8920cf486f9fad0d`, reviewed on December 19.
- New image: `cca18b4f239f3b3213afec17c2becc7395ad0caefe42bc28ae9216feb8b39a5c`,
  commit `c02b2605f6ecd4f6fe3235846e4a7b3751e011a1`, NEAR's release
  [prod-20261228-c02b260](https://github.com/nearai/cloud-api/releases/tag/prod-20261228-c02b260).

The image signature and the SLSA provenance verify for
`nearai/cloud-api/.github/workflows/build.yml@refs/heads/main` with the GitHub
Actions OIDC issuer, and the provenance names that commit. This is NEAR's build,
not a local rebuild.

## Source change

[Eight commits](https://github.com/nearai/cloud-api/compare/9b16f5ffc82e481a6e1480be8920cf486f9fad0d...c02b2605f6ecd4f6fe3235846e4a7b3751e011a1).
What was looked at is the part a v4 chat request passes through:

- The NEAR backend client: requests with an ephemeral model key, which ours are,
  take a path of their own that makes one attempt. That file is unchanged. The
  changes are to embeddings and to requests without such a key.
- The certificate pins of NEAR's backends: instances may share a certificate. The
  set is replaced only when every probe was verified and came over a connection
  with the attested certificate. Only verified certificates enter it, as before.
- The input estimate counts more fields. It still skips v4 envelopes.
- No changed line names the cache salt, so the partitioning described in the
  December 19 review stands.

The rest is mostly Chutes and Tinfoil verification inside NEAR's gateway. Accepted
Chutes measurements now come from NEAR's runtime configuration, and Tinfoil models
are accepted by registry project, without a check of the model's measurements. Our
policy accepts only the dedicated NEAR worker, so our requests cannot use either.

## Dedicated worker

Unchanged: compose hash `d7871cce...`, the reviewed instance ID, and the 117
actions reviewed on December 28.

## Checks

A credential-free SDK verification of the live service at 13:01Z with this policy
accepted the new gateway, both dedicated workers and the signed catalog, and
refused the three shared workers. After release, make one managed request and
check its receipt.
