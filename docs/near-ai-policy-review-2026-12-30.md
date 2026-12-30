# NEAR Cloud API gateway review, December 30, 2026 (UTC)

Managed `z-ai/glm-5.3-flash` requests failed from between 08:47Z and 09:00Z on
December 30. NEAR's attested Cloud API gateway reported a new compose hash, which
the policy refuses. This review covers that gateway only. The
[December 28 review](near-ai-policy-review-2026-12-28.md) still covers the
dedicated worker, and its end date (`reviewedUntil`, 2027-01-04 10:15Z) is
unchanged.

## Gateway

Compose `e3c3fa00bff8be50c7342431af1c5c8fe0ce8ad0a2458839a15a0feecb3eb7ae`
replaces `efe336dd37af641ca30fadf454560db472f7a9befa3c069d04bcd57f406f74e3`.

Two gateway instances were read; both report this compose, and its text hashes to
that value. The MRTD, RTMR0, RTMR1, RTMR2 and OS image hash equal those of
December 29. Every image digest in the new compose was in the old one. The
`nearaidev/cloud-api` image is the one reviewed on
[December 29](near-ai-policy-review-2026-12-29.md),
`cca18b4f239f3b3213afec17c2becc7395ad0caefe42bc28ae9216feb8b39a5c`; its signature
and provenance were verified again.

## Difference

The whole text of both compose files was compared. Apart from comments, the change
only removes:

- the `usage-signing-helper` service, configured to supply AWS credentials for
  usage reports to SQS. `usage-events-signing-helper`, configured to supply them
  for usage events (SNS topics and the spill queue), stays, with the same
  configuration;
- the database settings of `cloud-api`, and the part of `api-init` that wrote the
  database password and CA files;
- the model discovery URL, refresh interval and timeout, the SQS usage queue
  settings, the telemetry topic, and the lists of Chutes and Tinfoil models;
- the 14 names of those settings from `allowed_envs`. No name was added.

None of the removed names that were searched for (`DATABASE_CONNECTION_MODE`,
`DATABASE_HOST`, `DATABASE_NAME`, `MODEL_DISCOVERY_SERVER_URL`, `CHUTES_MODELS`,
`TINFOIL_MODELS`, `USAGE_SQS_QUEUE_URL`, `USAGE_EVENTS_TELEMETRY_TOPIC_ARN`)
appears in the Rust source of the image's commit,
`c02b2605f6ecd4f6fe3235846e4a7b3751e011a1`.

## Dedicated worker

Unchanged: compose hash `d7871cce...` and the reviewed instance ID. Its history now
holds 106 actions, all of them among the 117 reviewed on December 28; the policy
already lists that state.

## Checks

A credential-free SDK verification of the live service at 10:01Z with this policy
accepted the new gateway, both dedicated workers and the signed catalog, and
refused the three shared workers. After release, make one managed request and
check its receipt.
