# Peanut: first-party GCP smoke model

Only `hixtube/peanut@trustedrouter/prepaid` (native
`vertex-0.6-15m-instruct-q4-0`) runs in the gateway. This is not the remote
Hixtube pilot, a new external provider or a Google Vertex API. The checkpoint
is VertexResearch 15M Instruct, not a reliable factual or instruction model.
The [weights notice](../../enclave-go/peanut/NOTICE.vertex) records immutable
source and derivative hashes. Both the static CPU runner and its weights must
be part of the signed, independently rebuilt GCP image. No runtime download.

## Route-specific operator review, 2026-12-22

- Operator: TrustedRouter, on the existing four GCP gateway regions only.
  There is no new network hop or other model operator. The same measured guest
  terminates client TLS and processes the text. The model author receives
  nothing. This relies on the existing [Confidential Space trust boundary](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/confidential-space-overview),
  including Google attestation, the approved release and the gateway TLS
  custody policy. It does not independently attest every client session.
- Physical controls: Google's [infrastructure security design](https://docs.cloud.google.com/docs/security/infrastructure/design)
  describes layered site access controls, monitoring at the server floor
  and Google controls at third-party facilities. This is a published-design
  assessment of the existing infrastructure, not an on-site inspection or a
  new certification of every Google service.
- Reliability: [Compute Engine incident history](https://status.cloud.google.com/products/L3ggmi3Jy4xJmgodFA9K/history)
  includes prior regional disruptions. The gateway also has a mixed release
  history, including failed attempts ahead of the [previous completed release](https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/50959225040).
  No guarantee of uptime: return busy immediately at one in-flight generation;
  never substitute an external model. Retain staged deployments, health and
  billing watchdogs, regional drains and rollback.
- The worker has a dedicated UID, no inherited environment, no listener, no
  provider key, no prompt/output logging and no persistent KV or writable model
  storage. It uses pipes and exits after each generation. Prompt and output
  content are not settlement data. Normal usage metadata remains. Forbid
  BYOK, alternate origins, fallback lists, broadcast and Pool grants.
- Assessment applies only to this identity on the verified image. It is not
  approval of Hixtube or all TrustedRouter aliases. Require new review for a
  different model, operator, cloud, retention path or execution boundary.

## Release checks

1. Use the normal measured GCP workflow. Hold the catalog until all four
   regions are verified on the approved digest, trust is finalized, TLS
   custody and health are confirmed. Do not import old keys or weaken policy.
2. An isolated c3-standard-4 TDX test image can include the Linux
   `go test -c -tags cloud_gcp,llm_multi ./cmd/enclave` binary at
   `/quill-enclave`, with the exact worker and weights and no production
   secrets. Run only `TestPeanutIsolatedGateway` with TEST_PEANUT_GATEWAY=1
   and the normal measured region and heartbeat configuration. This checks
   the affinity re-exec plus JSON and SSE using simulated billing. Never
   deploy the fixture. Reserve sibling vCPUs 1 and 3 for the model; 0 and 2
   serve the gateway. Other shapes must fail local inference closed.
3. Check impact on ordinary traffic. An earlier saturated single-slot test
   on this VM shape with a persistent worker increased synthetic control
   p99 by 3.77 ms at 50 requests/s and 3.25 ms at 150 requests/s. The
   operator accepted the slowdown. The production worker instead starts per
   request. Do not infer identical latency or relax any rollout gate.
4. Publish the exact catalog route only after gateway qualification. Check
   live JSON and SSE through the GCP gateway with explicit model,
   min_privacy=trusted, data_collection=deny and no fallback. Require one
   managed attempt, the exact receipt, token usage and normal settlement.
   If unhealthy withdraw the route before rolling back the gateway.
