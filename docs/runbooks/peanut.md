# Peanut and Walnut: first-party GCP smoke models

`hixtube/peanut@trustedrouter/prepaid` (native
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

## Walnut review and isolated comparison, 2026-12-27

The second exact identity is `hixtube/walnut@trustedrouter/prepaid`
(`plasmova/superintelligence-1-q8-0`). [Superintelligence 1](https://github.com/CyberTofue/Superintelligence-1)
uses a different architecture and prompt template. Its [published Q8_0
weights and static runner source](../../enclave-go/peanut/NOTICE.walnut)
are pinned separately; never load the new fork into Peanut or the parent.
Text only, direct answer, 2,048 tokens total, 1,024 output maximum.
It is a client testing model, not a reliable source of factual answers.

The same operator, GCP regions, infrastructure, custody and retention
assessment above apply to this identity: no new service, provider account,
inference network hop or secret. Each request uses its own process under
the existing restricted UID and CPU mask. Both workers share the single
slot and 15-second deadline; only Peanut can preload or overlap authorization.
The public Hixtube pin is scoped to the requested endpoint. Changing even
one field to the other model must fail, not retry. Only the GCP multi build
registers these tuples for Trusted. Withdraw a failing route independently.

Isolated c3-standard-4 TDX, no internet route or service account, synthetic
billing. Both passed JSON and SSE over TLS with one attempt and no fallback.
The separate worker-only benchmark alternated model order on 30 identical
short prompts (10 factual, 10 science, 10 arithmetic), fresh process,
96-token cap. A hit is a word-boundary match for an expected answer in the
first 128 characters, not a truth or reasoning score. Sampling is stochastic.

| Worker | Completed | Hits | Median first text | Median decode tokens/s | At cap |
| --- | ---: | ---: | ---: | ---: | ---: |
| Peanut | 30 | 4 | 43.3 ms | 866.6 | 2 |
| Walnut | 30 | 5 | 128.0 ms | 115.1 | 5 |

No template markers in either run. Local socket-pair echo p99 on the other
siblings was 0.148 ms idle and 0.144 ms with sequential Walnut load (1,000
samples each). This is not a production latency or capacity measurement.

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
4. Publish each exact catalog route only after gateway qualification. Check
   live JSON and SSE through the GCP gateway with explicit model,
   min_privacy=trusted, data_collection=deny and no fallback. Require one
   managed attempt, the exact receipt, token usage and normal settlement.
   If unhealthy withdraw the route before rolling back the gateway.

## One-use workers and stream opening

Ship the control plane first. The gateway offers a first heartbeat in the
boot-signed authorization for direct Peanut streams. Only a matching committed
typed reservation can acknowledge it. A missing acknowledgement keeps the
ordinary heartbeat; a mismatched one fails before headers. Leased holds keep
their owner checks. The control-plane log `peanut.opening path=combined`
distinguishes accepted openings from `separate` and `leased`.

The spare process loads public weights with an empty context. It can receive
only one prompt. A recent successful stream can allow one brief head start
on the same credential and routing policy, never a second slot. There is no
output before authorization. On cancellation or a changed route discard and
reap the process; never reassign it. On a lost authorize reply the provisional
opening is not evidence of delivery. Verify the ordinary cap, continuation,
settlement and refund checks as well as TTFT.

The December 25 isolated GCP run saw a 2.33 ms increase in unrelated streaming
p99 at 50 requests/s versus idle. The operator accepted that measured tradeoff.
Do not change watchdogs, extrapolate to other loads, or report a production
latency from a regional simulation. Verify externally and from the serving
region, measuring time to actual visible text. Roll the gateway back first
if necessary; older gateways never offer the opening.
