# Peanut and Walnut: first-party GCP smoke models

These are local Credits routes, not the remote Hixtube pilot. Neither is a
reliable factual or instruction model. Pin the static CPU worker and both
weights in the signed, independently rebuilt GCP image. No runtime download.

| Exact endpoint | Native ID | Weights |
| --- | --- | --- |
| `hixtube/peanut@trustedrouter/prepaid` | `vertex-0.6-15m-instruct-q4-0` | [VertexResearch](../../enclave-go/peanut/NOTICE.vertex) |
| `hixtube/walnut@trustedrouter/prepaid` | `nkthebass/tinybrainbot-53m-a9m-hybrid-instruct-pure-q4-0` | [TinyBrainBot](../../enclave-go/peanut/NOTICE.walnut) |

## Walnut scope, 2026-12-28

The GCP operator and physical boundary below are unchanged. Walnut uses the
same single-use worker, UID, CPU pair, pipes and one shared admission slot.
Only a matching managed authorization may select the fixed `walnut` argument.
Each model preloads its own worker. Neither can use the other's speculative
output, opening, delivery approval or reservation. Text ChatML only, thinking
off, no tools, no remote model
or fallback. Reject a mixed model/native/endpoint tuple. The 2,048-token
context includes output (maximum 1,024). The default Q4_0 conversion is
not equivalent to the reviewed `--pure Q4_0` weights.

Before listing Walnut, verify both identities with the isolated test below,
then verify the finalized image in all four GCP regions. After the catalog
deploy, use JSON and SSE with the public Hixtube pin for each exact ID. Check
Trusted, Credits, terminal usage, settlement and no fallback. Hold or withdraw
Walnut alone if its eligibility or serving proof fails.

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
- Assessment applies only to the reviewed identities on the verified image. It is not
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

## One-use workers and stream opening

Ship the control plane first. On the payment-first path the gateway offers a first heartbeat in the
boot-signed authorization for direct Peanut and Walnut streams. Only a matching committed
typed reservation can acknowledge it. A missing acknowledgement keeps the
ordinary heartbeat; a mismatched one fails before headers. Leased holds keep
their owner checks. The control-plane log `peanut.opening path=combined`
distinguishes accepted openings from `separate` and `leased`.

The spare process loads public weights with an empty context. It can receive
only one prompt. A recent successful stream can allow one brief head start
on the same credential and routing policy, never a second slot. An eligible
first request (at most 1024 framed bytes) can also use an idle preload once
per gateway per 10 seconds, shared across all keys. A denial still consumes
that opportunity. Both kinds of preview expire after 250 ms; admitted work
can displace a preview. There is no output before key, workspace and route
approval. On cancellation or a changed route discard and
reap the process; never reassign it. On a lost authorize reply the provisional
opening is not evidence of delivery. Verify the ordinary cap, continuation,
settlement and refund checks as well as TTFT.

For direct Peanut and Walnut Chat Completions streams only, the gateway can offer
`peanut_delivery_v1` in the signed authorization. A delivery grant must
match the request digest, invocation nonce, exact local Credits tuple and
region. This permits text, not a charge. An old control plane or an ineligible
key returns ordinary authorization instead. Explicit idempotency keys,
spending caps, strict budgets and signed receipts stay payment-first.
An initial refusal never grants delivery, including a 402.

Check for `peanut.delivery path=before_reserve` at the control plane. The
gateway sends a single separately signed ordinary payment request to the
same authority while streaming. Only a matching new hold, confirmed opening
and exact usage inside the approved cap can settle. Without them TrustedRouter
absorbs the cost (`enclave.peanut_payment outcome=absorbed`); no later charge
is attempted. A payment attempt is not a delivery heartbeat. Release unused
holds on exit; the reaper refunds unstarted holds after a lost response.
Never treat an ambiguous settlement as waived. Test with
`TestPeanutDeliveryBeforePayment` on Linux amd64 with `cloud_gcp,llm_multi`.
Verify real paid calls still settle once; repeated absorbed outcomes on
funded calls are a rollback signal, not evidence of improved performance.

After a successful prompt handoff, give the active worker 35 ms of exclusive
use of the Peanut core before starting one fresh process to load public
weights. If the job finishes sooner, refill on reap without waiting for
the timer. Do not offer the replacement until the old process is reaped.

### Single-use authorization on a warm connection

Deploy the control plane first. Only an eligible new typed payment opening
can delegate delivery with `repeat_window_ms=1000`. A gateway without this
extension ignores it; a missing grant always takes the online path. After
successful completion and positive final settlement, the enclave signs a
single local permission using the attested boot key. No bearer, text, hold
or reusable credit is cached. The next HTTP request on that connection
consumes the slot even on a miss. The same lookup hash, routing parameters,
privacy floor and token estimate are required. New nonces, idempotency keys,
signed payment requests, usage and settlement are still mandatory.

The one second runs from the previous request's start, not the end of
settlement. A concurrent revocation or policy change can race at most one
pre-approved follow-up per such connection during that second. The payment
path checks the current policy and cannot renew on refusal. Disable issuance
by rolling back the control-plane change; outstanding permissions expire
locally without contacting the issuer.

For each model, check one cold request separately from sequential, same-socket
warm calls. Switching models consumes the permission but requires fresh
approval. A mixed-model benchmark with a one-second pause cannot measure
the repeat optimization.
Measure first non-whitespace content, not response headers, and verify each
terminal receipt, charge and no-fallback identity. A local hit removes the
blocking authorize call, not the signed payment call. A failed payment or
unknown settlement must not prime the next call.
Measure processing start from receipt of the complete request to entry
into the first model decode. This excludes connection setup and is not
time to the first generated token or to visible text.

The worker flushes through the first complete character immediately, then
flushes groups of four pieces or on the first piece after 8 ms. Token frames,
length/stop markers and billing counts are unchanged. Compare the first call
separately from repeat calls, which already overlapped authorization.

The December 25 isolated GCP run saw a 2.33 ms increase in unrelated streaming
p99 at 50 requests/s versus idle. The operator accepted that measured tradeoff.
Do not change watchdogs, extrapolate to other loads, or report a production
latency from a regional simulation. Verify externally and from the serving
region, measuring time to actual visible text. Roll the gateway back first
if necessary; older gateways never offer the opening.
