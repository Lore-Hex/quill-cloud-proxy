# Attested Batch API

## Contract

TrustedRouter implements the OpenRouter inline batch contract at the attested
API hostname:

- `POST /api/beta/batches`
- `GET /api/beta/batches/{id}`

Create requests require `endpoint`, `model`, and then `requests` in that wire
order. Supported item endpoints are `/v1/chat/completions`, `/v1/responses`,
`/v1/messages`, and `/v1/embeddings`. Each item has a unique `custom_id` and a
normal endpoint request body. Streaming items are rejected.

The observable lifecycle is `validating`, `in_progress`, `finalizing`, and
`completed`, with `failed`, `expired`, and `cancelled` reserved as terminal
statuses. The completion window is 24 hours. Completed results are inline and
preserve request order.

## Trust boundary

The parent relay remains an opaque TLS byte pump. Batch routing, validation,
encryption, execution, and result decryption all happen in the measured Go
enclave.

Submitting a batch opts into temporary encrypted content retention. The
enclave generates one AES-256-GCM data key per active batch/key epoch, wraps it
with Cloud KMS, and caches it only in bounded enclave memory. Every artifact
uses a unique nonce and artifact-specific authenticated data, and embeds the
wrapped key so another measured enclave can recover after a restart. GCS
receives ciphertext only. Version 1 per-artifact envelopes remain readable for
rolling-deploy recovery.

The raw API key is validated during submission and immediately discarded. It
is never persisted, even inside the encrypted artifact. Delayed execution uses
only the existing one-way key lookup hash through an enclave-internal Go
context. Public clients cannot supply that context, and each item still checks
key revocation, workspace state, budgets, and credits through the ordinary
authorization path.

Batch resources are fixed in the measured GCP image. They are deliberately not
launch-time environment overrides. Access tokens come from a Confidential
Space attestation JWT exchanged through a Workload Identity Pool. IAM grants
GCS and envelope-key access to exact approved image digests, production
Confidential Space, the TrustedRouter project, and its workload service
account.

This is the intended deployed policy, not a claim that GCP project
administrators are cryptographically unable to change IAM. Encrypted Batch
retention therefore depends on Cloud KMS, Cloud Storage, and project IAM
administration. It is a different trust boundary from the zero-retention
property of ordinary synchronous and streaming inference, and customers must
opt into it explicitly.

The bucket storage CMEK and application envelope key are separate. Cloud
Storage can use its CMEK without gaining the ability to unwrap batch DEKs.

Never write any of these values to logs or metadata objects:

- raw API key
- request body or prompt
- response body or completion
- artifact plaintext or DEK

Ordinary synchronous and streaming inference remains content-stateless.

## Execution

### Provider-native discounted path

The enclave may submit eligible direct-model chat and embedding jobs to a
provider's native asynchronous Batch API. The first adapters cover OpenAI and
Parasail's Files + Batches contract. Both providers publish a 50% Batch
discount. The control plane freezes a normal prepaid route and full-price hold,
then settlement applies the verified provider discount using integer
microdollars and releases the remainder. Until settlement, that conservative
hold can temporarily consume up to twice the eventual 50%-discounted charge
for as long as the provider's 26-hour completion window. Contract sources:

- <https://developers.openai.com/api/reference/resources/batches>
- <https://docs.parasail.io/parasail-docs/api-reference/batch-api>
- <https://docs.parasail.io/parasail-docs/billing/pricing>

This path is explicitly allowlisted in the measured source binary. It is dark
by default; mutable instance metadata and provider credentials cannot enable
native content export. Activation requires a reviewed source change and a new
attested image digest. Native provider Batch APIs persist plaintext prompt and
output state under their own retention policies, so the control plane and
enclave both reject the native path for ZDR, E2E, confidential, EU, BYOK,
custom, orchestration, fallback-array, `store`, service-tier, and
Broadcast-enabled requests. Unknown routing/privacy fields also fail closed.
Those jobs use the managed path below.

Before upload, every item receives a durable authorization and the encrypted
artifact store checkpoints its opaque handle. Native execution uses only the
customer's first selected route; it never skips a preferred route to find a
later native-capable provider. At most 1,000 items enter one provider-native job,
which bounds simultaneous holds and authorization handles. Larger public jobs
remain supported through the managed path. A job that has results from that
path stays on it, also when another worker takes it over with fewer items left.
Submission streams JSONL directly into the multipart upload instead of
materializing duplicate batch-sized buffers. It sends a deterministic provider
idempotency token where accepted, but does not rely on providers to honor it. A
restart or ambiguous authorization or create retries the same deterministic
identity and recovers checkpointed state or opaque provider metadata instead of
creating another hold or job. (Only an authorization whose handle was stored is
used again. One whose handle was lost can be refused to the retry, which is
another invocation.) If
repeated recovery misses span 30 minutes, the batch fails those items closed and
refunds them; it never risks a second provider submission. A gateway submits
only where its own image's allowlist lets it, also a job that another one has
prepared: if it may not, it gives the holds back and runs the items on the
managed path. Successful provider
items settle exactly once;
rejected or missing items refund their native hold before running through
ordinary provider fallback. Expiration cancels the provider job and must refund
every unresolved hold before the public batch can become terminal. Provider
input files request a 26-hour expiration. Output and error files request a
six-hour expiration so a regional rollout or outage does not force already-paid
items to run again; the enclave still deletes all three immediately after durable
result processing. Cleanup is best effort after durable settlement and result
checkpointing. After 12 failed cleanup attempts the provider file expiration is
the final deletion backstop and the already-complete public batch is allowed to
become terminal.

Recovery adapters, provider credentials, and their endpoint configuration must
remain present for at least 30 hours after the last native submission. Removing
one while its job may still exist is prohibited: the enclave deliberately keeps
the public batch active rather than abandon possibly retained content or live
provider work. A `404` or `410` for a known provider job or result is safe to
resolve because the provider object is demonstrably gone.

### Enclave-managed path

Every item is sent through `serveOne` over an in-memory connection. This reuses
the normal attested authorization, provider routing and fallback, BYOK policy,
settlement/refund, custom model, and orchestration implementations. It avoids a
second inference stack and prevents the worker from sending a raw key or prompt
through DNS or a regional network hop.

Items run with bounded concurrency. Each item uses a deterministic idempotency
key, `tr-batch:<batch-id>:<item-index>`, so restart recovery cannot
double-charge it. Provider rollover remains inside the ordinary gateway path.
After that path settles or refunds its authorization, a final HTTP or transport
failure becomes the item's error result; the batch worker does not replay a
terminal authorization. An item that was authorized, and whose run was then
broken off or left no stored result, can therefore end with an error result as
well (see "When a release replaces a gateway").

Each completed item is encrypted and checkpointed before job progress advances.
A restarted worker recovers checkpoints instead of invoking the provider again.
Aggregate usage is rebuilt from integer token and microdollar values in those
encrypted checkpoints. The worker does not create a second aggregate results
artifact: completed polling reconstructs the ordered inline results from the
per-item checkpoints. This avoids a successful large batch becoming
unreadable because a duplicate final object exceeded an object-size limit.

## Regional recovery

Active jobs live under a separate prefix from terminal jobs. Workers claim an
active metadata object with a GCS generation precondition and renew the lease
while items execute or expiry reconciliation settles and refunds provider work.
Checkpoints and heartbeats share one serialized generation cursor. Loss of the
lease cancels the worker before it can finalize the job. Expiry errors use
bounded exponential backoff instead of hot-looping provider and ledger calls.
Expired batches expose every durably settled result plus explicit failed-item
records for refunded work, so expiry hides no completion that a customer pays
for. (An item that was settled and whose result could not be stored is another
matter: see "When a release replaces a gateway".)

Terminal metadata and encrypted artifacts are automatically deleted after 30
days. Strict EU artifact residency is not part of the first beta and must be
documented as unsupported until regional stores are implemented.

### When a release replaces a gateway

A release marks each gateway some minutes before it deletes it: the drain
attribute of [sealed-batches.md](sealed-batches.md), "Operations". From the
moment a gateway reads the mark, its batch workers leave to other gateways
what they have not begun:

- They claim no managed job, and they start no pass over a stored Pool job.
  The immediate pass that follows the create of a sealed or of an Instant job
  is still made, if a worker is free, unless another gateway can have begun
  the job by then. For a sealed job it is the pass that places the order, and
  the time for that can be over within a minute.
- They start no further request of a job that they hold, except the requests
  of a grant that they have claimed. Those are charged with the grant, and are
  worked off.
- They hand no job to a provider's own batch API: they make no further
  authorization for it, and they begin no submission. One begins with the
  write that records the intent to submit, so the call itself can still follow
  a mark that comes during that write. A submission that has begun is followed
  up, and the answers that a provider has are still taken in. An item without
  one would have to run as an ordinary request, and is left.
- They claim no further grant before the job's deadline. After it, a pass that
  winds the order up still claims what the book has on offer, which could
  lapse before another gateway takes the job.

The requests in work go on to their end, and their results are stored. Then
the job is let go: once that write has succeeded, it has no lease any more, and
there is no delay as after a failed pass. (A job that waits for a provider's
batch keeps the time of its next poll.) Another gateway takes it up when it
comes to it: a managed job in its scan of the stored jobs, a Pool job when the
book has something on offer for it or when its deadline has come. A worker that
has a job's last requests in work finishes the job.

The mark counts for two hours from its first reading. The step of a release
that replaces a region's gateways may not take longer. A release that was
stopped can leave a mark behind, and a gateway that stays then works on jobs
again, although its signed answer still says that it is draining. A mark that
is taken away ends its effect at once. A release begins only when every
gateway has answered that it is not draining, so its own marks count afresh.

An ordinary request depends on this: an item of a managed job that the gateway
runs itself, and a request that a Pool job runs at the spot price. If an
invocation of it was authorized and left no stored result, because a stop broke
it off or because the result could not be stored, and the job's next worker
asks for the request again under the same idempotency key, then that is another
invocation. The control plane has given the key's authorization to the first
one, so the gateway refuses the second with `409 idempotency_replay`, and the
refusal becomes the request's result. If the first invocation was settled, its
charge stands, and the customer gets only the refusal. (A job that has expired
runs nothing again.) The mark does not prevent this for a request that is still
in progress when the gateway stops, nor when a machine disappears, when a
worker loses its lease, or when storage fails. A sealed item goes on with the
authorization that it was given first, and a request under a grant has none of
its own. Both can be run again while the job has time left.

## Limits

- 10 MiB batch-create HTTP body
- 64 MiB response body per item
- 256-byte `custom_id`
- 50,000 requests per batch
- 1,000 requests per provider-native submission; larger batches use managed execution
- no streaming items
- no list, cancel, or file-upload endpoints
- verified native discounts only; every managed fallback uses normal route pricing

## Deployment invariants

Before rolling an image:

1. Require protected-branch access and a human reviewer on the GitHub
   `batch-release` environment. Its narrowly scoped service account can edit IAM
   on the two Batch resources and must not be available to unreviewed workflows.
2. Resolve the immutable OCI digest and verify it matches `IMAGE_DIGEST`.
3. Grant that digest access to the batch bucket and envelope KMS key.
4. Roll one region at a time with normal attestation and synthetic gates.
5. Run a real create, poll, content, ownership-isolation, and ciphertext smoke.
6. Keep old-digest grants for at least the provider retention/recovery window.
   Prune them only in a separate operator action after more than 26 hours and
   after proving no old instance or provider-native job still needs the digest.
   That action is `tools/prune_batch_image_access.py`. It leaves an image its
   grants while a machine of the project is told to run it, and for three days
   after the release that came after its own. (A provider-native job is not
   bound to the image that submitted it: its handle is in the store, and a later
   image that has the adapter follows it up.) Without `--apply` it prints its
   plan and changes nothing. Run it while no gateway release is in progress
   and nobody starts a gateway outside of one.
   Record that delayed prune as a required deployment closeout; the rollout
   workflow intentionally never removes a recovery digest automatically.
7. Keep every native provider recovery adapter and credential configured until
   no active native state references it and the 30-hour recovery window has
   elapsed.

If storage, KMS, attestation identity, authorization, or settlement is
unavailable, batch requests fail closed. They never fall back to a non-attested
worker or plaintext persistence.

## Pool batches

Pool batches let a buyer submit a batch against a model grade with a price limit
and a deadline so capacity offered through the control-plane auction can execute
requests in aggregate grants. The feature is compiled in by the
constant `auctionGrantsEnabled` in `cmd/enclave/auction_config.go`, which is
`true` and part of the measured image: no environment variable, instance
metadata or request can change it. With it on, the image accepts a `pool`
block and runs the Pool worker wherever the batch service runs. Whether Pool
does anything is the control plane's decision (its own setting and its list
of allowed workspaces). While the control plane does not serve Pool, a batch
with a `pool` block is refused (`503 pool_unavailable`), the worker makes one
quiet `orders/ready` call a minute and does nothing else for ordinary jobs, and
a request or batch without a `pool` block is handled as before.

### Request shape

A Pool batch uses `POST /api/beta/batches` with an optional `pool` object that
must come before `requests` (as `endpoint` and `model` must):

- `endpoint`: `/v1/chat/completions`, `/v1/responses`, or `/v1/messages`
  (`/v1/embeddings` is not supported).
- `model`: a grade name (`advanced`, `professional`, or `efficient`), either
  bare or prefixed with `trustedrouter/` (for example `trustedrouter/professional`).
- `pool`:
  - `max_price` (required): percentage string with up to two decimal places in
    `[0.01%, 10000%]`, converted to integer basis points.
  - `finish_within` (required): `"instant"`, or a positive integer followed by
    `s`, `m`, `h`, or `d`, in `[60s, 28d]`.
  - `on_deadline` (optional, default `"spot"`): `"spot"` or `"cancel"`. An
    Instant batch (`finish_within` `"instant"`) must use `"spot"`: `"cancel"`
    is refused with 400, param `pool.on_deadline`.
  - `min_privacy` (optional, default `"confidential"`): `"confidential"` or
    `"open"`.

### Per-request rules

Every item in `requests` is validated at submission:

- top-level keys must match `[a-z0-9_]+`;
- forbidden top-level keys are rejected (`provider`, `models`, `plugins`,
  `web_search_options`, `audio`, `deidentify`, `previous_response_id`,
  `conversation`, `prompt`, `safety_identifier`, `route`, `allow_fallbacks`);
- in a batch with `min_privacy` `"open"`, thinking and reasoning settings are
  rejected as well (`reasoning`, `reasoning_effort`, `thinking`,
  `enable_thinking`, `chat_template_kwargs`, `output_config`, whatever their
  value). On a Claude model a thinking budget raises the output limit the
  provider is sent above the one the request registered. On a spot run that
  extra output is charged too. Only an `"open"` batch can reach a Claude
  model, through an open grant or a spot run: confidential batches stay on
  the compiled confidential routes, which name none;
- `stream` is rejected, `n` must be `1` if set, `modalities` must be
  `["text"]` if set, and `store` and `background` must be absent or `false`;
- `tools` entries must be objects with `type: "function"`; on `/v1/messages`
  the `type` may also be `"custom"` or be left out;
- inputs must be text-only (media content types and media keys are rejected);
- output token cap fields are checked per endpoint (`max_tokens`,
  `max_completion_tokens`, `max_output_tokens` on `/v1/chat/completions`;
  `max_tokens`, `max_output_tokens` on `/v1/responses`; `max_tokens` on
  `/v1/messages`), must agree if more than one is set, and default to `4096` if
  omitted;
- each request registers a `[input_bytes, max_output_tokens]` bound with the
  control plane.

### Registration

Creation writes the sealed input and the job (state `registering`) and then
makes one `orders/register` call for the order. For an `"open"` batch,
`orders/register` sends `"<grade>-open"`; the stored job, buyer-facing model,
and spot fallback keep the plain grade. Deploy order: the control plane must
know the `"<grade>-open"` grades before this image ships, or an open batch is
refused at registration. The order id is derived from
the batch id, which is random and never used twice. The gateway never sends
`orders/register` a second time for an order, so the only answer it ever
takes as a refusal is a first answer:

- A typed refusal is final: `400`, `409`, `422` or `429` with an error type;
  `403`; `404` with an error type (answered to the buyer as `401`); `503`
  with the type `pool_unavailable` or `pool_index_unavailable`; a `404`
  without a type (the route is not served; answered `503 pool_unavailable`);
  and an order answered with the status `rejected` (answered `402`). No order
  rests in the book: the stored objects are deleted and the buyer is answered
  with the refusal.
- Everything else is an unknown outcome: a transport failure or a timeout of
  any kind (creation does not try to tell a connection that was never made
  from one that dropped), an error without a type, any other `5xx` (a `503`
  of another type included), an answer that cannot be used, a pending order
  that does not resolve in time, or a write of the registered job that could
  not be confirmed (below). The
  order may rest in the book and hold the buyer's money. Creation sends one
  best-effort `orders/cancel`, answers the buyer `503 pool_unavailable`
  ("pool batch registration could not be confirmed"; never a `4xx`, never
  the batch) and keeps the stored job in state `registering`. The worker's
  scan resolves it by `orders/cancel` and `orders/status`, not by a replay
  (see "Scan, deadline, spot fallback, and cancel choice").

The write that turns the job to `registered_2` or `registered_open` can land
with its answer lost, and a registered job is worked on and charged. So when
that write fails, creation makes the same conditional write again, up to
three times with a 5-second limit each and apart from the request's context.
If it lands now, or is refused and the stored job reads `registered_2` or
`registered_open` (or is already finished), the batch is answered as
created. Only when neither comes back is the outcome unknown, and the `503`
then names the batch's id, so that the buyer can look it up. For a caller
that has gone nothing is confirmed, because no one would get the id: the
order is canceled. After `orders/cancel`, creation runs the abandon step when
the batch is instant (its order lives 60 seconds at most), or when
`orders/cancel` answered that this order has ended: a status of `canceled`,
`expired`, or `rejected` in an answer that names this order, or a 404
`order_not_found`. For a non-instant batch whose cancel call failed some other
way, returned another status, or named another order, creation skips the
abandon step. What the stored record then does depends on what it reads. If
the registered write landed, or lands late, the job runs and can be read by
its id. If the record still reads `registering`, it never runs: the sweep
cancels the order and deletes the record after its grace, and the id named in
the `503` goes away with it. The abandon step runs apart from the request's
context inside a 10-second limit and takes up to three read-and-write rounds.
If the active job reads `registering` and is not leased, creation rewrites the
same bytes conditional on the read generation. When that write lands, the
object's generation moves ahead so any late registered write is refused, and
the sweep later cancels the order and deletes the record. When that write is
refused with a precondition error, the next round reads again and continues.
If the job reads registered, creation ends it with status `expired`, zero
completed, `usage: null`, and error code `create_unanswered`, conditional on
its generation. Nothing is claimed or run, and any grants on offer are left to
lapse. If the job is absent, already terminal, held by a worker's lease,
already carrying worker progress (grants, kept results, spot started, grants
settled, or grant cost), or taken by a worker before the conditional write,
creation leaves it alone. When the step cannot finish, creation logs
`batch.auction_abandon_failed` (with `id`, `order_id`, and `reason`) and
returns `503`. The reasons are `read_failed` and `write_failed` (storage did
not answer; a late registered write may then still land and the job may
run), `decode_failed` and `encode_failed` (the record could not be read or
written as a job; it is left as it is), and `rounds_exhausted` (all three
rounds met a precondition conflict; the record still reads `registering`
under a later generation, so no registered write can land, and the sweep
removes it).

### Statuses and reads

Buyers read Pool batches through `GET /api/beta/batches/{id}` (`batch_pool_<32 hex>`).
Observable statuses are `validating` (while registration is not yet confirmed),
`in_progress`, `completed`, and `expired`. Responses include the
`pool` block (`max_price`, `finish_within`, `on_deadline`, `min_privacy`,
`order_id`). Completed and expired batches serve inline results in request order:
exactly the results that the finished job names (below); results name the model and omit provider identity
unless the grant allows revealing it.

### Sealed Pool batches

A create with both a `seal` block and a `pool` block makes a sealed Pool batch:
the requests and the results are encrypted, as those of a sealed managed batch
are, and the work runs under grants. `sealed-pool-orders.md` has its rules. It
differs from the batches described here in these points:

- The constant `sealedPoolCreateMode` in `cmd/enclave/sealed_create_config.go`
  decides who may make one: nobody (`off`), the test workspace (`test`) or
  every caller (`accept`). `sealedCreateMode` is asked before it: a caller that
  it does not take gets the answer to every `seal` block, that of an unknown
  field. A caller whose sealed creates are taken and whose sealed Pool creates
  are not is answered `400 sealed_pool_unavailable`, param `pool`.
- `finish_within` is at most three days and not `"instant"`, `on_deadline` must
  say `"cancel"`, and `min_privacy` is `"confidential"`. Another value is
  answered `400 sealed_pool_unavailable`, param `pool.finish_within`,
  `pool.on_deadline` or `pool.min_privacy`.
- The create is answered once the job's record is stored: with `202` when the
  store has confirmed the write, and with `200` when the gateway had to read the
  record back to know. The order is registered after that, by the job's worker.
  If the control plane refuses the order for certain, as for too little credit,
  the batch ends as `failed` and every item's answer has the reason: the create
  itself is never answered `402`. A `429` of the type `key_window_limit_exceeded`
  is such a refusal too: the book has rejected the order, for good. After another
  `429`, a `503` or no answer the worker registers again, until one hour after
  the create, or until the order's life is over if that is earlier. From then on
  the worker tries to expire a batch that still awaits its registration. The batch
  ends as `expired` if that write is the one that the store takes first. An order's
  or a refusal's write that was sent before can still land first.
- The same create sent again is answered `200` with the batch as it is then, as
  long as both constants take its caller. Otherwise it is refused like a new
  one, and the batch can still be read by its id.
- It is read with the two headers of a sealed read, until 25 days after its
  end.

### Storage prefix

Pool batches are isolated under their own object-storage prefixes so ordinary
batch workers never inspect them:

- active jobs: `trustedrouter-batches/v1/auction/active/<batch_id>.json`
- terminal jobs: `trustedrouter-batches/v1/auction/jobs/<batch_id>.json`
- encrypted artifacts: `trustedrouter-batches/v1/auction/artifacts/<batch_id>/`
  (`input.enc`; `items/<index>.<run>.enc` and `states/<index>.<run>.enc`, a
  result and its summary as one run of the request stored them; and
  `grants/<grant_id>.enc`, a grant as it was claimed, written once).

**What counts is what the job's object says.** The active job is the only
object that decides anything. It names the results that count, per run
(`kept_results`: the run's name and its indexes as ranges), the grants that
are not done, each with its state (`grants`: `open`, `closing` or
`unresolved`, the last two with the numbers to settle), what the settled
grants charged (`grant_cost_microdollars`), and the batch's status. Only the
instance that holds the job writes it, under the generation it last wrote.
Everything else is content, under names that no other run of a request uses:
a run is named `<generation of the write that took the job>-<number>`. So an
instance that lost the job can still store a result, and nothing looks at it.

Jobs of this format have the state `registered_2` when registered in the plain
book (`min_privacy` `"confidential"`), and `registered_open` when registered in
the open book (`min_privacy` `"open"`). An image of an earlier release does
nothing with a job in a state it does not know. An image that knows only
`registered_2` leaves `registered_open` jobs alone, and an image from before
`registered_2` (whose jobs have the state `registered`) leaves both alone.
Two formats or grant-routing rules are therefore never mixed in one batch
while a release rolls out or after a rollback. An `"open"` order placed by
an image from before this release carries `registered_2` and stays in the
plain book, so it runs on compiled confidential routes only as before.

After a rollback to an earlier image, an open batch cannot be read there at
all, active or finished: `GET` answers `503` until an image that knows
`registered_open` serves again, and the stored objects are deleted by the
bucket's 30-day rule like any other. An open batch that waits through a
rollback is taken up again after the roll forward. If that is more than 24
hours after its deadline, it is ended without the run at the ordinary price
(the give-up rule), and nothing is charged for what did not run.

This release in turn does nothing with a job in the state `registered` (the
scan logs `batch.auction_old_format`) and serves a finished one as that
release did. A batch of the older format that is still open when its release
is gone stays open; its buyer's hold returns when its order ends.

### Pool Instant

A buyer may set `pool.finish_within` to the exact word `"instant"`. The other
fields of the `pool` block keep their usual rules (`max_price`, and
`min_privacy` defaulting to `"confidential"`), except `on_deadline`: it must be
`"spot"`, its default. What an Instant batch does not match falls back to
spot, under the same order and grant checks as any Pool batch's deadline (see
the deadline pass below). With `"cancel"`, a missed solo match would end
without running and charge nothing, so a buyer could learn the book's prices for free; the
gateway refuses the pair with 400 before storing anything, and the control
plane refuses it at registration (422 `pool_rule_refused`). A job an earlier
image stored with the pair still ends as it asked: nothing runs at spot.

#### Control-plane contract

For an instant batch, `orders/register` carries `"instant": true` and
`lifetime_seconds` `60`. For every non-instant batch the `instant` key is
omitted, so the request body is byte-for-byte unchanged.

Every `orders/register` answer carries `workspace_id` and `expires_at`,
whatever the status. For an instant order whose solo round ran,
`orders/register` answers status `"expired"` every time: when nothing matched,
when part matched, and when the whole order matched. The matched part is in
grants on offer, so `"expired"` with grants on offer is the normal case. Work
under a grant that comes back undelivered is closed by the control plane and
never reopens the order, so `orders/status` keeps saying `"expired"`. The
gateway still accepts `"filled"` as well. When the operator has paused
matching, an instant order ends at once unmatched: `"expired"`, with no
grants. Only when the solo round could not run (the book is not verified, a
lock wait timed out, or the hold is still pending) does the order stay open
(`"new"`, `"partially_filled"`, or `"pending_new"`). It then lives as an
ordinary 60-second order: the minute's rounds may match it, and it ends at its
deadline.

For an instant batch, `"expired"` and `"filled"` (whether returned directly or
through `pending_new` status polling) mean the order is registered and the
gateway proceeds. For a non-instant batch, status handling is unchanged:
`"new"`, `"partially_filled"`, and `"filled"` are accepted, `"rejected"` is
refused with `402`, and `"expired"` remains an unknown outcome.

Deploy order: the control plane that knows `instant` ships first. Against an
older control plane that does not know the `instant` field, what a buyer gets
depends on how that control plane answers `orders/register`:

- If the control plane refuses the unknown field with a typed `400` or `422`
  (`error.type` non-empty), `classifyAuctionRegisterError` maps it to HTTP
  `400` (`type: "invalid_request_error"`, `code: <error.type>`).
- If the control plane answers an untyped `422` (such as FastAPI's default
  `{"detail":[...]}` with no `error.type`) or an untyped `400`,
  `classifyAuctionRegisterError` treats it as an unknown outcome. The gateway
  cancels the order, leaves the job in `registering` for the sweep, and
  answers HTTP `503` (`type: "server_error"`, `code: "pool_unavailable"`), not
  `400`.
- If the control plane ignores unknown JSON fields, `orders/register` places
  an ordinary 60-second order (`"new"`). The gateway answers `202` and the job
  falls back to 60-second handling below.

#### Stored form and mixed versions

An instant job is stored with `lifetime_seconds` `60`, the canonical `"60s"`
in `finish_within`, `completion_window`, and `pool.finish_within`, and an
optional boolean field `"instant": true`. When the job falls back to ordinary
60-second handling (below), it also stores `"instant_fallback": true`. Both
fields are omitted when false, so non-instant jobs and non-fallback instant
jobs carry no extra keys. Both `POST` and `GET` return
`"finish_within": "instant"` and `"completion_window": "instant"` whenever the
stored job has `instant` set.

During a rolling deploy or after a rollback, instances of an earlier image
serve alongside this image (behaviour checked in the immediately preceding
release `9d996d7` and baseline `88a138f`):

- `POST`: an earlier image refuses `"finish_within": "instant"` with HTTP
  `400` (`bad_request`, param `pool.finish_within`), because
  `parseAuctionFinishWithin` requires a trailing `s`, `m`, `h`, or `d`
  (`enclave-go/internal/batch/auction_validate.go:350-366` in `9d996d7`).
  During a rollout, the same `POST` is accepted or refused depending on which
  instance handles it.
- `GET`: an earlier image decodes the job with `json.Unmarshal`, which ignores
  `"instant"` and `"instant_fallback"`, and validates `"60s"` and `60`
  (`enclave-go/internal/batch/auction_service.go:241-273, 315-323` in
  `9d996d7`). Its `publicBatch` returns `j.FinishWithin` and
  `j.CompletionWindow` verbatim (`auction_service.go:187-200`), so it answers
  `GET` of an instant batch with `"60s"`.
- Worker writes: `auctionJob` on an earlier image has no `instant` or
  `instant_fallback` field (`auction_service.go:152-185` in `9d996d7`). Its
  worker checks `now.Unix() >= aj.ExpiresAt` directly
  (`enclave-go/internal/batch/auction_worker.go:766, 1055, 2636` in
  `9d996d7`). Any write of the job by an earlier image drops `instant` (and
  `instant_fallback`) for good, leaving a valid 60-second job; after that
  write, every image shows `"60s"` on `GET` and waits for `ExpiresAt`.
- State compatibility: an image from before `registered_open` rejects
  `registered_open` during decoding (`auction_service.go:240-284` in
  `88a138f`) and leaves open instant jobs alone without writing anything.

#### Immediate execution and open-order fallback

Right after an instant batch is registered and stored, the gateway starts the
deadline pass (`processAuctionDeadline`) in the background on the same bounded
worker pool and job lease that the scan uses. The `POST` response returns
without waiting for the pass, and the pass runs on the worker loop's context
so closing the HTTP request does not cancel it.

If the worker pool is full or the instance stops before the pass runs, nothing
is lost. Both the active-job scan and `orders/ready` handling check one helper
(`auctionJobDeadlineDue`), which treats a registered instant job that has not
fallen back as due for its deadline pass right away, regardless of
`ExpiresAt`.

When the solo round could not run and the deadline pass finds the order still
open (`"pending_new"`, `"new"`, or `"partially_filled"`) before `ExpiresAt` on
the first `orders/status` check, it records `"instant_fallback": true` in the
stored job and lets the job go cleanly without claiming grants or setting a
retry delay. If the first `orders/status` check passed as ended, grants were
claimed and settled, requests are still pending, and the second
`orders/status` check before `ExpiresAt` finds the order open again, the
worker keeps the settled grant results, records `"instant_fallback": true`,
and lets the job go cleanly without setting a retry delay or running spot.
From then on the job is handled as an ordinary 60-second batch:
`auctionJobDeadlineDue` waits for `ExpiresAt`, ready ticks claim and run
grants on offer before `ExpiresAt` (stopping the claim loop once `ExpiresAt`
is reached), scans before `ExpiresAt` leave a cleanly released job alone, and
the deadline pass runs at `ExpiresAt`. The buyer still sees `"instant"` in
`GET`. The give-up rule (one day after the deadline) keeps using `ExpiresAt`.

### Worker execution

When enabled, a dedicated worker goroutine polls the control plane's
`orders/ready` endpoint (up to 500 orders per page). Every Pool route is
called on the first configured control-plane endpoint only (the billing
authority, where orders and grants live), one try per call: a Pool call never
fails over to a later endpoint and writes no transport log line.
Any error enters a quiet state that polls once every 60 seconds, writes no
per-poll log lines and does nothing for ordinary jobs. When the first call of a
tick has no answer, a gateway that can work on sealed jobs goes through the
stored jobs, once in 60 seconds, and starts the sealed ones that are due
(`sealed-pool-orders.md`, 17). After the first job it takes another one only
within five seconds of the start, and goes on with the rest 15 seconds later.
The five seconds are looked at between two jobs: a listing or a read can begin,
or go on, after them. What ends such a look is the next call, which still comes
60 seconds after the one that had no answer: a read that is under way then is
given up. Only a read that waits for the store's sign-in to be renewed cannot
be, and the next call comes as soon as that has ended. While the scan (below)
cannot list the stored jobs, the gateway looks for sealed ones in this way at
the end of the ticks that have an answer, and that does not move the next call
either. A gateway that can work on sealed jobs and has no clients for the Pool
does nothing but this look. On
success, the tick dispatches work without waiting for
running batches: ready orders, deadline jobs, and registering sweeps run in a
bounded goroutine pool of size `JobWorkers` with per-batch deduplication (one
worker per batch at a time; excess work is skipped when the pool is full and
re-polled on later ticks), and loop shutdown waits for running work to stop
through its context. The ready list is gone through page by page in the order
of the order ids, and orders are started as the pass goes. The worker keeps
its place in the list: a pass that ends early, because no worker is free or
because ten seconds have passed since the tick began, goes on at the next
tick after the order it dealt with last; a pass that reached the list's end
goes on from the head up to where it began. So every order of a list of any
length is reached, orders at the head cannot keep the later ones from being
started, and a list of less than one page costs one call per tick, or two
when the pass does not begin at its head. A scan
that is due (below) goes before the tick's ready orders, so that they cannot
keep the scan's jobs from the free workers; it has five seconds. When it has
given a worker to a sealed job, and no pass over the ready orders has begun
since, such a pass comes first once. A scan that is due follows it in the same
tick, with the workers that are left. These limits are looked at between calls.
A call that is under way ends at its client's own time limit, and the next tick
waits for it.

Each batch runs under a generation-guarded job lease of two minutes, renewed
by a heartbeat every 40 seconds. Every write of the job is made under the
generation the instance last wrote, and a job is taken by writing it. So from
the moment another instance has taken the job, storage refuses every write of
the instance that held it before: no result counts, no grant is opened,
closed or done, and the batch does not end by that instance's hand. This does
not depend on a clock. A job write that storage does not answer is made again
up to three times; if one of these is refused, the job is read, and the write
counts as made only when the stored job is byte for byte what was written.

The lease is also kept by the clock, to stop useless work early: once the end
of the lease as this instance last wrote it is 20 seconds away (a sixth of
the lease), the instance claims no grant, starts no request for the batch
(under a grant or at the spot price), cancels the batch's work and logs one
line (`batch.auction_job_lease_expired`). Once the lease's context has ended
(the lease was lost or ran out, a heartbeat could not be written, the
instance is stopping) the instance writes nothing more to the job, not even
to let it go: the job keeps its owner mark, and the scan takes it up again
when the lease has run out.

Storage calls: each request costs two writes of its own (its result and the
summary of it) and a job write that it shares with every other request that
is done by the time of the write. Job writes that name results are at least a
second apart, because storage takes about one write of an object a second. At
the spot price there is one listing more for each request, and one job write
more for the batch (below). A pass over a batch lists nothing: it reads the
job, the input, and one summary for each result that counts.

Under the lease:

1. Go on with the grants the job lists: settle the `closing` ones first, with
   the numbers listed, then renew the `open` ones (continuing on success, or
   closing and settling on a final refusal: `400`, `404`, `409`, `410`, or
   `422` with an error type), and run and settle those. When a
   settlement or a renewal is not decided, the pass settles or renews the
   other grants, runs no request and ends, and the next pass asks again: no
   grant's lease runs out (and its work goes unpaid) while another one waits
   or is run.
2. While a request of the batch is still open, loop `grants/claim`
   (`gateway_id = "pool:" + batch_id`, limit 100, lease 600 s). A batch whose
   requests are all done claims nothing, even while its order is listed with
   grants on offer. Each claimed grant is written create-only to sealed
   storage, and one job write lists all grants of the claim as `open` before
   any request runs under one. Lease renewal starts at once for each of them
   and stops when that grant closes. A claimed grant that the job does not
   list although its sealed object was there before is not run
   (`batch.auction_grant_known`). If a grant's `(provider, model)` pair
   resolves in the compiled confidential route list
   (`ConfidentialAuctionRoute`), it runs on that route with the confidential
   privacy floor, whatever `min_privacy` is. Otherwise, only when the stored
   job is in state `registered_open` with `min_privacy` `"open"`, the
   claimed grant carries a non-empty `upstream_model`, and `CanDispatchPrepaid`
   reports that this image has the grant provider's compiled adapter,
   configuration, and prepaid key, it runs as an open grant on that upstream
   model with the exact provider pin and no confidential floor. Confidential
   batches, and `"open"` batches still in `registered_2`, never run outside
   the compiled list. A grant that is unroutable or handed back as not
   dispatchable runs nothing, settles with zero delivered, sends no
   `grants/overload` report, and logs `batch.auction_grant_unroutable` with
   the batch, order and grant ids and the model. Like every line of the Pool
   worker, it does not name the provider; the control plane's book has the
   provider of a grant id.
   - Known limit: `CanDispatchPrepaid` checks only that the provider's adapter,
     configuration, and prepaid key are present in this image. It does not
     check per-model allowlists or prefixes enforced inside individual
     adapters. Before sending anything upstream, adapters in `internal/llm`
     refuse models outside their allowlists in `multi.go` (`doubleword`,
     `perceptron-inc`, `openrouter`, `openrouter-exclusive`),
     `bedrock_runtime.go` (`amazon-bedrock` `us.anthropic.*` profiles),
     `maple.go` (`maple`), `privatemode.go` (`privatemode`), `cohere.go`
     (`cohere` `command-` prefix), `near_ai.go` (`near-ai` pinned direct
     domains), and `aws.go` (single-backend `llm_bedrock` model map). A grant
     refused by one of those model checks is not held against the provider
     (below): the item stays pending, nothing is reported, and the grant
     stops; or, where the check answers with a status the worker reads as a
     refusal of the request (`400`, `413`, `415`, `422`), the item ends with
     that error. (`scaledown.go` also refuses unknown task names before
     sending, returning a local 400 error.)
   - Which invocations are the provider's. For a granted item the gateway
     watches each invocation of the provider's adapter for a request for a
     network connection (the `GetConn` hook of `net/http/httptrace` on the
     invocation's context, `internal/upstreamtrace`; HTTP/2 calls it for a
     reused connection too). An invocation that ended in an error without
     asking for one is the gateway's own refusal and is not counted in
     `ProviderAttempts`, whatever its error says, with one exception kept
     for compatibility: an error raised before sending that carries `400`,
     `413`, `415` or `422` is counted as before, so the worker reads it as it
     reads a provider's refusal with that status (the item's final error,
     with nothing reported, under the worker's rules above). That rule goes
     by the status alone. Adapters raise these statuses for parameters their
     route does not support, which are about the request; one that comes
     from the grant instead, such as ScaleDown's unknown task (taken from the
     grant's model), also ends the item with that error, as it did before.
     Nor, connection or not, is an invocation counted whose error
     is marked local, a fault in the request's own input, or an
     `adapter.AdapterError` (the gateway's own refusals: request translation
     and validation, and its own features). Every other invocation is
     counted, and one that returned no error is read as before. Three
     adapters reach their provider other than through a connection on the
     invocation's context, and mark the invocation themselves: Tinfoil, when
     building its attested client (lazily, on a context of its own) fails, on
     the managed and the BYOK route; Maple, just before it calls
     `maple.Start`, whose helper process reaches Maple over its own
     connection (`maple.Start`'s own local checks, such as size, capacity and
     process setup, then count too); and
     Chutes, from the point where it starts working from the provider's
     published model map, instances and attestation, which may come from a
     cache or from a fetch another invocation started. Ordinary requests get
     no hook and are unchanged. Known limits, all in the direction of
     counting: a connection asked for anything during the invocation counts,
     such as a third-party image fetch, the gateway's own attestation
     sidecar on its Unix socket, or Privatemode's local proxy, and so does
     one that the egress guard refuses when dialing; a failure of Chutes' or
     Maple's own steps after their mark counts too, `maple.Start`'s local
     checks included.
3. Pending items run up to `Concurrency` at a time through `ExecuteGranted` with
   zero per-item control-plane authorize, settle, or refund calls. Each item
   gets a 9-minute per-item time limit.
   - A result is stored (create-only, under the run's name), and it counts
     once a job write has named it. A result whose write no try answered, or
     whose job write failed, does not count: the request stays open, and
     under a grant nothing is charged for it.
   - Settled outcomes cap reported prompt, cache-read, and output tokens against the item's registered bound: negative reported
     counts count as zero, prompt plus cache tokens never exceed the prompt
     bound, output never exceeds the output bound, one request counts at most
     2^40 tokens of a kind, and the sums over a grant or a batch stop at the
     largest 64-bit value instead of wrapping.
   - Gateway `400`/`413`/`415`/`422`/`501` refusals made before any provider
     call (`ProviderAttempts == 0`; a `501` here is the gateway not supporting
     a parameter on that route) that are about what the request asks: the
     handler refused before the grant was touched, or closed the run with the
     error type `client_error` or `adapter_error`. Provider
     `400`/`413`/`415`/`422` refusals (`ProviderFailed`; a provider's `501` is
     a provider failure, below), unless the ordinary lane's classifier read
     the answer as the provider account's own problem (below). And
     interrupted items (`ProviderInterrupted`) that
     began answering before the 9-minute item deadline become final error
     checkpoints counted as delivered with zero tokens (the timeout error uses
     `type: "timeout_error"`, `code: "pool_request_timeout"`, and discards
     partial output).
   - Unanswered item-deadline interruptions (`ProviderInterrupted`) and other
     provider failures (`ProviderFailed`) leave the item pending, report
     `grants/overload` once without retry (with `ProviderRawStatus` or `504`
     when `0`; non-`AuctionUnavailable` report errors log one warning line
     with batch id, grant id, and reported status), and stop starting further
     items under that grant while in-flight items finish. The report carries
     no detail, with one exception: a provider answer that the ordinary lane's
     classifier read as the provider account being out of funds (the run's
     error type `provider_funding`) is a provider failure whatever its status,
     `400` and `422` included, and its report carries the provider's status
     and the detail `provider_account:out_of_credit`. The worker has no
     classifier of its own.
   - Other outcomes (gateway stops, non-client `ProviderAttempts == 0` answers,
     a gateway refusal that is not about what the request asks, such as
     `pool_grant_model_mismatch` or a failure of the gateway's own that
     carries one of those statuses, or interruptions without an item
     deadline) leave the item pending, report nothing, and stop the grant.
4. Closing a grant sums the results that count and carry that grant ID, and
   writes the exact settle numbers into the job, the grant's state `closing`,
   before calling `grants/settle`. A settlement takes the grant off the job's
   list and adds its charge to the job; so does, without a charge, a final
   refusal (`400`, `404`, `409`, `410`, or `422` with an error type). All
   other answers, including typed `401`/`403`/`408`/`429`, keep the grant
   `closing` for another attempt. A settle attempt that was not
   decided is followed by one renewal of the grant, so that its lease does not
   run out, with the provider unpaid, while the settlement waits. The renewal's
   answer decides nothing (a refused one may be about a grant that the
   settlement has settled, its answer lost; the next attempt brings that answer
   back), and the recorded numbers stay as they are. Every such attempt logs
   one line (`batch.auction_settle_waiting`). The wait ends one day after the
   batch's deadline (below).
   A grant's lease runs from the moment
   its claim, or its last successful renewal, was sent, not from the answer.
   While held, a grant is renewed 200 seconds after its lease was last
   obtained; a final refusal ends that grant at once (waiting grants lost
   before their turn are not run), while transient renew failures retry every
   30 seconds, and the grant is given up 30 seconds before the end of the
   lease last obtained. That moment is the lease's end as the gateway keeps
   it, for both of these rules: no request of the grant starts at or after it
   (checked against the clock at each start, not only by the renewal loop),
   and a result that becomes ready at or after it is discarded (decided at
   the moment the request's run returns, before the result is logged or
   stored, so that slow logging or storage cannot turn a result that was in
   time into a discarded one), so that the
   request stays open for a later grant or the spot price, is not counted in
   `delivered_quantity` and is not charged (one log line,
   `batch.auction_result_discarded`). A request that is running across a
   successful renewal continues under the renewed lease and is kept.
5. Once no items are pending and the job lists no grant as `open` or
   `closing`, the worker writes the finished job (`completed`) into the active
   object, which ends the batch, copies it to the terminal jobs, and deletes
   the active object. A batch whose move was interrupted is readable all the
   same, and the scan moves it. The batch's token totals are equal
   to the capped settled token counts for granted items (while each item's own
   result keeps what the provider reported) plus spot fallback usage, and
   `CostMicrodollars` equal to settled grant charges plus any fallback item
   costs. These totals are sums that stop at the
   largest 64-bit value instead of wrapping, and a negative count or charge
   counts as zero.

### Scan, deadline, spot fallback, and cancel choice

In the live state, at most once every 60 seconds, the worker scans the auction
active prefix. A scan that stopped inside a page (the pool was full, or its
five seconds were over) goes on, at the next scan, after the object it dealt
with last. A scan that could not list at all because every worker was busy,
or whose time was over, has not used its interval and is due again at the
next tick. A scan whose page could not be listed starts at
the first page next time and forgets its place inside the page:

- A job left in `"registering"` for longer than the 5-minute sweep grace
  stands for an `orders/register` call whose outcome is unknown, or for a
  create whose registered write could not be confirmed and was shut out by
  the abandon step; its buyer was answered with an error. On every pass (30 seconds apart at the
  earliest) the worker sends `orders/cancel` and then asks `orders/status`,
  and deletes the record (active job and sealed input) only on an answer
  that speaks about that order: a status of `canceled`, `expired` or
  `rejected`, or `404` with the error type `order_not_found`. No other
  answer ends it: not `503 pool_unavailable` or `pool_index_unavailable`,
  not `403`, not `429`, not a `404` without a type or of another type
  (`invalid_api_key`, say), and not an order that still rests or is filled;
  the record is kept and the pass is repeated. The control plane answers
  `order_not_found` when, and only when, it has read the book and the book
  holds no order with that id for the caller's workspace. The record's end
  is its creation time plus the order's lifetime plus one hour: after that
  the record is deleted whatever was answered. A deleted record logs one
  line (`batch.auction_registering_ended`, with the reason). Grants are
  never claimed for `"registering"` jobs. Limits in this version:
  - An order whose key was deleted (`404 invalid_api_key`), or that rests
    while the market is switched off (`503 pool_unavailable`), cannot be
    resolved through these routes. The record is kept to its end, and the
    buyer's hold is returned when the order expires in the book, which
    needs the control plane's round job to run.
  - The scan does not run in the quiet state, so while the control plane
    answers that Pool is off, a `registering` record and its order rest
    until Pool answers again or the record's end is reached.
- Registered jobs before `ExpiresAt` (except instant jobs that have not fallen
  back; see "Pool Instant") that have work of their own left are
  taken up again whatever `orders/ready` lists: a job whose retry is due (a
  settle or a claim failed 30 seconds or more ago) and a job whose job lease
  ran out (its worker stopped). Its grants are resumed as in step 1. A job
  let go cleanly gets no call and no write. A job that has ended is moved to
  the terminal jobs.
- An `orders/status` answer that names another order is ignored: nothing is
  deleted, finished or run at the spot price on it.
- Registered jobs at or past `ExpiresAt` (and instant jobs that have not
  fallen back; see "Pool Instant") settle/resume existing grants, check
  `orders/status`, claim what is on offer and run it (claim rounds until one
  returns nothing), and then, if requests are still open, ask `orders/status`
  again. If the first `orders/status` check finds the order still
  `pending_new`, `new`, or `partially_filled`, an instant job before
  `ExpiresAt` records `instant_fallback: true` and lets the job go cleanly
  without claiming grants or setting a retry delay; a job at or past
  `ExpiresAt` defers with a retry delay. The status word alone does not end
  an order: an order that expired or was canceled can still have a grant on
  offer (until the control plane lets it lapse) or claimed (until its lease
  ends), and such a grant is settled with a charge like any other. The
  control plane's count is that `quantity - filled_quantity - open_quantity`
  is the work that is out under a grant, on offer or claimed, whatever the
  status word (expiry and cancel do not set `open_quantity` to zero), and
  that no grant is made for an order once it is expired, canceled or
  rejected. `filled` is not such an end: when a grant lapses or is settled
  short its work returns to the order, which a later round before the
  order's end can grant again. A settle of a grant that has lapsed, or that
  was never claimed, is refused by the control plane before any charge. The
  batch goes on only
  when the second answer says `expired` or `canceled` with that difference
  at zero, or `rejected` (an order that never rested). An answer without
  usable numbers does not end the order, and neither does `filled` while
  requests are open here. Until then, if an instant job before `ExpiresAt`
  reads `order_open` here, it records `instant_fallback: true` and lets the
  job go cleanly without a retry delay; otherwise the job is let go with the
  retry delay and the pass is repeated so what is on offer is claimed by a
  later pass or lapses. What ends the wait is the control plane: a grant on offer ages out after its lapse age
  (180 seconds by default) and a claimed grant ends with its lease, after
  which the difference is zero. Every pass that waits, here or on the first
  answer, logs one line, `batch.auction_deadline_waiting`, with the status,
  the three numbers and the reason (`order_open`, `order_filled`,
  `work_under_grant`, `status_numbers`, `status_unknown`). A wait that the
  control plane does not end is ended one day after the deadline (below).
  An answer whose numbers cannot be read (no quantity, a negative number, a
  quantity larger than a batch can be, more filled and open than there is)
  keeps the batch waiting on purpose, with the reason `status_numbers`: the
  spot price is not used on an answer that does not say that no grant is out.
  Then the remaining pending items are handled:
  - If the order status is `canceled` or `rejected`, or `on_deadline` is
    `"cancel"`, nothing more runs and the batch ends with status `expired`
    (serving only already-finished items).
  - Otherwise (`on_deadline` is `"spot"`), the job is marked as begun at the
    spot price (`spot_started`), and every pending item runs once through
    the ordinary batch executor with idempotency key
    `tr-batch:<batch_id>:<index>`, `model` rewritten to `trustedrouter/<grade>`,
    and `provider: {"min_privacy": "confidential"}` added when `min_privacy` is
    `"confidential"` (omitted when `min_privacy` is `"open"`). Already-finished
    items are never re-run. Before each of these requests the job's lease is
    checked against the clock, and storage is asked whether the job is still
    this instance's (one listing of the job's name; the generation listed
    must be one that this instance wrote since it took the job). If it is
    not, nothing more is run. When a result cannot be stored or storage does
    not answer, no further request starts, those that are running go on to
    their end, and the batch is tried again later. The batch ends with status
    `completed`. A pass that takes up a batch begun at the spot price goes on
    there at once: its grants are settled and its order is ended, so there is
    nothing more to ask or to claim.
- A batch that is still open one day after its deadline is given up, whatever
  it was waiting for (a settlement, an order's status, its own input). The
  day is looked at when a pass starts; a pass that is under way goes on to
  its end. Not given up is a batch begun at the spot price. (A request of it
  that was charged, and whose result was not kept, is not charged again under
  its key. It is refused then, and the refusal is its result: see "When a
  release replaces a gateway".)
  Such a batch waits for nothing but storage and goes on until every request
  has a result; only when storage says that its input is gone is it given up
  after the day like any other. Of a batch that is given up, the
  open grants are closed with the results that count, every grant that is not
  done gets one last attempt at its settlement, and no request is run. A
  grant whose settlement is not decided then either stays in the finished job
  as `unresolved`, with its numbers. The batch ends `completed` if every
  request is done and `expired` if not, with the results that count, and one
  line is logged at the error level (`batch.auction_given_up`, with the number
  of open requests and the ids of the unresolved grants). Nothing is charged
  twice, because nothing is run; and nothing is charged without a result,
  because a settlement's numbers count only results that the batch serves.
  What can be lost is the provider's pay for an unresolved grant, if none of
  the attempts reached the control plane. The scan does not run while the
  control plane answers that Pool is off, so the day is then counted but the
  end comes with the first scan afterwards.
- After a deadline batch finishes, the worker sends one best-effort
  `orders/cancel` to release any remaining hold.

### Takeover: what remains

Two instances work on one batch only when the first one's job lease ran out
while it was still working (its heartbeat stalled or it could not reach
storage) and a second one took the job. From then on nothing that the first
one stores counts (above). What it has under way at that moment, and calls it
makes to a provider or to the control plane before it notices, remain:

- Under grants, a request is run twice, once by each instance, and a provider
  that ran one of the two is not paid for it. The buyer is charged once: a
  settlement counts only results that the job names, and the job names one
  result for each request. At the spot price both instances ask for the
  request under its one key, as on the ordinary lane. The one that asks second
  is refused, so the request is sent once under that authorization, and
  charged at most once (see "When a release replaces a gateway").
- One run of each kind, under a grant and at the spot price, would be charged
  twice, because a granted run makes no control-plane call under the
  request's key. It is ruled out as long as the control plane's count is
  right. No request runs at the spot price while the status answer shows work
  of the order under a grant (the arithmetic at the deadline, above), and no
  grant is made for an order once it has ended; so a grant that is settled
  with a charge was settled before that answer. Its results were named in the
  job before it was settled, so the instance that holds the job knows that
  they are done; and an instance that does not hold it any more is stopped by
  the question to storage before each request at the spot price. What remains
  therefore rests on the control plane and not on a clock: the status answer
  must be one consistent reading of the order, no grant may be made for an
  order once it expired or was canceled, and a settle of a lapsed grant must
  be refused.
- A grant that an instance claimed after it lost the job is listed by no job.
  Nothing is run under it, and it ends with its lease.

A granted run is never charged above the request's registered bound. A run
at the spot price, in a batch of either `min_privacy`, is billed as an
ordinary request, on the usage its provider reports. There the registered
bound limits what is asked of the provider, which is sent the registered
output limit (the refusal of thinking settings in an `"open"` batch keeps it
from being raised), and not what the provider reports. Two providers are
known to report thinking apart from the output they list, which the gateway
then counts as output: Regolo and Google AI Studio. Only an `"open"` batch can
reach them, because every route of a confidential batch's spot runs must be
in the compiled confidential list. No case reaches a batch without a `pool`
block.

### Before Pool opens beyond the allow-listed test workspaces

Besides the control plane's own conditions for opening, the worker is
reviewed in full with the storage rules above.

To be decided by then: whether the grant-and-spot double charge, which is
ruled out above only together with the control plane's count, gets a fence
of its own. The job's object does not reach it, because the charge is made by
the control plane; it would need the control plane to refuse a stale
instance's call (for example the job's lease generation sent with every
claim and every spot authorization of the order, and refused when it is
older than the newest one seen).
