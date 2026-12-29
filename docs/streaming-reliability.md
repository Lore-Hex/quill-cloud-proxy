# Streaming reliability and reconciliation

Chat Completions and Responses streams send `: keepalive` SSE comments every
15 seconds while waiting for output, once the response has passed its header
checks. A comment is emitted only between complete SSE events. Comments are
transport liveness, not model tokens, usage, receipt events, or completion.
Clients must ignore comments and require the route's real terminal framing.
A Messages stream passes on the provider's own pings instead. It gets one comment,
right before an answer that took 10 minutes or more is billed, but none if it may
use Claude's own web search.

## How long an answer may take

This is about `/v1/chat/completions`, `/v1/responses` and `/v1/messages`. An
answer may take up to 60 minutes (`streamhttp.LongAnswer`), as long as the
provider is never silent for more than 5 minutes. The time counts from when the
gateway has received the request. It holds for all attempts of the request
together, whatever a provider's own client allows. The hold on the caller's
credit lasts 2 hours. An answer that runs into either limit fails and is
refunded: a streamed one ends with an error event, any other one gets an error
status.

The provider has 5 minutes to accept the request, or 20 seconds if another one can
take over. If the answer is not streamed, and for both model calls of a web search
even if it is, the provider also has to say something within that time that the
gateway takes over. That is mostly the first word or readable thought. The streams
of Claude models are taken over whole, so there the first event or comment counts.

A refund is sent once, as before. If it does not get through, the hold ends by
itself. Three kinds of refund are repeated, as before: those of `/v1/chat/completions`
and `/v1/responses` streams that are one model call, those of Polyphemus when it
falls back because it could not select a model, and those of later attempts at an
item of a sealed batch.

A part of a request can be charged although the request fails later: the plan and
the searches of a web search, or the selection of a model by Polyphemus. An error
that comes with its own status then says `x-should-retry: false`, since another try
would cost that again. So it does if the charge could not be confirmed.

A client that is not streaming gets that time only while it is connected. From
minute 10 on, the gateway looks at the connection four times a second and once
more before it bills the answer. If the client has closed it, the gateway stops
the provider and refunds the request (`499 client_closed`), so nobody pays for an
answer that came after they had given up. If the connection cannot be looked at,
the request fails and is refunded (`504 client_unwatched`). Both are the `code` of
the error, whose `source` is `router`. As before, an answer that is ready within
10 minutes is charged even if its client has left. A client that leaves after that
last look, while the answer is billed and sent, is charged too. Most client
libraries stop waiting after 10 minutes unless told otherwise, so stream long
answers, or raise the library's timeout.

A client that is streaming is gone when something can no longer be written to it.
The first write after it has left still succeeds, so from minute 10 on the gateway
also looks at the connection right before it bills the answer, and writes one more
comment. If it can look, a client that has closed only its sending side counts as
gone, too. Claude's own web search is the exception (see below).

Some requests keep the limits that they had. Batch items have what their
provider's client allows, mostly 10 minutes for each call. So do the models of
ScaleDown and Clairic, which do one task and answer in one piece. Fusion, advisor
and subagent requests have limits of their own, and the gateway does not look for
their clients: who leaves pays for the calls that finish.

Some providers' clients are stricter. Maple's ends an answer after 90 seconds of
silence, Hixtube's after 30. GLM 5.3 Flash from NEAR gets 5 minutes in all, and
the model that runs inside the gateway 15 seconds.

### Web search

With the gateway's own web search on `/v1/chat/completions` and `/v1/responses`,
planning, searching and writing are one answer and share the 60 minutes. Each
model call is billed on its own, so a plan and its searches stay charged when a
later call fails or the client leaves during it. No call begins once the client is known to be gone or the time is over. A streamed
search sends its status 200 and first events before anything is authorized, so a
refusal arrives as an error event. Comments keep the stream alive while the model
plans, and tell the gateway when the client is gone. The gateway also writes one
before it bills a model call or begins the next step: always from minute 10 on,
before that only after a silence. The text of an answer and its calls of the
caller's functions are written before the model call that made them is billed. The
results of a search are written after its bill.
Citations of a chat, usage and the last event follow.

Claude's own web search on `/v1/messages` is one call to the provider. The
searches that it makes are known, and billed, only at its end. So the gateway
lets a streamed one finish within its 60 minutes and charges it even if the
client has left.

### Slow readers and restarts

A client that reads slowly may take its answer until 90 minutes after the gateway
has received the request. Then the gateway closes the connection and refunds what
is not settled yet, except for a Claude web search as above. A client that hangs
up right after the last event of its answer has the whole answer and is charged.

A gateway that is being replaced gives running requests only its normal grace
period (see [enclave-shutdown.md](runbooks/enclave-shutdown.md)), however long
they may take.

## Response headers

HTTP 200 is not sent before authorization, route acceptance and any required
initial usage heartbeat succeed. This preserves meaningful HTTP failures. It does
not hold for streams that consist of several model calls: a web search (above) and
the fusion, advisor, subagent and combo models. They send their status 200 before
any model call and tell a refusal or failure of one in the stream. Only the hold
for a whole run, which a partner's model has, comes first. On `/v1/responses` the
fusion, advisor and combo models send the events of any other model:
`response.created` at once, then the answer, and a comment every 15 seconds. The
last event is `response.failed` if the run fails, also after a part of the answer:
for example if its bill is refused. Only a chat stream shows the steps between.
Legacy upstreams that do not signal acceptance still release headers on their
first event. Keepalives cannot repair a failed TCP/TLS handshake or upload.

When requested, terminal streaming usage includes `cost_status`:

- `final`: the returned amount belongs to the control plane's terminal result.
- `pending`: a durable settlement intent has an amount but is not finalized.
- `estimated`: the amount is computed from the approved frozen price; it is not
  proof of durable settlement.
- `unknown`: no trustworthy amount was available. Missing cost is not zero.

Chat clients still opt in with `stream_options.include_usage=true`.
Reconcile using the response request ID at
`GET https://trustedrouter.com/v1/requests/{gateway_request_id}/billing` with the
same inference key. Do not treat missing Observability or a 404 as unbilled.

Before a success header, provider/heartbeat failure or a failed header write
attempts a refund. Failed delivery uses the existing frozen-terminal retry queue
and durable outbox. Settlement and refund remain first-terminal-winner operations:
a previously settled or snapshot-reaped charge is not silently overwritten.
This change does not credit historical incidents.

Generic router errors now include a bounded `error.code`. Upload failures
distinguish `incomplete_request_body`, `ambiguous_request_framing`,
`unsupported_transfer_encoding`, `request_body_too_large`, and
`request_headers_too_large`. No prompt, credential or raw parsing exception is
added to the response. The fixed-length upload limit remains 10 MiB; no unsafe
Content-Length/Transfer-Encoding fallback is introduced.

## Vertex Gemini tool-call arguments

On supported Google Vertex Gemini 3 and later models, send ordinary function
tools with `stream: true`. No provider-specific parameter is needed. For Chat
Completions, concatenate `delta.tool_calls[].function.arguments` by tool-call
index. A fragment may end inside a JSON string; parse and validate the complete
arguments only after a successful tool-call finish, before executing the tool.
Discard incomplete calls if the stream fails.

This uses [Vertex's argument streaming](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/tools/function-calling#streaming_function_call_arguments).
The gateway does not send this flag to Google AI Studio, on non-streaming
requests, or for Gemini 3.1 Flash-Lite. An upstream may still return complete
arguments in one event.

DNS withdrawal is not connection drainage: clients can retain old addresses and
existing HTTP/1.1 sockets. Shutdown tests cover partial uploads, direct dials to
cached addresses, idle/pipelined connections, and completion of active requests
and settlement within the existing grace period. These are local transport tests,
not proof of the cause of a customer's historical network failure. Deployment
must retain the normal DNS, health, grace, ownership and attestation gates.
