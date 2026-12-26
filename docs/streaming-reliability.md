# Streaming reliability and reconciliation

Chat Completions and Responses streams send `: keepalive` SSE comments every
15 seconds while waiting for output, once the response has passed its header
checks. A comment is emitted only between complete SSE events. Comments are
transport liveness, not model tokens, usage, receipt events, or completion.
Clients must ignore comments and require the route's real terminal framing.

## How long an answer may take

An answer may take up to 60 minutes from the start of its request
(`streamhttp.LongAnswer`), as long as the provider is never silent for more than
5 minutes. That end holds for all attempts of the request together, whatever a
provider's own client allows. The hold on the caller's credit lasts 2 hours. An
answer that runs into either limit fails and is refunded: a streamed one ends
with an error event, any other one gets an error status.

A client that is not streaming gets that time only while it is connected. From
minute 10 on, the gateway looks at the connection four times a second and once
more when the answer is ready. If the client has closed it, the gateway stops the
provider and refunds the request (`499 client_closed`), so nobody pays for an
answer that came after they had given up. If the connection cannot be looked at,
the request fails and is refunded. As before, an answer that is ready
within 10 minutes is charged even if its client has left. A client that leaves
after that last look, while the answer is billed and sent, is charged too. Most
client libraries stop waiting after 10 minutes unless told otherwise, so stream
long answers, or raise the library's timeout.

These keep what the provider's client allows, mostly 10 minutes for each call:
batch items, web search requests that are not streamed, embeddings, rerank and
other calls that do not write an answer. Fusion and advisor models keep limits of their own. Maple ends
an answer after 90 seconds of silence.

A streamed web search is one answer: planning, searching and writing share the 60
minutes. Each model call is billed on its own, so a plan and its searches stay
charged when a later call fails or the client leaves during it. Comments keep the
stream alive while the model plans, and tell the gateway when the client is gone.

A client that reads slowly may take its answer until 90 minutes after the start
of the request. Then the gateway closes the connection and refunds what is not
settled yet.

A gateway that is being replaced gives running requests only its normal grace
period (see [enclave-shutdown.md](runbooks/enclave-shutdown.md)), however long
they may take.

## Response headers

HTTP 200 is not sent before authorization, route acceptance and any required
initial usage heartbeat succeed. This preserves meaningful HTTP failures.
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
