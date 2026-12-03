# Strict post-quantum transport (v1)

Public guide: [Strict post-quantum transport](https://trust.trustedrouter.com/strict-pq.html).

This policy requires hybrid key exchange on both TLS connections that carry
inference data: client to enclave, and enclave to the selected provider's API.
It is not a new confidentiality tier. The gateway and the chosen
provider can still read the request, TLS authentication still uses WebPKI,
and the TEE still depends on the cloud's attestation and firmware roots.
It is not a claim about traffic inside the provider, the control plane, or
post-quantum authentication. Availability requires a gateway build containing
this feature; do not fall back to ordinary chat on an older build.

1. Connect to the gateway with TLS 1.3, only the group `X25519MLKEM768`, and
   only the ALPN identifier `tr-pq-http11-v1`. Verify the certificate and
   hostname. Confirm that exact ALPN and group **before writing any headers or
   body**. The HTTP path or a header alone cannot protect the first hop.
2. Use HTTP/1.1 with the canonical route or its `/v1/pq/` alias. The alias
   also rejects non-strict sockets. The gateway checks the actual provider
   selected by authorization; to choose it yourself, set `provider.only` to
   one provider. The original `/v1/pq/chat/completions` alias still defaults
   to direct delivery for OpenAI and Anthropic model IDs. No fallback is permitted; normal authorization,
   privacy policy, holds and settlement still apply.
3. The enclave uses a separate, host-pinned upstream pool restricted to TLS
   1.3 and the same hybrid group. A classical-only peer, certificate failure,
   or wrong host cannot receive an HTTP request. Redirects are not followed.
   JSON and streaming responses use the same transport policy.

### What can run

| Route | Strict input and delivery |
|---|---|
| Chat Completions and Messages | Text messages, caller-executed functions and their text results. JSON and streaming. |
| Responses | String input or explicit text and function-call history; no stored conversation. |
| Embeddings | Text or arrays of strings on a supported embedding adapter. |
| Rerank | Text query and documents on Cohere or Voyage, when ordinary rerank is enabled. |
| Everything else | Refused before provider dispatch, including BYOK, remote media, hosted tools, web fetch/search, orchestration, batch, video, and unknown future paths. No ordinary retry. |

Eligible adapters include direct OpenAI, Anthropic, DeepSeek, Together,
Fortanix and other managed HTTPS adapters. Tinfoil has its own strict pool:
its attested public-key pin, proof freshness and rotation checks still apply.
An allowed adapter is **not** evidence that a vendor's production endpoint
currently negotiates the group. Specialized adapters without a verified
strict path (including Maple, Privatemode and Chutes) are refused, not
converted to generic HTTPS. Only GET /health and /attestation are available
as diagnostics on the strict inference listener.

### Caller-executed functions and retries

On gateways with client-function support, a tool declaration and the model's
requested arguments travel over the same two strict TLS connections as text.
**Your application decides whether to run the function.** Connections made by
your function are outside this guarantee. Use inline parameter schemas (local
fragment references are supported). Hosted tools such as web search, MCP,
and remote media remain blocked, even when mixed with client functions.

For example, the Chat Completions declaration for a local clock is:

```json
{"type":"function","function":{"name":"read_clock","parameters":{"type":"object","properties":{}}}}
```

Put it in `tools`. When the model returns `tool_calls`, validate the name and
arguments, run the function locally, and send its text result in a new turn
with `role: "tool"` and the matching `tool_call_id`. Native Messages uses
`tool_use` / `tool_result`; Responses uses `function_call` /
`function_call_output` and the matching `call_id`. Supply the history explicitly.

Supply one nonempty `Idempotency-Key` per logical inference request. Reuse
the key if retrying that request after an ambiguous disconnect. A replay of an
already authorized invocation returns HTTP 409 (`idempotency_replay`), not the
previous output or a resumed stream. Use a **new key** for the next model turn
that submits the tool result. Older gateways reject client functions and the
header; do not remove the key or downgrade transport to get past that refusal.

### Require it for an entire gateway

Build the multi-provider enclave with the additional Go build tag
`pq_required`. For the GCP and Azure multi Dockerfiles use
`--build-arg PQ_POLICY=required`; for the generic Nitro Dockerfile use
`--build-arg BUILD_TAGS=cloud_aws,llm_multi,pq_required`. This changes the
measured binary. The default image still supports ordinary clients.

A required build refuses to start without enclave TLS. Its serving listener
rejects non-strict ALPN at handshake, even on ordinary API paths. Batch and
video workers are not started. Before rollout, provision DNS-01 or an
appropriate certificate source (ordinary TLS-ALPN-01 challenges cannot use
this listener), and configure inference clients and serving probes for strict
ALPN. The separate liveness port is not evidence of inference readiness.
For a fleet-wide guarantee, **every** backend behind the advertised endpoint
must be this measured build. Canary it separately and use the normal
release, attestation and health gates; do not mix in optional backends as a
fallback.

The [Go example](../enclave-go/examples/strict-pq/main.go) makes a credential-free
health check by default. From `enclave-go`, run `go run ./examples/strict-pq`.
For inference, use `go run ./examples/strict-pq -route chat/completions < request.json` with
`TRUSTEDROUTER_API_KEY` supplied by your usual secret manager. Example input:

```json
{"model":"anthropic/claude-sonnet-5","messages":[{"role":"user","content":"Reply PONG."}],"max_tokens":16}
```

The example checks transport, not workload identity. For hardware assurance,
verify the nonce, signed release measurement, TLS certificate and exporter on
the same socket before inference, as described in the [trust guide](https://trust.trustedrouter.com/).
Release acceptance should exercise each advertised route and provider on the
attested build, including JSON and streaming where applicable. Check that
classical-only peers receive no HTTP request, unsupported paths fail closed,
and the optional gateway still accepts ordinary clients.

## Hardware attestation migration

Public vendor guidance reviewed December 2026. A roadmap target is not evidence
that a particular VM generation, region, or signing chain already supports PQC.

| Dependency | Published plan | What remains to verify for TrustedRouter |
|---|---|---|
| Google Confidential Space | Google's [roadmap](https://cloud.google.com/blog/products/identity-security/pqc-in-plaintext-google-clouds-post-quantum-cryptography-roadmap?hl=en) targets **2028** for confidential compute, explicitly including attestation and vTPM. Some physical migrations may extend beyond 2029. | Which machine types and regions qualify, which quote and [OIDC token](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims) signatures change, and whether existing instances need replacement. |
| AWS Nitro Enclaves | The [AWS migration plan](https://aws.amazon.com/blogs/security/aws-post-quantum-cryptography-migration-plan/) covers hybrid network encryption and quantum-resistant signing. The [Nitro verifier guide](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html) still describes COSE signatures under the Nitro PKI. No public Nitro signing-root cutover date was identified; the [specific vendor-repo question](https://github.com/aws/aws-nitro-enclaves-nsm-api/issues/75) has no maintainer reply as of this review. | Obtain the new root, COSE algorithm and sample, eligible instance families, overlap window, and old-root retirement policy. A KMS signing feature does not change the Nitro attestation root. |
| Azure Confidential Containers / SEV-SNP | Microsoft's [June 2026 update](https://www.microsoft.com/en-us/security/blog/2026/06/30/microsoft-advances-quantum-safe-security-as-the-risk-timeline-shifts/) accelerated its products-and-services transition goal to **2029**. No [Azure Attestation](https://learn.microsoft.com/en-us/azure/attestation/overview) or SNP endorsement-chain cutover date was identified. | Ask separately about MAA token signing, AMD evidence and firmware roots, issuer/key rotation, regional availability, and replacement requirements. |

Before changing verifier policy, obtain signed example evidence and published
roots from each vendor, exercise them alongside existing pins, then explicitly
retire old roots. Do not treat a hybrid TLS session as attestation migration.
