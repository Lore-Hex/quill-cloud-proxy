# Strict post-quantum transport (v1)

This is an opt-in key-exchange policy on the two TLS connections that carry
prompt text. It is not a new confidentiality tier. The gateway and the chosen
provider can still read the request, TLS authentication still uses WebPKI,
and the TEE still depends on the cloud's attestation and firmware roots.
It is not a claim about traffic inside the provider, the control plane, or
post-quantum authentication. Availability requires a gateway build containing
this feature; do not fall back to ordinary chat on an older build.

1. Connect to the gateway with TLS 1.3, only the group `X25519MLKEM768`, and
   only the ALPN identifier `tr-pq-http11-v1`. Verify the certificate and
   hostname. Confirm that exact ALPN and group **before writing any headers or
   body**. The HTTP path or a header alone cannot protect the first hop.
2. On that connection, use HTTP/1.1 `POST /v1/pq/chat/completions`. The first
   version accepts a direct `openai/...` or `anthropic/...` model, text-only
   `messages`, and optional `stream` and `max_tokens`. It pins the matching
   prepaid provider, disables fallbacks and uses normal authorization and
   settlement. BYOK, tools, media, batch and idempotent replay are not supported.
   The only diagnostic routes on this connection are GET /attestation and /health.
3. The enclave uses a separate, host-pinned upstream pool restricted to TLS
   1.3 and the same hybrid group. A classical-only peer, certificate failure,
   or wrong host cannot receive an HTTP request. Redirects are not followed.
   JSON and streaming responses use the same transport policy.

The [Go example](../enclave-go/examples/strict-pq/main.go) makes a credential-free
health check by default. From `enclave-go`, run `go run ./examples/strict-pq`.
For inference, use `go run ./examples/strict-pq -chat < request.json` with
`TRUSTEDROUTER_API_KEY` supplied by your usual secret manager. Example input:

```json
{"model":"anthropic/claude-sonnet-5","messages":[{"role":"user","content":"Reply PONG."}],"max_tokens":16}
```

The example checks transport, not workload identity. For hardware assurance,
verify the nonce, signed release measurement, TLS certificate and exporter on
the same socket before inference, as described in the [trust guide](https://trust.trustedrouter.com/).
Release acceptance should exercise both providers and both response modes on
the attested build, reject classical-only peers without provider delivery, and
confirm ordinary clients still work.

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
