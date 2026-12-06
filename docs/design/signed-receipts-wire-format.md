# Signed inference receipts — wire format v1

**Spec id:** `inference-receipt/1` (claim `rv: 1`)
**Media type:** `application/inference-receipt+jws`
**Status:** implementing; nothing is advertised until the release records say so.

## 1. The law (read first)

- **Opt-in.** No request gets a receipt unless it asked with the
  `x-inference-receipt` header.
- **Never stored.** The enclave signs and forgets. There is no fetch-by-id, no
  receipt database, and none may ever be added — a receipt exists only in the
  response that carried it. (The append-only key log stores public key
  material and attestation documents, never receipts.)
- **One signer.** The enclave signs every production receipt. There is no
  control-plane signer; control-plane inference is a local/test surface and
  ignores the header.
- **The receipt chunk is the last data event before `data: [DONE]`.** Never
  after it. A stream that errors or truncates gets no receipt.
- **Claims name what was verified, never a privacy property.** A receipt
  proves what was served. It does not prove what was kept, and it does not
  prove who else saw it.

## 2. What a receipt is

A compact or flattened JWS, `alg: EdDSA` (Ed25519), signed by a per-instance
key generated inside the enclave at boot from the hardware-seeded RNG. The
key's public half is committed inside the enclave's attestation document, so a
receipt chains: signature → key → attestation → published measurement →
source commit.

### 2.1 Opt-in request header

```
x-inference-receipt: true
x-inference-receipt: <nonce: 1-88 chars of [A-Za-z0-9_-]>
```

A nonce is REQUIRED for any receipt that will be shown to a third party: the
`nonce` claim echoes it, and it is the only freshness a relying party can
trust. `true` yields a receipt with no `nonce` claim. Oversized or
ill-charactered values are a 400. The header is never forwarded upstream.

### 2.2 Delivery

- **Non-streaming:** response header `x-inference-receipt: <compact JWS>`.
  Compact form omits the attestation document (header-size budgets); the
  `att_sha256` claim pins the exact document, fetchable at
  `GET /receipt-attestation?sha256=<att_sha256>` on the same origin while it is
  retained and from the key log forever. The instance retains the current
  document plus the newest 64 previous documents. At the nominal 30-minute
  re-mint cadence, that historical window is approximately 32 hours.
- **Streaming:** one additional `chat.completion.chunk` with `"choices": []`
  and top-level key `inference_receipt` whose value is a flattened JWS with
  the attestation document embedded in the protected header. It MUST be the
  final data event before `data: [DONE]`. Verifiers MUST reject a receipt if
  any data event other than `[DONE]` follows it.

### 2.3 Instance key discovery

Anonymous `GET /receipt-key` publishes the current enclave instance's public
receipt key and its cached key-binding attestation as single-line JSON with
`Content-Type: application/json` and `Cache-Control: no-store`:

```json
{"kid":"<b64url SHA-256 of raw pubkey>","jwk":{"kty":"OKP","crv":"Ed25519","x":"<b64url pubkey>"},"att":"<JWT verbatim, or b64url COSE>","att_kind":"gcp-cs-jwt|aws-nitro-cose|azure-maa-jwt","att_sha256":"<b64url SHA-256 of raw att>","att_history":[{"att":"<encoded as above>","att_kind":"<kind>","att_sha256":"<b64url SHA-256 of raw att>"}]}
```

The field order above is fixed. `att` uses exactly the same encoding as the
flattened JWS protected header: GCP and Azure JWTs are verbatim, while the AWS
Nitro COSE document is unpadded base64url. `att_sha256` is the unpadded
base64url SHA-256 of the raw current document, before any COSE base64 encoding.
`att_history` contains up to the newest 32 previous documents, newest first,
so a bounded collector response can preserve documents re-minted between
polls. The instance itself retains up to 64 previous documents. The endpoint
has the same instance-scoped, no-caller-nonce, no-TLS-exporter semantics as the
cached key attestation. It returns 503 until a key-binding document has been
minted and 404 when receipts are disabled.

`GET /receipt-attestation` remains available for existing clients and serves
the current cached document in its legacy raw form with
`x-receipt-att-kind`. Supplying `?sha256=<b64url SHA-256>` selects the matching
raw current or retained document. A malformed hash returns 400; a valid but
unknown hash returns 404 `unknown receipt attestation`.

## 3. Claims

```json
{
  "rv": 1,
  "iss": "https://api.trustedrouter.com",
  "iat": 1756223999,
  "jti": "chatcmpl-…",
  "gen": "gen-…",
  "nonce": "kZ8v…",
  "route": "chat.completions",
  "req":  { "alg": "sha256", "hash": "<b64url 32B>", "of": "body" },
  "resp": { "alg": "sha256", "hash": "<b64url 32B>", "of": "sse-data-v1", "events": 143 },
  "model": { "requested": "…", "selected": "…", "provider": "…", "endpoint": "…" },
  "upstream": { "tier": "tee-verified", "policy": "chutes-tdx-nvidia-e2e-v1",
                "verified_at": 1756223940, "verification_expires_at": 1756224240 },
  "att_sha256": "<b64url 32B, header delivery only>"
}
```

- `rv` REQUIRED, integer 1.
- `iss` REQUIRED: canonical API origin of the serving plane.
- `iat` REQUIRED: Unix seconds at signing. Verifiers reject missing `iat` and
  allow at most 60 s of future skew.
- `jti` REQUIRED: the response's own id — receipt↔response cross-check.
- `gen` OPTIONAL: generation id. Non-streaming only (streaming settles after
  `[DONE]`; the id does not exist when the receipt is signed).
- `nonce` OPTIONAL: verbatim echo of the request header value when not `true`.
- `route` REQUIRED: `"chat.completions"` or `"responses"`.
- `req` REQUIRED, `resp` REQUIRED: hash records, §4.
- `model` REQUIRED: `requested` (pre-alias), `selected`, `provider`,
  `endpoint` exactly as the router metadata reports them.
- `upstream` REQUIRED: §5.
- `att_sha256`: present in header-delivered (compact) receipts only.

## 4. Hash domains

All SHA-256, base64url-unpadded.

- `req.hash`, `of: "body"` — the exact request body bytes received from the
  client. No headers, no normalization.
- `resp.hash`, `of: "body"` (non-streaming) — the exact response body bytes.
  Possible because the receipt travels in a header, outside its own pre-image.
- `resp.hash`, `of: "sse-data-v1"` (chat streaming) — with `D_1 … D_n` the
  `data:` payload byte-strings of every SSE event in wire order, excluding the
  receipt event and `[DONE]`:
  `SHA-256(D_1 ‖ 0x0A ‖ D_2 ‖ 0x0A ‖ … ‖ D_n ‖ 0x0A)`.
  Each payload contributes its own trailing 0x0A (n=0 hashes empty).
  Injectivity requires LF-free payloads; the enclave's payloads are
  single-line JSON by construction, and a stream that would violate this MUST
  NOT carry a receipt.
- `resp.hash`, `of: "sse-events-v1"` (Responses API streaming) — events carry
  names: `SHA-256(name_1 ‖ 0x0A ‖ data_1 ‖ 0x0A ‖ … )`, an (name, data) pair
  per event, unnamed events contribute an empty name. Same exclusions.

The hash is computed over post-coalescing bytes — what the client actually
received — and is recomputable from any captured stream because SSE parsers
preserve payloads even where they normalize framing.

## 5. Upstream tiers

Tier values name the verification mechanism the enclave performed for THIS
request. They never name a privacy property.

- `"tee-verified"` — the enclave verified upstream TEE evidence under the
  named `policy`, and that verification (`verified_at`) was unexpired
  (`verification_expires_at`) when the request was served. Verifiers MUST
  check `verified_at ≤ iat < verification_expires_at`. Registered policies:
  `chutes-tdx-nvidia-e2e-v1`, `tinfoil-snp-dual-source-v1`.
- `"tls-webpki"` — the upstream was reached over WebPKI-validated TLS and
  nothing more. `cert_sha256` (leaf fingerprint of the connection that served
  this request) is included when per-request attribution is certain and
  omitted otherwise — never guessed.

### 5.1 `cert_sha256`

For `tls-webpki`, `cert_sha256` is SHA-256 over the DER bytes of the peer leaf
certificate on the TLS connection that served this specific request, encoded
as unpadded base64url. Connection pooling, retries, and redirects do not relax
that binding: if the serving connection cannot be attributed with certainty,
the claim is omitted. It is never guessed from a newly dialed or previously
used connection, and it is never present on a `tee-verified` upstream block.

## 6. JWS envelope

Protected header:

```json
{ "alg": "EdDSA", "typ": "inference-receipt+jws",
  "kid": "<b64url SHA-256 of raw pubkey>",
  "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "<b64url pubkey>" },
  "att": "<attestation doc: JWT verbatim, or b64url COSE>", 
  "att_kind": "gcp-cs-jwt" | "aws-nitro-cose" | "azure-maa-jwt" }
```

`att`/`att_kind` appear in flattened (streaming) receipts; compact (header)
receipts omit them and carry `att_sha256` in the claims instead. `att_kind` is
authoritative for parsing — never guess by shape.

## 7. Key commitment

```
C = SHA-256("inference-receipt-key-v1" ‖ 0x00 ‖ raw 32-byte public key)
```

- GCP: `hex(C)` as an additional Confidential Space nonce entry, positioned
  after the server-derived entries and before the caller nonce. The document
  that commits to the receipt key also carries, as its last nonce entry,
  `"rkv1"` followed by the same lowercase `hex(C)` (68 characters). The
  gateway hex-encodes every nonce a caller supplies, so no entry a caller
  supplies can equal or begin with that label.
- AWS: UserData is 128 bytes when a receipt key exists:
  `certFP(32) ‖ deviceHash(32) ‖ exporter-or-zeros(32) ‖ C(32)`.
- Azure: `runtime_data.receipt_key_fp = hex(C)` (alphabetically last).

Verifier rule: recompute C from the header `jwk` and check **set membership**
among the document's committed values. The domain-separated pre-image cannot
collide with cert, device, or exporter hashes, so position is irrelevant.

The key-binding attestation is minted at boot with no caller nonce and no
exporter: it certifies a durable key, not a live channel. Session binding
remains the `/attestation` + RFC 9266 + fresh-nonce flow.

## 8. Verification procedure (offline)

1. Verify the JWS signature with header `jwk`; check `kid = B64URL(SHA-256(x))`.
2. Obtain the attestation: embedded `att`, or (compact) fetch the exact pinned
   document from `/receipt-attestation?sha256=<att_sha256>` or the key log;
   verify its raw bytes hash to `att_sha256`, then verify its signature chain
   to the cloud root (issuer-routed, never shape-routed).
3. Check `C ∈` committed slots (§7).
4. Extract the measurement and require membership in the published release
   history (`/trust/*-release.json` and the accepted-measurement files).
5. Check `iat` skew; if a `nonce` was sent, require the echo.
6. Recompute `req.hash` and `resp.hash` from held bytes per §4.

Steps 1–3 and 5–6 are fully offline; step 4 needs only the published trust
material, the same dependency all attestation verification already has.

### 8.1 Verifier requirements (fail-closed)

Two rules found the hard way by third-party integration; conforming
verifier APIs MUST enforce both by default:

- **Bind or refuse.** A verification that is given neither the request
  bytes nor any response bytes proves only that some key signed some
  digests — it ties the receipt to nothing. Verifiers MUST require the
  request binding and a response binding by default and fail loudly when
  either is absent; signature-only inspection is permitted only behind an
  explicit opt-out.
- **Pin the issuer; never follow it.** `iss` is an attacker-writable
  string until checked: verifiers MUST compare it against a caller-pinned
  expected origin (exact canonical https origin match). Key and
  attestation material MUST come from configuration or caller-supplied
  bytes — NEVER from an endpoint derived from the receipt's own `iss`,
  which is circular: a forgery simply names a host serving its matching
  forged key.

## 9. What a receipt does NOT prove

- **Not a confidentiality proof.** A relay that forwarded your traffic holds a
  valid receipt and also read everything. "Am I talking directly to the
  enclave" is answered only by the live `/attestation` flow with a fresh nonce
  and exporter binding — never by a receipt.
- **Not a retention statement.** Neither TR's nor the provider's.
- **Not a model-weights identity proof.** `model.selected` is the routing
  claim the enclave acted on; weight-level identity is out of scope.
- **Not fresh unless you made it fresh.** Send a nonce.
- Receipts carry no requester identity: shareable without deanonymizing.

## 10. Third-party profile

A provider implements the standard by satisfying §§2.1–2.2, 3, 4, 6 with its
own `iss` and key. The attestation chain (§7–§8 steps 2–4) is the
TrustedRouter profile; third parties MAY substitute their own key-discovery
document at `GET <iss>/.well-known/inference-receipt-keys` (append-only
`{kid, jwk, att?, att_kind?, not_before, not_after, revoked}`), and
conformance requires only that the advertised key verifies the receipts. TEE
evidence upgrades a listing from self-declared to hardware-anchored.

### Durability of pinned documents
A compact receipt pins the document current at signing. The enclave keeps that
document reachable two ways: `GET /receipt-attestation?sha256=` serves any of the last
64 distinct documents for the life of the instance, and `GET /receipt-key` publishes the
newest 32 previous documents (`att_history`) for the control plane's collector
(Cloud Scheduler `trusted-router-receipt-key-collect`, `*/5 * * * *`), which appends
every `(kid, att_sha256)` it sees to the permanent key log. Identical re-mints do not
consume a slot.

The window, precisely: a document leaves `/receipt-key` after its 33rd distinct
successor — nominally 16h30m after mint, or 14h51m–18h09m with the ±10% re-mint
jitter. Two conditions bound what the permanent log can miss:

- **Collector outage.** The log misses a version only if collection fails for the
  whole window above. This REQUIRES a control plane that verifies history entries
  for signature, chain and key commitment but accepts an expired `exp` on them (they
  are past documents by definition); a collector that applies the current-document
  freshness check to history caps recovery at the attestation token lifetime
  (~1 hour) instead. Router change: "the receipt-key log keeps every attestation
  version".
- **Instance termination.** An instance that dies between a mint and the collector's
  first successful persistence of that document loses it: the `*/5` schedule bounds
  the next scheduled start to under five minutes; dispatch, fetch, validation and
  persistence add latency. Receipts signed in that gap verify only while the
  instance lives.
# Provider evidence (opt-in receipt extension)

Send both `X-Inference-Receipt: <fresh caller nonce>` and
`X-Upstream-Attestation: true`. This requests evidence for the selected
provider; it is not a routing constraint. Pin the provider and disable fallback
separately if required. Existing receipt pricing and gateway key verification
are unchanged. Ordinary receipts do not include provider evidence.

For a supported public TEE route, non-streaming JSON carries
`upstream_attestation` in the top-level response; streaming carries it beside
`inference_receipt` in the terminal receipt event. This string is unpadded
base64url of up to 1 MiB of JSON evidence. No large evidence travels in
headers. The signed `upstream.evidence_sha256` is the unpadded base64url SHA-256
of the **decoded bytes**, not reserialized JSON. The compact receipt hashes
the complete response body including the extension. SSE's event-hash domain
is unchanged; the digest in the signed claims binds the terminal attachment.

1. Verify the gateway receipt as usual: signature, issuing gateway measurement,
   receipt-key binding, request/response hashes, caller nonce, time and actual
   provider. For streaming require the terminal event in the correct position.
2. Require `tier=tee-verified`, the expected public provider and named policy,
   and `verified_at <= iat < verification_expires_at`. Extract the policy and
   digest from the **authenticated payload**, not an unsigned response field.
3. Build the verifier with `cd enclave-go/sidecar && go build -o verify-provider .`.
   Pipe the unchanged base64url string into
   `./verify-provider verify-staple "$SIGNED_POLICY" "$SIGNED_EVIDENCE_SHA256"`.
   This step checks the attachment and provider evidence, not the receipt
   signature. It may contact attestation endorsement services; it does not send
   a prompt, API credential or inference request. Hardware checks are not a
   promise of perpetual offline verification.

Tinfoil: the signed release measurement for `tinfoilsh/confidential-model-router`,
the verified SNP report, and the TLS key pinned for this attempt. Chutes:
the signed body (TDX quote and NVIDIA evidence), signing certificate and
signature, the gateway's attestation challenge and the ML-KEM public key
used for the attempt. The Chutes verifier independently checks the measurement,
report-data bindings, signing key, nonce and GPU endorsements. Neither provider
signs the caller's prompt, output or receipt nonce; attribution of this exchange
to that upstream still depends on the attested gateway.

Requiring clients must reject a missing or mismatched staple. WebPKI routes,
hidden routes, oversized or expired evidence and unsupported policies do not
get one. Neither a gateway verdict alone nor a fresh document downloaded from
the provider after the request is a substitute.
