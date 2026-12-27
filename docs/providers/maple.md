# Maple pilot qualification

## DeepSeek V4.1 Flash 1214 Uncensored: i04 (2026-12-16)

The [front registry change](https://github.com/MaplePrivacyLabs/Maple/commit/ef79863d35e5f634429e74bb94c0d719bd868491)
dedicates i04 to `deepseek-v4-1-flash-1214-uncensored`. Stock 1214 is now
on i03. The older 1017 uncensored checkpoint remains on i01. Do not use
the shared alias or another checkpoint as a fallback.

The front's embedded configuration and the [v0.1.0 worker release](https://github.com/MaplePrivacyLabs/inference-deepseek-1214-uncensored/releases/tag/v0.1.0)
both hash to `2c0e5be7128f29c4d3a815e9f934e74a80e6e231c6f03a9af5da114862848255`.
The worker names `benthecarman/DeepSeek-V4.1-Flash-1214-uncensored` at
`3f350fa866b86e1d97dec027dd6573c1be341bee`. The config pins image
`sha256:10cb41d609842f57d8c5d0867c4c17ccc2ca5a3897c2125e678afb0605fd0f51`;
GitHub verified its build provenance against the tag's tinfoil-release.yml.

Use the existing signed-history Transport V2 path for managed text.
The front verifies the worker. Image provenance is not a live inference
test: qualify the measured fleet and exact encrypted model response
before advertising the route. No BYOK or Trusted qualification.

### i04 tool qualification

The [worker configuration](https://github.com/MaplePrivacyLabs/inference-deepseek-1214-uncensored/blob/v0.1.0/tinfoil-config.json)
enables automatic tool selection. A synthetic lookup over the locked encrypted
adapter returned the exact i04 model and one automatic call with the expected
integer argument (320 input / 56 output tokens). The follow-up returned only
the random label supplied as the matching tool result (377 / 8). A named
request produced a valid call with native finish `stop` (320 / 40), so it
requires strict tool stream handling even though automatic calls reported
`tool_calls`. In-memory replay through the patched gateway yielded `tool_use`,
`end_turn`, `tool_use` respectively. No commands were executed by the model.

This checks the encrypted provider and local translation, not a production
receipt. Verify the measured GCP rollout before enabling tools in the catalog.
No change to stock i03, i01, parallel controls, privacy tier or provider pins.

## DeepSeek V4.1 Flash 1214: dedicated i03 and i04 (2026-12-15)

The [reviewed front registry](https://github.com/MaplePrivacyLabs/Maple/blob/fb06c74da3202cde46ed5f0dbdb834caf5e88b2c/services/opensecret/src/provider_registry.rs)
selects only i03 and i04 for `deepseek-v4-1-flash-1214`, never the shared
1017 route, Auto or i01's uncensored weights. Both [worker pins](https://github.com/MaplePrivacyLabs/Maple/blob/fb06c74da3202cde46ed5f0dbdb834caf5e88b2c/services/opensecret/src/maple_inference.rs#L495-L518)
match the [v0.2.0 canonical configuration](https://github.com/MaplePrivacyLabs/inference-deepseek/releases/tag/v0.2.0)
SHA-256 `64f6dac80d8f27e5b04876dcd3efb4176de5eb38761ae6230cc030e12d004b02`
and name `deepseek-ai/DeepSeek-V4.1-Flash-1214` revision
`8108c1f477ea07125394e8be834696f6f9b13cfe`. The signed-history policy
below still applies: the front verifies the workers, not the TR client.

A fresh production front measurement matched the signed PCR history.
One synthetic call through the locked Transport V2 adapter returned HTTP
200, the exact native model, PONG, stop, 41 input / 0 cached / 13 output
tokens and an authenticated stream end. This does not identify which replica
answered or demonstrate a production TR charge. Admit only the managed
`deepseek/deepseek-v4.1-flash-1214@maple/prepaid` text route after measured
rollout and regional checks. No Trusted, BYOK, vision, tool or reasoning
control qualification is implied.

## Inkling 2 Small Uncensored: dedicated i02

The [signed front source](https://github.com/MaplePrivacyLabs/Maple/blob/4baf50f58ce4a96bc46d32aafb38a62bf2acfa0a/services/opensecret/src/provider_registry.rs)
routes native `inkling-2-small-uncensored` only to dedicated i02. The stock
`inkling-2-small` routes only to shared Tinfoil; it is not a fallback.
The [i02 v0.9.0 manifest](https://github.com/MaplePrivacyLabs/inference-inkling-2-small-uncensored/releases/tag/v0.9.0)
matches the front's SHA-256 `125582e8bae4fb92151672292d0450e7c408051e5544d7bede54e958935a9959`
and all three pinned registers. It declares the Ben Carman weights at
`71d34fecf8627cb6bb747574141aebb3141933fb`.

Adapter support is scoped to the exact native ID with its own workspace cache
namespace, measured Transport V2 and response-model checks. Gateway admission
is limited to `benthecarman/inkling-2-small-uncensored@maple/prepaid` at the
Confidential floor. It does not authorize Trusted, BYOK, stock Inkling, or a
different author's weights. Serving uses the signed-history policy below; the
static front baseline is unchanged.

The [review build](https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/47427030896)
verified the reproduced image, source provenance and signed history; its
qualification job stopped before live checks due to the mixed review record.
Using the [repaired review checker](https://github.com/Lore-Hex/quill-cloud-proxy/pull/1004)
with the same evidence, the full locked qualification suite, live pin and
wrong-pin controls passed in the disposable crate. One synthetic encrypted
adapter call returned the expected text, exact native model, authenticated
stream end, and 24 input / 0 cached / 60 output tokens. This is not a production
TrustedRouter receipt. Verify the deployed image and regions before catalog
activation, then verify the public no-fallback route and actual billing.

### i02 tool qualification (2026-12-12 UTC)

Three bounded synthetic requests through the locked Transport V2 helper on
`392b97c1` verified the exact native ID, authenticated stream completion and
usage. Automatic choice produced one function ID and the expected JSON
arguments with `tool_calls` (138 input / 71 output tokens). A follow-up with
the matching tool result returned the expected label (178 / 31). Forcing
that function returned the expected call with native `stop` (153 / 50).
No external function executed. As for Ergo, the gateway must validate the
complete call and authenticated end before reporting a tool finish.

Replaying a second set of authenticated live streams in memory through
`invokeMapleWith` on the patched gateway confirmed `tool_use` for automatic
and named calls, and `end_turn` for the matching result. The named call
again finished with native `stop`. Both runs used synthetic data only.

This is encrypted provider qualification, not a production gateway rollout.
Require the matching measured gateway in each admitted region before publishing
`tools` and `tool_choice`. No parallel, vision, reasoning-control, stock model,
BYOK or privacy-level expansion is implied.

## Ergo release qualification (2026-12-02; serving trust 2026-12-04)

Maple retired `ergo` in December 2026. This is historical qualification,
not permission to reroute requests to a different worker.

From 2026-12-04 the native `ergo` route trusted Maple's front enclave exactly
as the DeepSeek route does and as Maple's SDK clients do: `serving_policy()`,
described under "Serving trust policy" below. Every managed model is served by
the same front (`enclave.trymaple.ai`), so `ManagedModel::policy()` returns the
same policy for each, and a unit test keeps it that way. For the AWS
history tunnel prerequisite, see "Serving trust policy".

Before that, Ergo accepted exactly one reproduced front measurement. Maple's
2026-12-04 rotation (source `400b1f17994c`) took the route down from about
07:00Z until the re-pin (#999), and the operator then chose signed-history
trust for every Maple model.

Release history and evidence:

- `88526b717d92`, 2026-12-02: [reproduction](https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/46799946602)
  and [scoped review decision](https://github.com/Lore-Hex/quill-cloud-proxy/issues/970#issuecomment-7341613877).
  It selects the dedicated `i03.tfinf.maple.ai` Ergo worker using its pinned
  v0.2.0 manifest digest
  (`8bd7f560a241347cb29753994b7ba54e01e14e5c01c1bb9b54d169bc96171d38`).
- `400b1f17994c`, 2026-12-04: [reproduction](https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/47351938609)
  and [review record](https://github.com/Lore-Hex/quill-cloud-proxy/issues/998).
  The worker binding (`maple_inference.rs`) is byte-identical to
  `88526b717d92`, and Ergo still routes only to i03 with no shared fallback.
  This is also the reproduced `PCR0` in `verified-release.json`.

What signed-history trust means for Ergo: the trust root for a new front is
Maple's history signing key, and the front's code is what binds Ergo to the
i03 worker. A future Maple front could change that binding without a review on
our side. Older signed fronts are accepted for Ergo too: every entry in the
signed history back to April 2025, and the SDK's two embedded production
measurements (accepted even on AWS). Every one before `88526b717d92` predates
the i03 binding. The
`Verify Maple release` reviews and reproductions continue, as additional
assurance rather than a precondition for serving.

`trustedrouter-maple-pilot attest-ergo` checks the front with Ergo's policy
(now the serving policy) without a key or inference request. It does not
qualify a serving region. Before admitting traffic, verify the deployed gateway
measurement, run encrypted inference with the route pinned to Maple, and check
response identity, authenticated stream completion and billing. Ergo and
DeepSeek use separate workspace cache roots.

For the final public check, send this body to the production TrustedRouter
`POST /v1/chat/completions` endpoint with a synthetic workspace API key:

```json
{"model":"amazon/ergo","provider":{"only":["maple"],"allow_fallbacks":false,"min_privacy":"confidential"},"messages":[{"role":"user","content":"Reply with the single word PONG."}],"max_tokens":48,"stream":false}
```

Record the request ID. Check that the response completed, that the serving
provider was Maple, and that metered input, cached input and output agree
with the synthetic request's billing record. A router rejection with no
matching candidates is not an upstream failure. A successful worker health
check, a direct Maple completion, or a provider pin without the Confidential
floor is not a successful public route check. The gateway independently checks
the exact provider/model/upstream tuple at authorization and dispatch.

## Serving trust policy (2026-11-18; every managed model since 2026-12-04)

The serving helper (`src/bin/maple-transport.rs`) trusts Maple's front
enclave the way Maple's own TypeScript and Rust SDK clients do, for every
managed model.
`serving_policy()` in `src/lib.rs` is the SDK's official production policy,
`Pcr0TrustPolicy::official_for(Pcr0Environment::Production)`, plus our
independently reproduced `PCR0`.

After the SDK validates the AWS Nitro attestation document (certificate chain
to the pinned AWS Nitro root, COSE signature and fresh challenge), PCR0 must be
one of these, and then the document must bind the client's key:

1. One of OpenSecret's production measurements embedded in the SDK, or our
   reproduced `PCR0`.
2. The PCR0 of an entry in Maple's signed production history,
   `services/opensecret/pcrProdHistory.json` in `MaplePrivacyLabs/Maple`,
   whose P-384 ECDSA signature over the PCR0 hex string verifies against the
   public key bundled in the SDK. The SDK fetches it from
   `raw.githubusercontent.com` with redirects refused, a 5 s timeout, and at
   most 1 MiB and 2048 entries.

The SDK source is pinned by archive SHA-256 in `prepare-sdk.sh`. On top of
that, unit tests check that the static set is exactly the SDK's embedded
production PCR0s plus ours (no development measurement, no other entry), that
the single history URL is the HTTPS production file, and that the key constant
the SDK's signature check reads is the key our release review authenticates
the history with (`history_public_key_der` in `verified-release.json`).

Two properties of the signed history follow from the SDK model:

- On fleets with the production history connection, every signed production measurement is accepted, back to
  the first entry in April 2025, including the ones our static pin retired.
  Maple revokes a measurement admitted through the history only by removing
  its entry from the file. The SDK's two embedded measurements and our `PCR0`
  stay accepted whatever the file says, until we update the SDK or the pin.
  The retired list in `src/lib.rs` governs the static pin only.
- One key signs both the production and the development history, and the
  signature covers the PCR0 alone. An entry counts as production because it is
  in `pcrProdHistory.json` on Maple's `master` branch, fetched over TLS. Maple's
  own clients share this exposure to a write to that file.

Why: a single reproduced pin failed closed on every Maple front-enclave
rotation until a review and a gateway release caught up. The 2026-11-16
rotation took the route down for about 48 hours on GCP (#849). Under this
policy, a rotation is accepted once Maple's signed entry is
on `master` and GitHub's raw cache (`max-age=300`) has refreshed.

What changes and what does not:

- A measurement Maple has not signed is still refused. A PCR0 outside the
  static set also fails closed whenever the history cannot be fetched.
- Serving no longer requires our independent reproduction. The trust root for
  a new measurement is Maple's history signing key, as it is for Maple's own
  clients. The `Verify Maple release` review and reproduction continue and
  refresh the static pin, as additional assurance rather than a precondition
  for serving. Maple plans to move the signed GitHub entry to Sigstore; update
  `serving_policy()` when the SDK supports it.
- The managed-model restriction, Transport V2 encryption, workspace cache
  isolation and the rejection of every other Maple model are unchanged.
- AWS: ship the parent template and measured helper together. The SDK can
  fetch the same production history via a second fixed CONNECT destination
  (`raw.githubusercontent.com:443`, vsock 8146). The parent relays opaque
  bytes; TLS, URL selection and signature checks stay inside the enclave.
  Older hosts without 8146 can serve only the static set. Verify a non-static
  signed measurement before counting standby as rotation-ready.
  On GCP and Azure the shared helper connects directly. A helper of a single
  request is given a tunnel of the same kind on every cloud, which ends with the
  request, so nothing is sent for one that has ended. For an item of a sealed
  batch the gateway also asks the batch worker's check there, before each
  connection and each piece that the helper sends, until the helper says that
  Maple's answer has begun (`internal/maple/guard.go`). On GCP and Azure the
  tunnel dials the two fixed destinations itself.
- Sessions: a gateway's requests share one attested session, as Maple asks and
  as its own SDK clients do. One helper keeps running (`maple-transport --serve`,
  `internal/maple/shared.go`) and holds the session. A session is good for an
  hour and about a million requests. So the front's attestation is verified once
  per session, before anything is sent on it, and no longer once per request.
  Requests that wait for a new session share one try to open it, which has 20
  seconds and goes on if the request that began it ends. If it fails, so do they
  and those of the next 20 seconds. A helper tries at most 3 times a minute.
  Every request still brings its own credential
  and its workspace's provider-cache root, inside the encrypted envelope:
  workspaces share the session and never a provider cache
  (`sdk-dependencies.patch` lets the SDK take a root per request; its tests check
  that).
  - Each request has a connection of its own to the helper, over a Unix socket
    that has only a random name and answers only the gateway's user. A complete
    answer ends with a mark. If the helper crashes the mark is missing, and the
    stream does not count as finished. Closing the connection ends the request.
  - A request is sent once. If Maple says that it does not know the session (it
    restarted, say) or cannot read the request with it, that request fails and
    the next one opens another session. The SDK could send it again, but that
    answer comes from outside the enclave and proves nothing, so a request could
    be paid twice.
  - An unmarked error page of Maple's front fails its own request and leaves the
    session to the others. Three in a row end the session that met them.
  - The helper serves 64 requests at once. It is replaced when it ends, when it
    does not take a request, and when requests end without an answer and nobody
    had one for 15 seconds. If none can be started, requests get a helper and a
    session of their own, as before. Two helpers start at least a minute apart.
    Requests then need a turn to open a session; one that has none goes on to
    another provider or fails.
  - A helper that is replaced serves the requests it has to their end, which can
    take an hour. After that, or when its gateway is gone, it ends by itself
    within a second: it reports to the gateway once a second, and nobody reads
    that any more. The gateway also kills it, where it may (`CAP_KILL`).
  - `enclave.maple_shared event="..."` logs `started`, `session` (one was
    opened), `ended`, `retired` and `unavailable`. About one `session` an hour
    for each busy gateway is normal. Many mean that sessions are not reused.
- An item of a sealed batch has a helper and a session of its own, because the
  batch worker's check is asked about that request's connection alone.
- Turns: the items of a batch come many at a time, so they take turns at Maple
  (`internal/maple/pace.go`). Those with a session of their own open it from the
  gateway's one address, which may open about 20 in a minute: in any 85 seconds
  at most 12 items have a turn, and only while fewer than 15 such tries of any
  kind were counted in the 85 seconds before. Those that share the session have
  30 turns in 65 seconds, and only while fewer than 60 such tries were counted
  in them: Maple allows
  an account 200 requests in a minute over all gateways, and then refuses
  everything for a minute. All other tries, an item's retries among them, are
  counted and never wait. An item that Maple's circuit refuses is skipped, as
  any request is. An item that finds no turn goes on if the next candidates have
  its model at other providers and one of them can take it at that moment.
  Otherwise it waits, in the order in which the items came, before it takes up
  Maple's circuit and before the time for its first output begins
  (`admitCandidate` in `cmd/enclave/provider_stream.go`). A session opens a
  little after its try is counted, so this is an estimate of what Maple's front
  counts.
- Availability while the static pin is stale: every new session fetches the
  history (92 KB, about 35 ms extra in a local test). A GitHub rate limit or
  outage then fails the requests that need a new session. Prompt re-pins keep
  this window short.
- Logs: a Maple start failure is labelled on `enclave.invoke_attempt` (for
  example `err="maple_attestation_rejected"`), while the error text callers
  and orchestration clients see stays "llm/maple: encrypted request
  verification failed". `maple_attestation_rejected` means the document was
  invalid or its PCR0 was neither pinned nor found in the signed history,
  which includes the history being unreachable (GitHub down or rate-limited,
  or an AWS host without 8146). Check the history fetch before suspecting an
  unsigned rotation. `maple_tunnel_unused` means that the helper of a sealed
  item came back with an answer although nothing went to Maple through its
  tunnel; the answer is thrown away.
- Logs: when Maple answers with an error status, `enclave.invoke_attempt`
  carries `upstream="http=<status>[;code=<code>][;funding]"`. The helper
  drains Maple's error body and relays only an allowlisted OpenSecret error
  code (`ERROR_CODES` in `maple-transport.rs`, `errorCodes` in
  `internal/maple`), never the body. Every account-side refusal from Maple is
  a 403, so the code is what tells them apart: `usage_limit_reached` (Maple's
  billing refused API admission: credits or usage allowance spent; also
  tagged `funding`, which puts Maple's prepaid routes behind others until a
  request succeeds), `model_not_available_on_plan` (the account's plan reads
  as free, and Chat Completions is paid-only since Maple #1437),
  `free_tier_token_limit_exceeded`, `internal_account_required`. An expired
  or wrong key is a 401, and an unknown model a 404. The 2026-11-20 16:46Z
  outage (403 on every request for about nine hours) predates this label, so
  its code is unknown.
- Qualification: `trustedrouter-maple-pilot attest-serving` checks the serving
  policy live. `attest-history` admits the live enclave only through a signed
  history entry, because its static pin is deliberately impossible. To test
  the Nitro proxy locally set `TR_TEST_MAPLE_PILOT` to that binary's absolute
  path and run `go test -count=1 -run TestMapleSignedHistoryViaTunnel ./internal/maple`
  from `enclave-go`. This uses TCP in place of parent sockets; it does not
  qualify an actual Nitro host. Neither
  sends credentials or inference. On 2026-11-18 both passed (the history path
  in 360 ms), and `reject-pin` still refused the impossible pin on its own.

## Verified update automation

`Verify Maple release` checks the signed production approval every 30 minutes.
It does not learn pins from the live server. It maintains the independently
reproduced static pin; since 2026-11-18 the serving policy additionally accepts
any measurement in Maple's signed production history with the network
requirements above.

The reviewed baseline is `enclave-go/maple-transport/verified-release.json`.
Only changes under `apps/`, `docs/`, the root README/license/agent instructions,
and the four measurement-approval files are eligible automatically. Every
other path is protected by default, including new paths, submodules, build
recipes, dependencies, authentication, cache isolation, routing and downstream
worker measurements. A changed protected tree creates one review issue per
source commit and cannot publish a new pin without operator approval.

For an eligible change, an independent credential-free ARM64 job rebuilds the
complete EIF using locked source and Nix, a checked sandbox, and only the
NixOS binary cache. All four release files must match byte for byte. GitHub
provenance must bind the exact repository identity, source commit, main vendor
branch, workflow and OIDC issuer; the P-384 approval history must be append-only
and correctly signed. A separate clean job checks the positive attestation and
deliberate wrong-pin rejection without sending credentials or inference.

Only clean acquisition and publication jobs receive the release bot token;
neither executes vendor code. The rebuild cannot modify the original artifacts
or the verification code, because a fresh job performs the comparison.
Publication rechecks the current approval and protected tree, creates a two-file pin/evidence PR, waits for full
CI on that exact head, and merges without an admin bypass. The existing GCP
signed release and staged canary workflow then applies. AWS and Azure still
require their shared rollout guard, measured-image publication and regional
canaries; this workflow does not claim a merge has deployed those fleets.
Rebuilds run only for eligible changes or an explicitly dispatched review-only
qualification. Review-only evidence can never authorize automatic publication.
Review-only staging builds and tests a disposable crate with the independently
verified candidate's source, image pin and protected boundary. It leaves the
approved baseline untouched; its qualification record cannot seed discovery.
Large image artifacts are transferred between isolated jobs, deleted after
verification, and expire after one day if cleanup fails. Small evidence records
are retained for one day and included in the generated pin PR.

The qualified managed models are `deepseek-v4-1-flash-1017-uncensored` and
`ergo` (see "Ergo release qualification"). Dealign is the DeepSeek model's
weights publisher, not an upstream API call. Auto models, stock DeepSeek, shared Tinfoil routes and all
other Maple models remain rejected before the encrypted helper is started.
Changes to the dedicated worker are security-sensitive even if the model name
is unchanged. When the SDK can verify Maple's signed production history,
review need not block serving, but still gates the reproduced static pin.

## Sigstore release statements (2026-12-04)

Maple now signs each production OpenSecret EIF it approves as an in-toto
release statement (predicate `https://maple.ai/attestations/enclave-release/v1`)
with its Production AWS KMS key through Cosign. The statement binds the EIF's
SHA-256 to `environment: production`, its source commit and its PCR0, PCR1 and
PCR2. It is recorded in Sigstore's public Rekor v2 log, timestamped by
Sigstore's timestamp authority and published at
`https://attestations.maple.ai/<PCR0>.json` (Maple's
`services/opensecret/docs/release-statements.md`). The legacy history
signature is still produced for the same approval. Maple's SDK clients read the
statement without enforcing it, and so do we: serving trust is unchanged.

Every `Verify Maple release` run (every 30 minutes) also runs the
`release-statement` job, `tools/maple_release_statement.py check`. It sends no
credentials and runs no vendor code:

1. It takes three fresh attestations from `enclave.trymaple.ai` with its own
   nonces, and verifies each COSE signature, certificate chain (with CA
   constraints) and validity window to the pinned AWS Nitro root.
2. It fetches the bundle for every live PCR0, with redirects refused and at
   most 256 KiB (the SDK's limit).
3. It requires Maple's evidence profile: a v0.3 bundle naming the pinned key
   by hint (no certificate), one DSSE signature, exactly one Rekor v2
   `hashedrekord` 0.0.2 entry with an inclusion proof and checkpoint and no
   Rekor v1 fields, and exactly one RFC 3161 timestamp.
4. On its own, without Cosign, it verifies the DSSE signature with the pinned
   key, checks that the log entry binds that signature, key and payload
   digest, and checks that the Merkle inclusion proof reaches the
   checkpoint's root.
5. Cosign v3.1.4 (pinned by checksum) verifies the signature, the log
   checkpoint signature, the inclusion proof and the timestamp, against
   Sigstore's trusted root from Cosign's TUF client. Cosign runs with a
   minimal environment, so no `COSIGN_*` setting (such as a substitute trusted
   root) can change what it checks. It must also reject five broken copies:
   one whose payload differs by one PCR digit, one with no timestamp, one with
   a corrupted timestamp signature, one with a corrupted inclusion proof, and
   one with a corrupted log checkpoint signature. Then it must accept the
   original re-encoded the same way, so each rejection is for what the copy
   breaks rather than for its encoding or a failure partway through. These
   controls make sure the check cannot pass without Cosign verifying each of
   those properties.
6. The statement must name production, Maple's repository and exactly the
   live PCR0, PCR1 and PCR2.

Maple's Production approval key is pinned at
`tools/maple-release-production.pem`, identical to Maple's
`scripts/ci/opensecret-release/prod-signing-key.pem` and the SDK's embedded
copy. A key rotation fails the check closed until the new key is reviewed and
pinned.

When the check fails, the job opens one issue, "Maple release statement check
failing". It comments when the reason changes, and the first pass closes it.
The issue lists the likely causes: an outage, a statement published late, or a
key rotation. A failure that is evidence of tampering instead opens "Maple
release statement security alarm", which never closes itself. Such failures
include a forged or replayed attestation, a signature, log binding or
inclusion proof that does not verify, a statement for another environment or
other measurements, or a Cosign that accepts broken evidence. A Cosign
rejection of the published bundle is filed as an outage, because a Sigstore
TUF or network failure looks the same. A forged checkpoint or timestamp
signature that only Cosign can detect therefore opens the outage issue, and
the reason in that issue tells which it is.
Enforcing the statement (for example, requiring one before a front is accepted)
should wait until Maple's own clients enforce it.

On 2026-12-04 the live front (`7f0f2b82…`, source `4baf50f58ce4`) verified:
Rekor v2 `log2025-1` index 232196045, and its PCR0 is also in the signed
production history.

## Reviewed backend update (2026-11-18)

The exact candidate tracked in [review #845](https://github.com/Lore-Hex/quill-cloud-proxy/issues/845)
replaces the front PCR0 with
`c0963d7af8aff8b65020ffddd8ed902a881838385073fb24d0d74b8b52eca7843a0288927a9eaa76e1193ac8cf767c95`.
It binds source `c4b2cba57c0bd4184a2684ef999b63fb234c5f2f` and the signed
production approval `605e8618632ad55de54cf1e14084bbfae04f2020`, which descends
from `bcca93e3` (no downgrade) and changes only `pcrProd.json` and
`pcrProdHistory.json`. The former `4d867ac2...` measurement is replaced and
added to the retired list. Maple's intermediate release from `87efb99d`
(PCR0 `f5a19760...`, review #835, approved in `ad8575e7`) was never pinned and
is superseded.

Maple production already serves this measurement. The
`maple/dealignai/deepseek-v4.1-flash-1017-uncensored` route-availability probe
has returned HTTP 502 against the old pin since 2026-11-16 21:01 UTC
(QUILL-ROUTER-DX), with the enclave failing before any upstream response
(`ttfb_ms=-1`, the transport-start error path). On November 18 a credential-free attestation against the
`4d867ac2...` pin returned `attestation_verification_failed`. The pin below
comes from the rebuild, not from live values.

The independent credential-free review-only build in
[run 44293036526](https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/44293036526)
matches `image.eif`, `pcr.json`, `SHA256SUMS` and `handoff.json` byte for byte.
EIF SHA-256 is
`387567faabf0c4de580b719744d6f8f27d2ce6d79ccc01063ce84c7639cda99b`.
The same run passed exact-commit provenance, the append-only P-384 approval
history check signed by the unchanged pinned history key, a credential-free
front attestation against the new pin in 334 ms, and a deliberate wrong-pin
rejection. A local repeat passed in 363 ms and rejected the wrong pin. No
credential or inference was sent.

PCR1 changes (`a91689e3...` to `e83dc536...`) along with PCR0 because the
enclave kernel moves from Linux 6.12.113 to 6.12.118, a forward point release
of the same 6.12 LTS branch fetched from `cdn.kernel.org` with a fixed hash.
The protected tree changes in 62 paths, so this update could not qualify for
automatic publication. The source diff from `bcca93e3` (34 commits) was
reviewed:

- Build inputs: `services/opensecret/nix/kernel-upstream.nix` (the kernel
  point release above) and `services/opensecret/flake.nix` plus the root
  `flake.nix`, which only replace Git in build and CI shells with the fixed
  upstream point release (2.54.1 and 2.56.1) from `kernel.org`, hash-pinned.
  No change to `flake.lock`, `Cargo.lock`, toolchain or the EIF build script.
- Most other paths are CI workflows, CI scripts, SDK tests and docs outside
  the image. `proxy/src/proxy.rs` changes one test expectation.
- Image source: a new bounded Transport V2 diagnostics module
  (`transport_v2/diagnostics.rs`) wired into `gateway.rs`. It records stage,
  allowlisted route class, method, outcome and status codes; before
  decryption it records `route=unknown`, and its tests assert that paths,
  identifiers and query strings are not logged. The gateway still seals every
  response through the unchanged `seal_framed`; `crypto.rs`, `envelope.rs`
  and `framing.rs` are unchanged. Provider context-limit errors now map to
  OpenAI's `context_length_exceeded`. Inkling 2 Small is added as a paid
  Tinfoil-routed model.
- The managed model's route, dedicated worker identity and routing policy are
  unchanged. Attestation routes, `encrypt.rs`, `jwt.rs`, `private_key.rs`,
  `log_redaction.rs`, `maple_inference.rs` and the proxy configuration are
  unchanged.

The helper's one-model admission restriction is unchanged. Required CI, fresh
trust verification, measured cloud builds, signed trust publication and
production canaries remain release gates. Future security-sensitive changes
must still stop for review.

## Reviewed backend update (2026-11-12)

The exact candidate tracked in [review #762](https://github.com/Lore-Hex/quill-cloud-proxy/issues/762)
replaces the front PCR0 with
`4d867ac23d7a42b46a458452fe59f2f2c831b0c553d768287c9ca01f2015b177272b9e807ad585b498ff8a5f3b4141c2`.
It binds source `bcca93e3c336c4b9eb07a651926f62ea1b8b80e6` and the signed
production approval `9604dc8f345bbd08882ce35aa8c254d581240540`. Maple built the
release artifact at the approval commit; the chain `bcca93e3 -> f19e2f96 ->
9604dc8f` changes only the dev and prod measurement files, which the verifier
checks entry by entry (#761). The former `0cb6ebb0...` measurement is replaced,
not retained. Maple's intermediate release from `9d05fef5` (PCR0 `99eb8e5c...`,
review #753) was never pinned and is superseded.

Maple production already serves this measurement. On November 13 (UTC), six
fresh-nonce attestation documents from `https://enclave.trymaple.ai` all
reported this PCR0 from one Nitro module, and the
`maple/dealignai/deepseek-v4.1-flash-1017-uncensored` route-availability probe
has failed against the old pin since 2026-11-12 07:01 UTC (QUILL-ROUTER-DX).
The pin below comes from the rebuild, not from those live values.

The independent credential-free ARM64 build in
[run 43368509587](https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/43368509587)
matches `image.eif`, `pcr.json`, `SHA256SUMS` and `handoff.json` byte for byte.
EIF SHA-256 is
`41b84cf9d85c7594659e718e71c5c106a09d83d9996e7cf8bb10c98224e62346`.
The same run passed exact-commit GitHub/Sigstore provenance, the append-only
P-384 approval history check (175 entries, the new PCR0 last, signed by the
pinned history key), a credential-free front attestation against the new pin
in 146 ms, and a deliberate wrong-pin rejection. A local repeat passed in
214 ms and rejected the wrong pin; the history signature was also checked
locally and fails over the previous measurement. No credential or inference
was sent.

The protected tree changes in 68 paths, so this update could not qualify for
automatic publication. The source diff from `c499ceba` (29 commits) was
reviewed:

- The enclave's build inputs are unchanged: no change to
  `services/opensecret/flake.nix`, `flake.lock`, `Cargo.toml`, `Cargo.lock`,
  toolchain, `scripts/ci/build_opensecret_eif.sh` or submodule pointers. The
  EIF source filter admits only `src/` trees, Cargo manifests and one test
  fixture, so the image delta is `services/opensecret/src` only.
- 27 paths are outside the image: the root `flake.nix` (adds `patchelf` and
  `stdenv.cc` to a CI-scripts check), desktop AppImage CI under `scripts/ci/`
  (`build_opensecret_eif.sh` does not source `_common.sh`), a Windows CI
  action, agent skill files, the Rust and TypeScript SDKs, two docs, one test
  script and four SQL migrations, which the source filter excludes. This
  helper vendors the SDK from its own hash-pinned revision, so the SDK changes
  do not reach it.
- 20 image paths change only test code: 9 test-only files and 11 production
  files whose hunks are all inside `#[cfg(test)]` modules.
- The managed model's route, dedicated worker identity and
  `routing-v2-maple-instances-v9` policy are unchanged. Kimi K3 is retired:
  its route, catalog entry and image-description fallback are removed, and
  K3.1 Pro becomes Auto Powerful's fallback. GLM 5.3 buckets move from 75/25
  to 99/1 Continuum/Tinfoil. None of these selects the managed model.
- Attestation routes, `encrypt.rs`, the Transport V2 core, `jwt.rs`,
  `private_key.rs`, `log_redaction.rs`, `maple_inference.rs`, the provider
  client and proxy configuration are unchanged.
- The main change is opt-in recovery codes with a seed-preserving password
  reset. A 256-bit code from the enclave RNG wraps the existing seed through
  the same `encrypt_seed_v1` AEAD path, with a new `recovery` credential kind
  and domain-separated auth binding. Enrollment, rotation and disablement
  require a valid JWT, Transport V2 and the current password. A preserving
  reset also requires the emailed reset proof, and each failed code consumes
  that reset request. Codes are returned only in encrypted responses, are
  zeroized and redacted from `Debug`, and are never emailed or logged; the new
  log lines carry user IDs and outcomes. The new notification emails use the
  existing provider and contain only fixed text.
- `migrations.rs` changes the Maple settings verify URL and sending addresses
  from `trymaple.ai` to `maple.ai`. The backend host is unchanged.

The helper's one-model admission restriction is unchanged. Required CI, fresh
trust verification, measured cloud builds, signed trust publication and
production canaries remain release gates. Future security-sensitive changes
must still stop for review.

## Approved backend update (2026-11-10)

The exact candidate tracked in [review #747](https://github.com/Lore-Hex/quill-cloud-proxy/issues/747)
replaces the front PCR0 with
`0cb6ebb04723d420a6e1c6cde213792a3917f1cadfde1143caf4091f45aa7ed8c3e6915787887ca03ad936f07b70f063`.
It binds source `c499ceba56aa923bd9a99ddc37ce3f9c03d9875f` and the signed
production approval `d53bd938e47b59b3f3fe882af075970af06e893d`.
The former `769e8dd0...` measurement is replaced, not retained. Maple's
intermediate release from `4b917007` (review #744) was never pinned.
Joseph asked for this update to be reviewed, pinned and deployed on
November 10, 2026.

The independent credential-free ARM64 build in
[run 42922835028](https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/42922835028)
matches `image.eif`, `pcr.json`, `SHA256SUMS` and `handoff.json` byte for byte.
EIF SHA-256 is
`4ad4a297aeea3cf58236f92e871ea4feedf83d9ab6aa780400ce7e051ab4887d`.
The same run passed exact-source GitHub/Sigstore provenance, the append-only
P-384 approval history check, a credential-free front attestation against the
new pin in 172 ms, and a deliberate wrong-pin rejection. No credential or
inference was sent. The measurement comes from that rebuild, not from the
live server's advertised value.

The protected tree changes in 40 paths, so this update could not qualify for
automatic publication. The source diff from `d8fa269c` was reviewed:

- The enclave's build inputs are unchanged: no change to its `flake.nix`,
  `flake.lock`, `Cargo.toml`, `Cargo.lock`, toolchain, entrypoint or
  submodule pointers. The image delta is `services/opensecret/src` only.
- The managed model's route and dedicated worker identity are unchanged. Its
  catalog entry changes a badge and a picker group. No image hash, CVM
  version, release tag or host changed, and no fallback was added.
- No new path sends, logs or stores prompt or completion plaintext. The new
  upstream-error classifier keeps one boolean; new log lines carry counts,
  identifiers and timings.
- Authentication is tightened: password-reset attempt and request limits, an
  8-64 character password policy, and a paid-plan gate on embeddings. The
  inference rate limiter is generalized.
- The Responses compaction path is largely rewritten. Checkpoints are still
  sealed with a per-user derived key before publication. About 1,900 added and
  1,300 removed lines there were searched for logging, I/O and persistence rather than read
  line by line. The managed route uses `/v1/chat/completions`, not Responses.
- `proxy/Cargo.lock` and `sdk/rust/Cargo.lock` move `crypto-bigint` and
  `ctutils` to patch releases from crates.io, replacing yanked versions.

The helper's one-model admission restriction is unchanged. Required CI, fresh
trust verification, measured cloud builds, signed trust publication and
production canaries remain release gates. Future security-sensitive changes
must still stop for review.

## Approved worker identity update (2026-11-09)

The exact candidate tracked in [review #716](https://github.com/Lore-Hex/quill-cloud-proxy/issues/716)
replaces the front PCR0 with
`769e8dd045dad30df5bb13e4fe8ced547c64f906316fc6e8519a0e858cd8cdb2690bdcf66c9dad3ed5e5d0a37768189a`.
It binds source `d8fa269c9155d800ab9f6e8f8897c8e154492711` and the signed
production approval `cd52297dba7bd2d0718722d89039d3c4cb4132f1`.
The former `3a67fa1c...` measurement is replaced, not retained.
Joseph explicitly approved this exact worker-identity update on November 9,
2026, subject to fresh verification, full CI and the normal guarded rollout.
This approval is not production deployment or inference acceptance, and does
not authorize clearing another release's reservation.

On November 9, a fresh credential-free check with the previously approved
`3a67fa1c...` pin failed. The unchanged reviewed candidate passed front
attestation in 164 ms, followed by deliberate wrong-pin rejection after its
positive control. No credential or inference was sent. Two reported production
requests failed in US Central and Europe with one Maple attempt, no fallback,
and no response bytes. Their sanitized logs do not preserve the underlying
exception, so these checks establish the trust-transition failure without
claiming to identify every individual request's internal error.

The independent credential-free ARM64 build in
[run 42227131805](https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/42227131805)
matches `image.eif`, `pcr.json`, `SHA256SUMS` and `handoff.json` byte for byte.
EIF SHA-256 is
`9174c64b51a1948f2d3067e134c6794c8323a4e6978a56edcc475ac1fb1903d6`.
The reviewed verifier also passed exact-source GitHub/Sigstore provenance
and the append-only P-384 approval history checks. This is independent
reproduction, not acceptance of the live server's advertised pin.

The dedicated uncensored workload moves from i02 to i01. Its worker policy
changes to release `v0.1.0+b300`, image
`6a8e906bc31caaccf5b6bbe84dec99c7213ec1d77aa360df464d531744590ac2`,
and CVM version 0.14.17. The protected tree hash therefore changes and this
update cannot qualify for automatic publication. The managed model still
selects only that dedicated attested worker. Stock DeepSeek's separate i02
and shared Tinfoil routes remain outside the managed route; the helper's
one-model admission restriction is unchanged.

Fresh CPU/platform/TLS evidence and wrong-nonce, wrong-pin and tamper controls
for the new worker are recorded in review #716. The front-pin regression failed
against the previous compiled pin first. After the update, 142 SDK/helper unit
tests passed with one live integration ignored, and 24 policy/update tests
passed. A credential-free front handshake passed in 186 ms, followed by
deliberate wrong-pin rejection. These handshake checks sent no inference.
The helper's `end_to_end_qualified=false` and
`source_reproduction_verified=false` describe its limited scope, not the
separate source rebuild or downstream evidence.
Required CI, fresh trust verification, measured cloud builds, signed trust
publication and production canaries remain release gates.
The protected-tree baseline in this proposal changes only for this reviewed
identity; future security-sensitive changes must still stop for review.

## Earlier front measurement update (2026-11-06)

This update proposes replacing the sole front PCR0 with
`3a67fa1c4317d83e77d74123f4e658c4a1a7b15a7a1f6e1e872612390a6499a50118f2dddf05bd034b0318c4bcef53f4`.
The previous `db70ca1d...` measurement is not retained as an additional
allowance. This is a proposal, not a deployment or operator approval.
Fresh approval of this exact measurement, CI, measured release builds,
signed publication and staged cloud checks remain required.

Maple's [approval PR #1475](https://github.com/MaplePrivacyLabs/Maple/pull/1475),
merged at `8b764796193690504cbe01be121a08177bfbe7b3`, appends one signed
measurement for source `13d75aa71c9bf0670d71bd6cf453a8fcf497f226`.
The P-384 history signature verifies using the SDK-pinned key; verifying that
signature over the previous measurement fails. Previous history is unchanged.
The artifact from [release 42114907636](https://github.com/MaplePrivacyLabs/Maple/actions/runs/42114907636)
passed GitHub/Sigstore provenance verification constrained to that exact
source, `refs/heads/master`, GitHub's OIDC issuer and the
`opensecret-eif-release.yml` workflow. This is not sole reliance on its
self-hosted build runner: an independent reproduction was performed.

The clean source, submodules, locked inputs and unchanged vendor build script
were rebuilt on ARM64 with `sandbox=true`, `sandbox-fallback=false`, and a
derivation proving the `/build` directory. Only `cache.nixos.org` was enabled;
no Maple or FlakeHub output cache was used. The complete 234,362,261-byte EIF,
`pcr.json`, `SHA256SUMS` and `handoff.json` match the published artifact byte
for byte. EIF SHA-256 is
`5506eeb07eeb8ece1e9be6b5c1d4616f50362b7ba711c99a991499ba07e47242`.
PCR1 remains
`a91689e37a54303051f68263010f397ddfa92d66e17df7a03a6777c33ff1e4fc12b69bbbe786894d43dcba1cf6d60aaa`;
PCR2 is
`4a3eaf8258a233da63c4aa6609fa8365ddb46eb162ab1710f6effa92785534d58c432f9105cb35fb632b6dc2150d2849`.
The vendor build passed 1,105 Rust tests; 55 database/live tests were ignored,
not claimed as passed.

The scoped comparison from `b3d45af5...` adds Kimi K3.1 Pro configuration and
its Tinfoil route. Other changed enclave Rust files add Kimi tests. The managed
explicit DeepSeek route, Transport V2, authentication, cache namespace
ownership and dedicated i02 worker/weights policy are unchanged. The two
parent-side Nitro Python container recipes update pinned apt packages and
disable vulnerable download retries. Desktop Linux packaging gains a glibc
floor and compiler settings; these do not replace the reproduced EIF recipe.
This is a scoped integration review, not a complete audit of Maple or its
live database. The earlier bundled proxy source-comparison limitations below
still apply; no broader source-equivalence claim is made.

During this investigation the existing approved pin failed its credential-free handshake.
The isolated AWS candidate also failed before completing a Maple canary,
while its parent TLS tunnel was healthy and managed credentials matched the
configured source. No serving AWS gateway was rolled. This is evidence for
the measurement-transition diagnosis, not an attribution of every historical
provider error.

The new pin regression failed against the previous constant before the update.
The SDK/helper unit-test scope passed 142 tests, with one live integration
ignored. A credential-free handshake using the new pin passed in 243 ms, and
the subsequent wrong-pin negative control passed after its positive control.
The vendor's separate account-management integration suite requires its
disposable backend and was not successfully run. No credentials or inference
were sent during these handshake checks. The qualification client's
`end_to_end_qualified=false` and `source_reproduction_verified=false` fields
remain honest: that client does not perform the independent rebuild or
downstream verification itself.

## Front measurement update (2026-11-05)

This change proposes only PCR0
`db70ca1d96a458ccea64cc995fb5c5f908b187e32293267e15e8a5677ac12a864c0b90abec6493f777060c95ece729da`.
The superseded `9d6ec6db...` measurement is replaced, not added as another
allowance. Production deployment remains gated on specific operator approval,
CI, measured builds, signed trust publication and staged cloud verification.

Maple's [approval PR #1443](https://github.com/MaplePrivacyLabs/Maple/pull/1443),
merged as `c3b8ad45c2cf1c0512fa34c1981500aedad0de42`, binds the measurement to
source `b3d45af55377e9c8fabdbf414fc3d835d3913fe4`. The enclave artifact from
[release 41798490334](https://github.com/MaplePrivacyLabs/Maple/actions/runs/41798490334)
passed GitHub/Sigstore verification constrained to that exact source,
`refs/heads/master`, GitHub's OIDC issuer and the repository's
`opensecret-eif-release.yml` workflow. The signed production history preserves
all previous entries and appends one. Its P-384 signature verifies with the
SDK-pinned history key and rejects the previous measurement as its message.
The signing runner is self-hosted; independent reproduction is required below.

An independent ARM64 build of the unchanged source and locked inputs passed
with Determinate Nix 3.23.3 (Nix 2.35.3), `sandbox=true`,
`sandbox-fallback=false`, and a derivation proving the `/build` directory.
Only `cache.nixos.org` was enabled, not Maple or FlakeHub output caches. The
full 234,346,327-byte EIF, `pcr.json`, `SHA256SUMS` and `handoff.json` match the
published artifact byte for byte. EIF SHA-256 is
`c6a9613084fef00e809dc4067e1f33d1bac41559fa5ddb204727c850425fe593`.
Independent EIF v4 structure and CRC validation passed. PCR1 remains
`a91689e37a54303051f68263010f397ddfa92d66e17df7a03a6777c33ff1e4fc12b69bbbe786894d43dcba1cf6d60aaa`;
PCR2 is
`f7016dc3e17997198a6c6756e4f9a850412ebab172b6bd59ab26e488460559c5b680b9ad7eb1aa33b0df7b2c75270ea5`.
The build passed 1,105 Rust tests; 55 database/live tests were ignored, not
claimed as passed.

The scoped review from `0e7dbc0b...` covers 18 commits. Encrypted Transport V2,
API-key authentication, cache namespace ownership, dedicated i02 hardware and
weights policy and entrypoint are unchanged. The managed explicit model still
has only its dedicated i02 route. Stock DeepSeek's weighted routing and Auto
Quick defaults changed separately; they do not select the managed explicit
model. Chat now requires a confirmed paid billing plan and fails closed on an
unknown plan. A new optional client-attribution header is limited to three
enum values, excluded from upstream headers, and adds no content to usage
events. JWT-only Responses title generation follows Auto Quick and retains
bounded pre-send fallback; it is outside TR's managed stateless chat path.
The locked Nix inputs and Markdown parser changed and are covered by the exact
rebuild. This is a scoped integration review, not a complete audit of Maple's
applications, deployment or live database.

The pin regression failed against the previous constant and passed with the
new pin. The SDK/helper workspace passed 142 tests, with one live integration
ignored. A credential-free live front handshake passed in 211 ms, followed by
deliberate wrong-pin rejection. No inference was sent during those checks.
The qualification client's `end_to_end_qualified=false` and
`source_reproduction_verified=false` remain honest: it does not perform the
independent build or downstream verification itself. Production acceptance is
still required before this update is described as serving.

## Front measurement update (2026-11-01)

The source now pins only PCR0
`9d6ec6dbcdbb282aa80f48e39a497284f5b3d86a06b6a2ac401b14a43eb6632b3255d2fe82417c13109209f3b7b72bdb`.
The previous `6eac0f15...` and original `ada74c7a...` measurements are not
additional allowed measurements. This source change is **not production rollout
or paid-inference acceptance**; all ordinary source CI, measured-image, signed
trust, cloud rollout and final production gates still apply.

From about 23:00 UTC on 2026-11-01, every GCP gateway's Maple attempt failed
fast before inference with a generic error, on VMs that had succeeded earlier
that day. Maple had approved a new production measurement at 22:37 UTC, so the
`6eac0f15...` pin was correctly refusing the new front enclave. This motivated
the review below; it does not prove the precise cause of each failed request.
No live measurement was copied into the allowlist.

Maple's [approval commit](https://github.com/MaplePrivacyLabs/Maple/commit/ae650d6e76e909a64606e7ab383c77414c51e5ae)
(PR #1421, a direct child of the source commit on `master`) binds the new
measurement to source `0e7dbc0bd4aac03db1e64cb8c733480d527fb450` and EIF SHA-256
`895a58e45c5eefd00561a372fedb615357ae7c159f83f0596925538a7f1ef1c0`.
Its new `pcrProdHistory.json` entry's signature verifies over that PCR0 with
OpenSecret's P-384 history key pinned in the vendored SDK; the same signature
fails over the previous PCR0, and the previous entry's signature still verifies.
The artifacts from release runs
[41357568942](https://github.com/MaplePrivacyLabs/Maple/actions/runs/41357568942)
and [41357392934](https://github.com/MaplePrivacyLabs/Maple/actions/runs/41357392934)
are identical. Their `image.eif` and `pcr.json` passed GitHub/Sigstore provenance
verification constrained to that exact source, `refs/heads/master`, GitHub's
OIDC issuer, and
`MaplePrivacyLabs/Maple/.github/workflows/opensecret-eif-release.yml@refs/heads/master`.
As for the previous release, the attesting build ran on a self-hosted
(Blacksmith ARM) runner, so `--deny-self-hosted-runners` does not pass; the
independent build below is what removes reliance on that runner.

An independent ARM64 Linux build of that clean source, its locked inputs and
its pinned `privatemode-public` submodule (`4b72dcbb...`) then completed the
unchanged vendor packaging script successfully. It used the vendor-pinned
Determinate Nix 3.23.3 (Nix 2.35.3), `sandbox=true`, `sandbox-fallback=false`,
and an actual derivation proving the `/build` directory. Only `cache.nixos.org`
was enabled; no Maple/FlakeHub output cache was used. The full 234,339,943-byte
EIF, `pcr.json`, `SHA256SUMS` and `handoff.json` are byte-for-byte identical to
the published artifact. Independent EIF v4 structure and CRC validation passed.
PCR1 is unchanged at
`a91689e37a54303051f68263010f397ddfa92d66e17df7a03a6777c33ff1e4fc12b69bbbe786894d43dcba1cf6d60aaa`;
PCR2 is
`bb1e353c9a8f753c40f8c709bb463de646320218d49c6d038aac69eda4df228e78fcd480ef8246d830d09cc99e6065ba`.
The build's Rust checks passed 1,092 tests, with 55 ignored database/live tests;
this is not a claim those ignored integrations passed. As on 2026-10-31, the
first attempt stopped at the sandbox preflight under Docker's masked `/proc`;
the same unmasked container setup fixed it without disabling the Nix sandbox or
allowing fallback.

The scoped source comparison from `55f02f0b...` to `0e7dbc0b...` (44 commits)
found no blocking change in the managed stateless chat path. Transport V2,
API-key and OpenAI-compatible authentication, chat completions, provider
routing and caches, workspace cache ownership, the dedicated i02 attestation
policy and its worker/weights pins, `main.rs`, the Cargo lockfile, Nix flake
inputs, the SDK and the i02 entrypoint/planning sources are unchanged. Every
changed enclave Rust file belongs to the Responses/Conversations compaction
feature, including one `db.rs` accessor for it. Responses compaction now streams after
durable acceptance, with content-free progress events, and the Responses system
prompt points Maple self-questions at maple.ai. A new
`GET /v1/conversations/:id/compactions` route returns user-scoped marker
metadata only. It sits behind the existing JWT layer, and its SQL binds every
caller value; only a validated `asc`/`desc` enum selects the fragments. These
JWT-protected routes were inspected, not claimed as a complete audit of that
subsystem or its live database. The remaining changes are Maple agent and
research app, update-publisher, download-tracking and CI code outside the EIF,
plus approval files and docs.

At 06:34 UTC on 2026-11-02, the unchanged qualification client with the reviewed
new pin passed a live front handshake (430 ms in that observation). Its
deliberate wrong-pin check then passed after a successful positive control.
These checks used no credentials and sent no inference. The client's metadata
still conservatively reports `end_to_end_qualified=false` and
`source_reproduction_verified=false`: the handshake does not itself perform the
independent build described above. Pinned Rust 1.94.1 formatting and Clippy
passed; the SDK/helper workspace checks passed 142 tests with one live test
ignored. Deployment and fresh paid acceptance remain separate requirements.

## Front measurement update (2026-10-31)

That update pinned only PCR0
`6eac0f156a3732f05a83de99cef6e429c8b67a43b4cea9af27b419bc3e979b4d6494e9625baff8a22327d60be235851a`.
The old `ada74c7a...` measurement was not an additional allowed measurement.
That source change was **not production rollout or paid-inference acceptance**;
all ordinary source CI, measured-image, signed trust, cloud rollout and final
production gates still apply. The sections below preserve the earlier pilot
and reproduction history rather than describing the new rollout's state.

Maple's [approval commit](https://github.com/MaplePrivacyLabs/Maple/commit/665be3441841f8e53cc2350ce800a17a7810e557)
binds the new measurement to source
`55f02f0bbd584f40b0e1fea9936551f7e5e6b31c` and EIF SHA-256
`88c4e9c3a72f470bdacddc9d7c1e167d4cb52636fad37f1e0480bb0889c57c7f`.
The artifact from [release run 41151904767](https://github.com/MaplePrivacyLabs/Maple/actions/runs/41151904767)
passed GitHub/Sigstore provenance verification constrained to that exact source,
`refs/heads/master`, GitHub's OIDC issuer, and
`MaplePrivacyLabs/Maple/.github/workflows/opensecret-eif-release.yml@refs/heads/master`.

An independent ARM64 Linux build of that clean source and locked inputs then
completed the unchanged vendor packaging script successfully. It used the
vendor-pinned Determinate Nix 3.23.3 (Nix 2.35.3), `sandbox=true`,
`sandbox-fallback=false`, and an actual derivation proving the `/build`
directory. Only `cache.nixos.org` was enabled; no Maple/FlakeHub output cache
was used. The full 234,229,623-byte EIF and `pcr.json` are byte-for-byte identical
to the published artifact. Independent EIF v4 structure and CRC validation
passed. PCR1 is
`a91689e37a54303051f68263010f397ddfa92d66e17df7a03a6777c33ff1e4fc12b69bbbe786894d43dcba1cf6d60aaa`;
PCR2 is
`4218ec0efecc0c90635cbecb8e40e8dc5e7893d5dc10dd70476a6b4f925db54604dc15cfdddc24b8604ca227b59e2851`.
The build's Rust checks passed 1,078 tests, with 54 ignored database/live tests;
this is not a claim those ignored integrations passed. An earlier local attempt
stopped at isolation preflight and produced no qualifying artifact. Restoring
the previously used container filesystem setup fixed that preflight without
disabling the Nix sandbox or allowing fallback.

The scoped source comparison from `7957ce78...` to `55f02f0b...` found no blocking
change in the managed stateless chat path: Transport V2 implementation, API-key
authentication, provider routing, workspace cache ownership, the dedicated i02
attestation policy, and its worker/weights pins are unchanged. The shared SSE
refactor adds frame and queue bounds for internal Responses helpers; ordinary
chat retains its existing settings, usage accounting and no-ambiguous-replay
rules. The new internal-account gate is Dev-only and remains behind authentication.
The Nitro Enclaves SDK C update to 0.4.6 incorporates the previously applied
entropy and cleanup fixes. Responses compaction is a separate JWT-protected
route; its user-scoped encrypted checkpoint boundaries were inspected, not
claimed as a complete audit of that new subsystem or its live database.

At 17:21 UTC, the previous gateway source's first final Maple request returned
HTTP 502 and testing stopped without replay. A separate no-credential,
no-inference handshake using the old pin returned the SDK's combined
attestation/PCR-policy rejection. This motivated the independently sourced
review above; it does not prove the precise cause of the paid request's 502.
No live measurement was copied into the allowlist, and no plaintext fallback,
remote-history trust, secret, SDK protocol, or deployment gate was changed.

At 17:43 UTC, the unchanged qualification client with the reviewed new pin
passed a live front handshake (409 ms in that observation), then its deliberate
wrong-pin check passed after a successful positive control. These checks used
no credentials and sent no inference. The client's metadata still conservatively
reports `end_to_end_qualified=false` and `source_reproduction_verified=false`:
the handshake does not itself perform the independent build described above.
Pinned Rust 1.94.1 formatting and Clippy passed; the SDK/helper workspace checks
passed 142 tests with one live test ignored. Deployment and fresh paid acceptance
remain separate requirements.

## Original pilot scope (2026-10-28)

**Not deployed or customer-routable.** This change adds a qualification client,
one-shot encrypted adapter, measured-image build stages, dispatch and cloud-local
secret coordinates. No cloud image, secret bundle or public catalog is activated.
The paired control-plane provider remains internal-only,
with Credits, BYOK, ZDR and confidential/E2EE eligibility all disabled.

The operator explicitly requested **Confidential**, confirmed resale permission
and zero API prompt/response retention on 2026-10-28. Policy confirmation is not
an attestation result. Do not activate a weaker plaintext or ZDR-only route to
work around the remaining confidential-path gates.

The requested model is `deepseek-v4-1-flash-1017-uncensored`. Keep it separate
from stock DeepSeek. At the supplied source commit it routes only to Maple's
dedicated i02 worker; stock DeepSeek can also route to shared Tinfoil.

## Qualification client

`enclave-go/maple-transport` source-pins Maple's Rust SDK at
`c668d817dceec5c2e7390de7c68a581c88ea2eea` and locks its dependencies. The
`prepare-sdk.sh` step verifies the full source archive SHA-256 before extracting
the SDK and applying `sdk-dependencies.patch`. It moves HKDF 0.12 to 0.13 and
SHA-2 0.10 to 0.11, lets a request bring its own provider-cache root, and sets the
HTTP/2 connection up for many requests at once (keepalive while requests wait,
and room for 64 unread answers). Attestation and cryptographic protocol source is
unchanged. It uses
the vendor's Transport V2 implementation, including Nitro certificate/COSE
verification, fresh challenge and client/server key binding, directional
encryption, ordered frames and authenticated finality. No custom crypto or
bearer-only HTTP fallback is implemented here.

The original pilot client accepted only candidate PCR0
`ada74c7aa10cbde75f83d7ec674cc4fc4a4cf9cc555e367189fbec332dffa985c6082ae4647fd50242a590bf9cd1d3f0`,
the latest production-history entry in that immutable source snapshot.
Remote-history trust is disabled. That was a qualification pin, not an approval
of the live source/image binding or of the downstream GPU/model. A mismatch is
a stop condition; do not replace it with whichever measurement the server sends.

Maple's [measurement approval commit](https://github.com/MaplePrivacyLabs/Maple/commit/942efea0bfcbb7523d320186404dcb4cd8f27c0a)
attributes this PCR0 to backend source
`7957ce78ad8eee7a173a9d877ff6e320876894c8` and EIF SHA-256
`9702de6b825bb024d843fb840bf1c638ca7443bbd6ba49f93d14f6e6dfc60e23`,
published by [release run 40226283053](https://github.com/MaplePrivacyLabs/Maple/actions/runs/40226283053).
The downloaded EIF's GitHub/Sigstore attestation now verifies with both the exact
source digest and the expected release workflow identity constrained. This
authenticates the published artifact provenance, not an independent source rebuild.

An independent ARM64 Linux Nix build at the exact source and locked inputs
completed successfully, but produced PCR0
`8ce7b06eee78c7b067cf8657c72f826ebe5ef3a80d4f341e55e9449d795b4d88e9cbc4ecf5fef5243a670b9118724329`
and EIF SHA-256
`1f6ea511e63a211cf247190af75df27208e11a68a685a1ca2b1a49b3d89da242`.
PCR1 and PCR2 differ too. Both evaluations select the same Nix output path
`/nix/store/x4p7gxc5jmagz41l5pxgd699ni7m0z72-opensecret-eif-prod`;
the vendor workflow restored it from FlakeHub while the independent run built it.
The independent container used upstream Nix rather than the vendor's pinned
Determinate Nix 3.23.3, so this is a reproducibility discrepancy requiring
investigation, not proof of a malicious image. Do not substitute the new PCR0
for the live pin or claim independent reproduction passed.

The discrepancy was subsequently traced to Nix silently falling back to an
unsandboxed build when Docker refused its nested `/proc` mount. Checking only
`sandbox=true` was insufficient: `sandbox-fallback=true` embedded temporary
build paths instead of the vendor's `/build`. The new isolated builder uses
the exact pinned Determinate version, `sandbox=true`, `sandbox-fallback=false`,
and a preflight derivation that proves its build directory is `/build`.
No Maple/FlakeHub output cache is enabled. Its complete user initramfs now
matches the published artifact byte-for-byte at SHA-256
`dd6edd1895a87f425025f4ce4ff0f037a1ef4534ba3ea9b5a32979c6bef28234`.
The enforced-sandbox build completed on 2026-10-29. Its full 233,941,161-byte
EIF matches the published artifact byte-for-byte: SHA-256
`9702de6b825bb024d843fb840bf1c638ca7443bbd6ba49f93d14f6e6dfc60e23`.
PCR0 matches the approved pin above; PCR1 is
`a91689e37a54303051f68263010f397ddfa92d66e17df7a03a6777c33ff1e4fc12b69bbbe786894d43dcba1cf6d60aaa`
and PCR2 is
`a48fbff25a1920a7e982aa421cdfd94dd189e2c024b075048ad3f0b93b0fd67b82187d8c26d6e75e35772e742de05ed6`.
The independent kernel also matches at SHA-256
`06d3b4c1a7b3b0a9253a50c0baea3bc4ba0f791deb2e24abfdb752a1f3022740`.
The vendor's outer packaging script stopped after exporting the valid image and
measurements because the test container lacked `jq`; independent JSON parsing,
EIF structural/CRC validation and whole-file SHA-256 comparison verified the
exported artifacts. This is a successful image reproduction, not a successful
exit of that packaging wrapper. Neither result implies a TR production rollout.

```sh
sh enclave-go/maple-transport/prepare-sdk.sh
cargo test --locked --manifest-path enclave-go/maple-transport/Cargo.toml
cargo run --locked --manifest-path enclave-go/maple-transport/Cargo.toml -- attest
cargo run --locked --manifest-path enclave-go/maple-transport/Cargo.toml -- reject-pin
cargo run --locked --manifest-path enclave-go/maple-transport/Cargo.toml -- reject-key
# Supply MAPLE_API_KEY from the operator secret loader, never as a command argument.
cargo run --locked --manifest-path enclave-go/maple-transport/Cargo.toml -- probe
cargo run --locked --manifest-path enclave-go/maple-transport/Cargo.toml -- cache
```

`probe` uses the account key and paid inference: one discovery, one JSON
and one SSE synthetic PONG request, each capped at 1,024 output tokens. `cache`
adds three bounded synthetic requests: cold, warm and a separate cache namespace.
Inference
send budget is exactly one per request: no automatic replay after uncertain
delivery. The client checks exact model identity, PONG content, normal finish,
integer token counts, cached-token bounds and streaming usage. Cumulative
streaming counts may begin at zero; they must be monotonic, are never added
together, and require a nonzero terminal usage snapshot for the PONG probe.
It drains SSE
through encrypted EOF even after `[DONE]`, so a missing authenticated terminal
record cannot be mistaken for success. Responses have time/size bounds.

Output contains only fixed-vocabulary errors and metadata. SDK debug logging
is not installed. Never print raw provider errors, response content, credentials,
session keys or cache roots. The wrong-key check uses a deliberate fake key and
does not test the real account's entitlement. Positive front attestation alone
is not end-to-end qualification.

Customer chat JSON and streaming route metadata derive `gateway_region` from
the gateway's local bootstrap region, not the control plane's accounting
`region`. Cross-cloud gateways can authorize against the GCP control plane;
its region is not evidence of the gateway's location. Unknown origins are
omitted, private-route masking remains in force, and neither this field nor a
regional gateway establishes the downstream GPU's location. Accounting fields,
settlement bytes, prices and admission rules are unchanged.

## Initial evidence (2026-10-28)

Local qualification against the production backend:

- Fresh front-enclave session accepted the exact candidate PCR0 above (235 ms
  in one observation; not an inference latency benchmark).
- A deliberately different PCR0 was rejected after a successful positive
  control handshake. The SDK returns a combined attestation/PCR rejection;
  network errors are not accepted as a passing negative test.
- Encrypted `GET /v1/models` with a deliberate invalid key returned logical
  HTTP 401, not a transport failure.
- The operator subsequently supplied `MAPLE_API_KEY` in the keyfile. It was
  loaded only into the test process environment, not printed or provisioned to clouds.
- Authenticated encrypted discovery returned 13 models including the requested
  uncensored ID. JSON and SSE PONG probes passed with exact model identity and
  integer usage. One completed run measured 1,036 ms for JSON (39 input/16 output)
  and 699 ms for SSE (39 input/4 output, first delta 699 ms). These are individual
  short-request observations, not a latency or incremental-delivery benchmark.
- The first stream probe exposed an overly strict test-client assumption that
  every usage snapshot was final and nonzero. Maple sends cumulative snapshots;
  the client now validates monotonic counters and final usage with a regression test.
- A fresh cache qualification sent 12,369 input tokens per call: cold cached 0,
  warm cached 12,288, a new independent namespace cached 0. Output counts were
  10/19/22. This verifies SDK namespace isolation locally, not production
  workspace isolation or account-debit reconciliation.
- The signed-in dashboard confirms the dedicated TrustedRouter key and an
  active Pro plan expiring November 28, 2026, with zero purchased extra credits.
  It does not expose per-request debits or the remaining included allowance.
  No subscription, purchase, or key changes were made.
- Local Claude CLI Opus review was attempted but OAuth refresh failed. No private
  Claude API key was substituted and no successful review is claimed.

## Dedicated worker qualification

The exact deployed front source pins i02 to
[`MaplePrivacyLabs/inference-deepseek-uncensored`](https://github.com/MaplePrivacyLabs/inference-deepseek-uncensored/tree/76a8e5fdaa7dbade1640025829ba0bfeae7a3495),
tag `v0.1.0-rc.1+b300`, digest
`1d92cd06f7b47179bf81612f6a41fdb0a329253affef1803f0cdeb5175cc80c4`.
A fresh nonce-bound worker report passed the pinned vendor verifier
[`f0fef79eec6a5a2c8592cf8aff4b90ab556acfbc`](https://github.com/MaplePrivacyLabs/tinfoil-rs/tree/f0fef79eec6a5a2c8592cf8aff4b90ab556acfbc).
Wrong nonce, wrong measurement and tampered CPU signature were rejected.
Attested `/health` succeeded before and after negative checks rejecting
plaintext HTTP, a different port and a wrong TLS key pin. No account credential
was sent to the worker. Its unauthenticated `/v1/models` returns 401; this is
not a successful catalog probe and must not be represented as one.

The measured worker config uses CVM v0.14.13, an immutable container digest,
and dm-verity verified weights at
`dealignai/DeepSeek-V4.1-Flash-1017-UNCENSORED-FP8@c19ca5ca4eaeb79d29fdf08aea8327da95b1116a`.
Source review of [CVM v0.14.13](https://github.com/tinfoilsh/cvmimage/tree/c3b4860d72e78baf61140778b92986b102716b87)
found that the measured config hash is checked before use; GPU appraisal runs
before serving and failures leave the GPU not ready. Model volumes are mounted
read-only through dm-verity. The Rust client binds device evidence into the
CPU report but delegates NVIDIA appraisal to this measured boot implementation.
Do not describe it as a separate NVIDIA signature verification by TR's client.

## Bundled proxy source comparison

The front image also contains a checked-in `continuum-proxy` executable.
`flake.nix` copies it rather than compiling it, and `entrypoint.sh` starts it
in the enclave. Reproducing the EIF alone therefore does not establish the
source of every executable in that image.

The pinned public submodule is
[`4b72dcbbd58940835b5ba32502c1e247721b9584`](https://github.com/edgelesssys/privatemode-public/tree/4b72dcbbd58940835b5ba32502c1e247721b9584).
Two independent local `nix build --no-update-lock-file .#privatemode-proxy.bin`
runs produced the same SHA-256:
`0d6e3df6333045d61a7bfeaea480304ed2aae22b4d847deab2e543d0f8124790`.
The checked-in executable is
`e87aaefe7dfcddd46446d7a41874ed422aeee9ccdc2f75d4c69c22dbd36157ec`.
Both are static Linux ARM64 builds using Go 1.26.4 with identical reported
dependency versions and build settings. The raw hashes **do not match**.

ELF section comparison found identical executable `.text` (SHA-256
`bf1fc8ab424b10de8f5be57bd8f18909fd8e4cc5211218ec99c7fd72d3e3337d`),
runtime tables, build information and initialized data at the same addresses.
Differences in `.rodata` are limited to three Nix store hashes for
`tzdata-2026b`, `mailcap-2.1.54` and `iana-etc-20251215`; their path suffixes
are unchanged. The shipped binary also has Go/GNU build IDs and different
symbol stripping. This narrows the discrepancy to build metadata and data-file
paths in the inspected sections; it is not a byte-for-byte binary reproduction
or a replacement for completing the full front-image comparison.

## Candidate serving protocol

`maple-transport` accepts one bounded JSON envelope on stdin: the managed API
key, a base64 32-byte cache root from the authorized workspace, and an OpenAI
chat body. It permits only the exact uncensored model with streaming enabled;
TR can aggregate that stream for non-streaming public requests. Backend and
PCR0 are compiled constants, not environment or request overrides. Caller cache
fields are removed and usage is mandatory. An SDK send budget of one forbids
automatic inference replay. The shared helper reads the same envelope from each
connection and also sends each once.

Output is one JSON status line followed by canonical SSE, or, when the helper
fails before any status line, one `{"error":"<reason>"}` line from its fixed
vocabulary. The parent maps a known reason to a fixed error and treats any
other line as an invalid status; stderr stays discarded. The relay validates
model identity, integer cumulative token/cache counts and frame/response limits.
It withholds `[DONE]` until the SDK reports authenticated encrypted EOF.
Malformed/truncated streams and upstream error events never emit success.
Errors are fixed vocabulary; no tracing subscriber is installed.

One live synthetic adapter call passed with 36 input / 4 output tokens, cached
input 0 and authenticated completion (1,456 ms, not a latency benchmark).
All three multi-provider image recipes now source-build the static helper with
a locked dependency graph, and dispatch enters it before BYOK or generic HTTP.
The Go supervisor in `enclave-go/internal/maple` adds what follows. The user ids,
the 32 children and the end of the child with its request are those of helpers
that serve one request; the one that requests share has user id 65232 and goes on
until it is replaced (see Sessions). The time limit of a request is the same with
both.

- Credentials and request bodies over bounded stdin pipes, no command-line
  secrets or inherited provider environment; redacted subprocess failures.
- An explicit child-launch flag, dropped per-request UID/GID (65200-65231),
  cleared supplementary groups, no privilege gains and disabled core dumps.
  Ordinary startup never probes or closes inherited descriptors.
- At most 32 live children, cancellation/reaping and release of capacity only
  after the child exits. No automatic replay.
- A time limit for each request: ten minutes, or, for an answer that may take
  longer, what is left of its hour (see
  [streaming-reliability.md](../streaming-reliability.md)).
- Domain-separated cache roots from the server-authorized workspace scope;
  missing scopes use fresh independent roots.
- A second terminal gate withholding `[DONE]` until the authenticated helper
  stream ends and its process exits successfully.
- AWS CONNECT tunnels allowing only `enclave.trymaple.ai:443` (8136) and
  `raw.githubusercontent.com:443` (8146) for signed production history.
  The deployment template includes both; ports 8132-8135 are reserved by the separate Bedrock
  Runtime work. No parent-host decryption is implemented.

The registered LLM adapter rejects BYOK, unpinned model
IDs, unsupported service tiers, embeddings and decision requests. Generic chat
and embedding helpers also reject Maple before any network request, including
provider overrides; resolving an ordinary HTTP client is forbidden. It preserves total input, cached subset and
output usage; and rejects missing finish/usage/terminal frames. Focused race
tests, the full LLM regression suite, and the AWS-tagged supervisor tests in a
network-isolated Linux container pass. A separate read-only scratch-image harness
with the actual launcher and static helper passed a live authenticated 401 using
a deliberately fake credential, with all capabilities dropped except SETUID and
SETGID and no privilege gains. This exercises the real per-request privilege drop
and attestation path, but is not a production rollout or a live AWS vsock test.

The same isolated Linux harness then completed one credentialed synthetic PONG
with 36 input and 4 output tokens in 1.50 seconds. Its API key arrived only on
stdin, the request used a fresh cache namespace, and completion required the
real helper's authenticated terminal frame and successful exit. Full race-enabled
Go suites pass for `cloud_gcp,llm_multi`, `cloud_aws,llm_multi` and
`cloud_azure,llm_multi`; 12 AWS parent bootstrap tests and the secret-source,
Azure bundle and vsock-map checks pass. These results do not assert production
deployment. The independent EIF discrepancy is resolved by the enforced-sandbox
reproduction above.

## Dependency-scan repair

The initial CI scan flags `block-buffer 0.10.4` under
[GHSA-qwgh-2vcv-g2f7](https://github.com/RustCrypto/utils/security/advisories/GHSA-qwgh-2vcv-g2f7).
The primary advisory lists the affected range as `>=0.11.0,<0.12.1`, whereas
the scanner's advisory data includes earlier versions. The SDK's SHA-2/HKDF
dependencies require the 0.10 line. Inspection of 0.10.4 shows a separate
`pos: u8` field, not the inline cursor targeted by the advisory; the other
resolved version, 0.12.1, is patched. No suppression or scan bypass has been added.
The candidate instead applies a two-line dependency-only patch to the exact SDK
source, selecting HKDF 0.13 and SHA-2 0.11, removing block-buffer 0.10 entirely.
The isolated upgraded SDK passed 122 unit tests, including backend key/record
vectors and tampered-attestation rejection; one upstream integration test remains
ignored because it requires the vendor's disposable backend. The workspace uses
one lockfile and runs SDK library tests alongside the TR relay tests. Required CI
and live encrypted regression results still govern promotion of this candidate.

## Remaining release requirements

1. Account identity, Pro expiry, reseller permission and API content-retention
   confirmation have been obtained. The operator key passes live probes. The
   unavailable remaining-allowance export is not an operator-approval blocker;
   do not purchase credits, renew a subscription or change payment settings.
2. Independent reproduction of the approved front enclave is complete, including
   exact EIF bytes and all three PCRs. The enforced downstream i02 worker release,
   GPU verification and model identity review and local positive/negative
   encrypted probes are recorded above. Preserve these immutable release pins.
3. Qualify all measured image builds and AWS TLS/vsock egress. The helper,
   explicit child entrypoint, dispatcher and deployment templates are wired;
   verify workspace isolation and process supervision in each exact release image.
   Preserve immutable pins and redacted failures.
4. Bill actual reported token usage at published rates: USD 0.65/0.13/1.45 per
   million uncached input/cached input/output tokens. On October 28 the operator
   instructed shipping without waiting for a debit export. Do not invent a
   rounding fee or USD 0.001 minimum on customer requests. The earlier pilot
   offer mentioned those provider debit rules, but the public rate page does not;
   provider-debit reconciliation remains unverified, not a user-input gate.
   Preserve normal billing-oracle, partial/error settlement and cache tests.
5. Run all cloud build/test variants and the normal coordinated rollout with
   region-by-region health/attestation/inference checks. Provision cloud-local
   secrets without replacing unrelated entries. Keep a healthy holdback cloud.
   Azure bundle `8df3ba4381d74315b2d1c696e63e839d` was sealed/uploaded on
   October 29, preserving all 83 names from `f397b1b83b324c11abf12a561296c02e`
   and adding only Maple (84 total). No serving container has switched to it.
   For the Maple rollout pin
   `QUILL_AZURE_BUNDLE_VERSION=8df3ba4381d74315b2d1c696e63e839d` and set
   `QUILL_MAPLE_SECRET=trustedrouter-maple-api-key`. Recheck for a newer bundle
   before use. Since 2026-11-16 `QUILL_MAPLE_SECRET` (and the other sealed
   optional providers) default to their sealed names, and CI rejects a sealed
   name the deploy leaves unnamed, so a plain deploy keeps every live binding.
6. Only after those gates, activate the control-plane model and qualified badges.

References: [proxy](https://maple.ai/docs/proxy),
[pricing](https://maple.ai/pricing), [terms](https://maple.ai/terms),
[privacy](https://maple.ai/privacy),
[wire contract](https://github.com/MaplePrivacyLabs/Maple/blob/c668d817dceec5c2e7390de7c68a581c88ea2eea/services/opensecret/docs/transport-v2-protocol.md),
[worker pins](https://github.com/MaplePrivacyLabs/Maple/blob/c668d817dceec5c2e7390de7c68a581c88ea2eea/services/opensecret/src/maple_inference.rs).
