# Sealed batches: an encrypted Batch API

Status: design. Nothing here is built yet. Step 1 (key custody) is specified
in full; steps 2 to 5 are outlined and each gets its own detailed section
before it is built. `docs/design/batch-api.md` describes batches as they run
today.

## Goal

A batch that nobody but the customer can read, the operator included.

- The customer seals each request on their own machine to a key that exists
  only inside attested gateway enclaves.
- The batch stays sealed while it waits, which can be weeks.
- It is opened only inside an attested gateway enclave while it runs.
- Each answer is sealed to a key only the customer holds.

The code and the documents call this "sealed batches".

## What can be claimed, and what cannot

Today a batch is stored encrypted under a key that the cloud key service
releases to approved gateway images. That stops a party that can only read
the storage bucket. It does not stop an operator with cloud administrator
rights, who can grant themselves the key, admit an image of their choosing,
or rewrite the unauthenticated job record so that the gateway returns
another owner's results.

With this design:

- No cloud key service can release the key. It is created inside a gateway
  enclave and passed from enclave to enclave.
- A running enclave hands the key only to another enclave whose attestation
  it has checked against the signed, publicly logged release list. That check
  is part of the measured code.

What this supports, as it stands: **nobody, the operator included, can read a
sealed job without first publishing a gateway release that does it.** Saying
"cannot" needs a rule for who may authorize a new recipient of the key (see
"Recipient rule"), and that rule is open.

Limits that public text must state:

- **The model provider sees the request.** A provider need not run in an
  enclave. When it does not, the provider sees the request and the answer,
  and the operator may be able to see them through its account with that
  provider. A customer who wants more asks for confidential routes only.
- **Some things stay visible**: request counts and sizes, timing, the model
  or grade, token totals for billing, and which key owns the batch. See "What
  stays visible".
- **If every enclave stops at once the key is gone.** Waiting jobs then have
  to be submitted again. Finished answers stay readable, because they are
  sealed to the customer's key and not to ours.
- **A discounted provider-native batch is not a sealed batch.** Its content
  is uploaded to the provider as a file.

## Decisions

Taken:

| Question | Decision |
| --- | --- |
| Who holds the key | The enclaves. No cloud key service can release it. |
| Which batches | All of them in the end, image and video batches included, not only Pool orders. |
| Must the model provider be an enclave | No. Public text says what a provider that is not one can see. |
| Clouds | GCP only at first. Batches exist only in GCP builds. |

Open, and not needed for step 1:

1. **Recipient rule.** Who may approve a new gateway release receiving the
   key: an independent signer, a waiting period, or the customer's consent.
   Until it is settled the claim is the weaker one above.
2. **Refusing unsealed batches** ends drop-in compatibility for batches,
   because a customer then needs our SDK or tool.
3. **Provider-native discounted batches** cannot be sealed. Remove them, or
   keep them as a separate, plainly labelled kind.
4. **When the key is lost**, do waiting jobs fail at once or at their
   deadline.
5. **How long finished answers are kept**, and whether customers can delete
   them.

## Steps and switches

Each step ships on its own and starts switched off. A switch is a compiled
constant in `cmd/enclave`, so turning it is a reviewed source change and a new
image digest. Environment variables and bootstrap data never change one.

| # | Step | Switch |
| --- | --- | --- |
| 1 | **Key custody.** Enclaves create the key, pass it on during releases, and publish the public half with attestation. No batch uses it. The point is to prove the key survives real releases. | `sealedCustodyMode`: `off`, then `dark` |
| 2 | **Storage.** Batches are stored under that key instead of the cloud key service. First both keys side by side, then only the held one. Job records become authenticated. | `sealedStorageMode`: `off`, `shadow`, `held` |
| 3 | **Sealed requests and answers** for the text endpoints: the sealed create format, answers sealed to the customer, a reference client. | `sealedCreateMode`: `off`, `accept` |
| 4 | **SDK batch clients** (Go, Python, JavaScript first) and a command-line tool. | per SDK |
| 5 | **Refuse unsealed batches**, then image and video batches. | `sealedCreateMode`: `required` |

Off always means unavailable. No switch position falls back silently to an
unsealed path or to the cloud key service.

## Terms

- **Launcher**: the Confidential Space component that issues Google-signed
  attestation tokens to the workload.
- **Release list**: the signed list of accepted GCP image digests,
  `trust-page/gcp/stage-d-accepted.json` with its Sigstore bundle. The code
  also calls it the Stage D policy.
- **Epoch**: one generation of the sealing key.
- **Holder**: a gateway instance that holds at least one epoch.
- **Sidecar**: the second binary in the image, which already carries the
  Sigstore verifier.
- **Drop**: a prefix in the batch bucket used as an untrusted message
  exchange between instances.

---

# Step 1: key custody

Scope: new package `enclave-go/internal/custody`, a token verifier, one
sidecar endpoint, a manager loop, and `GET /sealing-key`. No batch reads or
writes anything from it. With `sealedCustodyMode` at `off` none of it runs
and the route answers as an unknown route does.

## Rules for this code

1. **No input from the operator.** The recipient check and the path that
   exports a seed read nothing from the environment, from bootstrap data or
   from instance metadata. Audiences, the issuer, the project number, the
   service account, the signer identity, the trust hosts and the bucket are
   compiled constants. There is no emergency override.
2. **One function serializes a seed**, and only the hand-off calls it. A
   source test pins that.
3. **Never in the way of serving.** The manager runs in its own goroutines,
   recovers from panics, bounds its memory and puts a time limit on every
   call. Nothing on the request path waits for it. `/sealing-key` reads one
   atomic pointer.
4. **Fail closed.** A check that cannot be made (no sidecar, no key set, no
   release list) means no hand-off, not a hand-off without the check.
5. **Nothing secret in logs.** Log lines carry epoch ids, image digests,
   sequence numbers and outcomes. Never a seed, a private key or a token.

## Encodings

- **Canonical bytes** are what hashes and signatures cover. They are the
  ASCII label, one `0x00` byte, then each field as a 4-byte big-endian length
  followed by its bytes. An integer is a field of 8 big-endian bytes. A list
  is a 4-byte big-endian count followed by its elements as fields. Nothing is
  hashed or signed as JSON.
- **Messages** are JSON objects. Byte strings are standard base64 with
  padding. Ids (epoch, boot, request, key) are lowercase hex. A decoder
  rejects unknown fields, duplicate keys and trailing data, and enforces the
  size limit before parsing.
- **Image digests** are `sha256:` followed by 64 lowercase hex digits.

Labels (each is used for exactly one purpose):

| Label | Use |
| --- | --- |
| `trustedrouter-sealed-v1/epoch` | canonical epoch record, the HKDF salt |
| `trustedrouter-sealed-v1/epoch/hpke-x25519` | derive the X25519 key pair |
| `trustedrouter-sealed-v1/epoch/hpke-xwing` | derive the X-Wing key pair |
| `trustedrouter-sealed-v1/epoch/dek-wrap` | derive the key that wraps batch data keys |
| `trustedrouter-sealed-v1/epoch/result-sign` | derive the Ed25519 signing key |
| `trustedrouter-sealed-v1/epoch/record-mac` | derive the job record MAC key |
| `trustedrouter-sealed-v1/key-id` | key id of a public key |
| `trustedrouter-sealed-v1/sealing-key-document` | binding of the published document |
| `trustedrouter-sealed-v1/peer-card` | binding of an instance's hand-off keys |
| `trustedrouter-sealed-v1/handoff-request` | request hash and signature |
| `trustedrouter-sealed-v1/handoff-response` | response `info` and signature |

Attestation audiences: `trustedrouter-sealing-key-v1` and
`trustedrouter-custody-peer-v1`.

## Epochs

An epoch is a random 32-byte **seed**, made inside an enclave, and a
**record**:

| Field | Meaning |
| --- | --- |
| `version` | 1 |
| `epoch_id` | 16 random bytes |
| `created_at` | Unix seconds |
| `seal_not_after` | clients must not seal to this epoch after this time |
| `open_not_after` | every holder destroys the seed at this time |
| `rule` | the recipient rule this epoch is bound to, `release-list-v1` |
| `genesis_digest` | image digest of the instance that made the seed |
| `holder_digests` | sorted, unique: every image digest that has held the seed |

All fields but `holder_digests` are fixed at creation. Every key is derived
from the seed **and** the fixed fields:

    salt = SHA-256(canonical bytes of version, epoch_id, created_at,
                   seal_not_after, open_not_after, rule, genesis_digest)
    prk  = HKDF-Extract(SHA-256, ikm = seed, salt = salt)
    sub(label) = HKDF-Expand(SHA-256, prk, label, 32)

- X25519 key pair: `DHKEM(X25519).DeriveKeyPair(sub(.../hpke-x25519))`.
- X-Wing key pair: `MLKEM768X25519.DeriveKeyPair(sub(.../hpke-xwing))`.
- Data-key wrapping key: `sub(.../dek-wrap)`, AES-256-GCM.
- Result-signing key: `ed25519.NewKeyFromSeed(sub(.../result-sign))`.
- Job record MAC key: `sub(.../record-mac)`, HMAC-SHA-256.

Because the fixed fields are in the salt, a key's lifetime is bound to the
key: a holder that was told a different `open_not_after` would derive
different keys and could not open anything sealed to the published one.

`key_id` of a public key is the first 16 bytes of SHA-256 over the canonical
bytes of the key-id label, the suite name and the public key, in hex.

Lifetimes (compiled constants, carried in each record once it is made):
`seal_not_after = created_at + 7 days`, `open_not_after = seal_not_after +
35 days` (the longest Pool deadline of 28 days plus 7 days). After
`open_not_after` every holder destroys the seed. That is the only deletion
that also covers copies of ciphertext someone may have taken. Erasing a
single batch this way is not possible while keys derive from the epoch seed.

Primitives are the Go standard library only: `crypto/hpke` (RFC 9180, base
mode), `crypto/hkdf`, `crypto/ed25519`, `crypto/hmac`, `crypto/aes`.

## The keyring

The keyring is the set of epochs an instance holds. It only grows, by union,
until an epoch reaches `open_not_after`.

Merging an epoch that the keyring already has: the seeds must be equal
(compared in constant time) and the fixed fields must be equal; then
`holder_digests` becomes the union. If they differ, the incoming epoch is
refused, the stored one stays, and one line is logged
(`custody.epoch_conflict`). An epoch whose rule this build does not implement
is not imported.

Limits: at most 64 epochs, at most 256 `holder_digests` per epoch. An epoch
over the second limit is refused. When a merge would pass the first, the
epochs with the latest `open_not_after` are kept and one error line is
logged.

The **preferred** epoch is the one clients should seal to: among epochs with
`created_at + 30 min <= now < seal_not_after` the newest, ties broken by the
lowest id; if there is none, the newest with `now < seal_not_after`. The
30 minutes let a new epoch reach every instance before clients use it.

Operations (used by steps 2 and 3, built and tested now):

- open an HPKE recipient context for a `key_id`;
- wrap and unwrap a 32-byte data key under an epoch (AES-256-GCM, random
  12-byte nonce, caller-supplied additional data);
- sign with an epoch's Ed25519 key; MAC with its record key;
- sweep: destroy every seed at or past `open_not_after`.

A seed is an opaque type. Printing or JSON-encoding it yields a fixed
placeholder or an error. Only the hand-off's bundle encoder reads its bytes.

## Instance identity

At start each instance makes, in memory only, a 16-byte random **boot id**,
an Ed25519 **identity key** and an X-Wing **hand-off key**. Its **peer card**
is the boot id, the two public keys and an attestation token bound to them.

    binding = SHA-256(canonical bytes: peer-card label, boot id,
                      identity public key, hand-off public key)

The token has the audience `trustedrouter-custody-peer-v1` and exactly one
nonce, the hex of `binding`. It is minted again every 30 minutes. Tokens of
an instance that has stopped are useless to anyone: the private keys they
name are gone.

## Attestation tokens

**Minting.** One new function next to `MintOIDCToken`, on the same launcher
queue:

    MintBoundToken(ctx, audience string, binding [32]byte) ([]byte, error)

It accepts only the two audiences above and sends exactly one nonce, the
lowercase hex of `binding`. No caller of the public API can reach it, and
the public `/attestation` route keeps its own audience, so a token with one
of these audiences never carries a value an outside caller chose. Non-GCP
builds get a stub that returns an error.

**Verifying** another instance's token (new Go code, standard library only).
All of these must hold:

- the header says `RS256` and names a `kid`; the signature verifies under
  that key from Google's key set for the issuer;
- `iss` is exactly `https://confidentialcomputing.googleapis.com`;
- `aud` is exactly the expected audience (a string, or a list of exactly
  that one string);
- `exp` is in the future; `iat` and `nbf` (if present) are not more than
  60 seconds ahead; `iat` is not older than 2 hours;
- `eat_nonce` is one string, or a list of exactly one string, of 64 lowercase
  hex digits;
- `swname` is `CONFIDENTIAL_SPACE`; `dbgstat` is `disabled-since-boot`;
  `submods.confidential_space.support_attributes` contains `STABLE`;
- `submods.gce.project_number` is the production project's number;
  `google_service_accounts` contains the workload service account;
- `submods.container.image_digest` is a well-formed digest.

These are the conditions the workload identity provider already enforces
before the cloud key service releases today's batch key, plus the time
window, the audience and the single nonce. The verifier returns the image
digest and the nonce; the caller compares the nonce with the binding it
computed and looks the digest up in the release list.

The key set is found through the issuer's OpenID configuration. Both URLs
must be `https` on a `googleapis.com` host; redirects are refused; answers
are size-limited. Keys are cached for an hour. An unknown `kid` triggers at
most one refetch a minute. RSA keys under 2048 bits are refused.

## The release list

**Verification.** The sidecar gets one endpoint, `POST
/verify-release-list`, taking the list's exact bytes and its bundle. It
verifies the Sigstore bundle over those bytes with:

- certificate identity exactly
  `https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-gcp.yml@refs/heads/main`;
- OIDC issuer exactly `https://token.actions.githubusercontent.com`;
- one signed certificate timestamp, one transparency log entry, and the
  log's integrated time as the observed time.

It answers with the SHA-256 of the bytes it verified. The main binary
compares that with its own hash and parses the list itself; it does not
trust the sidecar's reading of the content. The main binary refuses to use
the endpoint when the sidecar it started is not the process on the socket.

The Sigstore trusted root is refreshed through TUF at most once every 12
hours and kept in memory. If no fetch has ever succeeded, the root embedded
in the image is used.

**Parsing** is strict: exactly the six keys of `tr.stage-d-accepted/1`,
`plane` equal to `gcp`, `kind` `transitional` or `final`, a positive
`sequence`, and a non-empty, sorted, duplicate-free list of at most 256
well-formed digests.

**Fetching.** The main binary fetches the list and its bundle from the two
live trust hosts with a dedicated client: fixed hosts and paths, `GET` only,
no redirects, size limits, a 10-second limit. It does so every two minutes,
and at once (not more than twice a minute) when a request arrives from a
digest it does not know. A list can also arrive inside a hand-off message.
Where a list comes from does not matter; only its signature does.

**Acceptance.** An instance keeps one accepted list.

- With none yet, it accepts a verified list only if the list names **its own
  image digest**. An image cannot appear in a list issued before the image
  existed, so the oldest list a fresh instance can be given is the one
  issued for its own release.
- After that, it accepts a verified list only if its `sequence` is higher.
  An equal sequence with the same bytes changes nothing. An equal sequence
  with different bytes is refused and logged.
- The accepted list travels with the seeds in every hand-off, so the
  sequence an instance will not go below is never lower than that of the
  instance it got its keys from.

The instance learns its own digest from its own launcher token.

The sequence is twice the deploy workflow's run number, plus one for the
final list. **The run counter of that workflow must never be reset.** If it
were, no holder would accept a new list, no new release could receive the
key, and the key would be lost at the next rollout.

What a final list means for old images: it names only the release that just
finished, so once holders accept it, earlier images can no longer receive
the key. Until then (during a rollout, or after one that failed) the images
of the previous release remain acceptable. That is inherent: the hand-off
from the old release to the new one needs both to be listed.

## Hand-off

**Transport.** Instances exchange messages through the drop, the prefix
`trustedrouter-custody/v1/` in the batch bucket, with create-only writes and
listing. Nothing about security depends on it: every message is checked
end to end, and the party that controls storage can delay or delete
messages but cannot read or forge them.

    trustedrouter-custody/v1/requests/<request id>.json
    trustedrouter-custody/v1/responses/<request id>/<responder boot id>.json
    trustedrouter-custody/v1/locks/create.json

**Request.** An instance publishes a request at start, and then every 15
minutes (with 10% jitter) for as long as it runs, so that epochs made
anywhere reach everyone.

    {"v":1, "request_id":"<32 hex>", "created_at":<unix>,
     "card":{"boot_id":"..","sign_pub":"..","kem_pub":"..","token":".."},
     "release_list":{"document":"..","bundle":".."},
     "sig":".."}

`release_list` is the requester's accepted list (omitted if it has none).
`sig` is the identity key's Ed25519 signature over the **request hash**:
SHA-256 of the canonical bytes of the request label, `request_id`,
`created_at`, the card's four fields, and the SHA-256 of the list document
and of the bundle (32 zero bytes each when absent).

**A holder answers a request** when all of this holds, checked in this
order:

1. The message is at most 256 KiB, parses strictly, is not the holder's own,
   and its `request_id` has not been answered before by this holder.
2. `created_at` is within 10 minutes of the holder's clock.
3. The card's token verifies for the peer audience, and its nonce equals the
   binding computed from the card.
4. `sig` verifies under the card's identity key.
5. If the request carries a list, it is offered for acceptance (above).
6. The requester's image digest is in the holder's accepted list. If it is
   not, the holder fetches the list once more and checks again.
7. For each epoch: the holder implements the epoch's rule and the rule
   allows this recipient. For `release-list-v1` that is condition 6.

A refusal is logged with its reason (`custody.handoff_refused`) and writes
nothing.

**Response.**

    {"v":1, "request_id":"..", "created_at":<unix>,
     "card":{...the responder's card...},
     "enc":"..", "ciphertext":"..", "sig":".."}

The plaintext is the **bundle**: every epoch the holder has (record and
seed) and its accepted list with its Sigstore bundle. It is sealed with HPKE
(X-Wing, HKDF-SHA-256, AES-256-GCM) to the requester's hand-off key, with
`info` set to the canonical bytes of the response label, the request hash
and the responder's binding. `sig` is the responder's identity key over the
canonical bytes of the response label, the request hash, `created_at`, `enc`
and `ciphertext`. Before sealing, the holder adds the requester's digest to
`holder_digests` of each epoch in the bundle and in its own keyring.

**The requester accepts a response** when all of this holds, in this order:

1. It is at most 8 MiB, parses strictly, and names a request this instance
   published in the last 10 minutes.
2. The responder's token verifies for the peer audience and its nonce equals
   the binding computed from the responder's card.
3. The responder's image digest is in the requester's accepted list. A
   requester with no accepted list accepts no response.
4. `sig` verifies under the responder's identity key.
5. The ciphertext opens under the hand-off key with the expected `info`.

Only then is the bundle read: its list is offered for acceptance, and its
epochs are merged. The check is mutual on purpose. A requester that took
seeds from an unverified sender could be given a key that someone outside an
enclave knows, and would then publish it as its own.

**Replays.** A replayed request only produces ciphertext for the original
requester's hand-off key. A response is bound to one request hash. Each
instance removes its own request and its responses when its collection
window (60 seconds) ends, and removes any drop object older than an hour.

## Start, creation, rotation, expiry

- **Normal start.** The instance publishes a request as soon as it has a
  peer token and an accepted list. Holders answer within seconds.
- **No holder answers.** After 5 minutes and at least three unanswered
  requests, an instance that holds no epoch within its seal window makes
  one. It first takes the create lock (a create-only object naming its boot
  id and the time). If another instance holds a lock younger than 10
  minutes, it keeps requesting instead; an older lock is removed and taken.
  The lock only reduces duplicate epochs. If two instances each make one,
  both epochs spread to everyone and the preference rule picks the same one
  everywhere. No job is lost, because each job names its epoch.
- **Rotation.** When no held epoch has more than 24 hours of seal window
  left, a holder waits a random time up to 10 minutes, publishes a request
  and waits for its answers, checks again, and only then makes the next
  epoch under the lock.
- **Expiry.** Every minute the keyring destroys seeds at or past
  `open_not_after`.

## Publishing the key

`GET /sealing-key` is anonymous, like `/receipt-key`, and is allowed on the
confidential and trusted hostnames. It answers:

    {"document":"<base64 of the exact document bytes>",
     "att":"<attestation token>", "att_kind":"gcp-cs-jwt"}

The **document** is JSON:

    {"v":1, "as_of":<unix>,
     "release_list":{"sequence":<n>, "sha256":"<hex>"},
     "epochs":[
       {"epoch_id":"..", "created_at":.., "seal_not_after":..,
        "open_not_after":.., "rule":"release-list-v1",
        "genesis_digest":"sha256:..", "holder_digests":["sha256:..", ...],
        "keys":[{"key_id":"..", "suite":"x25519-hkdf-sha256-aes-256-gcm",
                 "public_key":".."},
                {"key_id":"..", "suite":"xwing-hkdf-sha256-aes-256-gcm",
                 "public_key":".."}],
        "result_signing_key":{"alg":"Ed25519", "public_key":".."},
        "preferred":true}
     ]}

`epochs` lists every held epoch still inside its seal window, sorted by
`created_at` and then id. The token has the audience
`trustedrouter-sealing-key-v1` and exactly one nonce: the hex of SHA-256 over
the canonical bytes of the document label and the exact document bytes.

The instance builds a new document and mints a new token when the content
changes and at least every 30 minutes. It serves a document only together
with the token minted for those exact bytes, so a key is never advertised
before it is attested. Until then, and while it holds no epoch, the route
answers 503. Mints happen in the background, never per request.

**What a client checks:**

1. The token: signature, issuer, the sealing-key audience, the time window,
   and the production Confidential Space claims listed under "Verifying".
2. The single nonce equals the hash of the document bytes it received.
3. The token's image digest is in a release list whose signature the client
   verified itself.
4. Every digest in `holder_digests` of the epoch it will use was at some
   time in a signed release list. (This needs a published history of
   release lists, which does not exist yet; the reference client reports
   which digests it could not check.)
5. The epoch is within its seal window.

No tie to the TLS session is needed. Trust sits in the key: only an enclave
running a listed image can hold the private half.

## Recipient rule

Today the only authority for a new recipient is the release list, which the
repository's publish workflow signs on `main`. Whoever can change that
workflow, or merge and deploy, can publish a release that receives the key.
The public log makes that visible. It does not prevent it.

The check sits behind one interface in the hand-off code, and every epoch
record carries the id of the rule it was made under. A holder exports an
epoch only under that epoch's rule, and a build that does not implement the
rule neither imports nor exports the epoch. So a stricter rule can be added
later without a format change: new epochs are made under it, and old epochs
keep theirs until they expire.

Options, which combine:

- **An independent signer.** Holders also require a second signature over
  the list or the digest, from a key the operator cannot use alone.
- **A waiting period.** Holders hand over only to a digest first listed at
  least some time ago, so that a release can be inspected before it can
  receive the key.
- **The customer's consent**, in the strongest form a key share that the
  customer's client releases at run time to an enclave it has verified.

## Operations

- **Rollouts.** A region's new instances start beside the old ones and take
  the key from any holder in any region through the drop. Old instances are
  deleted about ten minutes after the new ones are ready, so the fleet as a
  whole, not the region, carries the key across a release.
- **The first release with custody** finds no holder: its first instances
  make the first epoch after the 5-minute wait, and the regions rolled later
  take it from them.
- **Monitor** (the tail of step 1): a tool asks every instance for
  `/sealing-key`, verifies the answers, and reports each instance's image
  digest, epoch ids and accepted sequence. The deploy runs it before and
  after each region's roll and prints the result. While custody is dark it
  only reports.
- **Gate** (before step 2 leaves shadow mode): before a region rolls, every
  instance outside it must serve an attested document listing every epoch
  the fleet held before the release. Then a hand-off fault cannot remove the
  last holder.
- **Launcher capacity.** The launcher mints one token at a time with four
  callers waiting, shared with the public `/attestation` route. Custody adds
  two mints per instance every 30 minutes.
- **Log lines**: `custody.started`, `custody.list_accepted`,
  `custody.request_published`, `custody.response_sent`, `custody.merged`,
  `custody.epoch_created`, `custody.epoch_destroyed`,
  `custody.epoch_conflict`, `custody.handoff_refused`, `custody.error`.

**Ways the key is lost**, none of which exposes anything: every instance
stops at once; a rollout replaces every holder while hand-off is not
working; the deploy workflow's run counter is reset; the sidecar or the
Sigstore trust root is unusable on every new instance for the length of a
rollout. Dark mode exists to find these before any job depends on the key.

## Code layout

    enclave-go/internal/custody/          epochs, keyring, messages, hand-off rules, manager
    enclave-go/internal/custody/cstoken/  Confidential Space token verifier
    enclave-go/internal/custody/trustfetch/ fetch of the list and bundle
    enclave-go/internal/attestation/      MintBoundToken
    enclave-go/internal/llm/              sidecar client for the list check
    enclave-go/sidecar/                   POST /verify-release-list
    enclave-go/cmd/enclave/               sealedCustodyMode, wiring, GET /sealing-key
    tools/                                reference check of /sealing-key, the monitor

`custody` depends only on the standard library and takes the token
verifier, the list verifier, the store, the clock and the randomness source
as interfaces.

## Tests for step 1

- **Derivation**: fixed vectors for every derived key and key id; a changed
  fixed field changes every key.
- **Keyring**: merge is a union; a conflicting seed or fixed field is
  refused; limits; preference; sweep destroys at the boundary second.
- **A seed cannot be printed or encoded** by `fmt`, `encoding/json` or
  `log/slog`; a source test pins the one exporting function and its one
  caller.
- **A wrong recipient gets nothing.** The holder refuses when the digest is
  not listed; the list's sequence is below the accepted one; the list was
  signed by another workflow (for example the AWS one) or is in another
  bundle format; the audience is another one; the token has expired; there
  is more than one nonce; debug is on; the project or the service account
  is another one; or the token came from the public `/attestation` route
  with the binding as its caller nonce.
- **A wrong sender is refused.** The requester refuses a response from an
  unlisted or unattested sender, for another request, or with a changed
  byte anywhere.
- **Two and three instances in one process** with a test launcher and a
  shared in-memory store: hand-off works; a rolling replacement of every
  instance keeps every epoch; two cold instances each make an epoch and
  converge on the same preferred one; every instance stops and the epochs
  are gone.
- **Token verifier**: each claim rule above, each with a token that breaks
  only that rule; key rotation; an unknown `kid`; oversized answers.
- **The document**: byte-exact binding; no document without its token.
- Every refusing test is shown to fail when its check is removed.

---

# Later steps (outlines)

## Step 2: storage

- A second implementation of the batch `KMS` interface backed by the
  keyring, with the key name `custody:v1:<epoch id>`. The artifact format
  and the per-batch data key stay as they are.
- `shadow`: every data key is wrapped twice, under the held key and under
  the cloud key service. Reads use the held key first and count
  fall-backs. `held`: only the held key; old artifacts stay readable through
  the cloud key service until they age out, then the deploy stops granting
  the key role.
- A sealed, create-only manifest per batch holds everything that must not
  change: owner, endpoint, model, count, deadline, epoch. The job record
  gets a MAC under the epoch's record key that covers its id. A read takes
  the owner from the manifest and checks that the record's id is the id
  asked for.
- The worker does not claim a job whose epoch it does not hold, and a job
  whose epoch is gone everywhere ends through a path that opens nothing.

## Step 3: sealed requests and answers

Same endpoint, `POST /api/beta/batches`, with a `sealed` block before
`requests`, and ciphertext strings as the requests:

    {"endpoint":"/v1/chat/completions", "model":"...",
     "sealed":{"v":1, "suite":"x25519-hkdf-sha256-aes-256-gcm",
               "key_id":"..", "enc":"..", "seal_id":"..",
               "result_key":{"suite":"..", "public_key":".."},
               "count":2},
     "requests":["<ciphertext 0>", "<ciphertext 1>"]}

- One HPKE encapsulation per batch. Its `info` is a header that binds the
  suite, the key id, the endpoint, the model, the count, the owner (the
  SHA-256 of the API key, which the client can compute), the seal id, the
  result key and the `pool` block if there is one. Item `i` is sealed in
  order with its index as additional data. Any reorder, splice, truncation,
  other owner or other key fails to open.
- The batch id is derived from the header and the encapsulation, so sending
  the same sealed body again is the same batch.
- The enclave opens the items in memory at create, validates them as today,
  and stores them under the held key. An older gateway refuses a `sealed`
  block as an unknown field instead of misreading it.
- The reply carries the epoch's signature over the batch id and the header
  hash, so the client knows a key holder accepted it.
- Each answer is sealed to the customer's result key with its own
  encapsulation, and signed by the epoch's signing key. The enclave keeps
  nothing that opens a finished answer.
- A sealed job never takes the provider-native path, and client-supplied
  labels are not forwarded to the control plane for its items.
- The deadline becomes a per-job value, and stored objects must outlive the
  longest deadline plus the retention.

## Step 4: SDKs and tool

No SDK has a batch client today. Go, Python and JavaScript get one with
sealing built in, driven by shared test vectors for the header and the
suites, and a small command-line tool covers plain HTTP users.

## Step 5: refusing unsealed batches, then media

An unsealed create is first answered with a deprecation header, then with
`400 sealed_batch_required`. Image and video batches need new batch kinds, a
binary sealed framing for large inputs, and outputs stored sealed in parts.

## What stays visible

To a party that can read storage: batch ids, item counts, sizes, which items
finished and when, and the job record's status, model, times and totals.
To the control plane, for each item: the key's tag, the model, token counts,
timing and the provider chosen. On the network: sizes and timing. At the
provider: the request and the answer.

Reducible later: forwarding fewer client-supplied fields, padding sizes,
settling a batch in aggregate. Not reducible without larger changes: counts,
total size, timing, the model or grade, and who owns the batch.
