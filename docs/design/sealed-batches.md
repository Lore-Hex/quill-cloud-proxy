# Sealed batches: an encrypted Batch API

Status: design. Step 1 (key custody) and step 2 (storage) are specified in
full; steps 3 to 5 are outlined and each gets its own detailed section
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

- No cloud key service can release the key. It is created inside an enclave
  and passed from enclave to enclave. Nobody can take it out of one.
- A running enclave hands the key only to another enclave whose attestation
  it has checked against the **custody list**: a signed, publicly logged,
  short-lived list of images that only the release pipeline can add to.
  That check is part of the measured code.

What this supports, as specified for step 1: **nobody, the operator
included, can read a sealed job without first publishing a gateway release
that does it.** Every release is open source and recorded in a public log,
so it cannot be done unseen. Saying "cannot" without that qualification
needs more: a rule under which shipping a release is not enough to receive
the key. See "Recipient rule" for the options and what each costs.

Limits that public text must state:

- **The model provider sees the request.** A provider need not run in an
  enclave. When it does not, the provider sees the request and the answer,
  and the operator may be able to see them through its account with that
  provider. A customer who wants more asks for confidential routes only.
- **Some things stay visible**: request counts and sizes, timing, the model
  or grade, token totals for billing, and which key owns the batch. See "What
  stays visible".
- **If every enclave that holds the key stops at once, the key is gone.**
  Jobs that still need that epoch then fail as soon as the loss is
  established, which takes about two hours (step 2 says how), and have to
  be submitted again. Finished answers of sealed jobs stay readable, because
  they are sealed to the customer's key and not to ours, and they can still
  be fetched (step 3 says how). Finished answers of unsealed jobs that have
  not been fetched yet are lost with the key. All of this is about
  artifacts stored only under the held key: during step 2's `shadow` phase,
  and for older artifacts until they age out, a copy of the data key under
  the cloud key service remains.
- **An unsealed batch is protected at rest, not sealed.** It arrives over
  TLS that ends inside an enclave, like any other request, and that enclave
  sees its plaintext whether or not it holds an epoch: custody decides how
  the batch is stored afterwards, not which enclave sees it first, and an
  unsealed client does not make the sealed client's check of the key's
  attestation. From step 2 the batch is stored under the held key, which no
  cloud key service can release. Its answers are not sealed to the
  customer: an enclave that holds the epoch can decrypt the stored requests
  and answers, and any copy of their ciphertext, until the epoch expires.
  Answers are deleted from our storage 7 days after the job ends, or
  earlier when the customer asks; deleting them does not take the key away
  from an enclave that holds it and does not erase a copy already taken
  (see "Expiry"). The claim above is made for sealed jobs only.
- **A key is as safe as every image that has held it.** An image that
  received a key keeps it until the key expires, even after a later list
  drops that image.
- **A discounted provider-native batch is not a sealed batch.** Its content
  is uploaded to the provider as a file. It is offered as a kind of its own
  and is labelled as not sealed wherever it is chosen and wherever it is
  shown.

## Decisions

Taken:

| Question | Decision |
| --- | --- |
| Who holds the key | The enclaves. No cloud key service can release it. |
| Which batches | Sealed batches will cover the text, image and video endpoints, Pool orders included. Unsealed batches stay accepted, and provider-native discounted batches stay a separate kind that is not sealed. |
| Must the model provider be an enclave | No. Public text says what a provider that is not one can see. |
| Clouds | GCP only at first. Batches exist only in GCP builds. |
| Recipient rule | For now the custody list alone: a release that the pipeline publishes may receive the key. The claim is worded accordingly. Stricter rules can follow without a format change (see "Recipient rule"). |
| Unsealed batches | Stay accepted, so a customer needs no SDK or tool to keep using batches. From step 2 they are stored under the held key like sealed ones (step 2 describes the transition). No create is refused for being unsealed. |
| Provider-native discounted batches | Kept, as a separate kind that is plainly labelled as not sealed. A sealed job never takes that path. |
| When the key is lost | Jobs that need it fail as soon as the loss is established (about two hours; step 2 says how), not at their deadline. |
| Finished answers | Kept for 7 days after the job ends. The customer can delete them earlier. |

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
| 5 | **Image and video batches.** Unsealed text batches stay accepted. | new batch kinds |

Off always means unavailable. A sealed create is never served through an
unsealed path, and no switch position falls back silently to the cloud key
service.

## Terms

- **Launcher**: the Confidential Space component that issues Google-signed
  attestation tokens to the workload.
- **Custody list**: the signed list of images that may receive the key,
  `trust-page/gcp/custody-accepted.json` with its Sigstore bundle. New with
  this design.
- **Stage D policy**: the existing signed list of accepted gateway images.
  It is **not** used for custody, because it also contains every digest
  found running in the cloud project (see "The custody list").
- **Epoch**: one generation of the sealing key.
- **Holder**: an instance that holds at least one epoch.
- **Sidecar**: the second binary in the image, which already carries the
  Sigstore verifier.
- **Drop**: a prefix in the batch bucket used as an untrusted message
  exchange between instances.

---

# Step 1: key custody

Scope: new package `enclave-go/internal/custody`, a token verifier, one
sidecar endpoint, a manager loop, `GET /sealing-key`, and the publisher of
the custody list in the release pipeline. No batch reads or writes anything
from it. With `sealedCustodyMode` at `off` none of it runs and the route
answers as an unknown route does.

## Rules for this code

1. **No input from the operator.** The recipient check and the path that
   exports a seed read nothing from the environment, from bootstrap data,
   from instance metadata or from anything observed in the cloud project.
   Audiences, the issuer, the project number, the service account, the
   signer identity, the trust hosts and the bucket are compiled constants.
   There is no emergency override. The one thing custody reads from the
   platform is the drain attribute (see "Operations"), which can only make
   an instance do less: it stops the instance from making new epochs.
2. **One function serializes a seed**, and only the hand-off calls it. A
   source test pins that.
3. **Bounded, and apart from serving.** The manager runs in its own
   goroutines, recovers from panics, and works inside the budgets under
   "Budgets". Nothing on the request path waits for it. `/sealing-key`
   reads one atomic pointer. The one shared resource is the launcher; see
   "Launcher".
4. **Fail closed.** A check that cannot be made (no sidecar, no key set, no
   valid custody list) means no hand-off, not a hand-off without the check.
5. **Nothing secret in logs.** Log lines carry epoch ids, image digests,
   list issue times and outcomes. Never a seed, a private key or a token.
6. **A deadline is checked where the key is used**, not only by a cleanup
   timer.

## The custody list

**Why not the Stage D policy.** A transitional Stage D policy is the
incoming image, the previous policy, and every digest the deploy finds
running in the instance groups. The last part is read from the cloud
project. An administrator of the project could start an image of their own
in an instance group, wait for the next ordinary deploy, and find its
digest in a signed policy without having changed the repository. That is
harmless for what Stage D gates today and unacceptable for key hand-off.

**Content.** `trust-page/gcp/custody-accepted.json`, exactly:

    {"schema":"tr.custody-accepted/1", "plane":"gcp",
     "issued_at":<Unix seconds>, "expires_at":<Unix seconds>,
     "image_digests":["sha256:...", ...]}

`image_digests` is sorted, duplicate-free and holds 1 to 64 digests. The
publisher writes lists that are valid for 14 days (`expires_at -
issued_at`); a reader accepts up to 15. Lists are ordered by `issued_at`;
there is no other sequence number. A list is at most 16 KiB.

**Who can add a digest.** Only the release pipeline, and only the image it
built from the commit it runs on:

- before a rollout: the incoming digest and the digests of the current
  custody list;
- after a rollout succeeded: the incoming digest alone;
- once a day, on a schedule: the current digests, issued again;
- the first list ever: the incoming digest alone.

Nothing observed in the cloud project is an input.

**One head.** The list before the new one is read from the repository's
`main` branch, freshly fetched inside one serialized job, together with its
signature. It is not read from the trust hosts, which could serve an older
signed list, and not from the checkout a job happened to start with. "The
first list ever" means that the file is absent from `main`, never that a
fetch failed. A new list is pushed only on top of the head it was computed
from; if `main` moved, the job reads the head again. All publishing jobs
(release, daily re-issue, prune) run one at a time. So two different lists
never get one issue time, and a re-issue cannot bring back a digest that a
release has removed.

**Signed only once it is on `main`.** A job first pushes the new list to
`main`; the signing workflow then signs the bytes of the commit that started
it. A job that stops before its push leaves nothing signed, so there is no
signed list that the next job cannot see: a list is in the repository's
history before it is signed, and its signature follows it there once the
signing workflow has pushed it. A list on `main` whose signature has not
arrived yet is still the head; the next job waits for it and never falls
back to an older list. Before it
writes a list, the publisher compares its clock with an outside time
source and writes nothing if they differ by more than a minute.

Each new list has an `issued_at` later than the one before, is signed by
the same publish workflow that signs the other GCP trust files, and is
public before the rollout that needs it starts.

**Failed releases and pruning.** A failed rollout leaves its list in place,
so the images of the release before it and the candidate both stay listed,
and the daily re-issue keeps them listed, until a later release succeeds.
A manually started job can prune: it writes a list that keeps only the
digests it is given, each of which must already be listed. Pruning an image
that still runs means it keeps the keys it holds and can pass them on, but
can no longer be given any. A check warns when the list passes 16 digests,
long before the limit of 64 could stop a release from adding its own.

A digest that only ever ran through a manual change to an instance group is
never listed, and instances of it cannot receive a key.

**Verification.** The sidecar gets one endpoint, `POST
/verify-custody-list`, taking a list's exact bytes and its bundle. It
verifies the Sigstore bundle over those bytes with:

- certificate identity exactly
  `https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-gcp.yml@refs/heads/main`;
- OIDC issuer exactly `https://token.actions.githubusercontent.com`;
- one signed certificate timestamp, one transparency log entry, and the
  log's signed integrated time (not a timestamp authority, not the current
  time) as the time the certificate is judged at.

The only accepted bundle is the Sigstore protobuf bundle in its JSON
encoding, media type `application/vnd.dev.sigstore.bundle.v0.3+json`, with
a message signature over the list's bytes: what `cosign sign-blob
--new-bundle-format` writes in the publish workflow. A legacy cosign
bundle, a DSSE envelope or another media type is refused. A bundle is at
most 64 KiB. (A change of the signing tool's output format must therefore
ship in the gateway before the pipeline uses it.)

It answers with the SHA-256 of the bytes it verified and the integrated
time. The main binary compares the hash with its own and parses the list
itself; it does not trust the sidecar's reading of the content. The main
binary refuses to use the endpoint when the sidecar it started is not the
process on the socket.

The Sigstore trusted root is refreshed through TUF every 12 hours in the
background. When a verification fails and the last refresh attempt is more
than 10 minutes old, the sidecar refreshes once and tries that verification
again, so that a normal key rotation at Sigstore does not block hand-off
for half a day. Until a refresh has succeeded, the root embedded in the
image is used. That root is a fixed, authenticated fallback; it is not
evidence that the trust root is current, and it does not apply later
revocations. Between refreshes the sidecar keeps the TUF metadata it last
accepted, and a refresh that offers older metadata is refused and changes
nothing. This state is held in memory only, so a newly started instance
begins again from the roots embedded in the image.

**Fetching.** The main binary fetches the list and its bundle from the two
live trust hosts with a dedicated client: fixed hosts and paths, `GET` only,
no redirects, size limits, a 10-second limit. It does so every two minutes,
and at once (not more than twice a minute) when a request arrives from a
digest it does not know. A list can also arrive inside a hand-off message.
Where a list comes from does not matter; only its signature does.

**Acceptance.** An instance keeps one accepted list. A list is considered
only after its signature verified and it parsed strictly.

- A list whose `issued_at` is more than 5 minutes ahead of the instance's
  clock, or more than 5 minutes ahead of the log's integrated time of its
  own signature, or whose `expires_at` has passed, is refused. (The
  publisher checks the second condition too and does not publish a list
  that fails it, so a runner with a wrong clock cannot issue a list for
  the future.)
- With no accepted list yet, the instance accepts a list only if it names
  **the instance's own image digest**. (An instance learns its own digest
  from its own launcher token.) This is the digest's earliest signed
  listing at the oldest; it is not a statement about which release is
  current.
- After that, it accepts a list only if its `issued_at` is higher. An equal
  `issued_at` with the same bytes changes nothing. An equal `issued_at`
  with different bytes is refused and logged.
- **An accepted list that has expired authorizes nothing.** The instance
  keeps its epochs, hands out none, accepts none, makes none, and waits for
  a newer list.

**The clock.** These rules use the platform's clock, which in Confidential
Space the cloud provider sets and the project's administrator does not, and
they assume it is right to within 5 minutes. Inside custody the clock never
goes back: it is the later of the platform clock and the latest time
already used.

**What the list does and does not bound.**

- A holder exports a key only to an image that its accepted, unexpired
  list names. Because lists expire, the last such export happens at most 15
  days and 5 minutes after the last list naming the image was issued. (A
  daily re-issue is a new list: a failed candidate stays listed until a
  release succeeds or it is pruned.) What was exported just before can
  still arrive just after.
- A later list removes an image only at holders that learn of the later
  list. A holder kept from newer lists keeps handing out under its last
  one until that expires.
- A seed that was handed out cannot be taken back. It ends when the epoch
  expires.
- An instance never goes back to an older list, and the donor's list
  travels with the seeds in every hand-off (see "Hand-off"), so after an
  import an instance's list is never older than the list the donor exported
  under.
- An epoch is made only by an instance whose accepted, unexpired list names
  its own image. So every image that has held an epoch was named in a
  custody list issued at or after the list its creator had accepted when
  it made the epoch: the creator by the creation rule, every later holder
  by the export rule. Each epoch carries that issue time. This bounds which
  images can have held it; it does not say which did.

## Encodings

Appendix A gives every byte format. In short:

- **Canonical bytes** are what hashes, signatures and key derivation cover:
  an ASCII label, one `0x00` byte, then typed fields in a fixed order, each
  with a 4-byte big-endian length. Ids and hashes are their raw bytes,
  never hex. Integers are 8 bytes, big-endian, unsigned.
- **Messages** are JSON objects. Byte strings are standard base64 with
  padding; ids are lowercase hex. A decoder enforces the size limit before
  parsing and rejects unknown fields, duplicate keys and trailing data.
  The one exception is the published key document, whose readers ignore
  fields they do not know.
- **Image digests** are `sha256:` followed by 64 lowercase hex digits.

Attestation audiences: `trustedrouter-sealing-key-v1` and
`trustedrouter-custody-peer-v1`.

## Epochs

An epoch is a random 32-byte **seed**, made inside an enclave, and a
**record** of eight fields, all fixed at creation:

| Field | Meaning |
| --- | --- |
| `version` | 1 |
| `epoch_id` | 16 random bytes |
| `created_at` | Unix seconds |
| `seal_not_after` | clients must not seal to this epoch after this time |
| `open_not_after` | no holder uses the seed from this time on, and each destroys it |
| `rule` | the recipient rule this epoch is bound to, `release-list-v1` |
| `genesis_digest` | image digest of the instance that made the seed |
| `genesis_list_issued_at` | `issued_at` of the custody list that instance had accepted |

Every key is derived from the seed **and** the record:

    salt = SHA-256(canonical bytes of the record)
    prk  = HKDF-Extract(SHA-256, ikm = seed, salt = salt)
    sub(label) = HKDF-Expand(SHA-256, prk, label, 32)

| Key | Derived as |
| --- | --- |
| X25519 key pair | `DHKEM(X25519).DeriveKeyPair(sub(.../hpke-x25519))` |
| X-Wing key pair | `MLKEM768X25519.DeriveKeyPair(sub(.../hpke-xwing))` |
| data-key wrapping key | `sub(.../dek-wrap)`, AES-256-GCM |
| result-signing key | `ed25519.NewKeyFromSeed(sub(.../result-sign))` |
| job record MAC key | `sub(.../record-mac)`, HMAC-SHA-256 |
| possession key | `ed25519.NewKeyFromSeed(sub(.../possession))` |

Because the record is in the salt, a key's lifetime and origin are bound to
the key: a holder that was told a different `open_not_after` would derive
different keys and could not open anything sealed to the published one.

Lifetimes (compiled constants, carried in each record once it is made):
`seal_not_after = created_at + 7 days`, `open_not_after = seal_not_after +
35 days` (the longest Pool deadline of 28 days plus 7 days). A record with
other proportions is refused at import if its times are out of order or its
lifetime exceeds 60 days.

**Expiry.** From `open_not_after` on, no key operation, export or import
works for the epoch, whether or not a cleanup has run; opening a sealed
create stops two minutes after `seal_not_after`. A sweep each minute then
destroys the seed and every key derived from it. Anything that caches a key
derived from an epoch (step 2's data-key cache is one) must drop it at the
same deadline. This is the only deletion that also covers copies of
ciphertext someone may have taken. Erasing a single batch this way is not
possible while keys derive from the epoch seed.

Primitives are the Go standard library only: `crypto/hpke` (RFC 9180, base
mode), `crypto/hkdf`, `crypto/ed25519`, `crypto/hmac`, `crypto/aes`.

## The keyring

The keyring is the set of epochs an instance holds. It only grows, by union,
and an epoch leaves it only at `open_not_after`.

- Merging an epoch the keyring already has: the seeds must be equal
  (compared in constant time) and the records must be equal. Otherwise the
  incoming epoch is refused, the stored one stays, and one line is logged
  (`custody.epoch_conflict`).
- An epoch whose rule this build does not implement is not imported.
- **Capacity is 256 epochs, and a held epoch is never dropped to make
  room.** At capacity, a new epoch is neither created nor imported, and one
  error line says so. (Weekly rotation keeps about seven epochs alive; the
  rest of the room is for duplicates from separate cold starts.)

**An epoch is advertised for sealing only once it has spread.** An
instance learns where an epoch is held from other instances' signed
requests, which list what they hold, and from accepted responses that
carried it; each comes with an attestation token that names the sender's
zone, and so its region. An instance starts to advertise an epoch when both
of these hold:

- it has held the epoch for at least 30 minutes;
- for every region from which it has seen a valid request in the last 30
  minutes, it knows of a holder of the epoch in that region (itself, for
  its own region).

Once it advertises an epoch it keeps doing so. Until then the epoch is
`pending`: held, usable to open what a peer's client sealed, and not
offered to clients by this instance. An instance that hears from nobody
else advertises after the 30 minutes.

This is evidence from the past. It shows that the epoch was held in those
regions when their instances signed, not that those instances still run,
and an instance that is kept from hearing the others advertises alone. Its
purpose is that an epoch has normally spread before a client uses it. It is
not what protects an epoch across a rollout; the gate and the drain state
under "Operations" do that.

The **preferred** epoch is the one clients should seal to: among advertised
epochs with `now < seal_not_after` the newest, ties broken by the lowest
id. **Whether a particular instance holds a particular epoch is still best
effort**; a client's sealed create that reaches an instance without the
epoch is answered with a retryable error (step 3), and that instance asks
its peers for the epoch at once.

Operations (used by steps 2 and 3, built and tested now), each refusing at
the epoch's deadline:

- open an HPKE recipient context for a `key_id`; the context itself checks
  the deadline on every use;
- wrap and unwrap a 32-byte data key under an epoch (AES-256-GCM, random
  12-byte nonce, caller-supplied additional data);
- sign with an epoch's result key; MAC with its record key; sign a
  possession message with its possession key (never anything else with it,
  and never caller-chosen bytes with the result key);
- sweep.

A seed is an opaque type. Printing or JSON-encoding it yields a fixed
placeholder or an error. Only the hand-off's bundle encoder reads its bytes.

## Instance identity

At start each instance makes, in memory only, a 16-byte random **boot id**,
an Ed25519 **identity key** and an X-Wing **hand-off key**. Its **peer card**
is the boot id, the two public keys and an attestation token bound to them:
the token has the audience `trustedrouter-custody-peer-v1` and exactly one
nonce, the hex of the card binding (Appendix A). It is minted again every
30 minutes. Tokens of an instance that has stopped are useless to anyone:
the private keys they name are gone.

## Attestation tokens

**Minting.** One new function next to `MintOIDCToken`:

    MintBoundToken(ctx, audience string, binding [32]byte) ([]byte, error)

It accepts only the two audiences above and sends exactly one nonce, the
lowercase hex of `binding`. No caller of the public API can reach it, and
the public `/attestation` route keeps its own audience and always sends at
least two nonces, so a token with one of these audiences never carries a
value an outside caller chose. Non-GCP builds get a stub that returns an
error.

**Verifying** another instance's token (new Go code, standard library only).
The signature is checked first. Then all of these must hold, each read at
its documented place in the token and nowhere else:

- the header says `RS256` and names a `kid`; the signature verifies under
  that key from Google's key set for the issuer. A header with a `crit`
  member is refused. Any other header member is ignored and never used: the
  key always comes from the key set, so a header that carries or points at
  a key gains nothing. (Refusing unknown members instead would mean that a
  new member from the issuer stops every hand-off, to the release that
  fixes it included.)
- `iss` is exactly `https://confidentialcomputing.googleapis.com`;
- `aud` is exactly the expected audience (a string, or a list of exactly
  that one string);
- `exp` is in the future; `iat` and `nbf` (if present) are not more than
  60 seconds ahead; `iat` is not older than 2 hours;
- `eat_nonce` is one string, or a list of exactly one string, of 64 lowercase
  hex digits;
- `swname` is `CONFIDENTIAL_SPACE`; `dbgstat` is `disabled-since-boot`;
  `submods.confidential_space.support_attributes` contains `STABLE`;
- `hwmodel` is `GCP_AMD_SEV`, `GCP_AMD_SEV_ES` or `GCP_INTEL_TDX`, so not a
  virtual machine whose memory is not encrypted. (The fleet runs on the
  last. A move to another hardware family takes two releases: the one that
  accepts the new value must run everywhere before the first such instance
  starts.)
- `submods.gce.project_number` is the production project's number;
  `google_service_accounts` contains the workload service account;
- `submods.container.image_digest` is a well-formed digest, and
  `submods.gce.instance_id` is present.

These are the conditions the workload identity provider already enforces
before the cloud key service releases today's batch key, plus the time
window, the audience, the single nonce and the hardware model. They do not by themselves tell a
gateway from any other image an administrator runs in the project; the
custody list does that. The verifier returns the image digest, the nonce,
and the virtual machine's id and zone from the same verified token; the
caller compares the nonce with the binding it computed and looks the digest
up in the custody list.

The key set is found through the issuer's OpenID configuration. Both URLs
must be `https` on a `googleapis.com` host; redirects are refused; answers
are size-limited. Keys are cached for an hour. An unknown `kid` triggers at
most one refetch a minute. RSA keys under 2048 bits are refused.

## Launcher

The launcher mints one token at a time. Today four callers may wait, each
up to 15 seconds, and the anonymous `/attestation` route shares that queue.

- Custody mints use a lane of their own. They do not take one of the four
  waiting places, and a waiting custody mint gets the slot next, after the
  mint in progress: public callers already waiting wait one mint longer. So
  a custody mint waits for at most one mint and then runs its own, and the
  limit of 90 seconds for one attempt covers that. An attempt can still
  fail; it is then tried again.
- At most one custody mint is waiting or running at a time per instance.
  When both tokens are due, the peer token goes first, and a public caller
  that is waiting goes before the second of them.
- Budget: the peer token and the document token every 30 minutes each, and
  the document token again when the document changes, at most once in five
  minutes. Failed mints back off from 5 seconds to a minute, each token on
  its own.
- What this costs public callers: one more mint to wait for, typically
  about a second. A public caller's own limits do not change, so when the
  launcher is slow that extra wait can turn into the same retryable 503 a
  slow launcher gives today, and a full public queue still refuses at once
  as today. That is the guarantee; it is not "never".

## Hand-off

**Transport.** Instances exchange messages through the drop, the prefix
`trustedrouter-custody/v1/` in the batch bucket, with create-only writes and
listing. Nothing about confidentiality depends on it: every message is
checked end to end, and the party that controls storage can delay, delete
or flood messages but cannot read or forge them.

    trustedrouter-custody/v1/requests/<request id>.json
    trustedrouter-custody/v1/responses/<request id>/<responder boot id>.json
    trustedrouter-custody/v1/locks/create.json

**Request.** An instance publishes a request:

- while it holds no epoch inside its seal window: every 45 seconds, from
  the moment it has a peer token and a valid accepted list;
- otherwise every 15 minutes (with 10% jitter), so that epochs made
  anywhere reach everyone;
- at once when a sealed create names a key it does not hold (not more than
  once in 30 seconds).

It reads the answers to a request for two minutes and then removes the
request and its answers. It has at most three requests out at a time.

    {"v":1, "request_id":"<32 hex>", "created_at":<unix>,
     "card":{"boot_id":"..","sign_pub":"..","kem_pub":"..","token":".."},
     "have":["<epoch id>", ...],
     "list":{"document":"..","bundle":".."},
     "sig":".."}

`have` names every unexpired epoch the requester holds, in ascending order.
`list` is the requester's accepted list (always present: an instance
without a valid accepted list publishes nothing). `sig` is the identity
key's Ed25519 signature over the **request hash** (Appendix A), which
covers all of it. A request is therefore also a signed statement of what an
instance holds, and every instance reads every request.

**A holder answers a request** when all of this holds, checked in this
order:

1. The object is at most 256 KiB, parses strictly, is not the holder's own,
   and its `request_id` has not been answered by this holder.
2. `created_at` is within 10 minutes of the holder's clock.
3. The card's token verifies for the peer audience, and its nonce equals the
   binding computed from the card.
4. `sig` verifies under the card's identity key.
5. The request's list is offered for acceptance. If it does not verify or
   is not accepted, that alone refuses nothing.
6. The holder has an accepted, unexpired list and the requester's image
   digest is in it. If the digest is not, the holder fetches the list once
   more and checks again.
7. For each epoch: the holder implements the epoch's rule and the rule
   allows this recipient. For `release-list-v1` that is condition 6.

The holder judges the requester against its accepted list and takes the
epochs it hands over in one step: no list is accepted and no epoch is made
or merged in between.

A request that passes 1 to 6 is evidence that its sender, in the region
its token names, holds the epochs in `have` (see "The keyring"). The holder then answers only if it holds an
epoch that is not in `have`. A refusal writes nothing and is counted by
reason (`custody.handoff_refused`).

**Response.**

    {"v":1, "request_id":"..", "created_at":<unix>,
     "card":{...the responder's card...},
     "enc":"..", "ciphertext":"..", "sig":".."}

The plaintext is the **bundle**: every unexpired epoch the holder has
(record and seed) and its accepted list with its Sigstore bundle. It is
sealed with HPKE (X-Wing, HKDF-SHA-256, AES-256-GCM) to the requester's
hand-off key, with `info` binding the request hash and the responder, and
empty additional data. `sig` is the responder's identity key over the
request hash, `created_at`, `enc` and `ciphertext` (Appendix A).

**The requester accepts a response** as one step that either completes or
changes nothing:

1. It is at most 1 MiB, parses strictly, and names a request this instance
   published in the last 10 minutes. Everything below is checked against
   the request exactly as it was stored when it was published.
2. The responder's token verifies for the peer audience and its nonce equals
   the binding computed from the responder's card.
3. The requester has an accepted, unexpired list and the responder's image
   digest is in it.
4. `sig` verifies under the responder's identity key.
5. The ciphertext opens under the hand-off key with the expected `info`.
6. The bundle parses strictly and its list verifies (signature and parse).
   If that list is newer than the requester's, the requester accepts it
   under the acceptance rules, and if it cannot, the response is refused.
   If it has the same `issued_at`, its bytes must be the same, or the
   response is refused. If it is older, the requester keeps its own.
7. Only now are the epochs merged.

The check of the responder against the requester's accepted list, the
adoption of the donor's list and the merge happen in one step at one
reading of the clock. So after taking seeds from a donor, an instance's
list is never older than the list the donor exported under, and it hands
those seeds on only to images which that list or a newer one names. The
check is mutual on purpose: a requester that took seeds from an unverified
sender could be given a key that someone outside an enclave knows, and
would then publish it as its own.

**Replays.** A replayed request only produces ciphertext for the original
requester's hand-off key. A response is bound to one request hash.

## Start, creation, rotation

- **Normal start.** Holders answer the first request within seconds.
- **No holder answers.** An instance that still holds no epoch inside its
  seal window five minutes after its first request was written, having
  written at least three, makes one. It first takes the create lock (a
  create-only object naming its boot id). If another instance's lock is
  younger than 10 minutes by the store's own creation time, it keeps
  requesting instead; an older lock is removed (by generation) and taken.
  The lock only reduces duplicate epochs, and only when storage is honest.
  If two instances each make one, both epochs spread and the preference
  rule picks the same one wherever both are held. No job is lost by that,
  because each job names its epoch.
- **Rotation.** When no held epoch has more than 24 hours of seal window
  left, a holder waits a random time up to 10 minutes, publishes a request
  and reads its answers, checks again, and only then makes the next epoch
  under the lock.
- Making an epoch needs an accepted, unexpired list that names the
  instance's own image, and room in the keyring.

## Budgets

Each of these is a compiled constant.

| What | Limit |
| --- | --- |
| Poll of the request prefix | every 5 seconds, at most 200 names per poll |
| Requests examined per poll | at most 20, one at a time; the next poll continues after the last name examined and wraps at the end |
| Poll of answers to an own request | every 2 seconds for 2 minutes, at most 64 names per poll, at most 8 examined per poll, one in memory at a time |
| Own requests out at once | 3 |
| Object read | the listing gives each object's size, generation and creation time; an object over its kind's limit (256 KiB request, 1 MiB response, 4 KiB lock) is not read; a read names the listed generation and stops at the limit, so an object swapped after the listing is not read either |
| Remembered request ids | 10 minutes, at most 4096 |
| Cleanup | objects whose creation time (the store's) is over an hour old, and objects over their size limit, deleted by generation, at most 100 a minute |
| Refusal logging | one line a minute with counts by reason |
| Token verifications and list checks | one at a time |

A party that controls storage can fill the prefix and so slow or stop
hand-off. It cannot make an instance read large objects, use unbounded
memory, or log without bound.

## Publishing the key

`GET /sealing-key` is anonymous, like `/receipt-key`, and is allowed on the
confidential and trusted hostnames. It answers:

    {"document":"<base64 of the exact document bytes>",
     "att":"<attestation token>", "att_kind":"gcp-cs-jwt"}

The **document** is JSON:

    {"v":1, "as_of":<unix>,
     "custody_list":{"issued_at":<n>, "sha256":"<hex>"},
     "epochs":[
       {"epoch_id":"..", "created_at":.., "seal_not_after":..,
        "open_not_after":.., "rule":"release-list-v1",
        "genesis_digest":"sha256:..", "genesis_list_issued_at":..,
        "keys":[{"key_id":"..", "suite":"x25519-hkdf-sha256-aes-256-gcm",
                 "public_key":".."},
                {"key_id":"..", "suite":"xwing-hkdf-sha256-aes-256-gcm",
                 "public_key":".."}],
        "result_signing_key":{"alg":"Ed25519", "public_key":".."},
        "possession_key":{"alg":"Ed25519", "public_key":".."},
        "preferred":true}
     ],
     "pending":[
       {"epoch_id":"..", "open_not_after":..,
        "possession_key":{"alg":"Ed25519", "public_key":".."}}
     ],
     "open_only":[ ...same shape... ]}

`epochs` lists every advertised epoch inside its seal window, `pending`
every held epoch inside its seal window that is not advertised yet, and
`open_only` every held epoch past its seal window that has not expired;
each sorted by `created_at` and then id. Together they are everything the
instance holds. The token has the audience `trustedrouter-sealing-key-v1` and exactly
one nonce: the hex of the document binding (Appendix A).

The instance builds a new document and mints a new token when the content
changes (within the launcher budget) and at least every 30 minutes. It
serves a document only together with the token minted for those exact
bytes, so a key is never advertised before it is attested. Until then, and
while it holds no epoch, the route answers 503.

**What a client checks:**

1. The token: signature, issuer, the sealing-key audience, the time window,
   and the production Confidential Space claims listed under "Verifying".
2. The single nonce equals the binding of the document bytes it received.
3. The client has a custody list `L` whose signature it verified itself,
   in the accepted bundle format, which has not expired, and whose
   `issued_at` is not more than 5 minutes ahead of the client's clock or of
   the log's integrated time of its signature. `L.issued_at` is at least
   the document's `custody_list.issued_at`; if they are equal, the hashes
   are equal; if the document names a newer list, the client fetches that
   list before it goes on. A client that keeps state never goes back to an
   older list.
4. The token's image digest is in `L`.
5. The epoch is within its seal window.

A client that has done this knows: when the token was minted, an enclave
running an image named in an unexpired list from the release pipeline held
the private half. `genesis_list_issued_at` tells it which lists bound the
images that can have held that key. It does not learn that a holder is
still running now, that every instance of the fleet holds the key, that
`L` is the newest list there is, or that its job will run: a create can be
answered with a retryable error, and a key can be lost.

No tie to the TLS session is needed for this. Trust sits in the key.

## Recipient rule

As specified, the authority for a new recipient is the custody list, which
the repository's publish workflow signs on `main`. Whoever can change that
workflow, or merge and deploy, can publish a release that receives the key.
The public log makes that visible. It does not prevent it.

The check sits behind one interface in the hand-off code, and every epoch
record carries the id of the rule it was made under. A holder exports an
epoch only under that epoch's rule, and a build that does not implement the
rule neither imports nor exports the epoch. So a stricter rule can be added
later without a format change: new epochs are made under it, and old epochs
keep theirs until they expire.

Options, which combine:

- **A waiting period.** A holder hands over only to a digest that has been
  in a signed custody list for at least some time, judged by the
  transparency log's signed time of the earliest list naming the digest,
  which the operator cannot set back. A release can then be inspected, and
  a customer can withdraw a batch, before the release can receive a key.
  This cannot be applied to a fleet that is replaced in full by every
  release: the old instances would be gone before the new ones were allowed
  the key. It needs the key to be held by a separate set of instances that
  is updated slowly, with the fast gateway fleet passing sealed batches
  along without being able to open them.
- **An independent signer.** Holders also require a second signature over
  the list or the digest, from a key the operator cannot use alone.
- **The customer's consent**, in the strongest form a key share that the
  customer's client releases at run time to an enclave it has verified.

## Operations

- **Rollouts.** A region's new instances start beside the old ones and take
  the key from any holder in any region through the drop. Old instances are
  deleted about ten minutes after the new ones are ready, so the fleet as a
  whole, not the region, carries the key across a release. A new instance
  serving traffic is not evidence that it has the key.
- **The first release with custody** finds no holder: its first instances
  make the first epoch after the five-minute wait, and the regions rolled
  later take it from them.
- **Monitor** (the tail of step 1): a tool asks every instance for
  `/sealing-key`, verifies the answers, and reports each instance's image
  digest, epoch ids and list issue time. The deploy runs it before and
  after each region's roll and prints the result. While custody is dark it
  only reports. A saved answer would pass these checks, so the monitor is a
  report and not a proof.
- **Proof of possession, and the gate** (before step 2 leaves shadow mode).
  `GET /sealing-key/proof?nonce=<64 hex>` answers with a signature by each
  held epoch's possession key over the nonce, the boot id and the time, the
  instance's peer card, and the identity key's signature over the whole
  (Appendix A). The deploy generates the nonce, so a saved answer is of no
  use, and the peer token names the virtual machine. The proof shows that
  this boot of this virtual machine held these epochs when it answered.
  The gate runs before each action of a rollout that starts the replacement
  of instances, a recovery included. The instances such an action deletes
  are its **cohort**: the first region; then the two regions that roll
  together, as one cohort; then the last region.
  - First the deploy puts every instance of the cohort into the **drain
    state**, by an attribute of the virtual machine that only the project's
    administrators can set and that the instance reads from the platform.
    A draining instance makes no epoch and does not start to advertise one.
    Draining is never an input to who may receive a key; whoever can set
    it can delete the instance anyway. An instance's answer says, under
    its identity key, whether it is draining (the state it has applied,
    not the attribute it was asked for), and the gate requires it of every
    instance of the cohort.
  - **A gate's result permits the deletion only while every instance of
    the cohort stays drained.** The deploy keeps the attribute set until
    the instance is deleted. It may remove the attribute only after it has
    cancelled the replacement, and that voids the gate's result: any later
    replacement, a recovery included, runs the whole gate again.
  - Every instance of the cohort must give a complete, valid answer. A
    missing, late, ill-formed or unverifiable answer from any of them
    fails the gate; an instance that holds nothing says so in a signed
    answer.
  - For every epoch any of them holds, two different virtual machines
    outside the cohort, and outside anything else being replaced at that
    time, must prove they hold it. (An epoch made minutes ago can make the
    gate wait until it has spread.)
  Why this covers what a cohort instance holds when it is deleted: an
  epoch it made, it made before it began to drain, so the epoch is in its
  answer; an epoch it took in later reached it, through however many
  hand-offs, either from an instance of the cohort that already held it
  when that instance answered, or from an instance outside the cohort.
  The gate does not cover a second fault: a keeper that stops by itself
  after the gate passed.
- **Custody list freshness.** The daily re-issue keeps the list from
  expiring. A check alerts when the newest list that clients and instances
  can actually fetch and verify is older than three days. If the list does
  expire: clients can no longer verify a sealing key, so no new sealed
  batch can be submitted even though every holder is running; holders keep
  their keys, hand out none and make none; jobs already accepted keep
  running. A new list ends this; a release publishes one before it rolls.
- **Log lines**: `custody.started`, `custody.list_accepted`,
  `custody.list_refused`, `custody.request_published`,
  `custody.response_sent`, `custody.merged`, `custody.epoch_created`,
  `custody.epoch_destroyed`, `custody.epoch_conflict`,
  `custody.handoff_refused`, `custody.capacity`, `custody.error`.

**Ways the key is lost**, none of which exposes anything:

- every holder stops at once;
- a rollout replaces every holder while hand-off is not working: the
  sidecar or the Sigstore trust root unusable on the instances involved, no
  peer token in time, storage unavailable or flooded, or the new image not
  in a valid custody list;
- every holder is replaced by images that are not listed (a manual change
  to the instance groups, or a rollback to an image whose last listing has
  expired);
- the custody list expires and every holder is replaced before a new list
  is published;
- a holder is cut off from the others for as long as it lives: epochs only
  it holds go with it, including any it offered to clients after 30
  minutes of hearing from nobody;
- a keeper that the gate counted stops by itself before the hand-off to the
  new instances is done.

Dark mode exists to find these before any job depends on the key.

## Code layout

    enclave-go/internal/custody/            epochs, keyring, messages, hand-off rules, manager
    enclave-go/internal/custody/cstoken/    Confidential Space token verifier
    enclave-go/internal/custody/trustfetch/ fetch of the list and bundle
    enclave-go/internal/attestation/        MintBoundToken and its lane
    enclave-go/internal/llm/                sidecar client for the list check
    enclave-go/sidecar/                     POST /verify-custody-list
    enclave-go/cmd/enclave/                 sealedCustodyMode, wiring, GET /sealing-key
    tools/                                  the custody list publisher, the reference check, the monitor

`custody` depends only on the standard library and takes the token
verifier, the list verifier, the store, the clock and the randomness source
as interfaces.

## Tests for step 1

- **Byte formats**: fixed vectors for every structure in Appendix A and for
  every derived key and key id; a changed record field changes every key.
- **Keyring**: merge is a union; a conflicting seed or record is refused;
  capacity refuses and never drops; preference; every operation refuses at
  the deadline second without a sweep; an expired or ill-formed epoch is
  not imported.
- **A seed cannot be printed or encoded** by `fmt`, `encoding/json` or
  `log/slog`; a source test pins the one exporting function and its one
  caller.
- **The list**: each acceptance rule; an expired accepted list authorizes
  nothing; a list dated ahead of the clock or of its log time; two lists
  with one issue time; a clock that steps back.
- **Creation and advertising**: no epoch is made by an instance its list
  does not name; a new epoch is `pending` for 30 minutes and until every
  region heard from holds it; an instance whose answers everyone refuses
  never advertises its own epoch while it hears the others; an instance
  that hears nobody advertises after 30 minutes; advertising does not go
  back.
- **A wrong recipient gets nothing.** The holder refuses when the digest is
  not in its accepted list, or only in an older or an unaccepted one; the
  list was signed by another workflow (for example the AWS one) or is in
  another bundle format; the audience is another one; the token has
  expired; there is more than one nonce; debug is on; the project or the
  service account is another one; or the token came from the public
  `/attestation` route with the binding as its caller nonce.
- **A wrong sender is refused, and nothing is merged**: a response from an
  unlisted or unattested sender, for another request, with a changed byte
  anywhere, or whose bundled list does not verify, cannot be accepted, or
  differs at the same issue time.
- **Several instances in one process** with a test launcher and a shared
  in-memory store: hand-off works; a rolling replacement of every instance
  keeps every epoch; two cold instances each make an epoch and converge on
  the same preferred one; every instance stops and the epochs are gone; a
  prefix filled with oversized and ill-formed objects stays within the
  budgets while valid messages still get through.
- **Token verifier**: each claim rule above, each with a token that breaks
  only that rule; key rotation; an unknown `kid`; oversized answers.
- **Launcher lane**: a full public queue does not refuse a custody mint; a
  second custody mint is told to come back.
- **The document**: byte-exact binding; no document without its token.
- **The publisher**: a digest that is not the incoming one and not in the
  previous signed list cannot enter a list; issue times only rise.
- Every refusing test is shown to fail when its check is removed.

---

# Step 2: storage

Scope: how the batch service stores a batch. Every artifact of a new batch
is encrypted under a data key that only the job's custody epoch can unwrap,
a sealed manifest fixes what must never change about the batch, and the job
record is authenticated. The API does not change in this step: creates stay
unsealed and answers are returned as today. Sealed creates and sealed
answers are step 3.

Why more than another key. Today the job record is plain JSON with no
protection, and the read path takes the batch's owner from it: whoever can
write the bucket can put the hash of their own API key there, and the
enclave then serves them the batch's answers. The record also supplies the
endpoint the worker runs against, and for a Pool order its terms, the least
privacy it accepts among them. Moving the data key into custody closes none
of that. And today's protector pins one key name and refuses every artifact
that names another, so even the key change is a change to the protector,
not a second key service behind it.

Step 2 needs custody. `sealedStorageMode` leaves `off` only in an image
whose `sealedCustodyMode` is `dark`; a test refuses any other pair of
constants. Everything below applies to managed jobs and to Pool jobs alike;
where they differ it says so.

## Rules for this code

1. **The switch starts, the job decides.** The switch decides only what a
   new job gets. How an existing job is read, worked on and finished
   follows from the job itself, in every image that carries this code and
   whatever that image's switch says. Images with different switch
   positions can therefore run side by side during a rollout, and a release
   can be rolled back to any image that carries this code.
2. **No way around the manifest.** The data key of a job's content cannot
   be unwrapped without the job's manifest in hand, and on a read only
   under the caller's own key hash. That is a property of what the wrap is
   bound to, not of the order in which code happens to check things.
3. **A `held` job never touches the cloud key service**, in any image, in
   any state. There is nothing to fall back to: its artifacts carry no wrap
   of the cloud key.
4. **Not holding is not losing.** An instance that does not hold a job's
   epoch answers with a retryable error, asks its peers, and changes
   nothing of that job. Only the rule under "When an epoch counts as lost"
   lets it do more, and what it may then do opens nothing.
5. **`internal/batch` imports no custody package.** It reaches the held key
   through an interface that `cmd/enclave/sealed_custody*.go` implements,
   so the guards of step 1's off state stay as they are.
6. **Jobs are not converted.** A job keeps the format, the level and the
   epoch it was created with until it ends and ages out.

## Formats and levels

A job has a **format**: 2 is today's, 3 is this step's. A job of format 3
has a **level**, fixed in its manifest.

| `sealedStorageMode` | A new job gets |
| --- | --- |
| `off` | format 2, as today |
| `shadow` | format 3 at level `shadow`: each data key is wrapped under the epoch and also by the cloud key service. If the instance holds no usable epoch, the job gets format 2 and the case is counted |
| `held` | format 3 at level `held`: each data key is wrapped under the epoch only. If the instance holds no usable epoch, the create is answered with `503 sealing_key_unavailable`, which a client retries |

`shadow` exists to find out, with nothing at stake, whether `held` would
have worked. A `shadow` job can always be handled through the cloud key
service exactly as a job of format 2 is; the held key is tried first, and
each time the cloud key service is needed after all it is counted with its
reason (see "Shadow"). Nothing fails in `shadow` that would not fail in
`off`.

## The data key and the artifact

As today, an artifact is encrypted with AES-256-GCM under a 32-byte random
data key and a random 12-byte nonce, and a batch gets a fresh data key at
most once an hour. Version 3 changes what wraps the data key and what the
encryption is bound to:

    {"version":3, "epoch":"<32 hex>",
     "wrapped_dek":"<base64>",
     "kms_key":"<key name>", "kms_wrapped_dek":"<base64>",
     "nonce":"<base64>", "ciphertext":"<base64>"}

- `epoch` is the job's epoch, in every artifact of the job.
- `wrapped_dek` is the data key wrapped by the keyring under that epoch
  (step 1's wrap operation).
- `kms_key` and `kms_wrapped_dek` are the same data key wrapped by the
  cloud key service exactly as version 2 wraps it: today's key, today's
  additional data. So the way back through the cloud key service depends
  on nothing that this step adds except the artifact's own binding.
- Level `held`: `wrapped_dek` is present and the two `kms` fields are
  absent. An artifact of a `held` job in any other shape is refused.
- Level `shadow`: the two `kms` fields are present; `wrapped_dek` is
  present when the writer held the epoch.
- The object is parsed strictly. An unknown field, a missing wrap, or one
  `kms` field without the other is refused.

**What the epoch's wrap is bound to** (its additional data; Appendix B).
For the data key of the manifest: the batch id. For every other data key of
the job: the batch id, the owner's key hash and the SHA-256 of the
manifest's plaintext. The reader supplies these values itself: the batch id
it was asked for, the manifest it has just opened, and as the owner the
hash of the caller's API key on a read, or the manifest's owner in the
worker. Beside another manifest, or for another caller, the unwrap fails.

**What an artifact is bound to** (the additional data of the encryption):
the batch id and the object's full name. Today's binding names a kind, such
as `result:7`, which is the same for two runs of one Pool item, so one
run's stored result can stand in for another's. A version 3 artifact opens
under its own name only.

**The data-key cache** keeps unwrapped data keys in memory as today, for an
hour and at most 256 of them. Its lookup key now includes the epoch and
what the wrap is bound to, so a key unwrapped for one caller is never found
for another. An entry is dropped when its hour ends, when the keyring no
longer holds its epoch, and at the epoch's `open_not_after`.

## The manifest

`manifest.enc` beside the job's other artifacts: written first at create,
create-only, never rewritten, itself a version 3 artifact. Its plaintext is
JSON of at most 16 KiB with exactly these fields in this order, parsed
strictly:

    {"v":1, "batch_id":"..", "kind":"managed", "level":"held",
     "sealed":false, "owner":"<key hash>", "endpoint":"..", "model":"..",
     "count":2, "created_at":<unix>, "deadline":<unix>,
     "epoch":"<32 hex>", "pool":{..}}

- `kind` is `managed` or `pool`. `sealed` is false in this step.
- `pool` is present exactly for a Pool job and holds the order's terms as
  the customer asked for them: the order id, the grade, the price limit,
  the lifetime, what to do at the deadline, the least privacy accepted, the
  highest price and the finish time.
- `deadline` is the time by which the job ends. For a managed job that is
  today's 24 hours after the create. For a Pool job it is the create time
  plus the lifetime asked for, plus the hour that registration may take
  today; the control plane fixes the order's real end at registration, that
  value lives in the record, and it must not be later than the manifest's
  `deadline`.

Everything that must not change is read from the manifest and from nowhere
else: the owner, the endpoint, the model, the count, the deadline, the
epoch, the level and a Pool order's terms. The record keeps copies of some
of these, because the public answer is built from it; for a job of format 3
a copy that differs from the manifest is an error.

A manifest never changes, so an instance may keep opened manifests in
memory (at most 4096).

## The job record

For a job of format 3 the stored object is an envelope around today's
record:

    {"format":3, "epoch":"<32 hex>", "manifest":"<64 hex>",
     "record":"<base64 of the record's JSON>", "mac":"<base64>"}

- `manifest` is the SHA-256 of the manifest's plaintext.
- `mac` is HMAC-SHA-256 under the epoch's record key (step 1) over the
  object's full name, the manifest hash and the exact bytes of `record`
  (Appendix B). The same record under another name, or beside another
  manifest, does not verify: an active record cannot be passed off as a
  finished one, and a record cannot be moved to another batch.
- Level `held`: `mac` is required. Level `shadow`: it is present when the
  writer held the epoch.

The MAC is computed over stored bytes and never over a re-encoding, so two
images that know different fields of the record agree on it.

The MAC shows that an enclave holding the epoch wrote this record for this
name and this manifest. It does not show that the record is the latest:
whoever can write the bucket can put back an older one. That costs a
repeated run at most, since each item's charge is tied to its batch id and
index and results are create-only, and it discloses nothing.

A worker that scans the active jobs decides from the envelope alone: it
passes over a job whose epoch it does not hold without reading anything
else.

**Checks on a job of format 3**, in this order. At level `held` a failed
check ends the operation. At level `shadow` it is counted, and the job is
then handled as a job of format 2 would be.

1. The envelope parses strictly and names an epoch.
2. The manifest opens, its SHA-256 is the envelope's `manifest`, its
   `batch_id` is the id asked for, and its `epoch` is the envelope's and
   the one its own artifact names.
3. The MAC verifies.
4. The record inside names the same id, and its copies of manifest fields
   equal the manifest's.
5. On a read: the manifest's owner is the hash of the caller's API key.
   Otherwise the answer is the same `404` as for an unknown batch.

## Choosing the epoch

An epoch is **usable** for a create when the instance holds it, it is
inside its seal window, and the job's deadline is no later than its
`open_not_after` minus 7 days. With step 1's lifetimes the last condition
can fail only for the longest Pool orders in the last hour of a seal
window; it is checked for every create all the same.

An unsealed create names no key, so the instance that receives it picks the
job's epoch: its preferred epoch (step 1: the newest one it advertises) if
that is usable, otherwise the newest usable epoch it holds. A newly started
instance is in the second case for its first half hour; it got that epoch
from a holder, so at least one other instance holds it. Only after a start
in which nobody answered does a job rest, for a while, on an epoch that a
single instance holds.

A job never moves to another epoch.

**How long answers can be read.** At level `held`, a job's answers can be
read until its epoch's `open_not_after`: at least 7 days after the job's
deadline, and for a managed job at least 34 days after its create. The
bucket keeps objects for 30 days as today, but an answer whose epoch has
expired cannot be opened. So from `held` on, the 30 days that are
documented today no longer hold for long Pool orders, and public text has
to say 7 days after the job ends. (Step 3 makes 7 days the rule and lets
the customer delete earlier.)

## Without the epoch

An instance that does not hold the epoch of a job of level `held`:

- answers a read with `503 sealing_key_unavailable` and `Retry-After`, and
  asks its peers for the epoch with step 1's request, not more than once
  in 30 seconds;
- as a worker, passes the job over and writes nothing.

For a job of level `shadow` it uses the cloud wrap instead. What it writes
then has no MAC and no wrap under the epoch, and each such read and write
is counted.

## When an epoch counts as lost

The instances of a fleet already tell each other what they hold. Every
request of step 1's hand-off is a signed statement, under a fresh
attestation, of the epochs its sender holds; every instance publishes one
about every 15 minutes, and every instance reads all of them. The rule
rests on that.

An instance **watches** an epoch from the moment it meets a job of level
`held` whose epoch it does not hold (at most 64 epochs at a time; further
ones wait their turn). For a watched epoch it keeps the start of the
current unbroken period in which all of this was true:

1. It had an accepted, unexpired custody list that names its own image, and
   a valid peer token. So it could be heard, and a holder would have
   answered it.
2. Its polls of the request prefix succeeded, no two of them more than a
   minute apart. So it was listening.
3. It published its own requests on schedule, each saying that it does not
   hold the epoch. So every holder that read one was asked for it.
4. No request that passed the hand-off's checks named the epoch, and no
   accepted response carried it.

The period starts again whenever one of the four stops being true, and
whenever the process starts. The epoch counts as **absent** on this
instance once the period has lasted **two hours**, measured on a clock that
cannot be set.

Absence alone ends no job. A job of level `held` is **given up** when its
epoch is absent and, in addition, its stored record has not changed for two
hours as this instance saw it in its scans (the same generation every
time). A worker that holds the epoch rewrites the record of a job it works
on every 40 seconds, so a record that changes shows a holder, whatever the
requests say.

What this rests on: for two hours, every instance that this one could hear
attested, each of them several times, that it does not hold the epoch,
while this one could be heard and answered, and nothing touched the job. An
instance not holding the epoch, a request without an answer, or a newer
epoch existing satisfies none of it.

What it does not exclude:

- A holder that could not reach the bucket for more than two hours while
  this instance could. Such a holder cannot work on batches either, since
  they live in the bucket; its jobs are given up as if it had stopped.
- Whoever controls the bucket can keep the holders' requests from an
  instance and so make an epoch look absent to it. They can as well delete
  the jobs.

After `open_not_after` nothing opens an epoch's artifacts in any case. By
then every job that named it ended at least 7 days earlier.

**Giving a job up** opens nothing and uses only what is stored in the
clear:

1. The instance writes a marker, `lost/<batch id>.json` beside `active/`
   and `jobs/` (create-only): the batch id, the epoch, the time, and the
   record's stored bytes as found. Then it deletes the active record at
   the generation it has watched. If that generation is gone, somebody
   wrote the record after all: the instance removes its marker and starts
   to watch again.
2. A read of a job that has a marker and no active or finished record
   answers with status `failed` and the error code `sealing_key_lost`, to
   a caller whose key hash is the one in the marker's record. Nothing else
   of that record is returned, because nothing in it can be checked any
   more.
3. For a Pool job, the order is cancelled at the control plane, which
   releases what is still held for it. The order id is part of the batch
   id.
4. For a job on the provider-native path, the provider's job is looked up
   by the job's submission token, which derives from the batch id alone,
   and cancelled. What was authorized for it lapses at the control plane
   as an authorization without a settlement does today.
5. One line is logged at error level with the batch id, the epoch and, for
   a Pool job, the order id, so that a person can check that job's grants
   and charges.

Each of these stops or releases something; none charges, settles or
reveals. Whoever can write the bucket can cause them with a record of
their own making, and could as well have deleted the job.

A **finished** job of level `held` whose epoch is absent is not rewritten.
A read of it answers `sealing_key_lost` in the same way. Its answers cannot
be opened any more; they are not refunded automatically, and the read is
logged with the batch id so that it can be made good by hand. A read can be
the first time an instance meets an epoch: it then answers the retryable
error until the two hours have passed.

A job of level `shadow` is never given up. It continues through the cloud
wrap, and the case is counted.

## Shadow

One line a minute, `batch.custody`, counts for jobs of format 3:

| Count | Meaning |
| --- | --- |
| `held` | opened or written with the epoch |
| `not_held` | the cloud wrap was used because this instance did not hold the epoch. Expected in the first minutes of an instance. At level `held` it would have been a retryable error |
| `absent` | the cloud wrap was used and the epoch counted as absent. At level `held` these jobs would have been given up |
| `held_failed` | the instance holds the epoch, and the epoch's wrap, the MAC or a check of the manifest failed all the same: a defect, or an object that was changed |
| `no_epoch_at_create` | a create got format 2 because the instance held no usable epoch |

`held` is turned on only after `shadow` has run for at least 14 days that
include two releases and one rotation of the epoch, with `held_failed` and
`absent` at zero and `not_held` confined to the first minutes of instances.

## Order of releases

1. **The code, with the switch off.** From this image on, every image
   reads and handles format 3. No job gets it yet.
2. **`shadow`**, in a later release, when no older image runs anywhere.
3. **`held`**, in a later release, when the counts under "Shadow" allow it
   and step 1's deploy gate and drain state are in force, since from here
   on a rollout that loses the epochs loses jobs.
4. **The end of the cloud key.** When the last artifact that carries a
   cloud wrap has aged out, the deploy stops granting the enclave the cloud
   key, and the code that reads formats 1 and 2 and the cloud wrap is
   removed. The bucket deletes an object 30 days after it was written and
   the longest Pool order runs for 28 days and a day, so that is about 60
   days after `held` has finished rolling out.

An image older than the first of these does not understand format 3. It
passes such jobs over, so they would stand still until a newer image runs
again. Once `shadow` has been on, a rollback goes no further back than the
first image.

## What step 2 gives, and what it does not

It gives, for a job of level `held`:

- No cloud key service can release the job's data keys. They are wrapped
  under an epoch that exists only inside attested gateway enclaves.
- Writing the bucket cannot change who owns a batch, where it runs, or a
  Pool order's terms, and cannot produce a record that an enclave accepts.

It does not give:

- **Sealing.** An unsealed batch is still read by the enclave that receives
  it, and its answers are not sealed to the customer ("What can be
  claimed").
- **Freshness.** An older record of the same job can be put back.
- **Less to see.** The record stays readable in the bucket as today:
  status, model, counts, times, totals and the owner's key hash, and now
  the epoch. Object names show counts and runs as today.
- **Until the cloud key has ended** (the last release above): an operator
  with cloud administrator rights who can also write the bucket can replace
  an unsealed job by one of their own making that the cloud key opens (a
  job of format 2, or one that claims level `shadow`), so that its owner is
  served answers no enclave produced. They cannot read the real job. Jobs
  of format 2 keep today's weakness for as long as they exist. Sealed jobs
  are not affected: the client checks each answer's signature (step 3).

## Code layout

    enclave-go/internal/batch/            version 3 artifacts, the manifest, the record envelope, giving a job up; an interface for the held key
    enclave-go/internal/custody/manager/  whether an epoch is absent, from what the hand-off already hears
    enclave-go/cmd/enclave/               sealedStorageMode; the adapter between the two, in a sealed_custody*.go file

## Tests for step 2

- **Byte formats**: fixed vectors for a version 3 artifact at each level,
  a manifest, a record envelope, and each structure of Appendix B.
- **Off is today.** With the switch off, what is written to the bucket is
  byte for byte what today's code writes; the existing fixtures of stored
  records and object names stay as they are.
- **Old formats stay readable**: stored fixtures of version 1 and version
  2 artifacts, of today's records and of old Pool item names are read by
  the new code with today's results.
- **The manifest cannot be gone around**: content keys do not unwrap
  without the manifest, beside another job's manifest, or for another
  caller's key hash, also when the data-key cache already holds the key for
  the owner.
- **Each check, alone**: for each of the five checks on a job of format 3,
  a job that breaks only that check is refused at level `held` and counted
  at level `shadow`.
- **Writing the bucket**: a record with another owner, endpoint, model,
  count or Pool term; a record moved from active to finished or to another
  batch; an artifact moved to another name; a `held` artifact given a cloud
  wrap; a manifest replaced by another job's. None is accepted, and no
  answer is served to a caller who is not the owner.
- **An older record put back** leads to a repeated run and to the same
  stored results.
- **Several images in one process** over one in-memory bucket, with
  switches `off`, `shadow` and `held` side by side: a job created by any of
  them is worked on and finished by any other; a record written by one
  verifies in every other.
- **Without the epoch**: reads answer the retryable error and ask the
  peers; the worker writes nothing.
- **The loss rule**: with test clocks and a test fleet, an epoch does not
  count as absent while any of the four conditions fails, when a single
  request names it, or before two hours; a job is not given up while its
  record changes; giving up writes the marker, removes the active record
  only at the watched generation, cancels a Pool order, and opens nothing
  (the test's keyring holds no epoch at all); a marker without a deleted
  record is taken back.
- **Shadow**: every count is produced by the case it names; a `shadow` job
  finishes in a fleet that never holds its epoch.
- **`internal/batch` imports no custody package**; step 1's guards pass
  unchanged with `sealedStorageMode` at each value.
- Every refusing test is shown to fail when its check is removed.

---

# Later steps (outlines)

## Step 2: storage

Specified in full above ("Step 2: storage").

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
  block as an unknown field instead of misreading it. An instance that does
  not hold the named key answers `409 sealing_key_unknown`, which a client
  retries.
- The reply carries the epoch's signature over the batch id and the header
  hash, so the client knows a key holder accepted it.
- Each answer is sealed to the customer's result key with its own
  encapsulation, and signed by the epoch's signing key. The signature
  binds the batch id, the item's index, the declared count and the sealed
  answer. The enclave keeps nothing that opens a finished answer.
- A sealed job never takes the provider-native path, and client-supplied
  labels are not forwarded to the control plane for its items.
- The deadline becomes a per-job value, checked at create for both kinds
  of create: the epoch must be inside its seal window (the two minutes of
  grace for opening a sealed create do not count here), and the deadline
  must be no later than the epoch's `open_not_after` minus 7 days, so that
  a job's answers can be kept their 7 days under a key that still works. A
  job ends by its deadline.
- Finished answers are kept for 7 days after the job ends, and the
  customer can delete a job's answers earlier. The bucket's lifecycle rule
  must leave room for the longest deadline plus those 7 days; that is the
  room the rule has to leave, not a reason to keep any answer longer than
  its own 7 days.
- Fetching and deleting the finished answers of a sealed job needs no
  epoch, so that they outlive a lost key. The answers are stored as they
  are returned, sealed to the customer and signed by the epoch, with no
  layer under the held key around them. The request to fetch or to
  delete them carries the header and the encapsulation of the create,
  which the client has (the SDKs keep them beside the result key). The
  batch id is the hash of those two, and the header names the owner: the
  enclave recomputes the id, compares it with the id asked for, and
  compares the header's owner with the hash of the caller's API key.
  Nobody else can be made the owner of that id, and nothing more has to be
  stored in the clear for it. The client verifies each answer's signature
  and checks the batch id, the index and the count against its saved
  create, as it does in any case, so an answer of another batch cannot be
  passed off as this one's. What needs the epoch is the job's state while
  it runs.
- An unsealed create stays accepted beside the sealed one. It is validated
  as today and stored under the held key; its answers are stored under the
  held key and are not sealed to the customer.

## Step 4: SDKs and tool

No SDK has a batch client today. Go, Python and JavaScript get one with
sealing built in, driven by shared test vectors for the header and the
suites, and a small command-line tool covers plain HTTP users.

## Step 5: media

Nothing is refused: unsealed text batches stay accepted (see "Decisions").
Image and video batches need new batch kinds, a binary sealed framing for
large inputs, and outputs stored sealed in parts.

## What stays visible

To a party that can read storage: batch ids, item counts, sizes, which items
finished and when, and the job record's status, model, times and totals.
To the control plane, for each item: the key's tag, the model, token counts,
timing and the provider chosen. On the network: sizes and timing. At the
provider: the request and the answer.

Reducible later: forwarding fewer client-supplied fields, padding sizes,
settling a batch in aggregate. Not reducible without larger changes: counts,
total size, timing, the model or grade, and who owns the batch.

---

# Appendix A: byte formats for step 1

## Canonical bytes

    canonical(label, f1, f2, ...) = ASCII(label) || 0x00 || F(f1) || F(f2) || ...
    F(x)     = u32be(len(x)) || x
    list(xs) = u32be(count) || F(x1) || F(x2) || ...     (not wrapped in an outer F)

Field types:

| Type | Bytes |
| --- | --- |
| `id16` | the 16 raw bytes of an epoch, boot or request id |
| `hash` | the 32 raw bytes of a SHA-256 value |
| `u64` | 8 bytes, big-endian, unsigned; a negative or missing value is an error |
| `text` | the ASCII bytes of a label, suite name, rule id, image digest (`sha256:` and 64 hex digits) or token (the compact JWT as received) |
| `bytes` | raw bytes of a public key, an encapsulation or a ciphertext |

| Structure | Label | Fields in order |
| --- | --- | --- |
| epoch record (hashed for the salt) | `trustedrouter-sealed-v1/epoch` | `version` u64, `epoch_id` id16, `created_at` u64, `seal_not_after` u64, `open_not_after` u64, `rule` text, `genesis_digest` text, `genesis_list_issued_at` u64 |
| key id (first 16 bytes of the SHA-256) | `trustedrouter-sealed-v1/key-id` | suite text, public key bytes |
| card binding (SHA-256) | `trustedrouter-sealed-v1/peer-card` | `boot_id` id16, `sign_pub` bytes, `kem_pub` bytes |
| request hash (SHA-256) | `trustedrouter-sealed-v1/handoff-request` | `request_id` id16, `created_at` u64, `boot_id` id16, `sign_pub` bytes, `kem_pub` bytes, `token` text, `have` as a list of id16, the SHA-256 of the list document as a hash, the SHA-256 of the list bundle as a hash |
| response `info` | `trustedrouter-sealed-v1/handoff-response` | the request hash as a hash, the responder's card binding as a hash |
| response signature input (signed as is) | `trustedrouter-sealed-v1/handoff-response-sig` | the request hash as a hash, `created_at` u64, `enc` bytes, `ciphertext` bytes |
| document binding (SHA-256) | `trustedrouter-sealed-v1/sealing-key-document` | the exact document bytes |
| possession message (signed as is, per epoch) | `trustedrouter-sealed-v1/possession` | the nonce as 32 raw bytes, `boot_id` id16, `epoch_id` id16, time u64 |
| possession answer (signed as is) | `trustedrouter-sealed-v1/possession-answer` | the nonce as 32 raw bytes, `boot_id` id16, time u64, `draining` u64 (0 or 1), then a list whose elements are each the 80 bytes `epoch_id` followed by that epoch's 64-byte signature |

HKDF `info` labels, used as plain ASCII with nothing added:
`trustedrouter-sealed-v1/epoch/hpke-x25519`,
`trustedrouter-sealed-v1/epoch/hpke-xwing`,
`trustedrouter-sealed-v1/epoch/dek-wrap`,
`trustedrouter-sealed-v1/epoch/result-sign`,
`trustedrouter-sealed-v1/epoch/record-mac`,
`trustedrouter-sealed-v1/epoch/possession`. Each label is used for exactly
one purpose. Key pairs come from `DeriveKeyPair` on the 32 derived bytes,
not from loading those bytes as a private key.

In a possession answer, the identity key signs the nonce, the boot id, the
time, whether the instance is draining, and the per-epoch signatures; the
card is tied to that key by its token. `time` and `boot_id` in each
per-epoch message are the answer's.

The request signature is Ed25519 over the 32-byte request hash. The
hand-off HPKE call uses empty additional data.

## Suites

| Name | KEM | KDF | AEAD |
| --- | --- | --- | --- |
| `x25519-hkdf-sha256-aes-256-gcm` | DHKEM(X25519, HKDF-SHA256), `0x0020` | HKDF-SHA256, `0x0001` | AES-256-GCM, `0x0002` |
| `xwing-hkdf-sha256-aes-256-gcm` | X-Wing (ML-KEM-768 with X25519), `0x647a`, as implemented by Go 1.26 `crypto/hpke` | HKDF-SHA256, `0x0001` | AES-256-GCM, `0x0002` |

The hand-off always uses the X-Wing suite.

## JSON messages

Field names and order are as shown in the text. Types:

| Message | Limit | Fields |
| --- | --- | --- |
| card | part of its message | `boot_id` hex 32, `sign_pub` base64 of 32 bytes, `kem_pub` base64 of the X-Wing public key, `token` string |
| request | 256 KiB encoded | `v` 1, `request_id` hex 32, `created_at` integer, `card`, `have` [hex 32, ascending, at most 256], `list` {`document`, `bundle` base64}, `sig` base64 of 64 bytes |
| response | 1 MiB encoded | `v` 1, `request_id`, `created_at`, `card`, `enc` base64, `ciphertext` base64, `sig` base64 of 64 bytes |
| bundle (plaintext) | inside the response | `v` 1, `epochs` [{`record` {the eight fields; `epoch_id` hex}, `seed` base64 of 32 bytes}], `list` {`document`, `bundle`} |
| custody list | 16 KiB; its bundle 64 KiB (decoded bytes) | as under "The custody list" |
| token | 16 KiB | compact JWT text |
| lock | 4 KiB | `v` 1, `boot_id` hex 32 |
| key envelope | | `document` base64, `att` string, `att_kind` |
| possession answer | | `v` 1, `nonce` hex 64, `time` integer, `draining` 0 or 1, `card`, `proofs` [{`epoch_id`, `sig`}] in ascending id order (empty when nothing is held), `sig` |

Integers are whole numbers from 0 to 2^53. A bundle holds at most 256
epochs. The inner limits fit the outer ones: a list and its bundle at their
limits, base64-encoded, with a card and `have`, stay under the request
limit, and an instance accepts a list only if it and its bundle are within
their limits.

---

# Appendix B: byte formats for step 2

`canonical` and the field types are those of Appendix A. Here `text` also
covers a batch id, an object's full name in the bucket and an owner's key
hash, each as the ASCII bytes stored today.

| Structure | Label | Fields in order |
| --- | --- | --- |
| additional data of the epoch's wrap of a manifest's data key | `trustedrouter-sealed-v1/batch-manifest-key` | batch id text |
| additional data of the epoch's wrap of any other data key | `trustedrouter-sealed-v1/batch-key` | batch id text, owner text, the SHA-256 of the manifest's plaintext as a hash |
| additional data of an artifact's encryption | `trustedrouter-sealed-v1/batch-artifact` | batch id text, object name text |
| record MAC input (used as is) | `trustedrouter-sealed-v1/batch-record` | object name text, the manifest hash as a hash, the bytes of `record` as bytes |

The epoch's wrap is step 1's operation (AES-256-GCM under the epoch's
wrapping key, random 12-byte nonce) with the additional data above. The
cloud key service's wrap at level `shadow` is version 2's call unchanged,
with version 2's additional data.

JSON objects, parsed strictly, fields in the order shown in the text:

| Object | Limit | Fields |
| --- | --- | --- |
| artifact, version 3 | as today | `version` 3, `epoch` hex 32, `wrapped_dek` base64 (may be absent only at level `shadow`), `kms_key` string and `kms_wrapped_dek` base64 (both at level `shadow`, neither at level `held`), `nonce` base64 of 12 bytes, `ciphertext` base64 |
| manifest (plaintext) | 16 KiB | `v` 1, `batch_id`, `kind` `managed` or `pool`, `level` `shadow` or `held`, `sealed` false, `owner`, `endpoint`, `model`, `count` integer, `created_at` integer, `deadline` integer, `epoch` hex 32, and for a Pool job `pool` {`order_id`, `grade`, `limit_bps` integer, `lifetime_seconds` integer, `on_deadline`, `min_privacy`, `max_price`, `finish_within`} |
| record envelope | as today's record | `format` 3, `epoch` hex 32, `manifest` hex 64, `record` base64, `mac` base64 of 32 bytes (may be absent only at level `shadow`) |
| marker of a job given up | as today's record | `v` 1, `batch_id`, `epoch` hex 32, `marked_at` integer, `record` base64 of the stored record object as found |
